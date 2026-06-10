#!/usr/bin/env python3
"""
Social Proof & Link Auditor CLI
A native command-line interface tool to monitor promotional links, detect latency warnings,
audit redirection hijacking, and prevent SSRF attacks.
"""

import sys
import os
import time
import socket
import ipaddress
import argparse
from datetime import datetime
from urllib.parse import urlparse
import httpx

# ==========================================
# 1. COLOR & DISPLAY FORMATTING
# ==========================================
class Colors:
    """ANSI Escape Codes for Terminal Color Formatting."""
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'

# Check if terminal supports colors (standard check, enables colorama wrapper on Windows if available)
if os.name == 'nt':
    try:
        import colorama
        colorama.init()
    except ImportError:
        # If colorama is not installed on Windows, we can strip colors or use them directly if ANSI is enabled
        pass

def print_banner():
    """Prints a styled ASCII Art banner for the tool."""
    banner = f"""
{Colors.CYAN}{Colors.BOLD}    __    _            __                        __  _ __            
   / /   (_)___  / /__/ /_  ____  ______  __/ /_(_) /_____  _____ 
  / /   / / __ \\/ //_/ __ \\/ __ \\/ ___/ / / / __/ / __/ __ \\/ ___/ 
 / /___/ / / / / ,< / / / / /_/ / /  / /_/ / /_/ / /_/ /_/ / /     
/_____/_/_/ /_/_/|_/_/ /_/\\____/_/   \\__,_/\\__/\\__/\\____/_/      
                                                                   
              {Colors.MAGENTA}Social Proof & Link Auditor v1.0.0{Colors.END}
              {Colors.BLUE}Secure Campaign & Redirect Monitoring Tool{Colors.END}
"""
    print(banner)

# ==========================================
# 2. SECURITY & UTILITY FUNCTIONS
# ==========================================
def is_safe_url(url: str) -> bool:
    """
    Validates a URL to prevent SSRF (Server-Side Request Forgery).
    Ensures that hostnames do not resolve to private or loopback IP ranges.
    """
    try:
        parsed = urlparse(url)
        if not parsed.scheme or parsed.scheme not in ('http', 'https'):
            return False
        hostname = parsed.hostname
        if not hostname:
            return False
        
        # Resolve all IP addresses associated with this hostname
        addr_info = socket.getaddrinfo(hostname, None)
        for family, _, _, _, sockaddr in addr_info:
            ip_str = sockaddr[0]
            ip = ipaddress.ip_address(ip_str)
            # Block loopback, private local networks, link local, and multicast
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
                return False
        return True
    except Exception:
        return False

def get_base_domain(url: str) -> str:
    """Extracts the base domain (e.g. example.com) from a URL to check redirects."""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        parts = hostname.split('.')
        if len(parts) > 2:
            # Handle ccTLDs (like .co.uk, .com.sa)
            if parts[-2] in ('co', 'com', 'org', 'net', 'edu', 'gov') and len(parts) >= 3:
                return '.'.join(parts[-3:])
            return '.'.join(parts[-2:])
        return hostname
    except Exception:
        return ""

# ==========================================
# 3. CORE CHECKER ENGINE
# ==========================================
def audit_url(url: str) -> dict:
    """
    Audits a single URL.
    Returns a dictionary of results containing status code, latency, and warning details.
    """
    results = {
        "url": url,
        "status": "SUCCESS",
        "status_code": 0,
        "latency": None,
        "final_url": url,
        "details": "Healthy connection."
    }

    # 1. SSRF Safety Check
    if not is_safe_url(url):
        results["status"] = "CRITICAL"
        results["final_url"] = "BLOCKED"
        results["details"] = "SSRF Alert: Target resolves to local or private network address!"
        return results

    # Common shorteners list
    SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "lnk.to", "rebrand.ly", "cutt.ly", "shorturl.at"}

    # 2. Make Network Audit Request
    try:
        # Follow redirects up to 10 seconds timeout limit
        with httpx.Client(timeout=10.0, follow_redirects=True) as client:
            response = client.get(url)
            latency = response.elapsed.total_seconds()
            results["status_code"] = response.status_code
            results["latency"] = latency
            results["final_url"] = str(response.url)
            
            # Redirection Check
            orig_parsed = urlparse(url)
            final_parsed = urlparse(results["final_url"])
            orig_domain = orig_parsed.hostname or ""
            orig_base = get_base_domain(url)
            final_base = get_base_domain(results["final_url"])
            
            # Warn if domains differ unless originating from a known shortener
            if orig_base != final_base:
                is_shortener = any(shortener in orig_domain.lower() for shortener in SHORTENERS)
                if not is_shortener:
                    results["status"] = "CRITICAL"
                    results["details"] = f"Redirect hijacking detected! Redirected from '{orig_base}' to '{final_base}'."
                    return results

            # Latency and Status Checks
            if results["status_code"] < 200 or results["status_code"] >= 400:
                results["status"] = "CRITICAL"
                results["details"] = f"HTTP Error Status Code: {results['status_code']}"
            elif latency > 5.0:
                results["status"] = "WARNING"
                results["details"] = f"Slow Performance: Response latency exceeded 5s limit ({latency:.2f}s)"

    except httpx.ConnectTimeout:
        results["status"] = "CRITICAL"
        results["details"] = "Connection Timeout: Server did not respond within 10 seconds."
    except httpx.ConnectError:
        results["status"] = "CRITICAL"
        results["details"] = "Resolution Error: Failed to resolve the target domain."
    except httpx.HTTPError as he:
        results["status"] = "CRITICAL"
        results["details"] = f"HTTP Request Error: {str(he)}"
    except Exception as e:
        results["status"] = "CRITICAL"
        results["details"] = f"Unhandled Error: {str(e)}"

    return results

# ==========================================
# 4. PRINT FORMATTERS
# ==========================================
def print_result(res: dict):
    """Prints scan result formatted with color tags depending on status."""
    url = res["url"]
    status = res["status"]
    code = res["status_code"]
    latency = f"{res['latency']:.2f}s" if res["latency"] is not None else "N/A"
    details = res["details"]
    final_url = res["final_url"]

    # Redirection string suffix
    redirect_suffix = f" (redirected -> {Colors.BOLD}{final_url}{Colors.END})" if final_url != url and final_url != "BLOCKED" else ""

    if status == "SUCCESS":
        print(f"{Colors.GREEN}{Colors.BOLD}[+] SUCCESS{Colors.END}    | URL: {url}{redirect_suffix} | Status: {code} | Latency: {latency}")
    elif status == "WARNING":
        print(f"{Colors.YELLOW}{Colors.BOLD}[!] WARNING{Colors.END}    | URL: {url}{redirect_suffix} | Status: {code} | Latency: {latency}")
        print(f"            -> {Colors.YELLOW}Reason: {details}{Colors.END}")
    elif status == "CRITICAL":
        print(f"{Colors.RED}{Colors.BOLD}[-] CRITICAL{Colors.END}   | URL: {url} | Status: {code} | Latency: {latency}")
        print(f"            -> {Colors.RED}Reason: {details}{Colors.END}")

# ==========================================
# 5. CLI RUNNER & MONITOR ENGINE
# ==========================================
def scan_urls(urls: list):
    """Scans a batch list of URLs sequentially."""
    print(f"[*] Commencing scan of {len(urls)} target URLs...\n")
    for index, url in enumerate(urls, 1):
        # Strip whitespaces
        target = url.strip()
        if not target:
            continue
        # Check scheme helper
        if not target.startswith(('http://', 'https://')):
            target = 'https://' + target
        
        # Audit
        res = audit_url(target)
        print_result(res)
    print("\n[*] Scan finished.")

def load_file_urls(filepath: str) -> list:
    """Reads URLs from a file, skipping empty lines and comments."""
    if not os.path.exists(filepath):
        print(f"{Colors.RED}[Error] Specified file path does not exist: {filepath}{Colors.END}")
        sys.exit(1)
    
    urls = []
    with open(filepath, 'r') as f:
        for line in f:
            line_clean = line.strip()
            if line_clean and not line_clean.startswith('#'):
                urls.append(line_clean)
    return urls

def print_safe(text: str):
    """
    Safely print text containing unicode characters (like emojis) to stdout.
    If the console does not support the encoding, falls back to safe alternatives
    to prevent UnicodeEncodeError on Windows command prompt.
    """
    try:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
    except UnicodeEncodeError:
        # Replace specific emojis with ASCII brackets
        fallback_text = text.replace("🛡️", "[SEC]").replace("💡", "[INFO]")
        try:
            sys.stdout.write(fallback_text + "\n")
            sys.stdout.flush()
        except UnicodeEncodeError:
            # Force encode/decode as ASCII as final safety measure
            ascii_text = text.encode('ascii', errors='replace').decode('ascii')
            sys.stdout.write(ascii_text + "\n")
            sys.stdout.flush()

def print_educational_guide():
    """Prints the custom text-based educational documentation."""
    guide = """================================================================================
 🛡️  LINK AUDITOR CLI v1.0.0 - EDUCATIONAL USER GUIDE & DOCUMENTATION  🛡️
================================================================================
 Developed by: Passive
 Support the Project (PayPal): https://paypal.me/Passive218

DESCRIPTION:
------------
LinkAuditor is a security-focused terminal tool engineered to analyze, track, 
and audit promotional links and campaigns. It validates server responsiveness,
traces multi-step URL redirection layers, logs response latencies, and actively 
implements boundary controls to safeguard internal systems against SSRF anomalies.

DETAILED COMMAND & ARGUMENT BREAKDOWN:
--------------------------------------
1. [-h] or [--help]
   * PURPOSE: Triggers this interactive, text-based educational documentation.
   * BEHAVIOR: Overrides all active scanner functions to display full tool mechanics and syntax configuration guides.

2. [-u URL] or [--url URL]
   * PURPOSE: Targets a single specified web URL for immediate security auditing.
   * BEHAVIOR: Dispatches isolated web requests to map out target behaviors, extract final HTTP status codes, and measure link resolution speed.

3. [-f FILE] or [--file FILE]
   * PURPOSE: Initiates bulk processing from a structured local source file.
   * BEHAVIOR: Accepts a plaintext asset (.txt file) containing target URLs line-by-line, safely skipping comments (#) or empty lines.

4. [-i INTERVAL] or [--interval INTERVAL]
   * PURPOSE: Enables persistent real-time infrastructure monitoring loops.
   * BEHAVIOR: Sets an automated delay counter in seconds, continuously clearing the console and refreshing health status metrics.

================================================================================
💡 PRACTICAL TERMINAL EXAMPLES FOR LEARNING & OPERATION:
================================================================================

[+] EXAMPLE 1: Audit a single live target URL immediately
    link_auditor.exe -u https://example.com

[+] EXAMPLE 2: Mass audit a collection of endpoints via local text file
    link_auditor.exe -f targets.txt

[+] EXAMPLE 3: Set an infinite monitoring loop on a target link every 10 seconds
    link_auditor.exe -u https://example.com -i 10

[+] EXAMPLE 4: Run persistent validation checks across a target file list every 30 seconds
    link_auditor.exe -f targets.txt -i 30
================================================================================"""
    print_safe(guide)

def main():
    # 1. Immediate Help Check & No Parameter Check
    if len(sys.argv) == 1 or '-h' in sys.argv or '--help' in sys.argv:
        print_banner()
        print_educational_guide()
        sys.exit(0)

    # 2. Parse CLI Arguments
    parser = argparse.ArgumentParser(
        add_help=False, # Completely disable default help generation
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument(
        "-u", "--url", 
        type=str, 
        help="The target URL (starting with http:// or https://) to scan immediately."
    )
    group.add_argument(
        "-f", "--file", 
        type=str, 
        help="Path to a local text file containing target URLs (one per line) for bulk auditing."
    )
    
    parser.add_argument(
        "-i", "--interval", 
        type=int, 
        help="Interval in seconds between scan updates for continuous monitoring."
    )
    
    parser.add_argument(
        "-h", "--help",
        action="store_true",
        help="Display this comprehensive educational help guide and exit."
    )
    
    args = parser.parse_args()

    # 3. Post-Parsing Validation (in case help wasn't triggered but no target given - fallback to help)
    if not args.url and not args.file:
        print_banner()
        print_educational_guide()
        sys.exit(0)

    # Load targets
    targets = []
    if args.url:
        targets = [args.url]
    elif args.file:
        targets = load_file_urls(args.file)

    # 4. Core execution
    if args.interval:
        # Loop monitoring mode
        interval_sec = args.interval
        print(f"[*] Entering monitoring mode. Ticking every {interval_sec} seconds. Press Ctrl+C to terminate.")
        time.sleep(1)
        
        try:
            while True:
                # Clear terminal screen
                os.system('clear' if os.name != 'nt' else 'cls')
                
                # Print Info
                print_banner()
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                print(f"{Colors.BOLD}Update Cycle: {timestamp} (Interval: {interval_sec}s){Colors.END}")
                print("-" * 80)
                
                # Scan batch
                scan_urls(targets)
                
                # Sleep cycle
                time.sleep(interval_sec)
        except KeyboardInterrupt:
            print(f"\n{Colors.BLUE}[*] Continuous monitoring mode terminated. Exiting.{Colors.END}")
            sys.exit(0)
    else:
        # Single run scan mode
        print_banner()
        scan_urls(targets)

if __name__ == "__main__":
    main()
