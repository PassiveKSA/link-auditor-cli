import sqlite3
import time
import socket
import ipaddress
import threading
from datetime import datetime
from urllib.parse import urlparse
from fastapi import FastAPI, HTTPException, BackgroundTasks, status
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator
import httpx

app = FastAPI(
    title="Social Proof & Link Auditor API",
    description="Backend API for monitoring promotional links given to influencers.",
    version="1.0.0"
)

# Enable CORS for local development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = "links.db"

# ==========================================
# 1. DATABASE SETUP & INITIALIZATION
# ==========================================
def init_db():
    """Initializes SQLite database and creates tables if they don't exist."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # Table for storing the links to monitor
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS links (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            influencer_name TEXT NOT NULL,
            check_interval INTEGER NOT NULL,
            last_checked TEXT,
            status_code INTEGER,
            latency REAL,
            status TEXT DEFAULT 'Pending',
            final_url TEXT,
            created_at TEXT NOT NULL
        )
    """)
    # Table for storing logs of critical alerts
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            link_id INTEGER,
            url TEXT NOT NULL,
            influencer_name TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            description TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            FOREIGN KEY (link_id) REFERENCES links(id) ON DELETE SET NULL
        )
    """)
    conn.commit()
    conn.close()

# ==========================================
# 2. SECURITY HELPER FUNCTIONS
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
# 3. ALERTING MECHANISM
# ==========================================
def send_emergency_alert(link_details: dict, error_type: str, details: str):
    """
    Placeholder for integration with a live alerting system.
    Here you can connect Twilio (for WhatsApp/SMS) or SendGrid/SMTP (for Email).
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print("\n" + "=" * 60)
    print(f"[ALERT] EMERGENCY ALERT SIMULATION: [{timestamp}]")
    print(f"   Influencer: {link_details['influencer_name']}")
    print(f"   Target URL: {link_details['url']}")
    print(f"   Alert Type: {error_type}")
    print(f"   Reason:     {details}")
    print("=" * 60 + "\n")

# ==========================================
# 4. CORE AUDIT LOGIC (AUTOMATED CHECKER)
# ==========================================
def audit_link(link: dict):
    """
    Audits a single link: checks its status code, latency, and tracks redirects.
    Logs warnings or failures, and creates alerts when needed.
    """
    url = link["url"]
    influencer = link["influencer_name"]
    link_id = link["id"]
    
    # Check SSRF Safety
    if not is_safe_url(url):
        status_code = 0
        latency = 0.0
        status_str = "CRITICAL / BROKEN"
        final_url = "BLOCKED (Potential SSRF)"
        description = "URL blocked. Resolved IP is private or loopback (Potential SSRF attempt)."
        
        update_link_in_db(link_id, status_code, latency, status_str, final_url)
        log_and_alert(link_id, url, influencer, "MALICIOUS_REDIRECT", description)
        return

    # HTTP Request Audit
    status_code = 0
    latency = 0.0
    status_str = "Active & Safe"
    final_url = url
    error_desc = ""
    
    # Common URL shortener list (normalizing redirection to outer domains)
    SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "lnk.to", "rebrand.ly", "cutt.ly", "shorturl.at"}
    
    try:
        # Follow redirects up to 10 seconds timeout
        with httpx.Client(timeout=10.0, follow_redirects=True) as client:
            response = client.get(url)
            latency = response.elapsed.total_seconds()
            status_code = response.status_code
            final_url = str(response.url)
            
            # Redirection Check: Ensure we end up on expected target domain
            orig_parsed = urlparse(url)
            final_parsed = urlparse(final_url)
            orig_domain = orig_parsed.hostname or ""
            
            orig_base = get_base_domain(url)
            final_base = get_base_domain(final_url)
            
            # Check if domain changed
            if orig_base != final_base:
                # Is original URL a shortener? (If so, redirection to merchant store is normal)
                is_shortener = any(shortener in orig_domain.lower() for shortener in SHORTENERS)
                if not is_shortener:
                    status_str = "CRITICAL / BROKEN"
                    error_desc = f"Domain mismatch. Redirection hijacked from '{orig_base}' to '{final_base}'."
            
            # Check status code if redirection check didn't already fail
            if status_str != "CRITICAL / BROKEN":
                if status_code < 200 or status_code >= 400:
                    status_str = "CRITICAL / BROKEN"
                    error_desc = f"HTTP error status: {status_code}"
                elif latency > 5.0:
                    status_str = "Slow/Warning"
                    error_desc = f"Response latency exceeded 5s limit: {latency:.2f}s"
                    
    except httpx.ConnectTimeout:
        status_str = "CRITICAL / BROKEN"
        error_desc = "Connection timed out (10s limit exceeded)."
    except httpx.ConnectError:
        status_str = "CRITICAL / BROKEN"
        error_desc = "Connection error. Unable to resolve host domain."
    except httpx.HTTPError as he:
        status_str = "CRITICAL / BROKEN"
        error_desc = f"HTTP request error: {str(he)}"
    except Exception as e:
        status_str = "CRITICAL / BROKEN"
        error_desc = f"Unhandled checker error: {str(e)}"

    # Update state in DB
    update_link_in_db(link_id, status_code, latency, status_str, final_url)
    
    # Trigger alert if critical
    if status_str in ("CRITICAL / BROKEN", "Slow/Warning"):
        alert_type = "BROKEN" if status_str == "CRITICAL / BROKEN" else "SLOW"
        if "Domain mismatch" in error_desc:
            alert_type = "MALICIOUS_REDIRECT"
        log_and_alert(link_id, url, influencer, alert_type, error_desc)

# ==========================================
# 5. DATABASE QUERY WRAPPERS
# ==========================================
def update_link_in_db(link_id: int, status_code: int, latency: float, status_str: str, final_url: str):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    last_checked = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("""
        UPDATE links 
        SET status_code = ?, latency = ?, status = ?, final_url = ?, last_checked = ?
        WHERE id = ?
    """, (status_code, latency, status_str, final_url, last_checked, link_id))
    conn.commit()
    conn.close()

def log_and_alert(link_id: int, url: str, influencer: str, alert_type: str, description: str):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Record in database
    cursor.execute("""
        INSERT INTO alerts (link_id, url, influencer_name, alert_type, description, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (link_id, url, influencer, alert_type, description, timestamp))
    conn.commit()
    conn.close()
    
    # Dispatch simulated email/SMS
    link_details = {"id": link_id, "url": url, "influencer_name": influencer}
    send_emergency_alert(link_details, alert_type, description)

# ==========================================
# 6. SCHEDULER & THREAD RUNNER
# ==========================================
def run_scheduler_loop():
    """
    Background worker loop that runs in a separate thread.
    Checks links at their requested intervals.
    """
    print("Background link checker scheduler started.")
    while True:
        try:
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM links")
            links = cursor.fetchall()
            conn.close()
            
            now = datetime.now()
            
            for link in links:
                should_audit = False
                if not link["last_checked"]:
                    should_audit = True
                else:
                    last_checked_dt = datetime.strptime(link["last_checked"], "%Y-%m-%d %H:%M:%S")
                    elapsed_minutes = (now - last_checked_dt).total_seconds() / 60.0
                    if elapsed_minutes >= link["check_interval"]:
                        should_audit = True
                
                if should_audit:
                    # Run target audit in a separate subthread to avoid locking scheduler loop
                    audit_thread = threading.Thread(target=audit_link, args=(dict(link),))
                    audit_thread.start()
                    
        except Exception as e:
            print(f"Error in background scheduler loop: {e}")
            
        time.sleep(15)  # Tick every 15 seconds to check schedules

# ==========================================
# 7. PYDANTIC REQUEST VALIDATION SCHEMAS
# ==========================================
class LinkCreate(BaseModel):
    url: str
    influencer_name: str = Field(..., min_length=1, max_length=100)
    check_interval: int = Field(..., ge=1, le=1440)  # Min 1 minute, Max 24 hours (1440 mins)

    @field_validator('url')
    @classmethod
    def validate_url(cls, v):
        parsed = urlparse(v)
        if not parsed.scheme or parsed.scheme not in ('http', 'https'):
            raise ValueError('URL must start with http:// or https://')
        if not parsed.netloc:
            raise ValueError('URL must contain a valid host name')
        return v

# ==========================================
# 8. API ENDPOINTS (FASTAPI)
# ==========================================
@app.get("/api/links")
def get_links():
    """Fetch all registered links and their status."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM links ORDER BY created_at DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

@app.post("/api/links", status_code=status.HTTP_201_CREATED)
def add_link(link: LinkCreate, background_tasks: BackgroundTasks):
    """Add a new promotional link for monitoring."""
    url = link.url
    influencer = link.influencer_name
    interval = link.check_interval
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT INTO links (url, influencer_name, check_interval, last_checked, status_code, latency, status, final_url, created_at)
            VALUES (?, ?, ?, NULL, NULL, NULL, 'Pending', NULL, ?)
        """, (url, influencer, interval, created_at))
        conn.commit()
        link_id = cursor.lastrowid
        conn.close()
    except Exception as e:
        conn.close()
        raise HTTPException(status_code=500, detail=f"Database insertion failed: {str(e)}")
    
    # Run audit immediately in background so user doesn't wait
    new_link = {
        "id": link_id,
        "url": url,
        "influencer_name": influencer,
        "check_interval": interval
    }
    background_tasks.add_task(audit_link, new_link)
    
    return {"message": "Link added successfully", "id": link_id}

@app.delete("/api/links/{link_id}")
def delete_link(link_id: int):
    """Delete a link by ID."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM links WHERE id = ?", (link_id,))
    deleted = cursor.rowcount
    conn.commit()
    conn.close()
    
    if deleted == 0:
        raise HTTPException(status_code=404, detail="Link not found")
    return {"message": f"Link {link_id} deleted successfully"}

@app.post("/api/links/{link_id}/check")
def trigger_check(link_id: int, background_tasks: BackgroundTasks):
    """Trigger a manual audit check for a link immediately."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM links WHERE id = ?", (link_id,))
    row = cursor.fetchone()
    conn.close()
    
    if not row:
        raise HTTPException(status_code=404, detail="Link not found")
    
    # Run synchronously or delegate to fastapi background task
    link_data = dict(row)
    audit_link(link_data)
    
    # Retrieve updated status
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM links WHERE id = ?", (link_id,))
    updated_row = cursor.fetchone()
    conn.close()
    
    return dict(updated_row)

@app.get("/api/alerts")
def get_alerts():
    """Fetch the latest 50 alert logs."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 50")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# Route to serve the frontend single-page dashboard
@app.get("/", response_class=HTMLResponse)
def read_index():
    return FileResponse("templates/index.html")

# Initialize database and spawn scheduler on app startup
init_db()
scheduler_thread = threading.Thread(target=run_scheduler_loop, daemon=True)
scheduler_thread.start()

if __name__ == "__main__":
    import uvicorn
    # Start FastAPI server on localhost:8000
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)
