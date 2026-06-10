import os
import sqlite3
from app import init_db, is_safe_url, get_base_domain, audit_link, DB_PATH

def run_tests():
    print("[TEST] Running Social Proof & Link Auditor Tests...")
    
    # 1. Clean previous database if it exists
    if os.path.exists(DB_PATH):
        try:
            os.remove(DB_PATH)
            print("[INFO] Removed old database.")
        except PermissionError:
            print("[WARN] Database file locked, using existing.")
            
    init_db()
    print("[INFO] Initialized test database.")

    # 2. Test Security SSRF Check
    print("\n[SSRF] Testing SSRF Protection Logic...")
    safe_urls = [
        "https://www.google.com",
        "https://github.com/google/deepmind",
        "http://httpbin.org/status/200"
    ]
    unsafe_urls = [
        "http://localhost:8000",
        "http://127.0.0.1:3000",
        "http://192.168.1.1",
        "https://10.0.0.5/admin",
        "http://169.254.169.254/latest/meta-data"
    ]

    for url in safe_urls:
        assert is_safe_url(url) is True, f"Failed: {url} should be SAFE"
        print(f"[OK] Safe URL verified: {url}")
        
    for url in unsafe_urls:
        assert is_safe_url(url) is False, f"Failed: {url} should be UNSAFE (SSRF Blocked)"
        print(f"[SHIELD] SSRF Blocked successfully: {url}")

    # 3. Test Base Domain Extraction
    print("\n[DOMAIN] Testing Base Domain Extraction...")
    domain_tests = {
        "https://www.google.com/search?q=test": "google.com",
        "http://subdomain.store.co.uk/product": "store.co.uk",
        "https://domain.com.sa/page": "domain.com.sa",
        "https://bit.ly/3xyz": "bit.ly"
    }
    for url, expected in domain_tests.items():
        base = get_base_domain(url)
        assert base == expected, f"Failed: Expected '{expected}', got '{base}' for {url}"
        print(f"[OK] Domain Match: {url} -> {base}")

    # 4. Insert Test Links
    print("\n[DB] Populating Database with Test Cases...")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    test_cases = [
        # (url, influencer, interval, status)
        ("https://httpbin.org/status/200", "Influencer Alpha (Active)", 5, "Pending"),
        ("https://httpbin.org/status/404", "Influencer Beta (Broken)", 15, "Pending"),
        ("http://127.0.0.1:8000", "Influencer Gamma (SSRF Attack)", 30, "Pending"),
        ("https://httpbin.org/delay/6", "Influencer Delta (Slow response)", 5, "Pending")
    ]
    
    for url, influencer, interval, status in test_cases:
        cursor.execute("""
            INSERT INTO links (url, influencer_name, check_interval, status, created_at)
            VALUES (?, ?, ?, ?, datetime('now'))
        """, (url, influencer, interval, status))
    conn.commit()
    
    cursor.execute("SELECT * FROM links")
    db_links = [dict(zip([col[0] for col in cursor.description], row)) for row in cursor.fetchall()]
    conn.close()
    
    # 5. Audit Each Link & Verify Resulting State
    print("\n[AUDIT] Auditing Test Cases...")
    for link in db_links:
        print(f"   Auditing: {link['influencer_name']} ({link['url']})...")
        audit_link(link)
        
    # Check Database After Audits
    print("\n[DB] Verifying Final Database Statuses:")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT influencer_name, status, status_code, latency, final_url FROM links")
    results = cursor.fetchall()
    
    for name, status, code, lat, final in results:
        print(f"   Influencer: {name}")
        print(f"      Status:      {status}")
        print(f"      HTTP Code:   {code}")
        print(f"      Latency:     {lat:.3f}s" if lat else "      Latency:     N/A")
        print(f"      Final URL:   {final}")
        
    # Verify warnings & alerts are logged
    cursor.execute("SELECT COUNT(*) FROM alerts")
    alert_count = cursor.fetchone()[0]
    print(f"\n[ALERT] Total logged alerts in DB: {alert_count}")
    assert alert_count >= 3, "Failed: Should have logged at least 3 alerts (Broken, SSRF Blocked, and Slow)"
    print("[OK] Alerts successfully triggered and logged in database.")
    
    conn.close()
    print("\n[SUCCESS] All automated tests completed successfully!")

if __name__ == "__main__":
    run_tests()
