from unittest.mock import patch
from app.services.email_parser import parse_email_input
from app.services.geoip_service import lookup_ip_geoip
from app.services.ml_classifier import predict_email_text
from app.services.threat_detector import evaluate_heuristics


def test_email_parser_extracts_headers_urls_and_ips():
    raw_eml = (
        b'From: "PayPal Support <security@paypal.com>" <alerts@paypa1-verify.tk>\r\n'
        b"To: victim@example.com\r\n"
        b"Reply-To: collector@proton.me\r\n"
        b"Return-Path: <bounce@evil.tk>\r\n"
        b"Subject: URGENT: Account Suspended\r\n"
        b"Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\r\n"
        b"Received: from mail.evil.tk ([192.168.1.25]) by mx.example.com ([8.8.8.8]); Sun, 13 Dec 2026 10:00:00 +0000\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<html><body><p>Verify your password within 24 hours.</p>'
        b'<a href="http://login.paypa1-verify.tk/auth">https://www.paypal.com</a></body></html>'
    )
    parsed = parse_email_input(raw_bytes=raw_eml)
    assert parsed.sender_email == "alerts@paypa1-verify.tk"
    assert parsed.sender_domain == "paypa1-verify.tk"
    assert parsed.auth_results["spf"] == "fail"
    assert parsed.auth_results["dkim"] == "fail"
    assert parsed.auth_results["dmarc"] == "fail"
    assert len(parsed.urls) == 1
    assert parsed.urls[0].anchor_text == "https://www.paypal.com"
    extracted_ips = {ip.ip_address for ip in parsed.ips}
    assert "192.168.1.25" in extracted_ips
    assert "8.8.8.8" in extracted_ips

    heur = evaluate_heuristics(parsed)
    assert heur["heuristic_score"] >= 70
    assert heur["suspicious_url_count"] == 1
    titles = {r["title"] for r in heur["reasons"]}
    assert "SPF Verification Failed" in titles
    assert "Display Name Email Spoofing" in titles


def test_geoip_classifies_private_reserved_and_handles_unavailable():
    priv = lookup_ip_geoip("10.0.0.5")
    assert priv["is_valid"] is True
    assert priv["is_private"] is True
    assert priv["is_public"] is False
    assert priv["lookup_status"] == "private_ip"
    assert priv["country"] is None
    assert "Location Not Available" in priv["lookup_message"]

    resv = lookup_ip_geoip("192.0.2.10")
    assert resv["is_public"] is False
    assert "Location Not Available" in resv["lookup_message"]

    with patch("app.services.geoip_service._query_external_geoip", return_value=None):
        unavail = lookup_ip_geoip("8.8.8.8")
        assert unavail["is_public"] is True
        assert unavail["lookup_status"] == "unavailable"
        assert unavail["country"] is None
        assert "Location Not Available" in unavail["lookup_message"]


def test_ml_classifier_distinguishes_benign_vs_phishing():
    benign = predict_email_text(
        "Weekly Sprint Retrospective Notes",
        "Hi team, please review the updated API latency benchmarks before Thursday's release readiness check.",
    )
    phishing = predict_email_text(
        "URGENT: Your Account Has Been Suspended!",
        "Verify your identity within 24 hours by confirming your password, credit card CVV, and SSN immediately.",
    )
    assert benign["available"] is True
    assert phishing["available"] is True
    assert phishing["probability"] > benign["probability"]
    assert phishing["probability"] >= 0.65
    assert benign["probability"] <= 0.40


def test_full_auth_scan_dashboard_forensics_pdf_and_user_isolation(client):
    # Register user A
    reg_a = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Analyst",
            "email": "alice@sentinelmail.org",
            "password": "Password123",
            "organization": "CyberSOC",
        },
    )
    assert reg_a.status_code == 201
    token_a = reg_a.json()["access_token"]
    headers_a = {"Authorization": f"Bearer {token_a}"}

    # Register user B
    reg_b = client.post(
        "/api/auth/register",
        json={
            "full_name": "Bob Analyst",
            "email": "bob@sentinelmail.org",
            "password": "Password123",
        },
    )
    assert reg_b.status_code == 201
    headers_b = {"Authorization": f"Bearer {reg_b.json()['access_token']}"}

    # Dashboard starts empty for user A
    dash_empty = client.get("/api/dashboard/stats", headers=headers_a)
    assert dash_empty.status_code == 200
    assert dash_empty.json()["summary"]["total_scans"] == 0

    # Scan a malicious email as user A (mocking external GeoIP HTTP call for deterministic offline test)
    with patch(
        "app.services.geoip_service._query_external_geoip",
        return_value={
            "lookup_status": "resolved",
            "country": "United States",
            "country_code": "US",
            "region": "Virginia",
            "city": "Ashburn",
            "latitude": 39.0438,
            "longitude": -77.4874,
            "isp": "Cloudflare, Inc.",
            "asn": "AS13335",
            "lookup_message": "Resolved via GeoIP registry (approximate network location).",
        },
    ):
        scan_res = client.post(
            "/api/scans/text",
            headers=headers_a,
            json={
                "raw_email": (
                    'From: "Microsoft Security <security@microsoft.com>" <alert@micr0soft-support.tk>\n'
                    "Reply-To: steal@proton.me\n"
                    "Subject: URGENT: Password Expired - Verify Immediately\n"
                    "Authentication-Results: mx.corp.local; spf=fail; dkim=fail; dmarc=fail\n"
                    "Received: from bad.host ([1.1.1.1]) by internal ([10.0.0.12]); Sun, 13 Dec 2026 12:00:00 +0000\n\n"
                    "Confirm your password and OTP within 24 hours at http://login.micr0soft-support.tk/verify"
                )
            },
        )
    assert scan_res.status_code == 201
    scan_data = scan_res.json()
    inv_id = scan_data["investigation_id"]
    assert inv_id.startswith("INV-")
    assert scan_data["classification"] == "MALICIOUS"
    assert scan_data["threat_score"] >= 65
    assert len(scan_data["ips"]) == 2

    # Also upload a SAFE .eml file
    safe_eml = (
        b"From: GitHub <notifications@github.com>\r\n"
        b"To: alice@sentinelmail.org\r\n"
        b"Subject: [acme/app] Build passed\r\n"
        b"Authentication-Results: mx.corp.local; spf=pass; dkim=pass; dmarc=pass\r\n\r\n"
        b"All unit tests passed on main branch."
    )
    eml_res = client.post(
        "/api/scans/eml",
        headers=headers_a,
        files={"file": ("safe_build.eml", safe_eml, "message/rfc822")},
    )
    assert eml_res.status_code == 201
    assert eml_res.json()["classification"] == "SAFE"
    safe_scan_id = eml_res.json()["id"]

    # User A sees 2 scans, 1 malicious, 1 safe, and 1 unacknowledged alert
    dash_a = client.get("/api/dashboard/stats", headers=headers_a).json()
    assert dash_a["summary"]["total_scans"] == 2
    assert dash_a["summary"]["malicious_count"] == 1
    assert dash_a["summary"]["safe_count"] == 1
    assert dash_a["summary"]["unacknowledged_alerts"] == 1

    # Acknowledge alert
    alert_id = dash_a["recent_alerts"][0]["id"]
    ack_res = client.post(f"/api/dashboard/alerts/{alert_id}/acknowledge", headers=headers_a)
    assert ack_res.status_code == 200
    assert ack_res.json()["is_acknowledged"] is True

    # GeoIP records and manual lookup
    geo_records = client.get("/api/geoip/records", headers=headers_a).json()
    assert len(geo_records["records"]) == 2
    manual = client.post("/api/geoip/lookup", headers=headers_a, json={"ip_address": "192.168.10.1"})
    assert manual.status_code == 200
    assert manual.json()["lookup_status"] == "private_ip"

    # User B must NOT see User A's scan or forensic case
    dash_b = client.get("/api/dashboard/stats", headers=headers_b).json()
    assert dash_b["summary"]["total_scans"] == 0
    assert client.get(f"/api/forensics/{inv_id}", headers=headers_b).status_code == 404

    # User A updates forensic notes and downloads valid PDF
    upd = client.patch(
        f"/api/forensics/{inv_id}",
        headers=headers_a,
        json={"case_status": "Under Review", "analyst_notes": "Confirmed phishing lure."},
    )
    assert upd.status_code == 200
    assert upd.json()["case_status"] == "Under Review"

    pdf_resp = client.get(f"/api/forensics/{inv_id}/pdf", headers=headers_a)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF")

    # Profile update, password change, and re-login
    prof = client.put(
        "/api/auth/profile",
        headers=headers_a,
        json={"full_name": "Alice Lead", "organization": "CyberSOC", "role": "Incident Responder"},
    )
    assert prof.status_code == 200
    assert prof.json()["full_name"] == "Alice Lead"

    pw = client.put(
        "/api/auth/password",
        headers=headers_a,
        json={"current_password": "Password123", "new_password": "NewPassword456"},
    )
    assert pw.status_code == 200

    relogin = client.post(
        "/api/auth/login",
        json={"email": "alice@sentinelmail.org", "password": "NewPassword456"},
    )
    assert relogin.status_code == 200

    # Delete safe scan
    del_res = client.delete(f"/api/scans/{safe_scan_id}", headers=headers_a)
    assert del_res.status_code == 204


def test_spa_static_serving_and_api_docs(client):
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert "text/html" in root_res.headers.get("content-type", "")
    assert "SentinelMail" in root_res.text

    for spa_route in ["/scanner", "/geolocation", "/forensics/INV-20261213-TEST01", "/profile"]:
        r = client.get(spa_route)
        assert r.status_code == 200
        assert "text/html" in r.headers.get("content-type", "")

    docs_res = client.get("/docs")
    assert docs_res.status_code == 200

    unknown_api = client.get("/api/does-not-exist")
    assert unknown_api.status_code == 404
    assert unknown_api.json()["detail"] == "API endpoint not found."
