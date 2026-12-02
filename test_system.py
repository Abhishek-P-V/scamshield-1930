"""
Comprehensive Test Suite for Multilingual Cybersecurity Assistant
Tests:
  0. Role-Based Access Control (RBAC): Login, Token Auth (401), Role Isolation (403)
  1. Multilingual Scam Detector (Kannada, Malayalam, English)
  2. Link Fraud Detection & Multilingual Risk of Opening Explanation
  3. QR Code Decoder & Link Threat Analysis
  4. Cyber Incident Guidance, Formal Complaint Generator (1930) & Officer Triage
  5. Conversational AI Chatbot & Multilingual Neural TTS
  6. Dashboard & RBAC Login UI Serving
"""
from fastapi.testclient import TestClient
from app import app

client = TestClient(app)


def login_as(username: str, password: str) -> dict:
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    token = res.json()["token"]
    return {"Authorization": f"Bearer {token}"}


def test_all():
    print("Testing /api/status...")
    res = client.get("/api/status")
    assert res.status_code == 200, res.text
    print("Status:", res.json())

    # 0. RBAC Authentication & Authorization Tests
    print("\n--- Testing Role-Based Access Control (RBAC) ---")
    assert client.post("/api/detect/message", json={"message_text": "hello"}).status_code == 401
    assert client.get("/api/admin/users").status_code == 401
    assert client.get("/api/complaints/history").status_code == 401

    citizen_hdr = login_as("citizen", "Citizen@1930")
    officer_hdr = login_as("officer", "Officer@1930")
    admin_hdr = login_as("admin", "Admin@1930")

    # Citizen cannot view Officer complaint history, ML benchmarks, or Admin users
    assert client.get("/api/complaints/history", headers=citizen_hdr).status_code == 403
    assert client.get("/api/metrics/benchmarks", headers=citizen_hdr).status_code == 403
    assert client.get("/api/admin/users", headers=citizen_hdr).status_code == 403

    # Officer can view benchmarks & complaint history, but cannot access Admin user console
    assert client.get("/api/metrics/benchmarks", headers=officer_hdr).status_code == 200
    assert client.get("/api/complaints/history", headers=officer_hdr).status_code == 200
    assert client.get("/api/admin/users", headers=officer_hdr).status_code == 403

    # Admin can manage users
    users_res = client.get("/api/admin/users", headers=admin_hdr)
    assert users_res.status_code == 200
    assert len(users_res.json()["users"]) >= 3
    print("RBAC Enforcement Verified (Citizen / Officer / Admin 401 & 403 checks passed)!")

    # 1. Kannada Electricity Bill Scam (Citizen access)
    print("\n--- Testing Scam Detector: Kannada Electricity Bill Cutoff ---")
    res = client.post(
        "/api/detect/message",
        json={
            "message_text": "ಪ್ರಿಯ ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ ಹಿಂದಿನ ತಿಂಗಳ ವಿದ್ಯುತ್ ಬಿಲ್ ಪಾವತಿಯಾಗಿಲ್ಲ. ಇಂದು ರಾತ್ರಿ 9:30 ಕ್ಕೆ ನಿಮ್ಮ ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ. ತಕ್ಷಣ ಸಂಪರ್ಕಿಸಿ: 9876543210",
            "lang": "kn"
        },
        headers=citizen_hdr,
    )
    assert res.status_code == 200, res.text
    kn_data = res.json()
    print("Verdict:", kn_data["verdict"], "| Category:", kn_data["category"])
    print("Spoken Output (KN):", kn_data["spoken_text"])
    assert kn_data["is_scam"] is True

    # 2. Malayalam Bank KYC Scam
    print("\n--- Testing Scam Detector: Malayalam Bank KYC Scam ---")
    res = client.post(
        "/api/detect/message",
        json={
            "message_text": "നിങ്ങളുടെ SBI അക്കൗണ്ട് താൽക്കാലികമായി ബ്ലോക്ക് ചെയ്തിരിക്കുന്നു. ഉടൻ KYC അപ്‌ഡേറ്റ് ചെയ്യാൻ ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുക: http://192.168.1.10/sbi-verify",
            "lang": "ml"
        },
        headers=citizen_hdr,
    )
    assert res.status_code == 200, res.text
    ml_data = res.json()
    print("Verdict:", ml_data["verdict"], "| Category:", ml_data["category"])
    print("Spoken Output (ML):", ml_data["spoken_text"])
    assert ml_data["is_scam"] is True

    # 3. English Normal SMS
    print("\n--- Testing Scam Detector: English Benign SMS ---")
    res = client.post(
        "/api/detect/message",
        json={
            "message_text": "Your electricity bill payment of INR 840 was successful. Transaction ID: TXN490218. Official notification.",
            "lang": "en"
        },
        headers=citizen_hdr,
    )
    assert res.status_code == 200, res.text
    en_data = res.json()
    print("Verdict:", en_data["verdict"], "| Is Scam:", en_data["is_scam"])
    assert en_data["is_scam"] is False

    # 4. Standalone Link Fraud & Risk of Opening Explanation
    print("\n--- Testing Link Fraud Detection & Risk of Opening Explanation ---")
    res = client.post(
        "/api/detect/link",
        json={"url": "http://192.168.1.10/sbi-netbanking-verify", "lang": "en"},
        headers=citizen_hdr,
    )
    assert res.status_code == 200, res.text
    link_data = res.json()
    print("Verdict:", link_data["verdict"], "| Risk:", link_data["risk_score"], "%")
    assert link_data["is_fraud"] is True
    assert link_data["risk_score"] >= 80
    assert len(link_data["opening_risk"]["consequences"]) > 0

    res_kn = client.post(
        "/api/detect/link",
        json={"url": "http://bescom-bill-update.online/pay", "lang": "kn"},
        headers=citizen_hdr,
    )
    assert res_kn.status_code == 200
    assert "ಎಚ್ಚರಿಕೆ" in res_kn.json()["spoken_text"]

    res_legit = client.post(
        "/api/detect/link",
        json={"url": "https://onlinesbi.sbi", "lang": "en"},
        headers=citizen_hdr,
    )
    assert res_legit.status_code == 200
    assert res_legit.json()["is_fraud"] is False
    assert res_legit.json()["risk_score"] <= 10

    # 5. QR Code Threat Detection
    print("\n--- Testing QR Code Decoder & Link Threat Analysis ---")
    with open("data/sample_qrs/phishing_bank_kyc_qr.png", "rb") as f:
        res = client.post(
            "/api/detect/qr",
            files={"file": ("qr.png", f, "image/png")},
            headers=citizen_hdr,
        )
    assert res.status_code == 200, res.text
    qr_data = res.json()
    print("Decoded URL:", qr_data["url"], "| Verdict:", qr_data["verdict"])
    assert qr_data["decoded_from_qr"] is True
    assert qr_data["risk_score"] > 80

    # 6. Cyber Incident Guidance & Formal Complaint + Officer Triage
    print("\n--- Testing Cyber Incident Guidance & Complaint Triage (Helpline 1930) ---")
    res = client.post(
        "/api/incident/guidance",
        json={"incident_type": "UPI Payment Fraud", "lang": "en"},
        headers=citizen_hdr,
    )
    assert res.status_code == 200, res.text

    res = client.post(
        "/api/incident/complaint/generate",
        json={
            "incident_type": "UPI Payment / QR Scam",
            "complainant_name": "Suresh Gowda",
            "complainant_phone": "9845123456",
            "victim_bank_wallet": "Canara Bank / PhonePe",
            "transaction_id_utr": "UTR890123456789",
            "amount_lost": 22000.0,
            "suspect_details": "Mobile: 9123456789, UPI: fraudster@paytm",
            "incident_narrative": "Victim scanned a QR code sent over WhatsApp claiming to be electricity bill rebate, which deducted INR 22,000.",
            "lang": "kn"
        },
        headers=citizen_hdr,
    )
    assert res.status_code == 200, res.text
    cid = res.json()["complaint_id"]
    print("Complaint ID:", cid)
    assert "FORMAL CYBERCRIME COMPLAINT DRAFT" in res.json()["formal_complaint_text"]

    # Citizen cannot triage or contact; Officer can triage status & contact victim
    assert client.patch(f"/api/complaints/{cid}/status", json={"status": "LIEN_INITIATED"}, headers=citizen_hdr).status_code == 403
    assert client.post(f"/api/complaints/{cid}/contact", json={"channel": "Phone Call", "message_to_victim": "test"}, headers=citizen_hdr).status_code == 403
    triage_res = client.patch(f"/api/complaints/{cid}/status", json={"status": "LIEN_INITIATED"}, headers=officer_hdr)
    assert triage_res.status_code == 200
    contact_res = client.post(
        f"/api/complaints/{cid}/contact",
        json={"channel": "Phone Call", "message_to_victim": "Called victim Suresh; lien triggered on UTR890123456789."},
        headers=officer_hdr,
    )
    assert contact_res.status_code == 200
    assert len(contact_res.json()["contacts"]) >= 1
    print("Officer Complaint Triage & Victim Contact Verified:", triage_res.json())

    # Admin Login Audit Logs & Active Sessions (Officer & Citizen blocked 403)
    assert client.get("/api/admin/login-logs", headers=citizen_hdr).status_code == 403
    assert client.get("/api/admin/login-logs", headers=officer_hdr).status_code == 403
    logs_res = client.get("/api/admin/login-logs", headers=admin_hdr)
    assert logs_res.status_code == 200
    logs_data = logs_res.json()
    assert logs_data["summary"]["officer_logins"] >= 1
    assert logs_data["summary"]["citizen_logins"] >= 1
    assert len(logs_data["active_sessions"]) >= 3
    print("Admin Login Audit Verified:", logs_data["summary"])

    # 7. Conversational Chatbot
    print("\n--- Testing Conversational Chatbot ---")
    res = client.post(
        "/api/assistant/chat",
        json={"query_text": "I lost money in a UPI fraud. What is the helpline number?", "target_lang": "en"},
        headers=citizen_hdr,
    )
    assert res.status_code == 200, res.text
    assert "1930" in res.json()["spoken_text"]

    res_elec = client.post(
        "/api/assistant/chat",
        json={"query_text": "Why are electricity bill messages dangerous?", "target_lang": "en"},
        headers=citizen_hdr,
    )
    assert res_elec.status_code == 200
    assert "9:30" in res_elec.json()["spoken_text"] or "AnyDesk" in res_elec.json()["spoken_text"]

    res_link_chat = client.post(
        "/api/assistant/chat",
        json={"query_text": "http://192.168.1.10/sbi-verify", "target_lang": "kn"},
        headers=citizen_hdr,
    )
    assert res_link_chat.status_code == 200
    assert res_link_chat.json()["avatar_state"] == "critical"
    assert "ಎಚ್ಚರಿಕೆ" in res_link_chat.json()["spoken_text"]

    # Logout revocation check
    assert client.post("/api/auth/logout", headers=citizen_hdr).status_code == 200
    assert client.get("/api/auth/me", headers=citizen_hdr).status_code == 401

    # 8. Multilingual Neural TTS (EN, KN, ML)
    print("\n--- Testing Multilingual Neural TTS (/api/tts) ---")
    for lang, sample_text in [
        ("en", "Warning! Phishing link detected with 99 percent risk."),
        ("kn", "ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ 99 ರಷ್ಟು ಅಪಾಯವಿರುವ ವಂಚನೆಯ ಲಿಂಕ್ ಆಗಿದೆ."),
        ("ml", "മുന്നറിയിപ്പ്! ഇത് 99 ശതമാനം അപകടസാധ്യതയുള്ള തട്ടിപ്പ് ലിങ്കാണ്.")
    ]:
        tts_res = client.post("/api/tts", json={"text": sample_text, "lang": lang})
        assert tts_res.status_code == 200, tts_res.text
        assert tts_res.headers["content-type"].startswith("audio/mpeg")
        assert len(tts_res.content) > 1000
        print(f"TTS [{lang.upper()}] synthesized MP3 successfully ({len(tts_res.content)} bytes)")

    # 9. Dashboard HTML
    print("\n--- Testing Dashboard & Login HTML Serving ---")
    res = client.get("/")
    assert res.status_code == 200, res.text
    assert "IBM" in res.text
    assert "loginOverlay" in res.text
    assert "citizenWorkspace" in res.text
    assert "officerWorkspace" in res.text
    assert "adminWorkspace" in res.text
    assert "Helpline 1930" in res.text
    print("Dashboard & Login Portal served successfully!")

    print("\n========================================================")
    print("  ALL MODULES + RBAC VERIFIED (IBM LIGHT THEME)!        ")
    print("========================================================")


if __name__ == "__main__":
    test_all()
