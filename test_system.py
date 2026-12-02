"""
Comprehensive Test Suite for Multilingual Cybersecurity Assistant
Tests:
  1. Multilingual Scam Detector (Kannada, Malayalam, English)
  2. Cyber Incident Guidance & Formal Complaint Generator (Helpline 1930)
  3. Conversational Chatbot & Audio Synthesis
  4. Dashboard & Status Endpoints
"""
from fastapi.testclient import TestClient
from app import app
import json

client = TestClient(app)

def test_all():
    print("Testing /api/status...")
    res = client.get("/api/status")
    assert res.status_code == 200, res.text
    print("Status:", res.json())

    # 1. Kannada Electricity Bill Scam
    print("\n--- Testing Scam Detector: Kannada Electricity Bill Cutoff ---")
    res = client.post("/api/detect/message", json={
        "message_text": "ಪ್ರಿಯ ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ ಹಿಂದಿನ ತಿಂಗಳ ವಿದ್ಯುತ್ ಬಿಲ್ ಪಾವತಿಯಾಗಿಲ್ಲ. ಇಂದು ರಾತ್ರಿ 9:30 ಕ್ಕೆ ನಿಮ್ಮ ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ. ತಕ್ಷಣ ಸಂಪರ್ಕಿಸಿ: 9876543210",
        "lang": "kn"
    })
    assert res.status_code == 200, res.text
    kn_data = res.json()
    print("Verdict:", kn_data["verdict"], "| Category:", kn_data["category"])
    print("Red Flags:", kn_data["red_flags"])
    print("Spoken Output (KN):", kn_data["spoken_text"])
    assert kn_data["is_scam"] == True

    # 2. Malayalam Bank KYC Scam
    print("\n--- Testing Scam Detector: Malayalam Bank KYC Scam ---")
    res = client.post("/api/detect/message", json={
        "message_text": "നിങ്ങളുടെ SBI അക്കൗണ്ട് താൽക്കാലികമായി ബ്ലോക്ക് ചെയ്തിരിക്കുന്നു. ഉടൻ KYC അപ്‌ഡേറ്റ് ചെയ്യാൻ ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുക: http://192.168.1.10/sbi-verify",
        "lang": "ml"
    })
    assert res.status_code == 200, res.text
    ml_data = res.json()
    print("Verdict:", ml_data["verdict"], "| Category:", ml_data["category"])
    print("Red Flags:", ml_data["red_flags"])
    print("Spoken Output (ML):", ml_data["spoken_text"])
    assert ml_data["is_scam"] == True

    # 3. English Normal SMS
    print("\n--- Testing Scam Detector: English Benign SMS ---")
    res = client.post("/api/detect/message", json={
        "message_text": "Your electricity bill payment of INR 840 was successful. Transaction ID: TXN490218. Official notification.",
        "lang": "en"
    })
    assert res.status_code == 200, res.text
    en_data = res.json()
    print("Verdict:", en_data["verdict"], "| Is Scam:", en_data["is_scam"])
    assert en_data["is_scam"] == False

    # 4. Standalone Link Fraud & Risk of Opening Explanation
    print("\n--- Testing Link Fraud Detection & Risk of Opening Explanation ---")
    res = client.post("/api/detect/link", json={
        "url": "http://192.168.1.10/sbi-netbanking-verify",
        "lang": "en"
    })
    assert res.status_code == 200, res.text
    link_data = res.json()
    print("Verdict:", link_data["verdict"], "| Risk:", link_data["risk_score"], "%")
    print("Threat Type:", link_data["fraud_type"])
    print("Opening Risk Title:", link_data["opening_risk"]["title"])
    print("Opening Risk Desc:", link_data["opening_risk"]["description"])
    print("Direct Consequences:", link_data["opening_risk"]["consequences"])
    print("Protective Actions:", link_data["protective_actions"][:2])
    print("Spoken Output (EN):", link_data["spoken_text"])
    assert link_data["is_fraud"] == True
    assert link_data["risk_score"] >= 80
    assert len(link_data["opening_risk"]["consequences"]) > 0

    # Test Link in Kannada
    res_kn = client.post("/api/detect/link", json={
        "url": "http://bescom-bill-update.online/pay",
        "lang": "kn"
    })
    assert res_kn.status_code == 200
    assert "ಎಚ್ಚರಿಕೆ" in res_kn.json()["spoken_text"]

    # Test Legitimate Link
    res_legit = client.post("/api/detect/link", json={
        "url": "https://onlinesbi.sbi",
        "lang": "en"
    })
    assert res_legit.status_code == 200
    assert res_legit.json()["is_fraud"] == False
    assert res_legit.json()["risk_score"] <= 10

    # 5. QR Code Threat Detection
    print("\n--- Testing QR Code Decoder & Link Threat Analysis ---")
    with open("data/sample_qrs/phishing_bank_kyc_qr.png", "rb") as f:
        res = client.post("/api/detect/qr", files={"file": ("qr.png", f, "image/png")})
    assert res.status_code == 200, res.text
    qr_data = res.json()
    print("Decoded URL:", qr_data["url"], "| Verdict:", qr_data["verdict"])
    assert qr_data["decoded_from_qr"] == True
    assert qr_data["risk_score"] > 80

    # 4. Cyber Incident Guidance
    print("\n--- Testing Cyber Incident Guidance: UPI Fraud ---")
    res = client.post("/api/incident/guidance", json={
        "incident_type": "UPI Payment Fraud",
        "lang": "en"
    })
    assert res.status_code == 200, res.text
    guidance = res.json()
    print("Helpline:", guidance["helpline"])
    print("Alert:", guidance["golden_hour_alert"])
    print("First Step:", guidance["steps"][0])

    # 5. Formal Complaint Generation
    print("\n--- Testing Formal Cyber Complaint Generator (Helpline 1930 / cybercrime.gov.in) ---")
    res = client.post("/api/incident/complaint/generate", json={
        "incident_type": "UPI Payment / QR Scam",
        "complainant_name": "Suresh Gowda",
        "complainant_phone": "9845123456",
        "victim_bank_wallet": "Canara Bank / PhonePe",
        "transaction_id_utr": "UTR890123456789",
        "amount_lost": 22000.0,
        "suspect_details": "Mobile: 9123456789, UPI: fraudster@paytm",
        "incident_narrative": "Victim scanned a QR code sent over WhatsApp claiming to be electricity bill rebate, which deducted INR 22,000.",
        "lang": "kn"
    })
    assert res.status_code == 200, res.text
    comp_data = res.json()
    print("Complaint ID:", comp_data["complaint_id"])
    print("Spoken Summary (KN):", comp_data["spoken_summary"])
    assert "FORMAL CYBERCRIME COMPLAINT DRAFT" in comp_data["formal_complaint_text"]
    assert "Section 66C, 66D" in comp_data["formal_complaint_text"]

    # 6. Conversational Chatbot
    print("\n--- Testing Conversational Chatbot ---")
    res = client.post("/api/assistant/chat", json={
        "query_text": "I lost money in a UPI fraud. What is the helpline number?",
        "target_lang": "en"
    })
    assert res.status_code == 200, res.text
    print("Chatbot Response:", res.json()["spoken_text"])
    assert "1930" in res.json()["spoken_text"]

    res_elec = client.post("/api/assistant/chat", json={
        "query_text": "Why are electricity bill messages dangerous?",
        "target_lang": "en"
    })
    assert res_elec.status_code == 200
    assert "9:30" in res_elec.json()["spoken_text"] or "AnyDesk" in res_elec.json()["spoken_text"]
    print("Electricity Q&A:", res_elec.json()["spoken_text"])

    res_link_chat = client.post("/api/assistant/chat", json={
        "query_text": "http://192.168.1.10/sbi-verify",
        "target_lang": "kn"
    })
    assert res_link_chat.status_code == 200
    assert res_link_chat.json()["avatar_state"] == "critical"
    assert "ಎಚ್ಚರಿಕೆ" in res_link_chat.json()["spoken_text"]
    print("Link in Chat (KN):", res_link_chat.json()["spoken_text"])

    # 7. Multilingual Neural TTS (EN, KN, ML)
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

    # 8. Dashboard HTML
    print("\n--- Testing Dashboard HTML Serving ---")
    res = client.get("/")
    assert res.status_code == 200, res.text
    assert "IBM" in res.text
    assert "Helpline 1930" in res.text
    print("Dashboard served successfully!")

    print("\n========================================================")
    print("  ALL MODULES VERIFIED & OPERATIONAL (IBM LIGHT THEME)! ")
    print("========================================================")

if __name__ == "__main__":
    test_all()
