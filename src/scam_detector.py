"""
Multilingual Scam Message Detection Engine
Combines:
  1. TF-IDF + Multinomial Naive Bayes Machine Learning Classifier
  2. Rule-Based Red-Flag & Urgency Extraction Layer
  3. Embedded URL / Phone Number Extraction & Inspection
Generates explainable factors and localized spoken responses (English, Kannada, Malayalam).
"""
import re
import joblib
from typing import Dict, Any, List, Optional
from pathlib import Path

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from src.config import MODEL_PKL_PATH
from src.url_qr_engine import get_url_qr_engine
from src.db import log_scam_scan

# Common Phishing & Threat Keywords per Language
RED_FLAG_PATTERNS = {
    "urgency": [
        r'\b(?:immediately|urgent|tonight|within\s*\d+\s*(?:hours|mins)|disconnected|suspended|blocked|deactivated)\b',
        r'(?:ತಕ್ಷಣವೇ|ಇಂದು\s*ರಾತ್ರಿ|ಸ್ಥಗಿತ|ಅಮಾನತು|ರದ್ದಾಗುವುದು|ಬ್ಲಾಕ್|ಬಂದ್)',
        r'(?:ഉടൻ|ഇന്ന്\s*രാത്രി|വിച്ഛേദിക്കും|ബ്ലോക്ക്|തടയും|റദ്ദാക്കും)'
    ],
    "financial_action": [
        r'\b(?:upi\s*pin|otp|cvv|password|kyc|pan\s*card|aadhaar|cashback|lottery|reward|claim|refund|processing\s*fee)\b',
        r'(?:ಯುಪಿಐ\s*ಪಿನ್|ಕೆವೈಸಿ|ಪ್ಯಾನ್|ಆಧಾರ್|ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್|ಬಹುಮಾನ|ಲಾಟರಿ|ಗಳಿಸಿ)',
        r'(?:യുപിഐ\s*പിൻ|കെവൈസി|പാൻ|ആധാർ|ക്യാഷ്ബാക്ക്|സമ്മാനം|ലോട്ടറി|സമ്പാദിക്കാം)'
    ]
}

class ScamDetector:
    def __init__(self):
        self.pipeline = joblib.load(MODEL_PKL_PATH) if MODEL_PKL_PATH.exists() else None
        self.url_engine = get_url_qr_engine()

    def detect_language(self, text: str) -> str:
        """Detect language using Unicode character blocks."""
        kannada_chars = len(re.findall(r'[\u0C80-\u0CFF]', text))
        malayalam_chars = len(re.findall(r'[\u0D00-\u0D7F]', text))
        
        if kannada_chars > 3:
            return "kn"
        elif malayalam_chars > 3:
            return "ml"
        return "en"

    def analyze_message(self, text: str, user_lang: Optional[str] = None) -> Dict[str, Any]:
        """
        End-to-end evaluation of SMS/chat text:
        1. Language detection
        2. TF-IDF classifier inference
        3. Rule-based red-flag layer
        4. Embedded link extraction & analysis
        5. Spoken synthesis in chosen language
        """
        detected_lang = self.detect_language(text)
        speech_lang = user_lang or detected_lang

        # 1. Machine Learning Inference
        ml_prob = 0.5
        ml_label = 0
        if self.pipeline:
            probs = self.pipeline.predict_proba([text])[0]
            ml_prob = float(probs[1]) # Probability of scam
            ml_label = int(ml_prob > 0.5)

        # 2. Extract Red Flags via Regex & Rules
        red_flags = []
        
        # Urgency check
        for pat in RED_FLAG_PATTERNS["urgency"]:
            if re.search(pat, text, re.IGNORECASE):
                red_flags.append("Artificial urgency pressure (threatens disconnection or account suspension within tight timeframes)")
                break

        # Sensitive info / financial request check
        for pat in RED_FLAG_PATTERNS["financial_action"]:
            if re.search(pat, text, re.IGNORECASE):
                red_flags.append("Requests sensitive action (UPI PIN, KYC update, PAN/Aadhaar, or lottery cash claim)")
                break

        # Phone numbers extraction
        extracted_phones = re.findall(r'\b(?:(?:\+91|0)?[6-9]\d{9})\b', text)
        if extracted_phones:
            red_flags.append(f"Directs victim to call unofficial mobile contact: {extracted_phones[0]}")

        # Embedded URL extraction & inspection
        extracted_urls = re.findall(r'https?://[^\s]+', text) or re.findall(r'\b(?:www\.[^\s]+|[a-zA-Z0-9-]+\.(?:top|online|cc|xyz|club|link)[^\s]*)', text)
        embedded_link_info = None
        if extracted_urls:
            url_to_check = extracted_urls[0]
            embedded_link_info = self.url_engine.inspect_url(url_to_check, lang=speech_lang)
            flags = embedded_link_info.get("technical_flags", embedded_link_info.get("flags", []))
            if embedded_link_info.get("risk_score", 0) >= 35:
                red_flags.append(f"Malicious/Unverified link detected: {url_to_check} ({', '.join(flags[:2])})")
                if embedded_link_info.get("opening_risk"):
                    red_flags.append(f"Opening Risk: {embedded_link_info['opening_risk']['title']}")

        # 3. Final Scoring & Classification
        rule_penalty = len(red_flags) * 0.15
        final_confidence = min(max(ml_prob * 0.7 + rule_penalty, 0.05), 0.99)
        is_scam = final_confidence >= 0.50 or len(red_flags) >= 2

        # Classify Category
        category = self._categorize_scam(text) if is_scam else "Legitimate / Benign Message"
        verdict = "SCAM / FRAUD DETECTED" if is_scam else "LIKELY LEGITIMATE"
        severity = "CRITICAL" if final_confidence >= 0.80 and is_scam else "HIGH" if is_scam else "NORMAL"

        if not red_flags and not is_scam:
            red_flags = ["Standard interpersonal or verified transactional communication pattern"]

        # 4. Build Trilingual Bundle (EN, KN, ML) for Dynamic Frontend Switching
        kn_flags = [self._translate_flag(f, "kn") for f in red_flags]
        ml_flags = [self._translate_flag(f, "ml") for f in red_flags]
        kn_cat = self._categorize_kn(category)
        ml_cat = self._categorize_ml(category)

        translations = {
            "en": {
                "verdict": verdict,
                "category": category,
                "red_flags": red_flags,
                "spoken_text": self._build_spoken_verdict(text, verdict, final_confidence, category, red_flags, "en")
            },
            "kn": {
                "verdict": "ವಂಚನೆ / ಬೆದರಿಕೆ ಪತ್ತೆಯಾಗಿದೆ" if is_scam else "ಸುರಕ್ಷಿತ ಸಂದೇಶ",
                "category": kn_cat,
                "red_flags": kn_flags,
                "spoken_text": self._build_spoken_verdict(text, verdict, final_confidence, kn_cat, kn_flags, "kn")
            },
            "ml": {
                "verdict": "തട്ടിപ്പ് / ഭീഷണി കണ്ടെത്തി" if is_scam else "സുരക്ഷിത സന്ദേശം",
                "category": ml_cat,
                "red_flags": ml_flags,
                "spoken_text": self._build_spoken_verdict(text, verdict, final_confidence, ml_cat, ml_flags, "ml")
            }
        }

        # Spoken Explanation in selected/detected language
        spoken_text = translations.get(speech_lang, translations["en"])["spoken_text"]

        # 6. Persist to Database
        scan_id = log_scam_scan(
            target_type="Message",
            content=text,
            detected_language=detected_lang,
            is_scam=is_scam,
            verdict=verdict,
            confidence=round(final_confidence, 4),
            category=category,
            red_flags=red_flags,
            spoken_summary=spoken_text
        )

        return {
            "scan_id": scan_id,
            "text": text,
            "detected_language": detected_lang,
            "is_scam": is_scam,
            "verdict": verdict,
            "severity": severity,
            "confidence": round(final_confidence, 4),
            "category": category,
            "red_flags": red_flags,
            "extracted_phones": extracted_phones,
            "embedded_link": embedded_link_info,
            "spoken_text": spoken_text,
            "language": speech_lang,
            "translations": translations
        }

    def _categorize_scam(self, text: str) -> str:
        text_lower = text.lower()
        if any(k in text_lower for k in ["electricity", "power", "ವಿದ್ಯುತ್", "ಬೆಸ್ಕಾಂ", "വൈദ്യുതി", "kseb", "bill"]):
            return "Electricity Bill Cutoff Scam"
        elif any(k in text_lower for k in ["sbi", "hdfc", "bank", "kyc", "pan", "debit card", "ಬ್ಯಾಂಕ್", "ಖಾತೆ", "ബാങ്ക്"]):
            return "Fake Bank KYC / Account Block"
        elif any(k in text_lower for k in ["upi", "pin", "googlepay", "gpay", "phonepe", "cashback", "ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್", "ക്യാഷ്ബാക്ക്"]):
            return "UPI Payment / QR Fraud"
        elif any(k in text_lower for k in ["part-time", "job", "earn", "daily", "youtube", "ಕೆಲಸ", "ಗಳಿಸಿ", "ജോലി"]):
            return "Part-Time Job / Task Fraud"
        elif any(k in text_lower for k in ["lottery", "prize", "lakh", "crore", "ಲಾಟರಿ", "ലോട്ടറി"]):
            return "Lottery / Gift / Reward Scam"
        return "Identity Impersonation / Threat"

    def _categorize_kn(self, cat: str) -> str:
        mapping = {
            "Electricity Bill Cutoff Scam": "ವಿದ್ಯುತ್ ಬಿಲ್ ಕಡಿತ ವಂಚನೆ",
            "Fake Bank KYC / Account Block": "ನಕಲಿ ಬ್ಯಾಂಕ್ ಕೆವೈಸಿ / ಖಾತೆ ನಿರ್ಬಂಧ",
            "UPI Payment / QR Fraud": "ಯುಪಿಐ ಪಾವತಿ / ಕ್ಯೂಆರ್ ಕೋಡ್ ವಂಚನೆ",
            "Part-Time Job / Task Fraud": "ಅರೆಕಾಲಿಕ ಉದ್ಯೋಗ ವಂಚನೆ",
            "Lottery / Gift / Reward Scam": "ಲಾಟರಿ / ಬಹುಮಾನದ ವಂಚನೆ",
            "Identity Impersonation / Threat": "ವ್ಯಕ್ತಿ ಸೋಗು / ಬೆದರಿಕೆ ವಂಚನೆ",
            "Legitimate / Benign Message": "ಸುರಕ್ಷಿತ ಅಧಿಕೃತ ಸಂದೇಶ"
        }
        return mapping.get(cat, cat)

    def _categorize_ml(self, cat: str) -> str:
        mapping = {
            "Electricity Bill Cutoff Scam": "വൈദ്യുതി ബിൽ വിച്ഛേദിക്കൽ തട്ടിപ്പ്",
            "Fake Bank KYC / Account Block": "വ്യാജ ബാങ്ക് കെവൈസി / അക്കൗണ്ട് തടയൽ",
            "UPI Payment / QR Fraud": "യുപിಐ പേയ്‌മെന്റ് / ക്യുആർ തട്ടിപ്പ്",
            "Part-Time Job / Task Fraud": "പാർട്ട് ടൈം ജോലി / ടാസ്ക് തട്ടിപ്പ്",
            "Lottery / Gift / Reward Scam": "ലോട്ടറി / സമ്മാന തട്ടിപ്പ്",
            "Identity Impersonation / Threat": "വ്യാജ വ്യക്തിത്വ ഭീഷണി",
            "Legitimate / Benign Message": "സുരക്ഷിത സന്ദേശം"
        }
        return mapping.get(cat, cat)

    def _translate_flag(self, flag: str, target_lang: str) -> str:
        if "urgency" in flag.lower():
            if target_lang == "kn":
                return "ಕೃತಕ ತುರ್ತು ಒತ್ತಡ (ವಿದ್ಯುತ್ ಕಡಿತ ಅಥವಾ ಖಾತೆ ರದ್ದತಿಯ ತುರ್ತು ಬೆದರಿಕೆ)"
            elif target_lang == "ml":
                return "കൃത്രിമ അടിയന്തിരാവസ്ഥ (വൈദ്യുതി വിച്ഛേദിക്കുമെന്നോ അക്കൗണ്ട് ബ്ലോക്ക് ചെയ്യുമെന്നോ ഉള്ള ഭീഷണി)"
        elif "sensitive action" in flag.lower() or "upi pin" in flag.lower():
            if target_lang == "kn":
                return "ಗೌಪ್ಯ ಮಾಹಿತಿ ವಿನಂತಿ (ಯುಪಿಐ ಪಿನ್, ಕೆವೈಸಿ, ಪ್ಯಾನ್ ಅಥವಾ ಆಧಾರ್)"
            elif target_lang == "ml":
                return "രഹസ്യ വിവരങ്ങൾ ആവശ്യപ്പെടുന്നു (യുപിഐ പിൻ, കെവൈസി, പാൻ അല്ലെങ്കിൽ ആധാർ)"
        elif "unofficial mobile" in flag.lower() or "directs victim" in flag.lower():
            if target_lang == "kn":
                return f"ಅನಧಿಕೃತ ಮೊಬೈಲ್ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಲು ಸೂಚಿಸಲಾಗಿದೆ ({flag.split(':')[-1].strip() if ':' in flag else ''})"
            elif target_lang == "ml":
                return f"അനധികൃത മൊബൈൽ നമ്പറിലേക്ക് വിളിക്കാൻ ആവശ്യപ്പെടുന്നു ({flag.split(':')[-1].strip() if ':' in flag else ''})"
        elif "link detected" in flag.lower() or "malicious/unverified" in flag.lower():
            if target_lang == "kn":
                return "ಅನುಮಾನಾಸ್ಪದ ಅಥವಾ ನಕಲಿ ವೆಬ್ ಲಿಂಕ್ ಪತ್ತೆಯಾಗಿದೆ"
            elif target_lang == "ml":
                return "സംശയാസ്പദമായ വ്യാജ വെബ് ലിങ്ക് കണ്ടെത്തി"
        return flag

    def _build_spoken_verdict(
        self,
        text: str,
        verdict: str,
        conf: float,
        category: str,
        flags: List[str],
        lang: str
    ) -> str:
        primary_flag = flags[0] if flags else "clean message profile"
        conf_pct = int(conf * 100)

        if lang == "kn":
            if "SCAM" in verdict:
                return (
                    f"ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ {conf_pct} ರಷ್ಟು ಸಂಭವನೀಯತೆಯೊಂದಿಗೆ ಸೈಬರ್ ವಂಚನೆ ಸಂದೇಶವಾಗಿದೆ. "
                    f"ಪ್ರಕಾರ: {category}. ಮುಖ್ಯ ಕಾರಣ: {primary_flag}. "
                    f"ದಯವಿಟ್ಟು ಯಾವುದೇ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ ಅಥವಾ ಹಣ ಪಾವತಿಸಬೇಡಿ."
                )
            else:
                return f"ಪರಿಶೀಲಿಸಲಾಗಿದೆ: ಈ ಸಂದೇಶವು ಸುರಕ್ಷಿತವೆಂದು ಕಂಡುಬಂದಿದೆ. ಅಪಾಯದ ಸಾಧ್ಯತೆ ಕೇವಲ ಶೇಕಡಾ {conf_pct}."

        elif lang == "ml":
            if "SCAM" in verdict:
                return (
                    f"മുന്നറിയിപ്പ്! ഇത് {conf_pct} ശതമാനം സാധ്യതയുള്ള ഒരു സൈബർ തട്ടിപ്പ് സന്ദേശമാണ്. "
                    f"വിഭാഗം: {category}. പ്രധാന കാരണം: {primary_flag}. "
                    f"യാതൊരു കാരണവശാലും ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുകയോ ഒടിപി പങ്കിടുകയോ ചെയ്യരുത്."
                )
            else:
                return f"പരിശോധിച്ചു: ഈ സന്ദേശം സുരക്ഷിതമായി കാണപ്പെടുന്നു. തട്ടിപ്പ് സാധ്യത {conf_pct} ശതമാനം മാത്രമാണ്."

        else:
            if "SCAM" in verdict:
                return (
                    f"Warning! This message is classified as a {category} with {conf_pct}% confidence. "
                    f"Primary red flag: {primary_flag}. "
                    f"Do not click unverified links, share OTP, or dial unverified numbers."
                )
            else:
                return f"Verified: This message appears legitimate with a low risk score of {conf_pct}%. Standard communication pattern."

# Global singleton
_detector = None
def get_scam_detector() -> ScamDetector:
    global _detector
    if _detector is None:
        _detector = ScamDetector()
    return _detector
