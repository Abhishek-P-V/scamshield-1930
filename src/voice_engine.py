"""
Multilingual Conversational Voice Assistant & NLP Layer
Focus: Cyber Scam Defense, Link/SMS Analysis, Incident Containment Guidance, and Helpline 1930 Assistance.
Supports English, Kannada (ಕನ್ನಡ), and Malayalam (മലയാളം) via Gemini 2.5 Flash + Comprehensive Local Knowledge Engine.
"""
import os
import re
from typing import Dict, Any, Optional, List
from enum import Enum
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from src.config import GEMINI_API_KEY, GEMINI_MODEL_NAME, OFFICIAL_RESOURCES
from src.db import get_system_metrics


class LanguageCode(str, Enum):
    EN = "en"
    KN = "kn"
    ML = "ml"


QUESTION_STARTERS = (
    "what", "why", "how", "when", "where", "who", "which", "can ", "is ",
    "are ", "do ", "does ", "should ", "tell me", "explain", "help",
    "ಏನು", "ಹೇಗೆ", "ಯಾಕೆ", "ಯಾವಾಗ", "എന്ത്", "എങ്ങനെ", "എന്തുകൊണ്ട്"
)


class VoiceAssistantEngine:
    def __init__(self):
        self.api_key = os.getenv("GEMINI_API_KEY", GEMINI_API_KEY)
        self.client = None
        if self.api_key and self.api_key.strip():
            try:
                from google import genai
                self.client = genai.Client(api_key=self.api_key)
                print("Gemini API client initialized successfully.")
            except Exception as e:
                print(f"Failed to initialize Gemini API client: {e}")

    def process_query(
        self,
        query_text: str,
        target_lang: LanguageCode = LanguageCode.EN,
        scan_id: Optional[int] = None,
        history: Optional[List[Dict[str, str]]] = None
    ) -> Dict[str, Any]:
        clean_query = (query_text or "").strip()
        if not clean_query:
            return self._build_response(
                self._t(
                    target_lang,
                    "Please type or speak a cybersecurity question, suspicious SMS, or link.",
                    "ದಯವಿಟ್ಟು ಸೈಬರ್ ಭದ್ರತಾ ಪ್ರಶ್ನೆ, ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶ ಅಥವಾ ಲಿಂಕ್ ನಮೂದಿಸಿ.",
                    "ദയവായി ഒരു സൈബർ സുരക്ഷാ ചോദ്യമോ സംശയാസ്പദമായ സന്ദേശമോ ലിങ്കോ നൽകുക."
                ),
                target_lang
            )

        query_lower = clean_query.lower()

        # 1. URL / Link Detection inside Chat
        url_match = re.search(
            r'(https?://[^\s]+|upi://[^\s]+|www\.[^\s]+|[a-zA-Z0-9-]+\.(?:top|online|cc|xyz|club|link|tk|ml|ga|cf|gq|sbi|in|com)/[^\s]*)',
            clean_query,
            re.IGNORECASE
        )
        is_question = clean_query.endswith("?") or any(query_lower.startswith(q) for q in QUESTION_STARTERS)

        if url_match and not is_question and len(clean_query.split()) <= 4:
            from src.url_qr_engine import get_url_qr_engine
            inspector = get_url_qr_engine()
            res = inspector.inspect_url(url_match.group(0), lang=target_lang.value)
            avatar_state = "critical" if res["severity"] == "CRITICAL" else "analyzing" if res["severity"] == "HIGH" else "normal"
            return {
                "scan_id": None,
                "spoken_text": res["spoken_text"],
                "language": target_lang.value,
                "avatar_state": avatar_state,
                "mode": "link_analysis",
                "technical_details": res
            }

        # 2. Pasted Scam Message Inspection (only when text looks like an incoming SMS, NOT a user question)
        sms_markers = [
            "dear customer", "will be disconnected", "account blocked", "account suspended",
            "click here", "update pan", "update kyc", "won rs", "lottery", "txn",
            "ಪ್ರಿಯ ಗ್ರಾಹಕರೇ", "ಕಡಿತಗೊಳ್ಳುತ್ತದೆ", "ബ്ലോക്ക് ചെയ്തിരിക്കുന്നു", "അപ്‌ഡേറ്റ് ചെയ്യാൻ"
        ]
        looks_like_pasted_sms = (
            not is_question
            and (
                any(m in query_lower for m in sms_markers)
                or (len(clean_query.split()) >= 8 and bool(re.search(r'\b[6-9]\d{9}\b', clean_query)))
                or (len(clean_query.split()) >= 10 and bool(url_match))
            )
        )
        if looks_like_pasted_sms:
            from src.scam_detector import get_scam_detector
            detector = get_scam_detector()
            res = detector.analyze_message(clean_query, user_lang=target_lang.value)
            avatar_state = "critical" if res["severity"] == "CRITICAL" else "analyzing" if res["severity"] == "HIGH" else "normal"
            return {
                "scan_id": res["scan_id"],
                "spoken_text": res["spoken_text"],
                "language": target_lang.value,
                "avatar_state": avatar_state,
                "mode": "scam_detection",
                "technical_details": res
            }

        # 3. Live Database Stats Intent
        stats_keywords = [
            "how many", "count", "stats", "statistics", "total scanned", "summary",
            "ಎಷ್ಟು", "ಎಷ್ಟು ವಂಚನೆ", "എത്ര", "കണക്ക്"
        ]
        if any(k in query_lower for k in stats_keywords):
            return self._handle_stats_query(target_lang)

        # 4. Active Emergency / Money Lost Incident Intent (check before general LLM if urgent)
        urgent_victim_keywords = [
            "lost money", "money deducted", "debited", "got scammed", "i was scammed",
            "helpline 1930", "1930", "golden hour", "how to report", "file complaint",
            "ಹಣ ಕಡಿತ", "ಹಣ ಕಳೆದುಕೊಂಡ", "1930 ಸಹಾಯವಾಣಿ", "ದೂರು ನೀಡುವುದು",
            "പണം നഷ്ടപ്പെട്ടു", "പണം പോയി", "1930 ഹെൽപ്പ്", "പരാതി നൽകാൻ"
        ]
        if any(k in query_lower for k in urgent_victim_keywords) and not self.client:
            return self._handle_incident_inquiry(target_lang)

        # 5. Gemini 2.5 Flash LLM Conversational Response (when API key is configured)
        if self.client:
            llm_response = self._invoke_gemini(clean_query, target_lang, history=history)
            if llm_response:
                return llm_response

        # 6. Intelligent Local Multilingual Cybersecurity Knowledge Base (Always available offline)
        return self._handle_local_knowledge(clean_query, target_lang)

    def _invoke_gemini(
        self,
        query: str,
        lang: LanguageCode,
        history: Optional[List[Dict[str, str]]] = None
    ) -> Optional[Dict[str, Any]]:
        try:
            metrics = get_system_metrics()
            lang_inst = {
                LanguageCode.EN: "Respond in clear, natural English (2 to 4 sentences).",
                LanguageCode.KN: "Respond in fluent, natural Kannada (ಕನ್ನಡ) script (2 to 4 sentences).",
                LanguageCode.ML: "Respond in fluent, natural Malayalam (മലയാളം) script (2 to 4 sentences)."
            }

            history_block = ""
            if history:
                turns = []
                for msg in history[-6:]:
                    role = msg.get("role", "user").upper()
                    content = msg.get("text", "")
                    if content:
                        turns.append(f"{role}: {content}")
                if turns:
                    history_block = "RECENT CONVERSATION:\n" + "\n".join(turns) + "\n"

            prompt = f"""
You are an expert AI Cybersecurity Assistant built into an Indian Cyber Defense Platform.
Your expertise includes:
- Scam SMS/WhatsApp detection (Electricity bill cutoff, Fake Bank KYC, UPI/QR reverse collect, Part-time job scams, Digital Arrest scams)
- Analyzing suspicious links & phishing risks
- Victim guidance during the Golden Hour via National Cyber Fraud Helpline 1930 and cybercrime.gov.in (IT Act Sections 66C/66D & IPC 420)
- Live System Context: {metrics['total_scanned']} total scans logged, {metrics['scams_flagged']} scams flagged, {metrics['complaints_generated']} formal complaints drafted.

{history_block}USER QUERY: "{query}"

LANGUAGE REQUIREMENT:
{lang_inst[lang]}

GUIDELINES:
- Answer the user's exact question directly, accurately, and concisely.
- Do NOT use markdown formatting (no *, **, # or bullet markers) since output is also read aloud via text-to-speech.
- Mention Helpline 1930 or safety practices when relevant.
"""
            resp = self.client.models.generate_content(
                model=GEMINI_MODEL_NAME,
                contents=prompt
            )
            spoken = resp.text.strip().replace("*", "").replace("#", "")
            return {
                "scan_id": None,
                "spoken_text": spoken,
                "language": lang.value,
                "avatar_state": "normal",
                "mode": "gemini_ai",
                "technical_details": {"provider": GEMINI_MODEL_NAME}
            }
        except Exception as e:
            print(f"Gemini API invocation error: {e}")
            return None

    def _handle_incident_inquiry(self, lang: LanguageCode) -> Dict[str, Any]:
        spoken = self._t(
            lang,
            (
                "If you lost money in a cyber fraud, call National Cyber Helpline 1930 immediately within the 2 to 4 hour Golden Hour window. "
                "Keep your transaction UTR number, bank name, and fraudster details ready so authorities can freeze funds in transit. "
                "You can also switch to the 1930 Incident Helper tab to generate a formal complaint draft for cybercrime.gov.in."
            ),
            (
                "ನೀವು ಸೈಬರ್ ವಂಚನೆಯಲ್ಲಿ ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣವೇ 2 ರಿಂದ 4 ಗಂಟೆಗಳ ಗೋಲ್ಡನ್ ಅವರ್ ಒಳಗೆ ರಾಷ್ಟ್ರೀಯ ಸೈಬರ್ ಸಹಾಯವಾಣಿ 1930 ಗೆ ಕರೆ ಮಾಡಿ. "
                "ಹಣವನ್ನು ಬ್ಯಾಂಕ್ ಹಂತದಲ್ಲೇ ತಡೆಹಿಡಿಯಲು ನಿಮ್ಮ UTR ವಹಿವಾಟು ಸಂಖ್ಯೆ ಮತ್ತು ಬ್ಯಾಂಕ್ ವಿವರಗಳನ್ನು ಸಿದ್ಧವಾಗಿಟ್ಟುಕೊಳ್ಳಿ. "
                "1930 ಸಹಾಯಕ ಟ್ಯಾಬ್ ಬಳಸಿ ನೀವು cybercrime.gov.in ಪೋರ್ಟಲ್‌ಗಾಗಿ ಅಧಿಕೃತ ದೂರು ಡ್ರಾಫ್ಟ್ ಸಹ ತಯಾರಿಸಬಹುದು."
            ),
            (
                "സൈബർ തട്ടിപ്പിലൂടെ പണം നഷ്ടപ്പെട്ടാൽ ആദ്യത്തെ 2 മുതൽ 4 മണിക്കൂറിനുള്ളിൽ (ഗോൾഡൻ അവർ) ഉടൻ തന്നെ 1930 എന്ന ദേശീയ സൈബർ ഹെൽപ്പ് ലൈനിൽ വിളിക്കുക. "
                "തട്ടിപ്പുകാരുടെ അക്കൗണ്ടിലെ പണം മരവിപ്പിക്കാൻ ഇടപാടിന്റെ UTR നമ്പറും ബാങ്ക് വിവരങ്ങളും കരുതുക. "
                "cybercrime.gov.in പോർട്ടലിൽ നൽകാനുള്ള ഔദ്യോഗിക പരാതി തയ്യാറാക്കാൻ '1930 Incident Helper' ടാബ് ഉപയോഗിക്കാം."
            )
        )
        return {
            "scan_id": None,
            "spoken_text": spoken,
            "language": lang.value,
            "avatar_state": "analyzing",
            "mode": "incident_guidance",
            "technical_details": {
                "helpline": OFFICIAL_RESOURCES["national_cyber_helpline"],
                "portal": OFFICIAL_RESOURCES["portal_url"]
            }
        }

    def _handle_stats_query(self, lang: LanguageCode) -> Dict[str, Any]:
        metrics = get_system_metrics()
        total = metrics["total_scanned"]
        scams = metrics["scams_flagged"]
        complaints = metrics["complaints_generated"]

        spoken = self._t(
            lang,
            f"The assistant has analyzed {total} messages and links so far, flagging {scams} cyber scams and generating {complaints} formal Helpline 1930 complaints.",
            f"ಇಲ್ಲಿಯವರೆಗೆ ಒಟ್ಟು {total} ಸಂದೇಶ ಮತ್ತು ಲಿಂಕ್‌ಗಳನ್ನು ಪರಿಶೀಲಿಸಲಾಗಿದೆ. ಅದರಲ್ಲಿ {scams} ಸೈಬರ್ ವಂಚನೆಗಳನ್ನು ಪತ್ತೆಹಚ್ಚಲಾಗಿದೆ, ಮತ್ತು {complaints} ಅಧಿಕೃತ 1930 ದೂರುಗಳನ್ನು ಸಿದ್ಧಪಡಿಸಲಾಗಿದೆ.",
            f"ഇതുവരെ ആകെ {total} സന്ദേശങ്ങളും ലിങ്കുകളും പരിശോധിച്ചു. അതിൽ {scams} സൈബർ തട്ടിപ്പുകൾ കണ്ടെത്തുകയും, {complaints} ഔദ്യോഗിക പരാതികൾ തയ്യാറാക്കുകയും ചെയ്തു."
        )
        return {
            "scan_id": None,
            "spoken_text": spoken,
            "language": lang.value,
            "avatar_state": "normal",
            "mode": "database_stats",
            "technical_details": metrics
        }

    def _handle_local_knowledge(self, query: str, lang: LanguageCode) -> Dict[str, Any]:
        """Topic-aware multilingual conversational cybersecurity responder."""
        q = query.lower()

        # Greetings
        if re.match(r'^(hi|hello|hey|good morning|good afternoon|good evening|namaste|namaskara|ನಮಸ್ಕಾರ|ಹಲೋ|ഹലോ|നമസ്കാരം)\b', q):
            return self._build_response(
                self._t(
                    lang,
                    "Hello! I am your AI Cybersecurity Analyst. Ask me about UPI fraud, fake bank KYC, electricity bill scams, phishing links, or Helpline 1930 recovery steps, or paste a suspicious link to inspect.",
                    "ನಮಸ್ಕಾರ! ನಾನು ನಿಮ್ಮ AI ಸೈಬರ್ ಭದ್ರತಾ ಸಹಾಯಕ. ನೀವು ಯುಪಿಐ ವಂಚನೆ, ನಕಲಿ ಬ್ಯಾಂಕ್ ಕೆವೈಸಿ, ವಿದ್ಯುತ್ ಬಿಲ್ ವಂಚನೆ, ಫಿಶಿಂಗ್ ಲಿಂಕ್ ಅಥವಾ 1930 ಸಹಾಯವಾಣಿ ಬಗ್ಗೆ ಯಾವುದೇ ಪ್ರಶ್ನೆ ಕೇಳಬಹುದು.",
                    "നമസ്കാരം! ഞാൻ നിങ്ങളുടെ AI സൈബർ സുരക്ഷാ സഹായിയാണ്. യുപിഐ തട്ടിപ്പ്, വ്യാജ ബാങ്ക് കെവൈസി, വൈദ്യുതി ബിൽ തട്ടിപ്പ്, ഫിഷിംഗ് ലിങ്കുകൾ, അല്ലെങ്കിൽ 1930 ഹെൽപ്പ് ലൈൻ എന്നിവയെക്കുറിച്ച് ചോദിക്കാം."
                ),
                lang
            )

        # Electricity / Utility Bill Scams
        if any(k in q for k in ["electricity", "bescom", "kseb", "kptcl", "power", "bill", "disconnect", "ವಿದ್ಯುತ್", "ಬೆಸ್ಕಾಂ", "വൈദ്യുതി", "ബിൽ"]):
            return self._build_response(
                self._t(
                    lang,
                    "Electricity bill scam messages are dangerous because scammers create panic by claiming power will be cut tonight at 9:30 PM. They ask you to call a personal 10-digit mobile number or install remote-access APK apps like AnyDesk, allowing them to steal your OTPs and drain your bank account. Always verify bills only through official portals or helpline 1912.",
                    "ವಿದ್ಯುತ್ ಬಿಲ್ ವಂಚನೆ ಸಂದೇಶಗಳು ತುಂಬಾ ಅಪಾಯಕಾರಿ. ಇಂದು ರಾತ್ರಿ 9:30 ಕ್ಕೆ ವಿದ್ಯುತ್ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ ಎಂದು ಭಯ ಹುಟ್ಟಿಸಿ, ವಂಚಕರು ತಮ್ಮ ವೈಯಕ್ತಿಕ ಮೊಬೈಲ್ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಲು ಅಥವಾ ನಕಲಿ ಆ್ಯಪ್ ಡೌನ್‌ಲೋಡ್ ಮಾಡಲು ಹೇಳುತ್ತಾರೆ. ಇದರಿಂದ ನಿಮ್ಮ ಒಟಿಪಿ ಮತ್ತು ಬ್ಯಾಂಕ್ ಹಣ ಕಳವಾಗುತ್ತದೆ. ಯಾವಾಗಲೂ ಅಧಿಕೃತ 1912 ಸಹಾಯವಾಣಿಯಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.",
                    "വൈദ്യുതി ബിൽ തട്ടിപ്പ് സന്ദേശങ്ങൾ വളരെ അപകടകരമാണ്. ഇന്ന് രാത്രി വൈദ്യുതി വിച്ഛേദിക്കുമെന്ന് ഭീഷണിപ്പെടുത്തി തട്ടിപ്പുകാർ വ്യാജ മൊബൈൽ നമ്പറിലേക്ക് വിളിക്കാനോ വ്യാജ ആപ്പുകൾ ഇൻസ്റ്റാൾ ചെയ്യാനോ ആവശ്യപ്പെടും. ഇതിലൂടെ നിങ്ങളുടെ ഒടിപിയും പണവും നഷ്ടപ്പെടാം. എപ്പോഴും ഔദ്യോഗിക 1912 ഹെൽപ്പ് ലൈനിൽ ഉറപ്പുവരുത്തുക."
                ),
                lang,
                avatar_state="analyzing"
            )

        # UPI / QR Code / Refund / Cashback Scams
        if any(k in q for k in ["upi", "qr", "gpay", "phonepe", "paytm", "refund", "cashback", "pin", "collect", "ಯುಪಿಐ", "ಕ್ಯೂಆರ್", "യുപിഐ", "ക്യുആർ"]):
            return self._build_response(
                self._t(
                    lang,
                    "In UPI and QR code scams, fraudsters trick victims into scanning a QR code or approving a collect request under the excuse of sending a refund or cashback. Remember: you NEVER need to enter your UPI PIN or scan a QR code to receive money. Entering your PIN always debits money from your account.",
                    "ಯುಪಿಐ ಮತ್ತು ಕ್ಯೂಆರ್ ಕೋಡ್ ವಂಚನೆಗಳಲ್ಲಿ, ಹಣ ವಾಪಸ್ ಕಳುಹಿಸುವ ನೆಪದಲ್ಲಿ ವಂಚಕರು ಕ್ಯೂಆರ್ ಕೋಡ್ ಸ್ಕ್ಯಾನ್ ಮಾಡಲು ಅಥವಾ ಯುಪಿಐ ಪಿನ್ ನಮೂದಿಸಲು ಹೇಳುತ್ತಾರೆ. ನೆನಪಿಡಿ: ಹಣ ಸ್ವೀಕರಿಸಲು ನೀವು ಎಂದಿಗೂ ಯುಪಿಐ ಪಿನ್ ಹಾಕುವ ಅಗತ್ಯವಿಲ್ಲ. ಪಿನ್ ಹಾಕಿದರೆ ನಿಮ್ಮ ಖಾತೆಯಿಂದ ಹಣ ಕಡಿತವಾಗುತ್ತದೆ.",
                    "യുപിഐ, ക്യുആർ കോഡ് തട്ടിപ്പുകളിൽ റീഫണ്ടോ ക്യാഷ്ബാക്കോ നൽകാമെന്ന് പറഞ്ഞ് തട്ടിപ്പുകാർ ക്യുആർ കോഡ് സ്കാൻ ചെയ്യാനോ യുപിഐ പിൻ നൽകാനോ ആവശ്യപ്പെടും. പണം ലഭിക്കാൻ ഒരിക്കലും യുപിഐ പിൻ നൽകേണ്ടതില്ല. പിൻ നൽകിയാൽ നിങ്ങളുടെ അക്കൗണ്ടിൽ നിന്ന് പണം നഷ്ടപ്പെടും."
                ),
                lang
            )

        # Phishing Links / Websites
        if any(k in q for k in ["phishing", "link", "url", "website", "spoof", "http", "ip address", "ಲಿಂಕ್", "ಫಿಶಿಂಗ್", "ലിങ്ക്", "ഫിഷിംഗ്"]):
            return self._build_response(
                self._t(
                    lang,
                    "Phishing links impersonate trusted banks, government portals, or payment apps using raw IP addresses, lookalike spellings, or cheap domains like .top and .online. Opening a phishing link can trick you into entering passwords and OTPs or automatically download malicious APK files. You can paste any suspicious link into our Paste Link tab for an instant zero-outbound risk check.",
                    "ಫಿಶಿಂಗ್ ಲಿಂಕ್‌ಗಳು ನಕಲಿ ಬ್ಯಾಂಕ್ ಅಥವಾ ಸರ್ಕಾರಿ ವೆಬ್‌ಸೈಟ್‌ಗಳಂತೆ ಕಾಣಿಸುತ್ತವೆ ಮತ್ತು ಹೆಚ್ಚಾಗಿ ಐಪಿ ವಿಳಾಸ ಅಥವಾ .top, .online ನಂತಹ ಡೊಮೇನ್‌ಗಳನ್ನು ಬಳಸುತ್ತವೆ. ಇಂತಹ ಲಿಂಕ್ ತೆರೆದರೆ ನಿಮ್ಮ ಪಾಸ್‌ವರ್ಡ್, ಒಟಿಪಿ ಕಳವಾಗಬಹುದು ಅಥವಾ ವೈರಸ್ ಆ್ಯಪ್ ಡೌನ್‌ಲೋಡ್ ಆಗಬಹುದು. ಯಾವುದೇ ಲಿಂಕ್ ಅನ್ನು ನಮ್ಮ 'Paste Link' ವಿಭಾಗದಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.",
                    "ഫിഷിംഗ് ലിങ്കുകൾ ബാങ്കുകളുടെയോ സർക്കാർ സൈറ്റുകളുടെയോ വ്യാജ പതിപ്പുകളാണ്. ഇവ ഐപി വിലാസങ്ങളോ .top, .online പോലുള്ള ഡൊമെയ്നുകളോ ഉപയോഗിക്കുന്നു. ഇവ തുറക്കുന്നത് വഴി പാസ്‌വേഡുകളും ഒടിപിയും ചോർത്തപ്പെടാം. സംശയാസ്പദമായ ഏത് ലിങ്കും നമ്മുടെ 'Paste Link' ടാബിൽ പരിശോധിക്കാവുന്നതാണ്."
                ),
                lang
            )

        # Bank KYC / PAN / Aadhaar / OTP
        if any(k in q for k in ["kyc", "bank", "pan", "aadhaar", "otp", "account block", "suspend", "sbi", "hdfc", "icici", "ಕೆವೈಸಿ", "ಬ್ಯಾಂಕ್", "ಒಟಿಪಿ", "കെവൈസി", "ബാങ്ക്", "ഒടിപി"]):
            return self._build_response(
                self._t(
                    lang,
                    "Legitimate Indian banks never send urgent SMS links asking you to update KYC, PAN, or Aadhaar to prevent account suspension. Never share your OTP, CVV, ATM PIN, or netbanking password over phone calls or unverified links. Always visit your official bank branch or verified mobile app directly.",
                    "ಯಾವುದೇ ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ನಿಮ್ಮ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ ಎಂದು ಲಿಂಕ್ ಕಳುಹಿಸಿ ಕೆವೈಸಿ ಅಥವಾ ಪ್ಯಾನ್ ಅಪ್‌ಡೇಟ್ ಕೇಳುವುದಿಲ್ಲ. ಫೋನ್ ಕರೆ ಅಥವಾ ಅನಧಿಕೃತ ಲಿಂಕ್ ಮೂಲಕ ಒಟಿಪಿ, ಸಿವಿವಿ ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. ಯಾವಾಗಲೂ ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ಅಥವಾ ಶಾಖೆಗೆ ಭೇಟಿ ನೀಡಿ.",
                    "ബാങ്ക് അക്കൗണ്ട് ബ്ലോക്ക് ആകുമെന്ന തരത്തിൽ എസ്എംഎസ് ലിങ്കുകൾ വഴി കെവൈസി അപ്‌ഡേറ്റ് ചെയ്യാൻ ബാങ്കുകൾ ഒരിക്കലും ആവശ്യപ്പെടില്ല. ഫോൺ കോളിലൂടെയോ ലിങ്കിലൂടെയോ ഒടിപി, സിവിവി, പാസ്‌വേഡ് എന്നിവ നൽകരുത്. എപ്പോഴും ഔദ്യോഗിക ബാങ്ക് ആപ്പോ ബ്രാഞ്ചോ ഉപയോഗിക്കുക."
                ),
                lang
            )

        # Malicious APK / Screen Sharing / Remote Access
        if any(k in q for k in ["apk", "malware", "virus", "anydesk", "teamviewer", "rustdesk", "screen share", "remote", "download app", "ಆ್ಯಪ್", "ആപ്പ്"]):
            return self._build_response(
                self._t(
                    lang,
                    "Fraudsters often ask victims to download .apk files via WhatsApp or install screen-sharing apps like AnyDesk under the pretext of customer support. Never install APK files sent over chat; they silently read your incoming SMS OTPs and give attackers remote control over your banking apps.",
                    "ವಂಚಕರು ಗ್ರಾಹಕ ಸೇವೆಯ ನೆಪದಲ್ಲಿ ವಾಟ್ಸಾಪ್ ಮೂಲಕ .apk ಫೈಲ್ ಅಥವಾ AnyDesk ನಂತಹ ಸ್ಕ್ರೀನ್-ಶೇರಿಂಗ್ ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಲು ಹೇಳುತ್ತಾರೆ. ಚಾಟ್ ಮೂಲಕ ಬರುವ ಯಾವುದೇ APK ಫೈಲ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ; ಅವು ನಿಮ್ಮ ಒಟಿಪಿ ಸಂದೇಶಗಳನ್ನು ಕದ್ದು ಬ್ಯಾಂಕ್ ಖಾತೆಯನ್ನು ನಿಯಂತ್ರಿಸಬಲ್ಲವು.",
                    "കസ്റ്റമർ സപ്പോർട്ട് എന്ന വ്യാജേന വാട്സ്ആപ്പിലൂടെ .apk ഫയലുകളോ AnyDesk പോലുള്ള സ്ക്രീൻ ഷെയറിംഗ് ആപ്പുകളോ ഇൻസ്റ്റാൾ ചെയ്യാൻ തട്ടിപ്പുകാർ ആവശ്യപ്പെടാറുണ്ട്. ചാറ്റിലൂടെ ലഭിക്കുന്ന ഒരു APK ഫയലും ഇൻസ്റ്റാൾ ചെയ്യരുത്; അവ നിങ്ങളുടെ ഒടിപികൾ രഹസ്യമായി ചോർത്തും."
                ),
                lang,
                avatar_state="analyzing"
            )

        # Part-Time Job / Task / Investment Scams
        if any(k in q for k in ["job", "part-time", "part time", "telegram", "youtube", "like", "task", "invest", "trading", "crypto", "ಕೆಲಸ", "ജോലി"]):
            return self._build_response(
                self._t(
                    lang,
                    "Part-time task and Telegram job scams initially pay small bonuses for liking videos or rating hotels to earn your trust, then demand large prepaid deposits for VIP tasks before locking your money. Never pay money to receive a job or withdraw promised earnings.",
                    "ಅರೆಕಾಲಿಕ ಉದ್ಯೋಗ ಮತ್ತು ಟೆಲಿಗ್ರಾಮ್ ಟಾಸ್ಕ್ ವಂಚನೆಗಳಲ್ಲಿ, ಮೊದಲು ಚಿಕ್ಕ ಹಣ ನೀಡಿ ನಂಬಿಕೆ ಗಳಿಸಿ, ನಂತರ ಹೆಚ್ಚಿನ ಲಾಭದ ಆಸೆ ತೋರಿಸಿ ದೊಡ್ಡ ಮೊತ್ತವನ್ನು ಠೇವಣಿ ಮಾಡಲು ಹೇಳುತ್ತಾರೆ. ಕೆಲಸ ಅಥವಾ ಲಾಭ ಪಡೆಯಲು ಮುಂಗಡ ಹಣವನ್ನು ಎಂದಿಗೂ ಪಾವತಿಸಬೇಡಿ.",
                    "പാർട്ട് ടൈം ജോലി, ടെലിഗ്രാം ടാസ്ക് തട്ടിപ്പുകളിൽ ആദ്യം ചെറിയ തുക നൽകി വിശ്വാസം നേടിയ ശേഷം വലിയ നിക്ഷേപങ്ങൾ നടത്താൻ ആവശ്യപ്പെടുന്നു. ഒരു ജോലിക്കോ ലാഭം പിൻവലിക്കാനോ മുൻകൂട്ടി പണം നൽകരുത്."
                ),
                lang
            )

        # Digital Arrest / Fake Police / Courier Scams
        if any(k in q for k in ["digital arrest", "police", "cbi", "ed ", "customs", "fedex", "parcel", "courier", "trai", "sextortion", "blackmail"]):
            return self._build_response(
                self._t(
                    lang,
                    "Indian police, CBI, Customs, or TRAI never conduct a 'Digital Arrest' over WhatsApp or Skype video calls, nor do they demand money transfers to clear legal cases. If you receive a threatening call claiming an illegal parcel is in your name, disconnect immediately and report it on cybercrime.gov.in or Helpline 1930.",
                    "ಭಾರತೀಯ ಪೊಲೀಸ್, ಸಿಬಿಐ ಅಥವಾ ಕಸ್ಟಮ್ಸ್ ಅಧಿಕಾರಿಗಳು ವಾಟ್ಸಾಪ್ ಅಥವಾ ವೀಡಿಯೊ ಕರೆಯ ಮೂಲಕ ಎಂದಿಗೂ 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ಮಾಡುವುದಿಲ್ಲ ಅಥವಾ ಹಣ ಕೇಳುವುದಿಲ್ಲ. ಅಂತಹ ಬೆದರಿಕೆ ಕರೆ ಬಂದರೆ ತಕ್ಷಣ ಕರೆ ಕಟ್ ಮಾಡಿ 1930 ಸಹಾಯವಾಣಿಗೆ ದೂರು ನೀಡಿ.",
                    "പോലീസോ സിബിഐയോ കസ്റ്റംസോ ഒരിക്കലും വാട്സ്ആപ്പ് വീഡിയോ കോളിലൂടെ 'ഡിജിറ്റൽ അറസ്റ്റ്' നടത്തുകയോ പണം ആവശ്യപ്പെടുകയോ ചെയ്യില്ല. ഇത്തരം ഭീഷണി കോളുകൾ വന്നാൽ ഉടൻ കോൾ കട്ട് ചെയ്ത് 1930 ഹെൽപ്പ് ലൈനിൽ അറിയിക്കുക."
                ),
                lang,
                avatar_state="analyzing"
            )

        # Helpline 1930 / Golden Hour / Complaint Process
        if any(k in q for k in ["1930", "complaint", "report", "cybercrime", "police station", "golden hour", "utr", "recover", "freeze", "ದೂರು", "ಪೊಲೀಸ್", "പരാതി", "പോലീസ്"]):
            return self._handle_incident_inquiry(lang)

        # Security Best Practices / Protection / Passwords / 2FA
        if any(k in q for k in ["safe", "protect", "prevent", "security", "password", "2fa", "two factor", "tip", "how to stay", "ಸುರಕ್ಷತೆ", "സുരക്ഷ"]):
            return self._build_response(
                self._t(
                    lang,
                    "To stay safe online: enable 2-factor authentication using an authenticator app, never click unverified links in SMS or WhatsApp, never install unknown .apk files, and remember that UPI PINs are only for sending money. Use this assistant to inspect any suspicious link or message before acting.",
                    "ಆನ್‌ಲೈನ್‌ನಲ್ಲಿ ಸುರಕ್ಷಿತವಾಗಿರಲು: 2-ಫ್ಯಾಕ್ಟರ್ ದೃಢೀಕರಣ (2FA) ಆನ್ ಮಾಡಿ, ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, ಅನಧಿಕೃತ .apk ಆ್ಯಪ್‌ಗಳನ್ನು ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ ಮತ್ತು ಯುಪಿಐ ಪಿನ್ ಕೇವಲ ಹಣ ಕಳುಹಿಸಲು ಮಾತ್ರ ಎಂದು ನೆನಪಿಡಿ.",
                    "ഓൺലൈനിൽ സുരക്ഷിതരായിരിക്കാൻ: 2FA സുരക്ഷ ഉപയോഗിക്കുക, സംശയാസ്പദമായ ലിങ്കുകളിൽ ക്ലിക്ക് ചെയ്യാതിരിക്കുക, അജ്ഞാത .apk ഫയലുകൾ ഇൻസ്റ്റാൾ ചെയ്യരുത്, യുപിഐ പിൻ പണം അയക്കാൻ മാത്രമാണെന്ന് ഓർക്കുക."
                ),
                lang
            )

        # Capabilities / Who are you
        if any(k in q for k in ["who are you", "what can you do", "features", "about", "ನೀವು ಯಾರು", "നിങ്ങൾ ആരാണ്"]):
            return self._build_response(
                self._t(
                    lang,
                    "I am an AI Cybersecurity Assistant supporting English, Kannada, and Malayalam. I can analyze suspicious SMS or WhatsApp scams, inspect links and QR codes for opening risks, guide you through Helpline 1930 Golden Hour steps, and generate formal cybercrime complaints.",
                    "ನಾನು ಇಂಗ್ಲಿಷ್, ಕನ್ನಡ ಮತ್ತು ಮಲಯಾಳಂ ಭಾಷೆಗಳಲ್ಲಿ ಕಾರ್ಯನಿರ್ವಹಿಸುವ AI ಸೈಬರ್ ಭದ್ರತಾ ಸಹಾಯಕ. ನಾನು ವಂಚನೆ ಸಂದೇಶಗಳು ಮತ್ತು ಲಿಂಕ್‌ಗಳನ್ನು ಪರಿಶೀಲಿಸಬಲ್ಲೆ, 1930 ತುರ್ತು ಮಾರ್ಗದರ್ಶನ ನೀಡಬಲ್ಲೆ ಮತ್ತು ಸೈಬರ್ ದೂರು ಡ್ರಾಫ್ಟ್ ತಯಾರಿಸಬಲ್ಲೆ.",
                    "ഇംഗ്ലീഷ്, കന്നഡ, മലയാളം ഭാഷകളിൽ പ്രവർത്തിക്കുന്ന ഒരു AI സൈബർ സുരക്ഷാ സഹായിയാണ് ഞാൻ. വ്യാജ സന്ദേശങ്ങളും ലിങ്കുകളും ക്യുആർ കോഡുകളും പരിശോധിക്കാനും, 1930 ഹെൽപ്പ് ലൈൻ സഹായവും പരാതി ഡ്രാഫ്റ്റും നൽകാനും എനിക്ക് സാധിക്കും."
                ),
                lang
            )

        # Helpful contextual default response (acknowledges topic & guides next step)
        return self._build_response(
            self._t(
                lang,
                f"Regarding your query on '{query[:60]}': always verify senders independently before sharing OTPs, clicking unknown links, or authorizing UPI payments. You can ask me specifically about phishing links, electricity bill scams, bank KYC fraud, UPI traps, or Helpline 1930 reporting—or paste a suspicious link or SMS here to scan it immediately.",
                f"ನಿಮ್ಮ ಪ್ರಶ್ನೆಗೆ ಸಂಬಂಧಿಸಿದಂತೆ: ಯಾವುದೇ ಒಟಿಪಿ ಹಂಚಿಕೊಳ್ಳುವ, ಅಪರಿಚಿತ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡುವ ಅಥವಾ ಯುಪಿಐ ಪಾವತಿ ಮಾಡುವ ಮೊದಲು ಅಧಿಕೃತ ಮೂಲದಿಂದ ಪರಿಶೀಲಿಸಿ. ನೀವು ಫಿಶಿಂಗ್ ಲಿಂಕ್, ವಿದ್ಯುತ್ ಬಿಲ್ ವಂಚನೆ, ಬ್ಯಾಂಕ್ ಕೆವೈಸಿ, ಯುಪಿಐ ವಂಚನೆ ಅಥವಾ 1930 ಸಹಾಯವಾಣಿ ಬಗ್ಗೆ ಕೇಳಬಹುದು.",
                f"നിങ്ങളുടെ ചോദ്യവുമായി ബന്ധപ്പെട്ട്: ഒടിപി പങ്കിടുന്നതിനോ ലിങ്കുകളിൽ ക്ലിക്ക് ചെയ്യുന്നതിനോ യുപിഐ പേയ്‌മെന്റ് നടത്തുന്നതിനോ മുമ്പ് ആധികാരികത ഉറപ്പുവരുത്തുക. ഫിഷിംഗ് ലിങ്കുകൾ, വൈദ്യുതി ബിൽ തട്ടിപ്പ്, ബാങ്ക് കെവൈസി, യുപിഐ തട്ടിപ്പ്, അല്ലെങ്കിൽ 1930 ഹെൽപ്പ് ലൈൻ എന്നിവയെക്കുറിച്ച് ചോദിക്കാം."
            ),
            lang
        )

    def _t(self, lang: LanguageCode, en: str, kn: str, ml: str) -> str:
        if lang == LanguageCode.KN:
            return kn
        if lang == LanguageCode.ML:
            return ml
        return en

    def _build_response(
        self,
        spoken_text: str,
        lang: LanguageCode,
        avatar_state: str = "normal",
        mode: str = "knowledge_base"
    ) -> Dict[str, Any]:
        return {
            "scan_id": None,
            "spoken_text": spoken_text,
            "language": lang.value,
            "avatar_state": avatar_state,
            "mode": mode,
            "technical_details": {}
        }


# Global singleton
_voice_assistant = None


def get_voice_assistant() -> VoiceAssistantEngine:
    global _voice_assistant
    if _voice_assistant is None:
        _voice_assistant = VoiceAssistantEngine()
    return _voice_assistant
