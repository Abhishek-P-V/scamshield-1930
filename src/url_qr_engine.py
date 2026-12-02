"""
URL & QR Code Threat Detection Engine
Provides zero-outbound lexical inspection of links and payment QR codes.
Detects fraud (phishing, APK malware, UPI payment traps, IP-based spoofing)
and provides detailed trilingual explanations (English, Kannada, Malayalam)
of the real-world risks of opening the link, with full dynamic language switching.
"""
import re
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse

# Whitelist of verified authentic organizations and government domains
LEGITIMATE_DOMAINS = [
    "gov.in", "nic.in", "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com",
    "icicibank.com", "axisbank.com", "punjabnationalbank.in", "canarabank.com",
    "bescom.karnataka.gov.in", "kptcl.karnataka.gov.in", "cybercrime.gov.in",
    "npci.org.in", "rbi.org.in", "incometax.gov.in", "uidai.gov.in",
    "google.com", "microsoft.com", "apple.com", "amazon.in"
]

HIGH_RISK_TLDS = {
    "top", "xyz", "online", "cc", "club", "buzz", "work", "icu",
    "link", "rest", "click", "gq", "cf", "tk", "ml", "ga", "fit", "live"
}

SHORTENING_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "cutt.ly", "shorturl.at"
}

PHISHING_KEYWORDS = [
    "login", "verify", "signin", "banking", "netbanking", "secure", "update",
    "account", "password", "upi", "paytm", "gpay", "free", "bonus", "claim",
    "kyc", "refund", "lottery", "gift", "wallet", "recover", "authenticate",
    "bill", "disconnect", "suspend", "aadhaar", "pancard", "cashback", "rebate"
]

MALWARE_EXTENSIONS = [".apk", ".exe", ".msi", ".bat", ".scr", ".zip", ".rar", ".jar"]

class LinkAndQRInspector:
    def __init__(self):
        pass

    def inspect_url(self, url: str, lang: str = "en") -> Dict[str, Any]:
        """
        Deep lexical threat analysis of a link without contacting the remote host.
        Returns fraud classification, risk score, specific consequence breakdown,
        actionable protective guidance, and trilingual translations (English, Kannada, Malayalam)
        allowing the user to switch the display and audio language dynamically.
        """
        raw_input = url.strip()
        url_clean = raw_input
        
        if not re.match(r'^[a-zA-Z0-9+.-]+://', url_clean):
            url_clean = "http://" + url_clean

        parsed = urlparse(url_clean)
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").lower()
        path = parsed.path.lower()
        query = parsed.query.lower()
        full_text = url_clean.lower()

        # 1. Feature Extraction & Indicators
        has_ip = bool(re.match(r'^(\d{1,3}\.){3}\d{1,3}$', hostname))
        num_dots = hostname.count('.')
        excessive_subdomains = num_dots > 3
        num_hyphens = hostname.count('-')
        has_at = "@" in raw_input
        is_https = scheme == "https"
        is_shortened = any(s in hostname for s in SHORTENING_DOMAINS)
        has_punycode = "xn--" in hostname
        has_malware_ext = any(path.endswith(ext) or ext in query for ext in MALWARE_EXTENSIONS)
        is_upi_scheme = scheme == "upi" or "upi://" in full_text
        found_keywords = [kw for kw in PHISHING_KEYWORDS if kw in full_text]
        
        tld = hostname.split('.')[-1] if '.' in hostname else ""
        is_high_risk_tld = tld in HIGH_RISK_TLDS

        # Check Whitelist
        is_whitelisted = False
        for leg in LEGITIMATE_DOMAINS:
            if hostname == leg or hostname.endswith("." + leg):
                is_whitelisted = True
                break

        # Whitelisted Domain
        if is_whitelisted and not has_at and not has_malware_ext:
            return self._build_legitimate_result(raw_input, hostname, is_https, lang)

        # 2. Risk Scoring & Technical Flags
        risk_score = 15
        flags_en: List[str] = []
        flags_kn: List[str] = []
        flags_ml: List[str] = []

        if has_ip:
            risk_score += 45
            flags_en.append("Uses raw numerical IP address instead of registered domain name (bypasses DNS trust)")
            flags_kn.append("ನೋಂದಾಯಿತ ಡೊಮೇನ್ ಬದಲಿಗೆ ನೇರ ಐಪಿ (IP) ವಿಳಾಸ ಬಳಸಲಾಗಿದೆ (ಡೊಮೇನ್ ನಂಬಿಕೆಯನ್ನು ತಪ್ಪಿಸಲು)")
            flags_ml.append("രജിസ്റ്റർ ചെയ്ത ഡൊമെയ്‌ന് പകരം നേരിട്ടുള്ള IP വിലാസം ഉപയോഗിക്കുന്നു (DNS പരിശോധന മറികടക്കാൻ)")

        if has_malware_ext:
            risk_score += 55
            flags_en.append("Directly links to executable / Android Package (.apk / .exe) file download (Trojan payload delivery)")
            flags_kn.append("ನೇರವಾಗಿ ಅಪಾಯಕಾರಿ ಆ್ಯಪ್ (.apk / .exe) ಡೌನ್‌ಲೋಡ್ ಲಿಂಕ್ ಹೊಂದಿದೆ (ಟ್ರೋಜನ್ ಮಾಲ್‌ವೇರ್)")
            flags_ml.append("അപകടകരമായ ആൻഡ്രോയിഡ് ആപ്പ് (.apk) നേരിട്ട് ഡൗൺലോഡ് ചെയ്യുന്ന ലിങ്കാണ്")

        if is_upi_scheme:
            risk_score += 45
            flags_en.append("Uses direct UPI protocol handler (upi://pay) designed to trigger automated mobile wallet debit")
            flags_kn.append("ನೇರ ಯುಪಿಐ (UPI) ಪಾವತಿ ಪ್ರೋಟೋಕಾಲ್ ಹೊಂದಿದ್ದು, ಖಾತೆಯಿಂದ ಹಣ ಕಡಿತಗೊಳಿಸಲು ವಿನ್ಯಾಸಗೊಳಿಸಲಾಗಿದೆ")
            flags_ml.append("നേരിട്ടുള്ള യുപിഐ പേയ്‌മെന്റ് ലിങ്ക് വഴി അക്കൗണ്ടിൽ നിന്ന് പണം പിൻവലിക്കാൻ ശ്രമിക്കുന്നു")

        if is_high_risk_tld:
            risk_score += 25
            flags_en.append(f"Registered on high-risk, disposable top-level domain (.{tld}) commonly exploited by scam syndicates")
            flags_kn.append(f"ಅಪಾಯಕಾರಿ ಉಚಿತ/ತಾತ್ಕಾಲಿಕ ಡೊಮೇನ್ (.{tld}) ನಲ್ಲಿ ನೋಂದಾಯಿಸಲಾಗಿದೆ")
            flags_ml.append(f"തട്ടിപ്പുകാർ സ്ഥിരമായി ഉപയോഗിക്കുന്ന കുറഞ്ഞ സുരക്ഷയുള്ള ഡൊമെയ്ൻ (.{tld})")

        if found_keywords:
            kw_str = ', '.join(found_keywords[:4])
            risk_score += min(len(found_keywords) * 16, 40)
            flags_en.append(f"Contains credential harvesting & threat keywords: '{kw_str}'")
            flags_kn.append(f"ಪಾಸ್‌ವರ್ಡ್ ಮತ್ತು ಮಾಹಿತಿ ಕದಿಯುವ ಅಪಾಯಕಾರಿ ಪದಗಳನ್ನು ಒಳಗೊಂಡಿದೆ: '{kw_str}'")
            flags_ml.append(f"രഹസ്യ വിവരങ്ങൾ ചോർത്തുന്ന വാക്കുകൾ അടങ്ങിയിരിക്കുന്നു: '{kw_str}'")

        if has_at:
            risk_score += 35
            flags_en.append("Contains '@' symbol: deceptive browser trick routing user to the server after '@'")
            flags_kn.append("'@' ಚಿಹ್ನೆಯನ್ನು ಬಳಸಿ ಅಸಲಿ ವೆಬ್ ವಿಳಾಸವನ್ನು ಮರೆಮಾಚುವ ತಂತ್ರ")
            flags_ml.append("'@' ചിഹ്നം ഉപയോഗിച്ച് ഉപയോക്താവിനെ തെറ്റായ വെബ്‌സൈറ്റിലേക്ക് വഴിതിരിച്ചുവിടുന്നു")

        if excessive_subdomains:
            risk_score += 20
            flags_en.append(f"Excessive subdomain nesting ({num_dots} levels) disguising genuine destination")
            flags_kn.append(f"ಅಸಲಿ ವಿಳಾಸವನ್ನು ಮರೆಮಾಚಲು {num_dots} ಹಂತದ ಉಪ-ಡೊಮೇನ್‌ಗಳನ್ನು ಬಳಸಲಾಗಿದೆ")
            flags_ml.append(f"യഥാർത്ഥ ലക്ഷ്യം മറയ്ക്കാൻ ഒന്നിലധികം സബ്-ഡൊമെയ്‌നുകൾ ({num_dots}) ഉപയോഗിച്ചിരിക്കുന്നു")

        if num_hyphens >= 2:
            risk_score += 18
            flags_en.append(f"Brand typosquatting pattern with {num_hyphens} hyphens (impersonating bank/utility)")
            flags_kn.append(f"ಬ್ಯಾಂಕ್ ಅಥವಾ ಸಂಸ್ಥೆಯ ಹೆಸರು ಅನುಕರಿಸಲು {num_hyphens} ಹೈಫನ್ (-) ಬಳಸಲಾಗಿದೆ")
            flags_ml.append(f"സ്ഥാപനങ്ങളുടെ പേര് വ്യാജമായി അനുകരിക്കാൻ ഹൈഫനുകൾ ({num_hyphens}) ഉപയോഗിച്ചിരിക്കുന്നു")

        if is_shortened:
            risk_score += 20
            flags_en.append("Shortened link concealing underlying destination server and parameters")
            flags_kn.append("ಅಸಲಿ ತಾಣವನ್ನು ಮುಚ್ಚಿಡಲು ಶಾರ್ಟ್-ಲಿಂಕ್ ಬಳಸಲಾಗಿದೆ")
            flags_ml.append("യഥാർത്ഥ വെബ്‌സൈറ്റ് വിലാസം മറച്ചുവെക്കാൻ ചുരുക്കിയ ലിങ്ക് ഉപയോഗിച്ചിരിക്കുന്നു")

        if has_punycode:
            risk_score += 35
            flags_en.append("Punycode (xn--) detected: homograph attack using lookalike foreign characters")
            flags_kn.append("ಪ್ಯುನಿಕೋಡ್ (xn--) ಪತ್ತೆಯಾಗಿದೆ: ನೋಡಲು ಒಂದೇ ತರಹ ಕಾಣುವ ನಕಲಿ ಅಕ್ಷರಗಳ ಬಳಕೆ")
            flags_ml.append("പ്യൂണികോഡ് (xn--) കണ്ടെത്തി: ഒരേപോലെയുള്ള വ്യാജ അക്ഷരങ്ങൾ ഉപയോഗിച്ചുള്ള തട്ടിപ്പ്")

        if not is_https and not is_upi_scheme:
            risk_score += 15
            flags_en.append("Unencrypted connection (HTTP instead of HTTPS): transmitted credentials sent in plain text")
            flags_kn.append("ಅಸುರಕ್ಷಿತ ಸಂಪರ್ಕ (HTTP): ಮಾಹಿತಿಯನ್ನು ಯಾರಾದರೂ ಕದಿಯಬಹುದು")
            flags_ml.append("സുരക്ഷിതമല്ലാത്ത കണക്ഷൻ (HTTP): പാസ്‌വേഡുകൾ ചോർത്തപ്പെടാം")

        if len(url_clean) > 80:
            risk_score += 10
            flags_en.append("Abnormally long URL string (>80 characters) used to conceal malicious parameters")
            flags_kn.append("ಅನುಮಾನಾಸ್ಪದವಾದ ಅತಿ ಉದ್ದವಾದ ವೆಬ್ ವಿಳಾಸ (80 ಕ್ಕೂ ಹೆಚ್ಚು ಅಕ್ಷರಗಳು)")
            flags_ml.append("വളരെ നീളമേറിയ ലിങ്ക് (80-ലധികം അക്ഷരങ്ങൾ)")

        risk_score = min(max(risk_score, 10), 99)

        if risk_score >= 60:
            severity = "CRITICAL"
            is_fraud = True
        elif risk_score >= 35:
            severity = "HIGH"
            is_fraud = True
        else:
            severity = "NORMAL"
            is_fraud = False

        # 3. Build Archetype-Specific Multilingual Content (EN, KN, ML)
        translations = self._generate_archetype_translations(
            has_malware_ext=has_malware_ext,
            is_upi_scheme=is_upi_scheme,
            has_ip=has_ip,
            full_text=full_text,
            risk_score=risk_score,
            flags_en=flags_en,
            flags_kn=flags_kn,
            flags_ml=flags_ml
        )

        chosen = translations.get(lang.lower(), translations["en"])

        return {
            "url": raw_input,
            "hostname": hostname,
            "is_fraud": is_fraud,
            "risk_score": risk_score,
            "severity": severity,
            "selected_language": lang.lower(),
            # Active language fields for direct display
            "verdict": chosen["verdict"],
            "fraud_type": chosen["fraud_type"],
            "opening_risk": {
                "title": chosen["risk_title"],
                "description": chosen["risk_description"],
                "consequences": chosen["consequences"]
            },
            "protective_actions": chosen["protective_actions"],
            "technical_flags": chosen["technical_flags"],
            "spoken_text": chosen["spoken_text"],
            # Complete trilingual bundle for zero-latency client-side language switching
            "translations": translations
        }

    def _generate_archetype_translations(
        self, has_malware_ext: bool, is_upi_scheme: bool, has_ip: bool,
        full_text: str, risk_score: int,
        flags_en: List[str], flags_kn: List[str], flags_ml: List[str]
    ) -> Dict[str, Dict[str, Any]]:
        """Construct parallel rich representations in English, Kannada, and Malayalam."""
        
        # Archetype 1: Malicious APK / Sideloading Trojan
        if has_malware_ext or ("download" in full_text and ("app" in full_text or "support" in full_text)):
            en = {
                "verdict": "FRAUDULENT / MALICIOUS LINK",
                "fraud_type": "Malicious APK / Trojan Sideloading Trap",
                "risk_title": "Remote Access Trojan & SMS Stealer Installation",
                "risk_description": (
                    "If you open this link, your browser will prompt you to download an untrusted Android package (.apk) "
                    "or executable payload disguised as a 'Customer Support' or 'Bank Utility' app. Once installed, "
                    "this application demands Accessibility and SMS permissions, allowing cybercriminals to secretly "
                    "intercept your 2-factor OTPs and execute unauthorized banking transactions."
                ),
                "consequences": [
                    "Secretly steals 2-Factor Authentication (OTP) SMS messages without notifying you.",
                    "Grants remote screen control (RAT) to attackers to control your banking applications.",
                    "Can drain your bank accounts and digital wallets without physical access."
                ],
                "protective_actions": [
                    "⛔ DO NOT click or open this link in any browser, email, or chat application.",
                    "🚫 If a download started, immediately cancel it and delete any downloaded .apk or .exe file.",
                    "🔒 Check your device settings and ensure 'Install from Unknown Sources' is DISABLED.",
                    "📞 If funds were deducted, call the National Cyber Fraud Helpline at 1930 immediately within the Golden Hour."
                ],
                "technical_flags": flags_en,
                "spoken_text": (
                    f"Warning! This link has been identified as a fraudulent link with a risk score of {risk_score} percent. "
                    "Threat type: Malicious APK Trojan Trap. Opening this link can secretly steal your banking OTPs and give attackers remote control of your phone. "
                    "Do not open or click this link. Never enter passwords or your UPI PIN."
                )
            }
            kn = {
                "verdict": "ವಂಚನೆ / ಅಪಾಯಕಾರಿ ಮಾಲ್‌ವೇರ್ ಲಿಂಕ್",
                "fraud_type": "ನಕಲಿ ಆ್ಯಪ್ (APK) ಮತ್ತು ಟ್ರೋಜನ್ ಡೌನ್‌ಲೋಡ್ ಬಲೆ",
                "risk_title": "ಬ್ಯಾಂಕಿಂಗ್ ಒಟಿಪಿ ಕದಿಯುವ ಅಪಾಯಕಾರಿ ಆ್ಯಪ್ ಡೌನ್‌ಲೋಡ್",
                "risk_description": (
                    "ಈ ಲಿಂಕ್ ತೆರೆದರೆ, ನಿಮ್ಮ ಮೊಬೈಲಿಗೆ ಗ್ರಾಹಕ ಬೆಂಬಲ (Customer Support) ಅಥವಾ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ಹೆಸರಿನಲ್ಲಿ ಅನಧಿಕೃತ ಆ್ಯಂಡ್ರಾಯ್ಡ್ ಆ್ಯಪ್ (.apk) "
                    "ಡೌನ್‌ಲೋಡ್ ಮಾಡಲು ಪ್ರೇರೇಪಿಸುತ್ತದೆ. ಇದನ್ನು ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಿದರೆ, ವಂಚಕರು ನಿಮ್ಮ ಮೊಬೈಲ್‌ನ ಮೆಸೇಜ್ ಮತ್ತು ಒಟಿಪಿಗಳನ್ನು ದೂರದಿಂದಲೇ ಕದ್ದು, "
                    "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆಯಿಂದ ಹಣ ವರ್ಗಾಯಿಸಿಕೊಳ್ಳಬಹುದು."
                ),
                "consequences": [
                    "ನಿಮ್ಮ ಬ್ಯಾಂಕಿಂಗ್ ಒಟಿಪಿ (OTP) ಮತ್ತು ಸಂದೇಶಗಳನ್ನು ರಹಸ್ಯವಾಗಿ ಕದಿಯುತ್ತದೆ.",
                    "ನಿಮ್ಮ ಮೊಬೈಲ್ ಪರದೆಯನ್ನು ನಿಯಂತ್ರಿಸಲು ಸೈಬರ್ ವಂಚಕರಿಗೆ ರಿಮೋಟ್ ಪ್ರವೇಶ ನೀಡುತ್ತದೆ.",
                    "ನಿಮ್ಮ ಒಪ್ಪಿಗೆಯಿಲ್ಲದೆಯೇ ಬ್ಯಾಂಕ್ ಖಾತೆ ಮತ್ತು ಯುಪಿಐ ಮೂಲಕ ಹಣ ವರ್ಗಾಯಿಸಬಹುದು."
                ],
                "protective_actions": [
                    "⛔ ಯಾವುದೇ ಕಾರಣಕ್ಕೂ ಈ ಲಿಂಕ್ ತೆರೆಯಬೇಡಿ ಅಥವಾ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ.",
                    "🚫 ಯಾವುದೇ ಆ್ಯಪ್ (.apk) ಡೌನ್‌ಲೋಡ್ ಆಗಿದ್ದರೆ ತಕ್ಷಣವೇ ಡಿಲೀಟ್ ಮಾಡಿ, ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ.",
                    "🔒 ನಿಮ್ಮ ಮೊಬೈಲ್ ಸೆಟ್ಟಿಂಗ್ಸ್‌ನಲ್ಲಿ 'Unknown Sources' ಆಫ್ ಆಗಿದೆಯೇ ಪರಿಶೀಲಿಸಿ.",
                    "📞 ಹಣ ಕಡಿತವಾಗಿದ್ದರೆ ತಕ್ಷಣವೇ 1930 ಸೈಬರ್ ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ."
                ],
                "technical_flags": flags_kn,
                "spoken_text": (
                    f"ಎಚ್ಚರಿಕೆ! ಈ ಲಿಂಕ್ ಶೇಕಡಾ {risk_score} ರಷ್ಟು ಅಪಾಯವನ್ನು ಹೊಂದಿದ್ದು, ಇದು ನಕಲಿ ಆ್ಯಪ್ ಡೌನ್‌ಲೋಡ್ ಮಾಡುವ ವಂಚನೆಯ ಲಿಂಕ್ ಆಗಿದೆ. "
                    "ಈ ಲಿಂಕ್ ತೆರೆದರೆ ನಿಮ್ಮ ಮೊಬೈಲಿಗೆ ನಕಲಿ ಆ್ಯಪ್ ಡೌನ್‌ಲೋಡ್ ಆಗಿ, ನಿಮ್ಮ ಬ್ಯಾಂಕಿಂಗ್ ಒಟಿಪಿ ಮತ್ತು ಸಂದೇಶಗಳನ್ನು ಕದಿಯುವ ಗಂಭೀರ ಅಪಾಯವಿದೆ. "
                    "ದಯವಿಟ್ಟು ಈ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ ಅಥವಾ ಯಾವುದೇ ಪಾಸ್‌ವರ್ಡ್, ಒಟಿಪಿ ನಮೂದಿಸಬೇಡಿ."
                )
            }
            ml = {
                "verdict": "വ്യാജ / അപകടകരമായ മാൽവെയർ ലിങ്ക്",
                "fraud_type": "വ്യാജ ആപ്പ് (APK) ഡൗൺലോഡ് തട്ടിപ്പ്",
                "risk_title": "ബാങ്കിംഗ് ഒടിപി ചോർത്തുന്ന അപകടകരമായ ആപ്പ്",
                "risk_description": (
                    "ഈ ലിങ്ക് തുറന്നാൽ, കസ്റ്റമർ സപ്പോർട്ട് എന്ന വ്യാജേന ഒരു അനധികൃത ആൻഡ്രോയിഡ് ആപ്പ് (.apk) ഡൗൺലോഡ് ചെയ്യാൻ ആവശ്യപ്പെടും. "
                    "ഇത് ഫോണിൽ ഇൻസ്റ്റാൾ ചെയ്താൽ, തട്ടിപ്പുകാർ നിങ്ങളുടെ ബാങ്ക് ഒടിപികളും എസ്എംഎസുകളും രഹസ്യമായി ചോർത്തുകയും ബാങ്ക് അക്കൗണ്ടുകൾ കാലിയാക്കുകയും ചെയ്യും."
                ),
                "consequences": [
                    "നിങ്ങളുടെ ബാങ്കിംഗ് ഒടിപി (OTP) സന്ദേശങ്ങൾ രഹസ്യമായി ചോർത്തുന്നു.",
                    "തട്ടിപ്പുകാർക്ക് നിങ്ങളുടെ ഫോൺ വിദൂരമായി നിയന്ത്രിക്കാൻ (RAT) അനുമതി നൽകുന്നു.",
                    "നിങ്ങളുടെ അറിവോ സമ്മതമോ ഇല്ലാതെ പണം തട്ടിയെടുക്കാൻ സാധിക്കും."
                ],
                "protective_actions": [
                    "⛔ യാതൊരു കാരണവശാലും ഈ ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുകയോ തുറക്കുകയോ ചെയ്യരുത്.",
                    "🚫 ഏതെങ്കിലും ആപ്പ് ഡൗൺലോഡ് ആയാൽ ഉടൻ തന്നെ ഡിലീറ്റ് ചെയ്യുക, ഇൻസ്റ്റാൾ ചെയ്യരുത്.",
                    "🔒 ഫോൺ സെറ്റിങ്സിൽ 'Unknown Sources' ഡിസേബിൾ ചെയ്തിട്ടുണ്ടെന്ന് ഉറപ്പാക്കുക.",
                    "📞 പണം നഷ്ടപ്പെട്ടാൽ ഉടൻ തന്നെ 1930 എന്ന സൈബർ ഹെൽപ്പ് ലൈനിൽ വിളിക്കുക."
                ],
                "technical_flags": flags_ml,
                "spoken_text": (
                    f"മുന്നറിയിപ്പ്! ഈ ലിങ്ക് {risk_score} ശതമാനം അപകടസാധ്യതയുള്ള ഒരു വ്യാജ തട്ടിപ്പ് ലിങ്കാണ്. "
                    "ഈ ലിങ്ക് തുറന്നാൽ മൊബൈലിൽ വ്യാജ ആപ്പ് ഡൗൺലോഡ് ആകുകയും, ബാങ്ക് ഒടിപികളും സന്ദേശങ്ങളും ചോർത്തുകയും ചെയ്യുന്ന ഗുരുതര അപകടമുണ്ട്. "
                    "യാതൊരു കാരണവശാലും ഈ ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുകയോ ഒടിപിയോ പാസ്‌വേഡോ നൽകുകയോ ചെയ്യരുത്."
                )
            }
            return {"en": en, "kn": kn, "ml": ml}

        # Archetype 2: UPI Reverse Collect Fraud
        elif is_upi_scheme or any(kw in full_text for kw in ["cashback", "refund", "rebate", "reward", "lottery"]):
            en = {
                "verdict": "FRAUDULENT / MALICIOUS LINK",
                "fraud_type": "UPI Payment Drain / Reverse Collect Scam",
                "risk_title": "Deceptive UPI Debit Request (Reverse Collect Trap)",
                "risk_description": (
                    "Opening this link triggers a pre-filled UPI payment request on your phone (GooglePay, PhonePe, Paytm). "
                    "The scammer misleads you into believing you are 'receiving a refund' or 'claiming a prize'. "
                    "In reality, entering your UPI PIN authorises money to be DEBITED FROM your bank account immediately."
                ),
                "consequences": [
                    "Immediate unauthorized money deduction from your linked bank account.",
                    "Entering your secret UPI PIN authorises money outflow, never a refund credit.",
                    "NPCI transactions are real-time and irreversible once approved with a PIN."
                ],
                "protective_actions": [
                    "⛔ DO NOT enter your secret UPI PIN. Remember: PIN is ONLY required to SEND money, never to receive.",
                    "🚫 Decline any collect request appearing on GooglePay, PhonePe, or Paytm.",
                    "📞 Call Helpline 1930 immediately within the Golden Hour to place a bank lien on fraudulent transfers."
                ],
                "technical_flags": flags_en,
                "spoken_text": (
                    f"Warning! This link has been identified as a UPI reverse collect trap with a risk score of {risk_score} percent. "
                    "Opening this link can trigger a debit from your bank account. Entering your UPI PIN sends money to the fraudster. "
                    "Do not open this link and never enter your UPI PIN."
                )
            }
            kn = {
                "verdict": "ವಂಚನೆ / ಅಪಾಯಕಾರಿ ಯುಪಿಐ ಲಿಂಕ್",
                "fraud_type": "ಯುಪಿಐ ಹಣ ಕಡಿತಗೊಳಿಸುವ ಮೋಸದ ಬಲೆ (Reverse Collect)",
                "risk_title": "ನಕಲಿ ರಿಫಂಡ್ ಅಥವಾ ಬಹುಮಾನದ ಹೆಸರಿನಲ್ಲಿ ಹಣ ಕಡಿತದ ಅಪಾಯ",
                "risk_description": (
                    "ಈ ಲಿಂಕ್ ತೆರೆದರೆ ನಿಮ್ಮ ಮೊಬೈಲ್‌ನಲ್ಲಿ ಗೂಗಲ್‌ಪೇ (GPay), ಫೋನ್‌ಪೇ (PhonePe) ಅಥವಾ ಪೇಟಿಎಂ ಆ್ಯಪ್ ತೆರೆದುಕೊಂಡು ಹಣ ಪಾವತಿಸುವ ವಿನಂತಿ ಬರುತ್ತದೆ. "
                    "ನಿಮಗೆ 'ಹಣ ವಾಪಸ್ ಬರುತ್ತಿದೆ' ಅಥವಾ 'ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್ ಸಿಗುತ್ತಿದೆ' ಎಂದು ಸುಳ್ಳು ಹೇಳಲಾಗುತ್ತದೆ. "
                    "ಆದರೆ ವಾಸ್ತವವಾಗಿ ಯುಪಿಐ ಪಿನ್ ಹಾಕಿದರೆ ನಿಮ್ಮ ಖಾತೆಯಿಂದ ಹಣ ವಂಚಕರ ಖಾತೆಗೆ ಜಮೆಯಾಗುತ್ತದೆ."
                ),
                "consequences": [
                    "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆಯಿಂದ ತಕ್ಷಣವೇ ಹಣ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ.",
                    "ಯುಪಿಐ ಪಿನ್ ಕೇವಲ ಹಣ ಕಳುಹಿಸಲು ಮಾತ್ರ ಬೇಕಾಗುತ್ತದೆ, ಹಣ ಸ್ವೀಕರಿಸಲು ಪಿನ್ ಅಗತ್ಯವಿಲ್ಲ.",
                    "ಒಮ್ಮೆ ಯುಪಿಐ ವಹಿವಾಟು ಪೂರ್ಣಗೊಂಡರೆ ಹಣ ಮರಳಿ ಪಡೆಯುವುದು ಕಷ್ಟಕರ."
                ],
                "protective_actions": [
                    "⛔ ಯಾವುದೇ ಕಾರಣಕ್ಕೂ ಯುಪಿಐ ಪಿನ್ (UPI PIN) ನಮೂದಿಸಬೇಡಿ.",
                    "🚫 ಗೂಗಲ್‌ಪೇ ಅಥವಾ ಫೋನ್‌ಪೇನಲ್ಲಿ ಬರುವ ಯಾವುದೇ 'Pay' ಅಥವಾ 'Collect' ವಿನಂತಿಯನ್ನು ತಿರಸ್ಕರಿಸಿ.",
                    "📞 ಹಣ ಕಡಿತವಾಗಿದ್ದರೆ ತಕ್ಷಣವೇ 1930 ಸೈಬರ್ ಹೆಲ್ಪ್‌ಲೈನ್‌ಗೆ ಕರೆ ಮಾಡಿ."
                ],
                "technical_flags": flags_kn,
                "spoken_text": (
                    f"ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ {risk_score} ರಷ್ಟು ಅಪಾಯವನ್ನು ಹೊಂದಿರುವ ಯುಪಿಐ ವಂಚನೆಯ ಲಿಂಕ್ ಆಗಿದೆ. "
                    "ಇದನ್ನು ತೆರೆದು ಯುಪಿಐ ಪಿನ್ ಹಾಕಿದರೆ ನಿಮ್ಮ ಖಾತೆಯಿಂದ ಹಣ ಕಡಿತವಾಗುತ್ತದೆ. ಹಣ ಪಡೆಯಲು ಯಾವುದೇ ಪಿನ್ ಅಗತ್ಯವಿಲ್ಲ. "
                    "ದಯವಿಟ್ಟು ಈ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ ಅಥವಾ ಹಣ ಪಾವತಿಸಬೇಡಿ."
                )
            }
            ml = {
                "verdict": "വ്യാജ / അപകടകരമായ യുപിഐ ലിങ്ക്",
                "fraud_type": "യുപിഐ പണം തട്ടൽ ലിങ്ക് (Reverse Collect Scam)",
                "risk_title": "വ്യാജ റീഫണ്ട് നൽകി പണം തട്ടാനുള്ള കെണി",
                "risk_description": (
                    "ഈ ലിങ്ക് തുറക്കുമ്പോൾ ഗൂഗിൾപേ, ഫോൺപേ അല്ലെങ്കിൽ പേടിഎം പോലുള്ള ആപ്പുകൾ തുറന്ന് പണം അയക്കാനുള്ള റിക്വസ്റ്റ് വരും. "
                    "നിങ്ങൾക്ക് 'റീഫണ്ട് ലഭിക്കുന്നു' അല്ലെങ്കിൽ 'സമ്മാനം ലഭിക്കുന്നു' എന്ന് വിശ്വസിപ്പിച്ചാണ് തട്ടിപ്പ് നടത്തുന്നത്. "
                    "എന്നാൽ യുപിഐ പിൻ അടിച്ചാൽ നിങ്ങളുടെ അക്കൗണ്ടിൽ നിന്ന് പണം തട്ടിപ്പുകാരന്റെ അക്കൗണ്ടിലേക്ക് പോകും."
                ),
                "consequences": [
                    "നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ടിൽ നിന്ന് തൽക്ഷണം പണം നഷ്ടപ്പെടുന്നു.",
                    "പണം സ്വീകരിക്കാൻ യുപിഐ പിൻ ആവശ്യമില്ല, പണം അയക്കാൻ മാത്രമേ പിൻ ആവശ്യമുള്ളൂ.",
                    "യുപിഐ ഇടപാടുകൾ തത്സമയമായതിനാൽ പണം തിരിച്ചുപിടിക്കാൻ ബുദ്ധിമുട്ടാണ്."
                ],
                "protective_actions": [
                    "⛔ യാതൊരു കാരണവശാലും നിങ്ങളുടെ രഹസ്യ യുപിഐ പിൻ അടിക്കരുത്.",
                    "🚫 ഗൂഗിൾപേയിലോ ഫോൺപേയിലോ വരുന്ന 'Collect' റിക്വസ്റ്റുകൾ നിരസിക്കുക.",
                    "📞 പണം നഷ്ടപ്പെട്ടാൽ ഉടൻ തന്നെ 1930 എന്ന സൈബർ ഹെൽപ്പ് ലൈനിൽ വിളിക്കുക."
                ],
                "technical_flags": flags_ml,
                "spoken_text": (
                    f"മുന്നറിയിപ്പ്! ഇതൊരു യുപിഐ പണം തട്ടൽ ലിങ്കാണ്. ഇതിന് {risk_score} ശതമാനം അപകടസാധ്യതയുണ്ട്. "
                    "ഇതിൽ ക്ലിക്ക് ചെയ്ത് യുപിഐ പിൻ നൽകിയാൽ നിങ്ങളുടെ അക്കൗണ്ടിൽ നിന്ന് പണം നഷ്ടപ്പെടും. "
                    "യാതൊരു കാരണവശാലും യുപിഐ പിൻ നൽകരുത്."
                )
            }
            return {"en": en, "kn": kn, "ml": ml}

        # Archetype 3: Electricity / Utility Bill Scam
        elif any(kw in full_text for kw in ["bill", "bescom", "power", "electricity", "kptcl", "disconnect"]):
            en = {
                "verdict": "FRAUDULENT / MALICIOUS LINK",
                "fraud_type": "Electricity Bill Disconnection Phishing Scam",
                "risk_title": "Fake Utility Gateway & Urgent Disconnection Trap",
                "risk_description": (
                    "This link connects to a spoofed utility portal. It leverages fear of an imminent power outage "
                    "to coerce you into making an emergency payment or calling an unauthorized mobile number. "
                    "Payments made go directly to fraudsters, and submitted card or banking details are compromised."
                ),
                "consequences": [
                    "Direct loss of payment amount into the scammer's private wallet or account.",
                    "Your genuine electricity bill remains unpaid, risking legitimate service disruption.",
                    "Your debit/credit card or netbanking details are harvested for further unauthorized charges."
                ],
                "protective_actions": [
                    "⛔ DO NOT pay any amount or enter bank credentials on this unverified portal.",
                    "🏢 Pay electricity bills only via the official BESCOM/KSEB website or registered utility apps.",
                    "📞 Call the official electricity helpline (e.g. BESCOM 1912) directly to verify your bill status."
                ],
                "technical_flags": flags_en,
                "spoken_text": (
                    f"Warning! This link has been identified as an electricity bill phishing scam with a risk score of {risk_score} percent. "
                    "Threat type: Fake Utility Disconnection Portal. Opening this link and paying can compromise your banking details and transfer money to fraudsters. "
                    "Do not open this link and verify through official helpline 1912."
                )
            }
            kn = {
                "verdict": "ವಂಚನೆ / ನಕಲಿ ವಿದ್ಯುತ್ ಬಿಲ್ ಲಿಂಕ್",
                "fraud_type": "ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಕಡಿತ ವಂಚನೆಯ ನಕಲಿ ಪೋರ್ಟಲ್",
                "risk_title": "ವಿದ್ಯುತ್ ಕಡಿತದ ಬೆದರಿಕೆ ಹಾಕಿ ಹಣ ಲೂಟಿ ಮಾಡುವ ಬಲೆ",
                "risk_description": (
                    "ಈ ಲಿಂಕ್ ಬೆಸ್ಕಾಂ (BESCOM) ಅಥವಾ ಕೆಪಿಟಿಸಿಎಲ್ (KPTCL) ಹೆಸರಿನಲ್ಲಿ ನಕಲಿ ಪೋರ್ಟಲ್ ಅನ್ನು ತೆರೆಯುತ್ತದೆ. "
                    "'ಇಂದು ರಾತ್ರಿ ನಿಮ್ಮ ಕರೆಂಟ್ ಕಟ್ ಆಗುತ್ತದೆ' ಎಂದು ಭಯ ಹುಟ್ಟಿಸಿ ತುರ್ತಾಗಿ ಹಣ ಪಾವತಿಸಲು ಅಥವಾ ನಕಲಿ ಅಧಿಕಾರಿಗೆ ಕರೆ ಮಾಡಲು ಹೇಳಲಾಗುತ್ತದೆ. "
                    "ಇಲ್ಲಿ ಹಣ ಪಾವತಿಸಿದರೆ ಅದು ವಂಚಕರ ಖಾತೆಗೆ ಹೋಗುತ್ತದೆ ಮತ್ತು ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಕಾರ್ಡ್ ವಿವರಗಳು ಕಳ್ಳತನವಾಗುತ್ತವೆ."
                ),
                "consequences": [
                    "ನೀವು ಪಾವತಿಸುವ ಹಣ ನೇರವಾಗಿ ಸೈಬರ್ ವಂಚಕರ ಖಾತೆಗೆ ಹೋಗುತ್ತದೆ.",
                    "ನಿಮ್ಮ ಅಸಲಿ ವಿದ್ಯುತ್ ಬಿಲ್ ಹಾಗೆಯೇ ಉಳಿಯುತ್ತದೆ ಮತ್ತು ವಿದ್ಯುತ್ ಕಡಿತದ ಅಪಾಯ ಮುಂದುವರಿಯುತ್ತದೆ.",
                    "ನಿಮ್ಮ ಡೆಬಿಟ್/ಕ್ರೆಡಿಟ್ ಕಾರ್ಡ್ ಮತ್ತು ನೆಟ್‌ಬ್ಯಾಂಕಿಂಗ್ ವಿವರಗಳು ಕಳ್ಳತನವಾಗುತ್ತವೆ."
                ],
                "protective_actions": [
                    "⛔ ಯಾವುದೇ ಕಾರಣಕ್ಕೂ ಈ ನಕಲಿ ಲಿಂಕ್‌ನಲ್ಲಿ ಬಿಲ್ ಹಣ ಪಾವತಿಸಬೇಡಿ.",
                    "🏢 ವಿದ್ಯುತ್ ಬಿಲ್ ಅನ್ನು ಕೇವಲ ಅಧಿಕೃತ ಬೆಸ್ಕಾಂ ವೆಬ್‌ಸೈಟ್ ಅಥವಾ ಅಧಿಕೃತ ಬಿಲ್ ಕೌಂಟರ್‌ನಲ್ಲಿ ಮಾತ್ರ ಪಾವತಿಸಿ.",
                    "📞 ಅನುಮಾನವಿದ್ದರೆ ಬೆಸ್ಕಾಂನ ಅಧಿಕೃತ ಸಹಾಯವಾಣಿ 1912 ಗೆ ಕರೆ ಮಾಡಿ ವಿಚಾರಿಸಿ."
                ],
                "technical_flags": flags_kn,
                "spoken_text": (
                    f"ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ {risk_score} ರಷ್ಟು ಅಪಾಯವಿರುವ ವಿದ್ಯುತ್ ಬಿಲ್ ವಂಚನೆಯ ನಕಲಿ ಲಿಂಕ್ ಆಗಿದೆ. "
                    "ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಕಡಿತಗೊಳಿಸುವ ಬೆದರಿಕೆ ಹಾಕಿ ಹಣ ಲೂಟಿ ಮಾಡಲು ಇದನ್ನು ರಚಿಸಲಾಗಿದೆ. "
                    "ದಯವಿಟ್ಟು ಈ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, ಮತ್ತು ಅಧಿಕೃತ 1912 ಸಹಾಯವಾಣಿ ಸಂಪರ್ಕಿಸಿ."
                )
            }
            ml = {
                "verdict": "വ്യാജ / അപകടകരമായ വൈദ്യുതി ബിൽ ലിങ്ക്",
                "fraud_type": "വൈദ്യുതി വിച്ഛേദിക്കൽ വ്യാജ ബിൽ തട്ടിപ്പ്",
                "risk_title": "വൈദ്യുതി ബന്ധം വിച്ഛേദിക്കുമെന്ന് ഭീഷണിപ്പെടുത്തിയുള്ള തട്ടിപ്പ്",
                "risk_description": (
                    "കെഎസ്ഇബി (KSEB) അല്ലെങ്കിൽ വൈദ്യുതി ബോർഡിന്റെ വ്യാജ വെബ്‌സൈറ്റിലേക്കാണ് ഈ ലിങ്ക് നയിക്കുന്നത്. "
                    "ഇന്ന് രാത്രി വൈദ്യുതി വിച്ഛേദിക്കുമെന്ന് ഭീഷണിപ്പെടുത്തി പണം തട്ടാനാണ് ശ്രമം. "
                    "ഇതിൽ പണമടച്ചാൽ പണം തട്ടിപ്പുകാരുടെ കൈകളിലെത്തുകയും നിങ്ങളുടെ ബാങ്ക് കാർഡ് വിവരങ്ങൾ ചോർത്തപ്പെടുകയും ചെയ്യും."
                ),
                "consequences": [
                    "നിങ്ങൾ അടയ്ക്കുന്ന പണം നേരിട്ട് തട്ടിപ്പുകാരുടെ അക്കൗണ്ടിലേക്ക് പോകുന്നു.",
                    "യഥാർത്ഥ വൈദ്യുതി ബിൽ അടയ്ക്കാതെ കിടക്കുകയും വൈദ്യുതി വിച്ഛേദിക്കപ്പെടുകയും ചെയ്യും.",
                    "നിങ്ങളുടെ ബാങ്കിംഗ് കാർഡ് വിവരങ്ങൾ തട്ടിപ്പുകാർ കൈക്കലാക്കും."
                ],
                "protective_actions": [
                    "⛔ ഈ വ്യാജ ലിങ്ക് വഴി യാതൊരു കാരണവശാലും പണമടയ്ക്കരുത്.",
                    "🏢 ഔദ്യോഗിക കെഎസ്ഇബി വെബ്‌സൈറ്റ് വഴിയോ ആപ്പ് വഴിയോ മാത്രം ബിൽ അടയ്ക്കുക.",
                    "📞 സംശയമുണ്ടെങ്കിൽ ഔദ്യോഗിക ഹെൽപ്പ് ലൈൻ നമ്പറായ 1912-ൽ നേരിട്ട് വിളിച്ച് ഉറപ്പുവരുത്തുക."
                ],
                "technical_flags": flags_ml,
                "spoken_text": (
                    f"മുന്നറിയിപ്പ്! വൈദ്യുതി വിച്ഛേദിക്കുമെന്ന് ഭീഷണിപ്പെടുത്തി പണം തട്ടാൻ ഉണ്ടാക്കിയ വ്യാജ ലിങ്കാണിത്. "
                    f"അപകടസാധ്യത: {risk_score} ശതമാനം. "
                    "ഇതിൽ ക്ലിക്ക് ചെയ്ത് പണം നൽകുകയോ ബാങ്ക് വിവരങ്ങൾ പങ്കിടുകയോ ചെയ്യരുത്."
                )
            }
            return {"en": en, "kn": kn, "ml": ml}

        # Archetype 4: Bank Phishing & Credential Harvesting
        elif has_ip or any(kw in full_text for kw in ["kyc", "pan", "aadhaar", "login", "netbanking", "verify", "password"]):
            en = {
                "verdict": "FRAUDULENT / MALICIOUS LINK",
                "fraud_type": "Fake Banking & Credential Harvesting Phishing",
                "risk_title": "Credential Theft & Account Takeover (Phishing)",
                "risk_description": (
                    "Opening this link directs you to a counterfeit bank login or KYC update portal. "
                    "Any credentials you submit—such as your Customer ID, login password, card PIN, PAN, or OTP—are "
                    "captured directly by fraudsters to initiate an account takeover."
                ),
                "consequences": [
                    "Cybercriminals capture your netbanking passwords and secret security answers.",
                    "Allows attackers to add unauthorized beneficiaries and transfer your savings.",
                    "Severe identity theft using your uploaded PAN card and Aadhaar data."
                ],
                "protective_actions": [
                    "⛔ DO NOT enter your netbanking password, OTP, debit card PIN, or Aadhaar details.",
                    "🔒 Close the tab immediately and clear your browser cache.",
                    "🏦 Always type your bank's verified address directly in the browser (e.g. onlinesbi.sbi).",
                    "📞 Call Helpline 1930 immediately if any banking details were already submitted."
                ],
                "technical_flags": flags_en,
                "spoken_text": (
                    f"Warning! This link has been identified as a fake banking phishing portal with a risk score of {risk_score} percent. "
                    "Threat type: Credential Theft Phishing. Opening this link can allow attackers to steal your netbanking password and OTPs. "
                    "Do not open this link and never share your banking credentials."
                )
            }
            kn = {
                "verdict": "ವಂಚನೆ / ನಕಲಿ ಬ್ಯಾಂಕಿಂಗ್ ಫಿಶಿಂಗ್ ಲಿಂಕ್",
                "fraud_type": "ನಕಲಿ ಬ್ಯಾಂಕಿಂಗ್ ಪುಟ ಮತ್ತು ಮಾಹಿತಿ ಕಳ್ಳತನ (Phishing)",
                "risk_title": "ಪಾಸ್‌ವರ್ಡ್, ಒಟಿಪಿ ಮತ್ತು ಬ್ಯಾಂಕ್ ಖಾತೆ ಹ್ಯಾಕಿಂಗ್ ಅಪಾಯ",
                "risk_description": (
                    "ಈ ಲಿಂಕ್ ಅಧಿಕೃತ ಬ್ಯಾಂಕ್‌ನಂತೆ ಕಾಣುವ ನಕಲಿ ಲಾಗಿನ್ ಅಥವಾ ಕೆವೈಸಿ (KYC) ಪುಟಕ್ಕೆ ಕರೆದೊಯ್ಯುತ್ತದೆ. "
                    "ನೀವು ನಮೂದಿಸುವ ಯೂಸರ್‌ನೇಮ್, ನೆಟ್‌ಬ್ಯಾಂಕಿಂಗ್ ಪಾಸ್‌ವರ್ಡ್, ಕಾರ್ಡ್ ಪಿನ್, ಪ್ಯಾನ್ ಅಥವಾ ಒಟಿಪಿಯನ್ನು ವಂಚಕರು ಕದ್ದು, "
                    "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆಯಿಂದ ಹಣವನ್ನು ಲೂಟಿ ಮಾಡಲು ಬಳಸಿಕೊಳ್ಳುತ್ತಾರೆ."
                ),
                "consequences": [
                    "ಸೈಬರ್ ವಂಚಕರು ನಿಮ್ಮ ನೆಟ್‌ಬ್ಯಾಂಕಿಂಗ್ ಪಾಸ್‌ವರ್ಡ್ ಮತ್ತು ರಹಸ್ಯ ಉತ್ತರಗಳನ್ನು ಕದಿಯುತ್ತಾರೆ.",
                    "ನಿಮ್ಮ ಖಾತೆಗೆ ಅಪರಿಚಿತ ಫಲಾನುಭವಿಯನ್ನು ಸೇರಿಸಿ ಹಣ ವರ್ಗಾವಣೆ ಮಾಡಿಕೊಳ್ಳಬಹುದು.",
                    "ನಿಮ್ಮ ಪ್ಯಾನ್ ಮತ್ತು ಆಧಾರ್ ದಾಖಲೆಗಳನ್ನು ದುರುಪಯೋಗಪಡಿಸಿಕೊಳ್ಳುವ ಗಂಭೀರ ಅಪಾಯವಿದೆ."
                ],
                "protective_actions": [
                    "⛔ ಯಾವುದೇ ಕಾರಣಕ್ಕೂ ನೆಟ್‌ಬ್ಯಾಂಕಿಂಗ್ ಪಾಸ್‌ವರ್ಡ್, ಒಟಿಪಿ ಅಥವಾ ಡೆಬಿಟ್ ಕಾರ್ಡ್ ಪಿನ್ ನಮೂದಿಸಬೇಡಿ.",
                    "🔒 ತಕ್ಷಣವೇ ಈ ಬ್ರೌಸರ್ ಟ್ಯಾಬ್ ಅನ್ನು ಮುಚ್ಚಿ ಮತ್ತು ಬ್ರೌಸಿಂಗ್ ಹಿಸ್ಟರಿ ಡಿಲೀಟ್ ಮಾಡಿ.",
                    "🏦 ಯಾವಾಗಲೂ ಬ್ಯಾಂಕ್‌ನ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ಗೆ ಮಾತ್ರ ನೇರವಾಗಿ ಭೇಟಿ ನೀಡಿ (ಉದಾ: onlinesbi.sbi).",
                    "📞 ವಿವರ ನಮೂದಿಸಿದ್ದರೆ ತಕ್ಷಣವೇ ಬ್ಯಾಂಕ್ ಕಾರ್ಡ್ ಬ್ಲಾಕ್ ಮಾಡಿ ಮತ್ತು 1930 ಗೆ ಕರೆ ಮಾಡಿ."
                ],
                "technical_flags": flags_kn,
                "spoken_text": (
                    f"ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ {risk_score} ರಷ್ಟು ಅಪಾಯವಿರುವ ನಕಲಿ ಬ್ಯಾಂಕಿಂಗ್ ಫಿಶಿಂಗ್ ಲಿಂಕ್ ಆಗಿದೆ. "
                    "ಈ ಲಿಂಕ್ ತೆರೆದರೆ ನಿಮ್ಮ ಪಾಸ್‌ವರ್ಡ್, ಒಟಿಪಿ ಮತ್ತು ಆಧಾರ್ ವಿವರಗಳನ್ನು ಕದಿಯುವ ಗಂಭೀರ ಅಪಾಯವಿದೆ. "
                    "ದಯವಿಟ್ಟು ಈ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ ಅಥವಾ ಯಾವುದೇ ಬ್ಯಾಂಕಿಂಗ್ ವಿವರಗಳನ್ನು ಹಂಚಿಕೊಳ್ಳಬೇಡಿ."
                )
            }
            ml = {
                "verdict": "വ്യാജ / അപകടകരമായ ബാങ്കിംഗ് ഫിഷിംഗ് ലിങ്ക്",
                "fraud_type": "വ്യാജ ബാങ്കിംഗ് പോർട്ടലും വിവര ചോർച്ചയും",
                "risk_title": "ക്രെഡൻഷ്യൽ മോഷണവും അക്കൗണ്ട് ഹാക്കിംഗും",
                "risk_description": (
                    "ഈ ലിങ്ക് ഒരു വ്യാജ ബാങ്ക് ലോഗിൻ അല്ലെങ്കിൽ കെവൈസി പേജിലേക്കാണ് നയിക്കുന്നത്. "
                    "നിങ്ങൾ നൽകുന്ന യൂസർ ഐഡി, പാസ്‌വേഡ്, കാർഡ് പിൻ, അല്ലെങ്കിൽ ഒടിപി തട്ടിപ്പുകാർ തത്സമയം ചോർത്തുകയും, "
                    "ബാങ്ക് അക്കൗണ്ടിൽ നിന്ന് പണം പിൻവലിക്കാൻ ഉപയോഗിക്കുകയും ചെയ്യും."
                ),
                "consequences": [
                    "നെറ്റ്ബാങ്കിംഗ് പാസ്‌വേഡുകളും സുരക്ഷാ കോഡുകളും തട്ടിപ്പുകാർ കൈക്കലാക്കുന്നു.",
                    "അക്കൗണ്ടിൽ നിന്ന് അനധികൃതമായി പണം മറ്റ് അക്കൗണ്ടുകളിലേക്ക് മാറ്റാൻ അനുവദിക്കുന്നു.",
                    "പാൻ, ആധാർ വിവരങ്ങൾ ഉപയോഗിച്ച് വൻ സാമ്പത്തിക തട്ടിപ്പുകൾ നടത്തുന്നു."
                ],
                "protective_actions": [
                    "⛔ യാതൊരു കാരണവശാലും നെറ്റ്ബാങ്കിംഗ് പാസ്‌വേഡ്, ഒടിപി, കാർഡ് പിൻ എന്നിവ നൽകരുത്.",
                    "🔒 ഉടൻ തന്നെ ബ്രൗസർ വിൻഡോ ക്ലോസ് ചെയ്ത് ഹിസ്റ്ററി ക്ലിയർ ചെയ്യുക.",
                    "🏦 ബാങ്കിന്റെ ഔദ്യോഗിക വെബ്‌സൈറ്റ് വിലാസം നേരിട്ട് ടൈപ്പ് ചെയ്ത് മാത്രം ഉപയോഗിക്കുക.",
                    "📞 വിവരങ്ങൾ നൽകിയിട്ടുണ്ടെങ്കിൽ ഉടൻ തന്നെ ബാങ്കിൽ അറിയിച്ച് കാർഡ് ബ്ലോക്ക് ചെയ്യുകയും 1930-ൽ വിളിക്കുകയും ചെയ്യുക."
                ],
                "technical_flags": flags_ml,
                "spoken_text": (
                    f"മുന്നറിയിപ്പ്! ഇതൊരു വ്യാജ ബാങ്കിംഗ് ഫിഷിംഗ് ലിങ്കാണ്. അപകടസാധ്യത: {risk_score} ശതമാനം. "
                    "ഈ ലിങ്ക് തുറന്നാൽ നിങ്ങളുടെ പാസ്‌വേഡും ഒടിപിയും ചോർത്താൻ സാധ്യതയുണ്ട്. "
                    "യാതൊരു കാരണവശാലും ബാങ്കിംഗ് വിവരങ്ങൾ പങ്കിടരുത്."
                )
            }
            return {"en": en, "kn": kn, "ml": ml}

        # Archetype 5: General Brand Impersonation / Malicious Redirector
        else:
            en = {
                "verdict": "FRAUDULENT / MALICIOUS LINK",
                "fraud_type": "Brand Impersonation & Malicious Redirector",
                "risk_title": "Untrusted Host & Behavioral Tracking Risk",
                "risk_description": (
                    "The link is hosted on an unverified, high-risk domain with deceptive naming. "
                    "Opening it exposes your device to malicious redirects, ad tracking, data exfiltration, "
                    "or deceptive surveys intended to steal personal identifiable information."
                ),
                "consequences": [
                    "Exposes your IP address, device fingerprints, and browser metadata to malicious networks.",
                    "Risk of silent drive-by redirects to affiliate fraud or illicit ad exchanges.",
                    "May prompt you to submit personal contact details for widespread telemarketing scams."
                ],
                "protective_actions": [
                    "⛔ DO NOT click or open this unverified destination.",
                    "🔒 Clear your browsing cookies and temporary internet files.",
                    "🚫 Block and report the sender's mobile number or email address."
                ],
                "technical_flags": flags_en,
                "spoken_text": (
                    f"Warning! This link has been identified as a suspicious unverified link with a risk score of {risk_score} percent. "
                    "Threat type: Brand Impersonation and Malicious Redirect. Opening this link can expose your personal data. "
                    "Do not open or click this link."
                )
            }
            kn = {
                "verdict": "ವಂಚನೆ / ಅನುಮಾನಾಸ್ಪದ ನಕಲಿ ಲಿಂಕ್",
                "fraud_type": "ಬ್ರ್ಯಾಂಡ್ ಹೆಸರು ಅನುಕರಣೆ ಮತ್ತು ನಕಲಿ ರೀಡೈರೆಕ್ಟರ್",
                "risk_title": "ಮಾಹಿತಿ ಕಳ್ಳತನ ಮತ್ತು ಅನಧಿಕೃತ ಸೈಟ್‌ಗೆ ಕರೆದೊಯ್ಯುವ ಅಪಾಯ",
                "risk_description": (
                    "ಈ ಲಿಂಕ್ ಅಧಿಕೃತ ಸಂಸ್ಥೆಯಲ್ಲದ ಅನುಮಾನಾಸ್ಪದ ಡೊಮೇನ್‌ನಲ್ಲಿ ನೋಂದಾಯಿಸಲ್ಪಟ್ಟಿದೆ. "
                    "ಇದನ್ನು ತೆರೆದರೆ ನಿಮ್ಮ ಮೊಬೈಲ್ ವಿವರಗಳನ್ನು ಕದ್ದು, ನಿಮ್ಮನ್ನು ಮೋಸದ ಜಾಹೀರಾತು ಅಥವಾ ಸುಳ್ಳು ಸಮೀಕ್ಷೆಗಳಿಗೆ ಕರೆದೊಯ್ಯುವ ಅಪಾಯವಿದೆ."
                ),
                "consequences": [
                    "ನಿಮ್ಮ ಐಪಿ ವಿಳಾಸ ಮತ್ತು ಮೊಬೈಲ್ ವಿವರಗಳು ಸೈಬರ್ ವಂಚಕರಿಗೆ ಬಹಿರಂಗವಾಗುತ್ತವೆ.",
                    "ಅನಧಿಕೃತ ವಂಚನೆಯ ತಾಣಗಳಿಗೆ ತಂತಾನೇ ರೀಡೈರೆಕ್ಟ್ ಆಗುವ ಅಪಾಯವಿದೆ.",
                    "ವೈಯಕ್ತಿಕ ವಿವರಗಳನ್ನು ಕದ್ದು ಮುಂದಿನ ವಂಚನೆಗೆ ಬಳಸಿಕೊಳ್ಳಬಹುದು."
                ],
                "protective_actions": [
                    "⛔ ಈ ಅಪರಿಚಿತ ಲಿಂಕ್ ಅನ್ನು ತೆರೆಯಬೇಡಿ.",
                    "🔒 ನಿಮ್ಮ ಬ್ರೌಸರ್ ಕ್ಯಾಶ್ ಮತ್ತು ಹಿಸ್ಟರಿಯನ್ನು ಕ್ಲಿಯರ್ ಮಾಡಿ.",
                    "🚫 ಈ ಲಿಂಕ್ ಕಳುಹಿಸಿದ ಮೊಬೈಲ್ ನಂಬರ್ ಅನ್ನು ತಕ್ಷಣವೇ ಬ್ಲಾಕ್ ಮಾಡಿ."
                ],
                "technical_flags": flags_kn,
                "spoken_text": (
                    f"ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ {risk_score} ರಷ್ಟು ಅಪಾಯವಿರುವ ಅನುಮಾನಾಸ್ಪದ ನಕಲಿ ಲಿಂಕ್ ಆಗಿದೆ. "
                    "ಈ ಲಿಂಕ್ ನಕಲಿ ವೆಬ್‌ಸೈಟ್‌ಗೆ ಕರೆದೊಯ್ದು ನಿಮ್ಮ ಮಾಹಿತಿ ಕದಿಯುವ ಅಪಾಯವಿದೆ. "
                    "ದಯವಿಟ್ಟು ಈ ಲಿಂಕ್ ಅನ್ನು ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ."
                )
            }
            ml = {
                "verdict": "വ്യാജ / സംശയാസ്പദമായ ലിങ്ക്",
                "fraud_type": "വ്യാജ വെബ്‌സൈറ്റും വിവര ചോർച്ചയും",
                "risk_title": "വിവര ചോർച്ചയും വ്യാജ വഴിതിരിച്ചുവിടലും",
                "risk_description": (
                    "സുരക്ഷിതമല്ലാത്തതും പരിശോധിക്കപ്പെടാത്തതുമായ ഒരു വ്യാജ ഡൊമെയ്‌നിലാണ് ഈ ലിങ്ക് പ്രവർത്തിക്കുന്നത്. "
                    "ഇത് തുറക്കുന്നത് വഴി നിങ്ങളുടെ ഐപി വിലാസവും ഫോൺ വിവരങ്ങളും ചോർത്തപ്പെടാനും, മറ്റ് തട്ടിപ്പ് പേജുകളിലേക്ക് റീഡയറക്ട് ചെയ്യപ്പെടാനും സാധ്യതയുണ്ട്."
                ),
                "consequences": [
                    "നിങ്ങളുടെ ഐപി വിലാസവും ഫോൺ വിവരങ്ങളും ചോർത്തപ്പെടുന്നു.",
                    "മറ്റ് അനധികൃത പരസ്യങ്ങളിലേക്കും തട്ടിപ്പ് പേജുകളിലേക്കും നയിക്കപ്പെടുന്നു.",
                    "വ്യക്തിഗത വിവരങ്ങൾ കൈക്കലാക്കി കൂടുതൽ തട്ടിപ്പുകൾക്ക് ഉപയോഗിക്കുന്നു."
                ],
                "protective_actions": [
                    "⛔ ഈ ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുകയോ തുറക്കുകയോ ചെയ്യരുത്.",
                    "🔒 ബ്രൗസിംഗ് ഹിസ്റ്ററിയും കാഷെയും ക്ലിയർ ചെയ്യുക.",
                    "🚫 സന്ദേശം അയച്ച നമ്പറോ അക്കൗണ്ടോ ബ്ലോക്ക് ചെയ്യുക."
                ],
                "technical_flags": flags_ml,
                "spoken_text": (
                    f"മുന്നറിയിപ്പ്! ഇതൊരു സംശയാസ്പദമായ തട്ടിപ്പ് ലിങ്കാണ്. അപകടസാധ്യത: {risk_score} ശതമാനം. "
                    "ഈ ലിങ്ക് വ്യാജ വെബ്‌സൈറ്റിലേക്ക് നയിച്ച് നിങ്ങളുടെ വിവരങ്ങൾ ചോർത്താൻ സാധ്യതയുള്ളതാണ്. "
                    "യാതൊരു കാരണവശാലും ലിങ്കിൽ ക്ലിക്ക് ചെയ്യരുത്."
                )
            }
            return {"en": en, "kn": kn, "ml": ml}

    def _build_legitimate_result(self, url: str, hostname: str, is_https: bool, lang: str) -> Dict[str, Any]:
        """Build structured result for a verified authentic domain with full multilingual translations."""
        prot_str_en = "HTTPS encrypted (Secure)" if is_https else "HTTP unencrypted"
        prot_str_kn = "HTTPS ಎನ್‌ಕ್ರಿಪ್ಟ್ ಆಗಿದೆ (ಸುರಕ್ಷಿತ)" if is_https else "HTTP ಅಸುರಕ್ಷಿತ"
        prot_str_ml = "HTTPS എൻക്രിപ്റ്റ് ചെയ്തത് (സുരക്ഷിതം)" if is_https else "HTTP സുരക്ഷിതമല്ല"

        en = {
            "verdict": "VERIFIED LEGITIMATE / SAFE",
            "fraud_type": "Verified Official Domain",
            "risk_title": "Low Threat / Legitimate Enterprise Domain",
            "risk_description": f"The domain '{hostname}' is an established, recognized organization or government service. No malicious redirection or phishing indicators were found.",
            "consequences": [
                "Standard encrypted communication with the authentic service.",
                "No unauthorized credential harvesting or Trojan sideloading detected."
            ],
            "protective_actions": [
                "Verify that the browser address bar displays the official domain name and valid SSL certificate.",
                "Never share your OTP or banking PIN even on legitimate portals."
            ],
            "technical_flags": [f"Verified authentic organizational domain ({hostname})", f"Connection protocol: {prot_str_en}"],
            "spoken_text": f"The link for {hostname} is a verified legitimate organization domain. It appears safe to open, but always verify the security padlock in your browser."
        }
        kn = {
            "verdict": "ಅಧಿಕೃತ / ಸುರಕ್ಷಿತ ಲಿಂಕ್",
            "fraud_type": "ಪರಿಶೀಲಿಸಲ್ಪಟ್ಟ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್",
            "risk_title": "ಸುರಕ್ಷಿತ ಅಧಿಕೃತ ಸಂಸ್ಥೆಯ ವೆಬ್‌ತಾಣ",
            "risk_description": f"'{hostname}' ಡೊಮೇನ್ ಪರಿಶೀಲಿಸಲ್ಪಟ್ಟ ಅಧಿಕೃತ ಸಂಸ್ಥೆ ಅಥವಾ ಸರ್ಕಾರಿ ಸೇವೆಗೆ ಸೇರಿದೆ. ಯಾವುದೇ ವಂಚನೆ ಅಥವಾ ಫಿಶಿಂಗ್ ಅಂಶಗಳು ಕಂಡುಬಂದಿಲ್ಲ.",
            "consequences": [
                "ಅಧಿಕೃತ ಸರ್ವರ್‌ನೊಂದಿಗೆ ಸುರಕ್ಷಿತ ಸಂವಹನ ನಡೆಯುತ್ತದೆ.",
                "ಯಾವುದೇ ನಕಲಿ ತಂತ್ರಾಂಶ ಅಥವಾ ಮಾಹಿತಿ ಕಳ್ಳತನದ ಅಂಶಗಳು ಕಂಡುಬಂದಿಲ್ಲ."
            ],
            "protective_actions": [
                "ಬ್ರೌಸರ್ ಅಡ್ರೆಸ್ ಬಾರ್‌ನಲ್ಲಿ ಅಧಿಕೃತ ಡೊಮೇನ್ ಹೆಸರು ಮತ್ತು ಸುರಕ್ಷತಾ ಬೀಗ (SSL Padlock) ಇದೆಯೇ ಎಂದು ಪರಿಶೀಲಿಸಿ.",
                "ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ಗಳಲ್ಲೂ ಕೂಡ ನಿಮ್ಮ ಗೌಪ್ಯ ಒಟಿಪಿ ಅಥವಾ ಯುಪಿಐ ಪಿನ್ ಅನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ."
            ],
            "technical_flags": [f"ಅಧಿಕೃತ ಸಂಸ್ಥೆಯ ನೋಂದಾಯಿತ ಡೊಮೇನ್ ({hostname})", f"ಪ್ರೋಟೋಕಾಲ್: {prot_str_kn}"],
            "spoken_text": f"{hostname} ಲಿಂಕ್ ಅಧಿಕೃತ ಮತ್ತು ಸುರಕ್ಷಿತ ಸಂಸ್ಥೆಗೆ ಸೇರಿದೆ. ಇದನ್ನು ತೆರೆಯುವುದು ಸಾಮಾನ್ಯವಾಗಿ ಸುರಕ್ಷಿತವಾಗಿದೆ. ನಿಮ್ಮ ಬ್ರೌಸರ್‌ನಲ್ಲಿ ಸುರಕ್ಷತಾ ಲಾಕ್ ಪರಿಶೀಲಿಸಿ."
        }
        ml = {
            "verdict": "ഔദ്യോഗിക / സുരക്ഷിത ലിങ്ക്",
            "fraud_type": "സ്ഥിരീകരിച്ച ഔദ്യോഗിക വെബ്സൈറ്റ്",
            "risk_title": "സുരക്ഷിതമായ ഔദ്യോഗിക സ്ഥാപനത്തിന്റെ ഡൊമെയ്ൻ",
            "risk_description": f"'{hostname}' എന്നത് അംഗീകൃത സ്ഥാപനത്തിന്റെയോ സർക്കാർ ഏജൻസിയുടെയോ ഔദ്യോഗിക വെബ്സൈറ്റാണ്. ഫിഷിംഗ് അല്ലെങ്കിൽ തട്ടിപ്പ് ലക്ഷണങ്ങളൊന്നും കണ്ടെത്തിയിട്ടില്ല.",
            "consequences": [
                "യഥാർത്ഥ സെർവറുമായി സുരക്ഷിതമായ എൻക്രിപ്റ്റഡ് ആശയവിനിമയം.",
                "അനധികൃത സോഫ്റ്റ്‌വെയർ അല്ലെങ്കിൽ വിവര ചോർച്ചാ ലക്ഷണങ്ങളൊന്നുമില്ല."
            ],
            "protective_actions": [
                "ബ്രൗസറിന്റെ അഡ്രസ് ബാറിൽ ഔദ്യോഗിക പേരും സുരക്ഷാ ചിഹ്നവും (SSL Padlock) ഉണ്ടെന്ന് ഉറപ്പാക്കുക.",
                "ഔദ്യോഗിക പേജുകളിലും ഒടിപിയോ യുപിഐ പിന്നോ മറ്റാരുമായും പങ്കിടരുത്."
            ],
            "technical_flags": [f"അംഗീകൃത സ്ഥാപനത്തിന്റെ ഡൊമെയ്ൻ ({hostname})", f"പ്രോട്ടോകോൾ: {prot_str_ml}"],
            "spoken_text": f"{hostname} എന്ന ലിങ്ക് ഔദ്യോഗികവും സുരക്ഷിതവുമായ സ്ഥാപനത്തിന്റേതാണ്. ഇത് തുറക്കുന്നത് സുരക്ഷിതമാണ്. എങ്കിലും ബ്രൗസറിലെ സുരക്ഷാ ചിഹ്നം പരിശോധിക്കുക."
        }

        translations = {"en": en, "kn": kn, "ml": ml}
        chosen = translations.get(lang.lower(), en)

        return {
            "url": url,
            "hostname": hostname,
            "is_fraud": False,
            "risk_score": 5,
            "severity": "NORMAL",
            "selected_language": lang.lower(),
            "verdict": chosen["verdict"],
            "fraud_type": chosen["fraud_type"],
            "opening_risk": {
                "title": chosen["risk_title"],
                "description": chosen["risk_description"],
                "consequences": chosen["consequences"]
            },
            "protective_actions": chosen["protective_actions"],
            "technical_flags": chosen["technical_flags"],
            "spoken_text": chosen["spoken_text"],
            "translations": translations
        }

    def decode_qr(self, image_bytes: bytes) -> Optional[str]:
        """Decode embedded link/text from QR code image using OpenCV."""
        try:
            import cv2
            import numpy as np
            nparr = np.frombuffer(image_bytes, np.uint8)
            img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
            if img is None:
                return None
            detector = cv2.QRCodeDetector()
            data, bbox, _ = detector.detectAndDecode(img)
            return data.strip() if data else None
        except Exception as e:
            print(f"QR decode error: {e}")
            return None

# Global singleton
_url_qr_engine = None
def get_url_qr_engine() -> LinkAndQRInspector:
    global _url_qr_engine
    if _url_qr_engine is None:
        _url_qr_engine = LinkAndQRInspector()
    return _url_qr_engine
