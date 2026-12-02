"""
Cyber Incident Guidance & Helpline 1930 Complaint Generator
Assists cyber fraud victims with:
  1. Immediate containment & Golden Hour guidance (Helpline 1930)
  2. Step-by-step checklists (Freeze UPI, block SIM/cards, preserve evidence)
  3. Automated formal draft complaint generation for cybercrime.gov.in / local cyber police
Supports English, Kannada (ಕನ್ನಡ), and Malayalam (മലയാളം).
"""
from typing import Dict, Any, List, Optional
from datetime import datetime
from pathlib import Path

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from src.config import OFFICIAL_RESOURCES
from src.db import log_incident_complaint

class IncidentGuidanceHelper:
    def __init__(self):
        self.resources = OFFICIAL_RESOURCES

    def get_immediate_steps(self, incident_type: str, lang: str = "en") -> Dict[str, Any]:
        """Provides instant triage and containment steps based on incident type."""
        
        guidance = {
            "en": {
                "golden_hour_alert": "CRITICAL ACTION: Report within the 'Golden Hour' (2 to 4 hours) by calling Helpline 1930 or visiting cybercrime.gov.in to freeze money in transit.",
                "steps": [
                    "1. Immediately call the National Cyber Fraud Helpline at 1930 to trigger a banking transaction freeze.",
                    "2. Open your bank app or call customer support to temporarily freeze your UPI PIN and debit/credit card.",
                    "3. Do not delete transaction SMS, WhatsApp chats, or payment screenshots—they serve as primary legal evidence.",
                    "4. File a formal complaint at https://cybercrime.gov.in and collect your acknowledgment number."
                ]
            },
            "kn": {
                "golden_hour_alert": "ತುರ್ತು ಕ್ರಮ: ಹಣ ವಿತ್‌ಡ್ರಾ ಆಗುವುದನ್ನು ತಡೆಯಲು 'ಗೋಲ್ಡನ್ ಅವರ್' (2 ರಿಂದ 4 ಗಂಟೆಗಳ ಒಳಗೆ) 1930 ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ದೂರು ದಾಖಲಿಸಿ.",
                "steps": [
                    "1. ತಕ್ಷಣವೇ ರಾಷ್ಟ್ರೀಯ ಸೈಬರ್ ಸಹಾಯವಾಣಿ 1930 ಗೆ ಕರೆ ಮಾಡಿ ಹಣವನ್ನು ಬ್ಯಾಂಕ್ ಹಂತದಲ್ಲೇ ತಡೆಹಿಡಿಯಿರಿ.",
                    "2. ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಅಪ್ಲಿಕೇಶನ್ ಮೂಲಕ ಅಥವಾ ಶಾಖೆಯನ್ನು ಸಂಪರ್ಕಿಸಿ ತಕ್ಷಣ UPI ಪಿನ್ ಮತ್ತು ಕಾರ್ಡ್ ಬ್ಲಾಕ್ ಮಾಡಿ.",
                    "3. ವಂಚಕರ ಸಂದೇಶಗಳು, ವಾಟ್ಸಾಪ್ ಚಾಟ್ ಮತ್ತು ಹಣ ಕಡಿತವಾದ ಮೆಸೇಜ್‌ಗಳನ್ನು ಅಳಿಸಬೇಡಿ; ಇವು ಮುಖ್ಯ ಸಾಕ್ಷ್ಯಗಳಾಗಿವೆ.",
                    "4. https://cybercrime.gov.in ಪೋರ್ಟಲ್‌ನಲ್ಲಿ ದೂರು ದಾಖಲಿಸಿ ಸ್ವೀಕೃತಿ ರಶೀದಿಯನ್ನು ಪಡೆದುಕೊಳ್ಳಿ."
                ]
            },
            "ml": {
                "golden_hour_alert": "അടിയന്തര നടപടി: പണം നഷ്ടപ്പെടുന്നത് തടയാൻ ആദ്യത്തെ 'ഗോൾഡൻ അവർ' സമയത്തിനുള്ളിൽ (2 മുതൽ 4 മണിക്കൂറിനകം) 1930 എന്ന നമ്പറിൽ വിളിക്കുക അല്ലെങ്കിൽ cybercrime.gov.in ൽ പരാതി നൽകുക.",
                "steps": [
                    "1. ഉടൻ തന്നെ ദേശീയ സൈബർ ഹെൽപ്പ് ലൈൻ നമ്പറായ 1930-ൽ വിളിച്ച് ബാങ്കിംഗ് ഇടപാട് ബ്ലോക്ക് ചെയ്യുക.",
                    "2. നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ടുമായി ബന്ധപ്പെട്ട് UPI പിൻ താൽക്കാലികമായി ബ്ലോക്ക് ചെയ്യുക.",
                    "3. തട്ടിപ്പുകാരുടെ ചാറ്റുകൾ, പണം അയച്ച രസീതുകൾ, എസ്എംഎസ് എന്നിവ ഡിലീറ്റ് ചെയ്യരുത്; ഇവ പ്രധാന തെളിവുകളാണ്.",
                    "4. https://cybercrime.gov.in പോർട്ടലിൽ പരാതി രജിസ്റ്റർ ചെയ്ത് അക്നോളജ്മെന്റ് നമ്പർ സൂക്ഷിക്കുക."
                ]
            }
        }
        
        selected = guidance.get(lang, guidance["en"])
        return {
            "incident_type": incident_type,
            "helpline": self.resources["national_cyber_helpline"],
            "portal": self.resources["portal_url"],
            "golden_hour_alert": selected["golden_hour_alert"],
            "steps": selected["steps"]
        }

    def generate_formal_complaint(
        self,
        incident_type: str,
        complainant_name: str,
        complainant_phone: str,
        victim_bank_wallet: str,
        transaction_id_utr: str,
        amount_lost: float,
        suspect_details: str,
        incident_narrative: str,
        lang: str = "en"
    ) -> Dict[str, Any]:
        """
        Generates a comprehensive formal complaint document ready to submit to
        Helpline 1930, National Cybercrime Portal, or local police station.
        """
        now_str = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

        complaint_text = f"""
================================================================================
FORMAL CYBERCRIME COMPLAINT DRAFT
(For submission to National Cybercrime Reporting Portal [cybercrime.gov.in] / Helpline 1930)
================================================================================

To,
The Officer-in-Charge / Cyber Crime Cell,
National Cyber Crime Reporting Portal / Local Jurisdiction Police,

SUBJECT: Formal Complaint regarding Financial Cyber Fraud ({incident_type}) under Section 66C, 66D of Information Technology Act 2000 and Section 420 of IPC.

Date & Time of Filing: {now_str}

1. COMPLAINANT PARTICULARS:
   - Full Name: {complainant_name}
   - Contact Mobile: {complainant_phone}
   - Impacted Bank / Payment App: {victim_bank_wallet}

2. INCIDENT & FINANCIAL TRANSACTION DETAILS:
   - Incident Category: {incident_type}
   - Transaction Reference / UTR Number: {transaction_id_utr}
   - Total Disputed Amount: INR {amount_lost:,.2f}
   - Approximate Timestamp of Occurrence: {now_str}

3. SUSPECT INFORMATION:
   - Suspect Phone / UPI ID / Account / Platform: {suspect_details}

4. NARRATIVE OF THE INCIDENT:
   {incident_narrative}

5. IMMEDIATE MITIGATION UNDERTAKEN:
   - Incident formally reported to Citizen Financial Cyber Fraud Reporting Helpline 1930.
   - Bank/Wallet informed for inter-bank lien/freeze on the beneficiary account.
   - Preserved digital evidence: Screenshots, SMS alerts, UTR reference numbers, and communication history.

6. PRAYER / RELIEF SOUGHT:
   I request your good office to:
   a) Direct the concerned beneficiary bank/wallet intermediary to freeze the fraudulent funds immediately.
   b) Register this formal cyber incident report and initiate appropriate legal proceedings against the suspect under Section 66C & 66D of IT Act 2000.
   c) Facilitate the restitution/reversal of the disputed amount of INR {amount_lost:,.2f} to my account.

DECLARATION:
I hereby solemnly declare that the facts stated above are true and accurate to the best of my knowledge and belief.

Sincerely,

{complainant_name}
Contact: {complainant_phone}
================================================================================
"""
        # Spoken summary for voice feedback
        if lang == "kn":
            spoken_summary = (
                f"ದೂರು ದಾಖಲೆ ಯಶಸ್ವಿಯಾಗಿ ಸಿದ್ಧಗೊಂಡಿದೆ. ಒಟ್ಟು ವಂಚನೆಯಾದ ಮೊತ್ತ {amount_lost} ರೂ. "
                f"ದಯವಿಟ್ಟು ತಕ್ಷಣ 1930 ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ ಈ UTR ಸಂಖ್ಯೆಯನ್ನು {transaction_id_utr} ನೀಡಿ, "
                f"ಮತ್ತು ಈ ದೂರನ್ನು ಸೈಬರ್‌ಕ್ರೈಮ್ ಪೋರ್ಟಲ್‌ನಲ್ಲಿ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ."
            )
        elif lang == "ml":
            spoken_summary = (
                f"പരാതി ഡ്രാഫ്റ്റ് വിജയകരമായി തയ്യാറാക്കി. നഷ്ടപ്പെട്ട തുക {amount_lost} രൂപ. "
                f"ഉടൻ തന്നെ 1930-ൽ വിളിച്ച് ഈ UTR നമ്പർ {transaction_id_utr} കൈമാറുക, "
                f"കൂടാതെ cybercrime.gov.in പോർട്ടലിൽ ഈ പരാതി സമർപ്പിക്കുക."
            )
        else:
            spoken_summary = (
                f"Formal complaint draft generated successfully for disputed amount of INR {amount_lost:,.2f}. "
                f"Please dial 1930 immediately to quote this transaction ID {transaction_id_utr} "
                f"and upload this draft to cybercrime.gov.in."
            )

        # Log into database
        complaint_id = log_incident_complaint(
            incident_type=incident_type,
            complainant_name=complainant_name,
            complainant_phone=complainant_phone,
            victim_bank_wallet=victim_bank_wallet,
            transaction_id_utr=transaction_id_utr,
            amount_lost=amount_lost,
            suspect_details=suspect_details,
            incident_narrative=incident_narrative,
            formal_complaint_text=complaint_text.strip()
        )

        return {
            "complaint_id": complaint_id,
            "incident_type": incident_type,
            "amount_lost": amount_lost,
            "transaction_id_utr": transaction_id_utr,
            "formal_complaint_text": complaint_text.strip(),
            "spoken_summary": spoken_summary,
            "language": lang
        }

# Global singleton
_incident_helper = None
def get_incident_helper() -> IncidentGuidanceHelper:
    global _incident_helper
    if _incident_helper is None:
        _incident_helper = IncidentGuidanceHelper()
    return _incident_helper
