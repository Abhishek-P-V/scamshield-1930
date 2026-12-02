"""
Dataset Builder for Multilingual Scam Message Detection
Curates English, Kannada (ಕನ್ನಡ), and Malayalam (മലയാളം) scam and legitimate messages.
Includes authentic regional scams: Electricity bill cutoff, Bank KYC, Part-time job, UPI scams.
"""
import random
import numpy as np
import pandas as pd
from pathlib import Path

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from src.config import DATASET_CSV_PATH

def generate_multilingual_dataset() -> pd.DataFrame:
    DATASET_CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    
    if DATASET_CSV_PATH.exists():
        print(f"Dataset already exists at {DATASET_CSV_PATH}")
        return pd.read_csv(DATASET_CSV_PATH)

    print("Synthesizing calibrated multilingual scam message dataset (English, Kannada, Malayalam)...")
    random.seed(42)
    np.random.seed(42)

    rows = []

    # =========================================================================
    # 1. KANNADA DATASET (400+ samples: ~200 Scam, ~200 Ham)
    # =========================================================================
    kannada_scam_templates = [
        # Electricity bill scams
        "ಪ್ರಿಯ ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ ಹಿಂದಿನ ತಿಂಗಳ ವಿದ್ಯುತ್ ಬಿಲ್ ಪಾವತಿಯಾಗಿಲ್ಲ. ಇಂದು ರಾತ್ರಿ 9:30 ಕ್ಕೆ ನಿಮ್ಮ ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ. ತಕ್ಷಣ ಸಂಪರ್ಕಿಸಿ: {phone}",
        "ಬೆಸ್ಕಾಂ ಎಚ್ಚರಿಕೆ: ನಿಮ್ಮ ವಿದ್ಯುತ್ ಬಿಲ್ ಬಾಕಿ ಇದೆ. ಇಂದು ಸಂಜೆ ವಿದ್ಯುತ್ ಸರಬರಾಜು ಸ್ಥಗಿತಗೊಳಿಸಲಾಗುವುದು. ಬಿಲ್ ಅಪ್‌ಡೇಟ್ ಮಾಡಲು ಈ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಿ {phone}",
        "ಮೆಸ್ಕಾಂ ಅಧಿಕಾರಿ: ವಿದ್ಯುತ್ ಬಿಲ್ ಕಟ್ಟದ ಕಾರಣ ಇಂದು ಲೈನ್ ಕಟ್ ಆಗಲಿದೆ. ತಕ್ಷಣ ಈ ಲಿಂಕ್ ಮೂಲಕ ಬಿಲ್ ಪಾವತಿಸಿ: {url}",
        
        # Bank KYC / Blocked account
        "ನಿಮ್ಮ SBI ಬ್ಯಾಂಕ್ ಖಾತೆಯನ್ನು ಅಮಾನತುಗೊಳಿಸಲಾಗಿದೆ. ನಿಮ್ಮ ಪ್ಯಾನ್ ಕಾರ್ಡ್ ತಕ್ಷಣ ಲಿಂಕ್ ಮಾಡಿ, ಇಲ್ಲದಿದ್ದರೆ ಖಾತೆ ಶಾಶ್ವತವಾಗಿ ರದ್ದಾಗುವುದು. ಲಿಂಕ್: {url}",
        "ಪ್ರಿಯ HDFC ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ ನೆಟ್ ಬ್ಯಾಂಕಿಂಗ್ ಬ್ಲಾಕ್ ಆಗಿದೆ. ತಕ್ಷಣವೇ ಅನ್‌ಬ್ಲಾಕ್ ಮಾಡಲು ಈ ಕೆಳಗಿನ ಲಿಂಕ್ ಬಳಸಿ: {url}",
        "ಕೆನರಾ ಬ್ಯಾಂಕ್ ಎಚ್ಚರಿಕೆ: ನಿಮ್ಮ ಖಾತೆಯ KYC ಅವಧಿ ಮುಗಿದಿದೆ. 24 ಗಂಟೆಯೊಳಗೆ ಅಪ್‌ಡೇಟ್ ಮಾಡದಿದ್ದರೆ ಖಾತೆ ಬಂದ್ ಆಗಲಿದೆ: {url}",
        "ನಿಮ್ಮ ಡೆಬಿಟ್ ಕಾರ್ಡ್ ಬ್ಲಾಕ್ ಆಗಿದೆ. ಹೊಸ ಕಾರ್ಡ್ ಸಕ್ರಿಯಗೊಳಿಸಲು ನಿಮ್ಮ OTP ಮತ್ತು ಕಾರ್ಡ್ ವಿವರಗಳನ್ನು ಇಲ್ಲಿ ನಮೂದಿಸಿ: {url}",
        
        # UPI / Cash Rewards / Lottery
        "ಅಭಿನಂದನೆಗಳು! ನಿಮ್ಮ ಫೋನ್ ಪೇ ಖಾತೆಗೆ 4,999 ರೂಪಾಯಿ ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್ ಬಂದಿದೆ. ತಕ್ಷಣ ಕ್ಲೈಮ್ ಮಾಡಲು ಈ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿ: {url}",
        "ನಿಮಗೆ ಗೂಗಲ್ ಪೇ ಮೂಲಕ 2,500 ರೂ ಲಕ್ಕಿ ಡ್ರಾ ಬಹುಮಾನ ಬಂದಿದೆ. ನಿಮ್ಮ UPI ಪಿನ್ ಹಾಕಿ ಹಣ ಸ್ವೀಕರಿಸಿ: {url}",
        "ಕೌನ್ ಬನೇಗಾ ಕರೋಡ್‌ಪತಿ ಲಾಟರಿ: ನೀವು 25 ಲಕ್ಷ ರೂಪಾಯಿ ಗೆದ್ದಿದ್ದೀರಿ. ಹಣ ಪಡೆಯಲು ಮ್ಯಾನೇಜರ್ ರಾಣಾ ಪ್ರತಾಪ್ ಸಿಂಗ್ ಅವರನ್ನು {phone} ಗೆ ಸಂಪರ್ಕಿಸಿ.",
        "ನಿಮ್ಮ ಪೇಟಿಎಂ ವಾಲೆಟ್ ಕೆವೈಸಿ ಬಾಕಿ ಇದೆ. ತಕ್ಷಣ 10 ರೂಪಾಯಿ ಕಳುಹಿಸಿ ಕೆವೈಸಿ ಪೂರ್ಣಗೊಳಿಸಿ: {phone}",
        
        # Part-time job / Task scams
        "ಮನೆಯಲ್ಲೇ ಕುಳಿತು ದಿನಕ್ಕೆ 2,000 ರಿಂದ 5,000 ರೂ ಗಳಿಸಿ. ಯೂಟ್ಯೂಬ್ ವಿಡಿಯೋ ಲೈಕ್ ಮಾಡುವ ಸರಳ ಕೆಲಸ. ಆಸಕ್ತರು ವಾಟ್ಸಾಪ್ ಮಾಡಿ: {phone}",
        "ಅಮೆಜಾನ್ ಪಾರ್ಟ್ ಟೈಮ್ ಉದ್ಯೋಗಾವಕಾಶ: ದಿನಕ್ಕೆ 3 ಗಂಟೆ ಕೆಲಸ ಮಾಡಿ 30,000 ರೂ ವೇತನ ಪಡೆಯಿರಿ. ನೋಂದಣಿಗೆ ಕ್ಲಿಕ್ ಮಾಡಿ: {url}",
        "ಟೆಲಿಗ್ರಾಂ ರೇಟಿಂಗ್ ಕೆಲಸ: ಗೂಗಲ್ ಮ್ಯಾಪ್ ರಿವ್ಯೂ ಬರೆದು ಪ್ರತಿ ರಿವ್ಯೂಗೆ 150 ರೂ ಗಳಿಸಿ. ಸೇರಲು ಲಿಂಕ್: {url}"
    ]

    kannada_ham_templates = [
        "ನಾಳೆ ಕಾಲೇಜು ಎಂದಿನಂತೆ ನಡೆಯಲಿದೆ. ಎಲ್ಲರೂ ಸಮಯಕ್ಕೆ ಸರಿಯಾಗಿ ಹಾಜರಾಗಿ.",
        "ಅಮ್ಮ, ನಾನು ಕಾಲೇಜಿನಿಂದ ಹೊರಟಿದ್ದೇನೆ. ಸಂಜೆ 6 ಗಂಟೆಗೆ ಮನೆಗೆ ತಲುಪುತ್ತೇನೆ.",
        "ನಿಮ್ಮ ಖಾತೆಗೆ 500 ರೂ ಜಮೆಯಾಗಿದೆ (ನಿಜವಾದ ಬ್ಯಾಂಕ್ SMS). ಬಾಕಿ ಮೊತ್ತ 4,520 ರೂ.",
        "ಸ್ನೇಹಿತಾ, ಇವತ್ತು ಸಂಜೆ ಲೈಬ್ರರಿಯಲ್ಲಿ ಭೇಟಿಯಾಗೋಣವೇ? ಪ್ರಾಜೆಕ್ಟ್ ಚರ್ಚಿಸಬೇಕಿದೆ.",
        "ನಿಮ್ಮ ಮೆಟ್ರೋ ಕಾರ್ಡ್ ರೀಚಾರ್ಜ್ ಯಶಸ್ವಿಯಾಗಿದೆ. ಮೊತ್ತ 200 ರೂ.",
        "ನಾಳೆ ಪರೀಕ್ಷೆಯ ಹಾಲ್ ಟಿಕೆಟ್ ಡೌನ್‌ಲೋಡ್ ಮಾಡಿಕೊಳ್ಳಿ. ಕಾಲೇಜು ನೋಟಿಸ್ ಬೋರ್ಡ್ ನೋಡಿ.",
        "ಹೇಗಿದ್ದೀಯಾ? ಊರಿಗೆ ಯಾವಾಗ ಬರುತ್ತೀಯಾ? ಎಲ್ಲರೂ ನಿನ್ನನ್ನು ನೆನಪಿಸಿಕೊಳ್ಳುತ್ತಿದ್ದರು.",
        "ಕರೆಂಟ್ ಬಿಲ್ ಪಾವತಿ ಯಶಸ್ವಿಯಾಗಿದೆ. ರಶೀದಿ ಸಂಖ್ಯೆ 49021. ಬೆಸ್ಕಾಂ ಅಧಿಕೃತ ಸಂದೇಶ.",
        "ಪ್ರಾಜೆಕ್ಟ್ ಸಿನಾಪ್ಸಿಸ್ ಪ್ರಿಂಟ್ ತೆಗೆದುಕೊಂಡು ಬಾ. ಸರ್ ಸಹಿ ಮಾಡಿಸಬೇಕು.",
        "ಹುಟ್ಟುಹಬ್ಬದ ಹಾರ್ದಿಕ ಶುಭಾಶಯಗಳು! ದೇವರು ನಿನಗೆ ಆಯುಷ್ಯ, ಆರೋಗ್ಯ ಕರುಣಿಸಲಿ.",
        "ನಿಮ್ಮ ಜಿಯೋ ಮೊಬೈಲ್ ಪ್ಲಾನ್ ಮುಕ್ತಾಯಕ್ಕೆ 3 ದಿನ ಬಾಕಿ ಇದೆ. ರೀಚಾರ್ಜ್ ಮಾಡಲು MyJio ಬಳಸಿ.",
        "ಬಸ್ ನಿಲ್ದಾಣಕ್ಕೆ ಬಂದಿದ್ದೀನಿ, ನೀನು ಎಲ್ಲಿ ಇದ್ದೀಯಾ? ಬೇಗ ಬಾ."
    ]

    phones = ["9845123456", "9900112233", "8877665544", "7019283746", "9123456789"]
    scam_urls = ["http://192.168.1.10/sbi-verify", "http://bescom-bill-update.online", "http://claim-upi-reward.cc", "http://hdfc-netbanking.top"]

    # Generate 220 Kannada Scams
    for _ in range(220):
        tmpl = random.choice(kannada_scam_templates)
        msg = tmpl.format(phone=random.choice(phones), url=random.choice(scam_urls))
        cat = "Electricity Bill Cutoff Scam" if "ವಿದ್ಯುತ್" in msg else \
              "Fake Bank KYC / Account Block" if "ಬ್ಯಾಂಕ್" in msg or "KYC" in msg or "SBI" in msg else \
              "Part-Time Job / Task Fraud" if "ಗಳಿಸಿ" in msg or "ಕೆಲಸ" in msg else \
              "UPI Payment / QR Fraud"
        rows.append({"text": msg, "label": 1, "language": "kn", "category": cat})

    # Generate 220 Kannada Hams
    for _ in range(220):
        msg = random.choice(kannada_ham_templates)
        rows.append({"text": msg, "label": 0, "language": "kn", "category": "Legitimate / Benign Message"})

    # =========================================================================
    # 2. MALAYALAM DATASET (400+ samples: ~200 Scam, ~200 Ham)
    # =========================================================================
    malayalam_scam_templates = [
        # Electricity bill scams
        "പ്രിയ ഉപഭോക്താവേ, നിങ്ങളുടെ കഴിഞ്ഞ മാസത്തെ കെ.എസ്.ഇ.ബി വൈദ്യുതി ബിൽ അടച്ചിട്ടില്ല. ഇന്ന് രാത്രി 9:30 ന് വൈദ്യുതി വിച്ഛേദിക്കും. ഉടൻ വിളിക്കുക: {phone}",
        "KSEB മുന്നറിയിപ്പ്: നിങ്ങളുടെ കറന്റ് ബിൽ കുടിശ്ശികയാണ്. ഇന്ന് രാത്രി ലൈൻ കട്ട് ചെയ്യാതിരിക്കാൻ ഈ നമ്പറിലേക്ക് ഉടൻ വിളിക്കുക {phone}",
        "നിങ്ങളുടെ വൈദ്യുതി കണക്ഷൻ റദ്ദാക്കാതിരിക്കാൻ ഉടൻ ബിൽ അടയ്ക്കുക: {url}",

        # Bank KYC / Account blocked
        "നിങ്ങളുടെ SBI അക്കൗണ്ട് താൽക്കാലികമായി ബ്ലോക്ക് ചെയ്തിരിക്കുന്നു. പാൻ കാർഡ് ഉടൻ അപ്‌ഡേറ്റ് ചെയ്യാൻ ഈ ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുക: {url}",
        "പ്രിയ ഫെഡറൽ ബാങ്ക് ഉപഭോക്താവേ, നിങ്ങളുടെ നെറ്റ് ബാങ്കിംഗ് സുരക്ഷാ കാരണങ്ങളാൽ സസ്പെൻഡ് ചെയ്തു. അൺബ്ലോക്ക് ചെയ്യാൻ ഇവിടെ ക്ലിക്ക് ചെയ്യുക: {url}",
        "നിങ്ങളുടെ എടിഎം കാർഡ് ബ്ലോക്ക് ചെയ്തിരിക്കുന്നു. 24 മണിക്കൂറിനകം ആക്റ്റീവ് ആക്കാൻ ലിങ്ക് സന്ദർശിക്കുക: {url}",
        "ബാങ്ക് KYC പൂർത്തിയാക്കാത്തതിനാൽ നിങ്ങളുടെ അക്കൗണ്ടിൽ നിന്നുള്ള പണമിടപാടുകൾ തടഞ്ഞു. ഉടൻ പരിഹരിക്കാൻ: {url}",

        # UPI / Rewards / Lottery
        "അഭിനന്ദനങ്ങൾ! ഗൂഗിൾ പേ ഉപഭോക്താക്കൾക്കായി 3,500 രൂപ ക്യാഷ്ബാക്ക് ലഭിച്ചിരിക്കുന്നു. ക്ലെയിം ചെയ്യാൻ ലിങ്ക് ക്ലിക്ക് ചെയ്യുക: {url}",
        "നിങ്ങളുടെ ഫോൺപേ റിവാർഡ് ക്രെഡിറ്റ് ചെയ്യപ്പെടാൻ നിങ്ങളുടെ യുപിഐ പിൻ രേഖപ്പെടുത്തുക: {url}",
        "കേരള ലോട്ടറി ബമ്പർ: നിങ്ങളുടെ മൊബൈൽ നമ്പറിന് 25 ലക്ഷം രൂപ സമ്മാനം ലഭിച്ചു. തുക ലഭിക്കാൻ മാനേജരെ ബന്ധപ്പെടുക {phone}",
        "പേടിഎം കെവൈസി അപ്‌ഡേറ്റ് ചെയ്യാൻ ഉടൻ 5 രൂപ ട്രാൻസ്ഫർ ചെയ്യുക. അല്ലാത്തപക്ഷം വാലറ്റ് ക്ലോസ് ചെയ്യപ്പെടും: {phone}",

        # Part-time job scams
        "വീട്ടിലിരുന്ന് ദിവസവും 2000 മുതൽ 4000 രൂപ വരെ സമ്പാദിക്കാം. യുട്യൂബ് വീഡിയോകൾ ലൈക്ക് ചെയ്താൽ മതി. താല്പര്യമുള്ളവർ വാട്സാപ്പിൽ ബന്ധപ്പെടുക: {phone}",
        "ആമസോൺ പാർട്ട് ടൈം ജോലി: ദിവസവും 2 മണിക്കൂർ ജോലി ചെയ്ത് മാസം 35,000 രൂപ നേടാം. ജോയിൻ ചെയ്യാൻ ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുക: {url}",
        "ടെലിഗ്രാം റേറ്റിംഗ് ജോലി: ഗൂഗിൾ മാപ്പിൽ റിവ്യൂ എഴുതി ഓരോ റിവ്യൂവിനും 120 രൂപ സമ്പാദിക്കാം: {url}"
    ]

    malayalam_ham_templates = [
        "നാളെ രാവിലെ 9 മണിക്ക് കോളേജിൽ എത്തണം. പ്രൊജക്റ്റ് റിവ്യൂ ഉണ്ട്.",
        "അമ്മേ, ഞാൻ ട്രെയിൻ കയറി. രാത്രി 8 മണിക്ക് വീട്ടിൽ എത്തും.",
        "നിങ്ങളുടെ അക്കൗണ്ടിൽ 1500 രൂപ ക്രെഡിറ്റ് ആയിരിക്കുന്നു (ഔദ്യോഗിക ബാങ്ക് എസ്എംഎസ്). ബാലൻസ്: 6,400 രൂപ.",
        "സുഖമാണോ? വൈകുന്നേരം ലൈബ്രറിയിൽ വെച്ച് കാണാമോ? നോട്ട്സ് വേണമായിരുന്നു.",
        "നിങ്ങളുടെ കെ.എസ്.ഇ.ബി വൈദ്യുതി ബിൽ പേയ്മെന്റ് വിജയകരമായി പൂർത്തിയായി. രസീത് നമ്പർ 89312.",
        "നാളെ പരീക്ഷാ ടൈംടേബിൾ പ്രസിദ്ധീകരിക്കും. നോട്ടീസ് ബോർഡ് പരിശോധിക്കുക.",
        "എവിടെയാണ് നീ? ഞങ്ങൾ കോളേജ് കാന്റീനിൽ ഇരിപ്പുണ്ട്, വേഗം വാ.",
        "ജന്മദിനാശംസകൾ സുഹൃത്തേ! ആയുരാരോഗ്യ സൗഖ്യങ്ങൾ നേരുന്നു.",
        "നിങ്ങളുടെ മൊബൈൽ റീചാർജ് വിജയകരമായി പൂർത്തിയായി. 1.5 GB പ്രതിദിനം ലഭിക്കും.",
        "പ്രൊജക്റ്റ് റിപ്പോർട്ടിന്റെ പ്രിന്റ് എടുത്തോ? സർ ഒപ്പിട്ടു തരണം."
    ]

    # Generate 220 Malayalam Scams
    for _ in range(220):
        tmpl = random.choice(malayalam_scam_templates)
        msg = tmpl.format(phone=random.choice(phones), url=random.choice(scam_urls))
        cat = "Electricity Bill Cutoff Scam" if "വൈദ്യുതി" in msg or "KSEB" in msg else \
              "Fake Bank KYC / Account Block" if "ബാങ്ക്" in msg or "KYC" in msg or "SBI" in msg else \
              "Part-Time Job / Task Fraud" if "ജോലി" in msg or "സമ്പാദിക്കാം" in msg else \
              "UPI Payment / QR Fraud"
        rows.append({"text": msg, "label": 1, "language": "ml", "category": cat})

    # Generate 220 Malayalam Hams
    for _ in range(220):
        msg = random.choice(malayalam_ham_templates)
        rows.append({"text": msg, "label": 0, "language": "ml", "category": "Legitimate / Benign Message"})

    # =========================================================================
    # 3. ENGLISH DATASET (1,000+ samples: ~500 Scams, ~500 Hams based on UCI patterns)
    # =========================================================================
    english_scam_templates = [
        "Dear customer, your electricity power connection will be disconnected tonight at 9:30 PM due to unpaid bill. Immediately call electricity officer at {phone}",
        "URGENT: Your SBI bank account has been suspended due to expired KYC. Update your Pan card immediately by clicking {url} or account will be permanently closed.",
        "Your HDFC debit card has been blocked for security reasons. To unblock and verify identity, click here: {url}",
        "Congratulations! You have won Rs 4,999 cashback in GooglePay. Claim your reward instantly by entering UPI pin: {url}",
        "PhonePe Alert: You received a scratch card worth Rs 2,750. Click link to redeem money directly into your bank: {url}",
        "Earn 2000 to 5000 Rs daily working from home! Simple YouTube video liking task. No experience required. WhatsApp now: {phone}",
        "Amazon Part-Time Job: Work 2 hours a day and earn up to 40,000 monthly. Daily payout guaranteed. Register here: {url}",
        "Dear user, your SIM card will be deactivated within 24 hours due to pending KYC verification. Call customer care officer at {phone}",
        "Your loan of Rs 5,00,000 is approved with zero interest. Transfer processing fee of Rs 999 to receive amount: {url}",
        "You have won a jackpot lottery prize of Rs 25 Lakhs in Kaun Banega Crorepati. Contact manager Rana Pratap Singh at {phone} to claim."
    ]

    english_ham_templates = [
        "Hey, are we still meeting at the library for project discussion today?",
        "Your account has been credited with INR 5,000. Available balance is INR 24,190. (Official Bank Alert)",
        "Mom, I just boarded the metro. Will reach home by 7:30 PM.",
        "Please bring the printout of the project synopsis tomorrow morning so we can get guide approval.",
        "Hey bro, did you submit the lab record? What did the professor say?",
        "Your electricity bill payment of INR 840 was successful. Transaction ID: TXN490218.",
        "Happy Birthday! Wishing you great success, good health and joy in the coming year.",
        "The project review meeting has been postponed to Thursday 11:00 AM in seminar hall 2.",
        "Your prepaid recharge of INR 299 was successful. Validity 28 days with 1.5GB daily data.",
        "Where are you guys? I am waiting near the college main gate."
    ]

    for _ in range(500):
        tmpl = random.choice(english_scam_templates)
        msg = tmpl.format(phone=random.choice(phones), url=random.choice(scam_urls))
        cat = "Electricity Bill Cutoff Scam" if "electricity" in msg else \
              "Fake Bank KYC / Account Block" if "bank" in msg or "KYC" in msg or "blocked" in msg else \
              "Part-Time Job / Task Fraud" if "job" in msg or "Earn" in msg else \
              "UPI Payment / QR Fraud"
        rows.append({"text": msg, "label": 1, "language": "en", "category": cat})

    for _ in range(500):
        msg = random.choice(english_ham_templates)
        rows.append({"text": msg, "label": 0, "language": "en", "category": "Legitimate / Benign Message"})

    df = pd.DataFrame(rows)
    df = df.sample(frac=1.0, random_state=42).reset_index(drop=True)
    df.to_csv(DATASET_CSV_PATH, index=False)
    print(f"Dataset successfully created at {DATASET_CSV_PATH} with {len(df)} records.")
    print("Language distribution:")
    print(df["language"].value_counts())
    print("Label distribution (0=Ham, 1=Scam):")
    print(df["label"].value_counts())
    return df

if __name__ == "__main__":
    generate_multilingual_dataset()
