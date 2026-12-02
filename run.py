"""
One-Click Launcher for Multilingual Cybersecurity Assistant
Scam Message Detection & Cyber Incident Guidance (Helpline 1930)
"""
import os
import sys
import webbrowser
import threading
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.append(str(BASE_DIR))

from src.config import DATASET_CSV_PATH, MODEL_PKL_PATH
from src.db import init_db, get_recent_scans
from src.scam_detector import get_scam_detector

def ensure_setup():
    print("===================================================================")
    print("      Multilingual Cybersecurity Assistant & Helpline 1930         ")
    print("===================================================================")
    
    # 1. Dataset check
    if not DATASET_CSV_PATH.exists():
        print("[1/3] Generating multilingual scam dataset...")
        from data.dataset_builder import generate_multilingual_dataset
        generate_multilingual_dataset()
    else:
        print("[1/3] Multilingual scam dataset verified.")

    # 2. Model check
    if not MODEL_PKL_PATH.exists():
        print("[2/3] Training TF-IDF scam classifier pipeline...")
        from models.train_classifier import train_and_evaluate
        train_and_evaluate()
    else:
        print("[2/3] Trained TF-IDF classifier pipeline verified.")

    # 3. Database initialization & seed
    print("[3/3] Initializing SQLite database...")
    init_db()

    if len(get_recent_scans(limit=1)) == 0:
        print("Seeding initial demonstration scans...")
        detector = get_scam_detector()
        # Seed Kannada electricity bill cutoff scam
        detector.analyze_message(
            "ಪ್ರಿಯ ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ ಹಿಂದಿನ ತಿಂಗಳ ವಿದ್ಯುತ್ ಬಿಲ್ ಪಾವತಿಯಾಗಿಲ್ಲ. ಇಂದು ರಾತ್ರಿ 9:30 ಕ್ಕೆ ನಿಮ್ಮ ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ. ತಕ್ಷಣ ಸಂಪರ್ಕಿಸಿ: 9876543210",
            user_lang="kn"
        )
        # Seed Malayalam Bank KYC scam
        detector.analyze_message(
            "നിങ്ങളുടെ SBI അക്കൗണ്ട് താൽക്കാലികമായി ബ്ലോക്ക് ചെയ്തിരിക്കുന്നു. ഉടൻ KYC അപ്‌ഡേറ്റ് ചെയ്യാൻ ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുക: http://192.168.1.10/sbi-verify",
            user_lang="ml"
        )
        # Seed English normal SMS
        detector.analyze_message(
            "Your electricity bill payment of INR 840 was successful. Transaction ID: TXN490218. Official BESCOM notification.",
            user_lang="en"
        )

    print("\nAll systems initialized successfully.")

def open_browser():
    time.sleep(1.5)
    url = "http://127.0.0.1:8000"
    print(f"\nOpening dashboard in web browser: {url}")
    webbrowser.open(url)

if __name__ == "__main__":
    ensure_setup()
    
    # Launch browser thread
    threading.Thread(target=open_browser, daemon=True).start()

    # Start FastAPI / Uvicorn Server
    import uvicorn
    print("\nStarting Server on http://127.0.0.1:8000 (Press Ctrl+C to stop)...")
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)
