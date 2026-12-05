import os
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Base Directory Paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
DB_PATH = BASE_DIR / "cyber_assistant.db"
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

DATASET_CSV_PATH = DATA_DIR / "scam_dataset.csv"
MODEL_PKL_PATH = MODELS_DIR / "scam_classifier.pkl"
METRICS_JSON_PATH = MODELS_DIR / "model_metrics.json"

# API & LLM Configuration
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL_NAME = "gemini-2.5-flash"

# Supported Languages
SUPPORTED_LANGUAGES = {
    "en": "English",
    "kn": "Kannada (ಕನ್ನಡ)",
    "ml": "Malayalam (മലയാളം)"
}

# Cyber Scam Categories
SCAM_CATEGORIES = [
    "UPI Payment / QR Fraud",
    "Electricity Bill Cutoff Scam",
    "Fake Bank KYC / Account Block",
    "Part-Time Job / Task Fraud",
    "Lottery / Gift / Reward Scam",
    "Identity Impersonation / Threat",
    "Legitimate / Benign Message"
]

# Official Emergency Helpline Resources
OFFICIAL_RESOURCES = {
    "national_cyber_helpline": "1930",
    "portal_url": "https://cybercrime.gov.in",
    "golden_hour_window": "Within 2 to 4 hours for maximum fund freeze probability",
    "key_statutes": ["Information Technology Act, 2000 (Section 66C & 66D)", "IPC Section 420 (Cheating)"]
}
