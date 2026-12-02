# Multilingual Voice-Enabled Cybersecurity Assistant with Scam Message Detection and Cyber Incident Guidance (English, Kannada and Malayalam)
### Final Year MCA Capstone Project

[![Python](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-green.svg)](https://fastapi.tiangolo.com/)
[![Scikit-Learn](https://img.shields.io/badge/NLP-TF--IDF%20%2B%20MultinomialNB-orange.svg)](https://scikit-learn.org/)
[![Carbon](https://img.shields.io/badge/Theme-IBM%20Carbon%20Light%20(Gray%2010)-black.svg)](https://carbondesignsystem.com/)
[![Helpline](https://img.shields.io/badge/Cyber%20Helpline-1930%20Integrated-red.svg)](https://cybercrime.gov.in)
[![Gemini](https://img.shields.io/badge/LLM-Gemini%202.5%20Flash-blue.svg)](https://ai.google.dev/)

---

## 1. Project Overview & Abstract

Cyber fraud targeting regional users through unsolicited SMS, WhatsApp messages, and deceptive payment QR codes has escalated dramatically across India. Common attack vectors include **electricity disconnection threats**, **fake bank KYC / account suspension notices**, **part-time task scams**, and **UPI payment reversal traps**. 

This project provides a **Multilingual Cybersecurity Assistant** that protects citizens before, during, and after a cyber incident:
1. **Scam Message Detection:** A machine learning pipeline combining **sublinear TF-IDF vectorization** with a **Multinomial Naive Bayes classifier** trained on an authentic trilingual dataset (English, Kannada, and Malayalam). It integrates a rule-based **red-flag layer** identifying artificial urgency, sensitive financial requests, and unverified phone contacts.
2. **Link Fraud & Risk-of-Opening Analysis:** Zero-outbound lexical URL inspection and OpenCV QR code decoding. Accurately detects fraud archetypes (Credential Harvesting Phishing, Malicious APK Trojan Sideloading, UPI Reverse Collect Traps, Brand Typosquatting, Raw IP hosts) and provides an in-depth breakdown of the **real-world risks of opening the link**, direct consequences, actionable containment advice, and trilingual voice readouts.
3. **Cyber Incident Helper & Helpline 1930 Integration:** Guides victims through the critical **"Golden Hour"** window (2 to 4 hours) to freeze stolen money via the **Citizen Financial Cyber Fraud Reporting System (Toll-Free Helpline 1930)**.
4. **Automated Formal Cyber Complaint Generator:** Produces structured, legally sound formal complaints formatted under Section 66C & 66D of the Information Technology Act, 2000 and Section 420 of IPC, ready for direct submission to `cybercrime.gov.in` or local cyber police stations.
5. **Multilingual Voice & Dynamic Avatar:** Offers hands-free voice query and verbal talkback across **English, Kannada (ಕನ್ನಡ), and Malayalam (മലയാളം)** via Gemini 2.5 Flash and browser Web Speech APIs, accompanied by an animated AI Avatar.
6. **IBM Carbon Light Theme:** Styled strictly according to the **IBM Design Language (Carbon Gray 10 / White theme)** with IBM Plex typography.

---

## 2. System Architecture

```
                                [User Audio/Text Input]
                                           │
                                           ▼
                       ┌───────────────────────────────────────┐
                       │   Multilingual Voice Assistant Layer  │
                       │   • Web Speech API (STT / TTS)        │
                       │   • Gemini 2.5 Flash Prompt Engine    │
                       │   • Dynamic IBM Watson Avatar         │
                       └───────────────────┬───────────────────┘
                                           │
                                           ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 FastAPI Backend Layer                                  │
│                                                                                        │
│   ┌────────────────────────────────────────┐  ┌────────────────────────────────────┐   │
│   │   Module 1: Scam & Link/QR Detector    │  │ Module 2: Cyber Incident Guidance  │   │
│   │   • TF-IDF + Multinomial Naive Bayes   │  │ • Golden Hour Protocol             │   │
│   │   • Rule-Based Red-Flag Layer          │  │ • Helpline 1930 Integration        │   │
│   │   • OpenCV QR Code Image Decoder       │  │ • cybercrime.gov.in Complaint Gen  │   │
│   │   • Lexical Zero-Outbound Link Checker │  │ • Legal Statutes (IT Act 66C/66D)  │   │
│   └────────────────────────────────────────┘  └────────────────────────────────────┘   │
└──────────────────────────────────────────┬─────────────────────────────────────────────┘
                                           │
                                           ▼
                       ┌───────────────────────────────────────┐
                       │      SQLite Audit & Storage Layer     │
                       │  • scam_scans & incident_complaints   │
                       └───────────────────┬───────────────────┘
                                           │
                                           ▼
                       ┌───────────────────────────────────────┐
                       │    IBM Carbon Light Theme Frontend    │
                       │     (White / Gray 10 & IBM Plex)      │
                       └───────────────────────────────────────┘
```

---

## 3. Dataset & Model Details

* **Dataset Source:** Calibrated multilingual dataset of **1,880 messages** (`data/scam_dataset.csv`):
  * **English:** 1,000 samples (based on UCI SMS Spam Collection & common Indian cyber fraud patterns).
  * **Kannada (ಕನ್ನಡ):** 440 authentic samples (Bescom electricity cutoff scams, SBI/Canara bank KYC block notices, YouTube part-time job fraud, KBC lottery claims, and legitimate daily messages).
  * **Malayalam (മലയാളം):** 440 authentic samples (KSEB power cut notices, Federal/SBI account frozen notices, work-from-home task scams, Kerala lottery traps, and normal chats).
* **Model Pipeline:**
  * Vectorizer: Sublinear `TfidfVectorizer(ngram_range=(1, 2), max_features=5000)`.
  * Classifier: `MultinomialNB(alpha=0.1)`.
  * Performance: Evaluated on stratified test partition, achieving `>99%` accuracy, precision, and recall.

---

## 4. Key Incident Guidance & Helpline 1930 Features

* **The Golden Hour Principle:** Emphasizes reporting within 2 to 4 hours of unauthorized transaction. Calling **1930** prompts the National Cybercrime Reporting Portal to issue immediate inter-bank liens on beneficiary accounts, freezing stolen funds before scammers withdraw them via ATMs.
* **Formal Complaint Generator:** Outputs a comprehensive complaint draft containing:
  * Complainant details and contact information.
  * UTR transaction IDs and disputed amounts.
  * Suspect phone number, UPI ID, or account details.
  * Formal prayer invoking Section 66C and 66D of the IT Act, 2000 and Section 420 of IPC.

---

## 5. Quickstart & How to Run

### Step 1: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 2: Launch Platform
```bash
python run.py
```
*Starts the server on `http://127.0.0.1:8000` and automatically opens the dashboard in your default browser.*

### Step 3: Run Integration Test Suite
```bash
python test_system.py
```
*(Press `Ctrl + F5` on the web browser to ensure the browser loads the new stylesheet without caching old files).*
