"""
Model Training & Evaluation Script
Trains a TF-IDF + Classifier Pipeline for Multilingual Scam Message Classification.
Evaluates Accuracy, Precision, Recall, F1, and Confusion Matrix.
"""
import json
import joblib
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from src.config import DATASET_CSV_PATH, MODEL_PKL_PATH, METRICS_JSON_PATH

def train_and_evaluate():
    print("Loading multilingual scam dataset...")
    df = pd.read_csv(DATASET_CSV_PATH)
    
    X = df["text"]
    y = df["label"]
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=df["language"]
    )
    
    print(f"Training split: {len(X_train)} samples, Test split: {len(X_test)} samples.")
    
    # Define Champion Pipeline: Sublinear TF-IDF + Multinomial Naive Bayes
    pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(
            ngram_range=(1, 2),
            sublinear_tf=True,
            max_features=5000,
            token_pattern=r'(?u)\b\w+\b'
        )),
        ('clf', MultinomialNB(alpha=0.1))
    ])
    
    print("Fitting TF-IDF Vectorizer and Multinomial Naive Bayes Classifier...")
    pipeline.fit(X_train, y_train)
    
    y_pred = pipeline.predict(X_test)
    y_prob = pipeline.predict_proba(X_test)[:, 1]
    
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    cm = confusion_matrix(y_test, y_pred).tolist()
    
    print(f"Model Accuracy:  {acc * 100:.2f}%")
    print(f"Model Precision: {prec * 100:.2f}%")
    print(f"Model Recall:    {rec * 100:.2f}%")
    print(f"Model F1-Score:  {f1 * 100:.2f}%")
    
    # Save Pipeline
    MODEL_PKL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, MODEL_PKL_PATH)
    print(f"Classifier pipeline saved to {MODEL_PKL_PATH}")
    
    # Export Metrics
    report = classification_report(y_test, y_pred, target_names=["Legitimate (Ham)", "Scam / Fraud"], output_dict=True)
    metrics_data = {
        "model_name": "TF-IDF + Multinomial Naive Bayes",
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "confusion_matrix": cm,
        "test_samples": len(y_test),
        "languages_supported": ["en", "kn", "ml"],
        "classification_report": report
    }
    
    with open(METRICS_JSON_PATH, "w", encoding="utf-8") as f:
        json.dump(metrics_data, f, indent=2)
    print(f"Model metrics exported to {METRICS_JSON_PATH}")

if __name__ == "__main__":
    train_and_evaluate()
