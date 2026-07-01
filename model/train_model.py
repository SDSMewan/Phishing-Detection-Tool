"""
Trains two models:
  1. URL classifier   -> RandomForest on engineered features (features.py)
  2. Email classifier -> TF-IDF + MultinomialNB on raw email text

Run from the project root:
    python model/train_model.py
"""

import csv
import os
import sys
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score

sys.path.insert(0, os.path.dirname(__file__))
from features import extract_features, features_to_vector, FEATURE_NAMES  # noqa: E402

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
MODEL_DIR = os.path.join(BASE_DIR, "model")


def train_url_model():
    urls, labels = [], []
    with open(os.path.join(DATA_DIR, "urls.csv")) as f:
        for row in csv.DictReader(f):
            urls.append(row["url"])
            labels.append(int(row["label"]))

    X = np.array([features_to_vector(extract_features(u)) for u in urls])
    y = np.array(labels)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=200, max_depth=12, min_samples_leaf=2,
        random_state=42, n_jobs=-1, class_weight="balanced",
    )
    clf.fit(X_train, y_train)

    preds = clf.predict(X_test)
    probs = clf.predict_proba(X_test)[:, 1]
    print("=== URL MODEL ===")
    print(classification_report(y_test, preds, target_names=["legit", "phishing"]))
    print(f"ROC-AUC: {roc_auc_score(y_test, probs):.4f}")

    importances = sorted(
        zip(FEATURE_NAMES, clf.feature_importances_), key=lambda x: -x[1]
    )
    print("Top features:", [f"{n}={v:.3f}" for n, v in importances[:6]])

    joblib.dump(clf, os.path.join(MODEL_DIR, "url_model.pkl"))
    print(f"Saved -> {os.path.join(MODEL_DIR, 'url_model.pkl')}")


def train_email_model():
    texts, labels = [], []
    with open(os.path.join(DATA_DIR, "emails.csv")) as f:
        for row in csv.DictReader(f):
            texts.append(row["text"])
            labels.append(int(row["label"]))

    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )

    vectorizer = TfidfVectorizer(
        lowercase=True, stop_words="english", ngram_range=(1, 2),
        max_features=3000, min_df=2,
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    clf = MultinomialNB()
    clf.fit(X_train_vec, y_train)

    preds = clf.predict(X_test_vec)
    probs = clf.predict_proba(X_test_vec)[:, 1]
    print("\n=== EMAIL MODEL ===")
    print(classification_report(y_test, preds, target_names=["legit", "phishing"]))
    print(f"ROC-AUC: {roc_auc_score(y_test, probs):.4f}")

    joblib.dump(clf, os.path.join(MODEL_DIR, "email_model.pkl"))
    joblib.dump(vectorizer, os.path.join(MODEL_DIR, "email_vectorizer.pkl"))
    print(f"Saved -> {os.path.join(MODEL_DIR, 'email_model.pkl')}")


if __name__ == "__main__":
    train_url_model()
    train_email_model()
