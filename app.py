"""
PhishGuard - Flask backend.

Routes:
  GET  /                 -> serves the UI
  POST /api/check-url    -> {"url": "..."}   -> classification result
  POST /api/check-email  -> {"text": "..."}  -> classification result
"""

import os
import re
import joblib
from flask import Flask, request, jsonify, render_template

from model.features import extract_features, features_to_vector, FEATURE_NAMES

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "model")

app = Flask(__name__)

# --- Load trained models once, at startup ---
url_model = joblib.load(os.path.join(MODEL_DIR, "url_model.pkl"))
email_model = joblib.load(os.path.join(MODEL_DIR, "email_model.pkl"))
email_vectorizer = joblib.load(os.path.join(MODEL_DIR, "email_vectorizer.pkl"))

URL_RE = re.compile(r"(https?://[^\s<>\"]+|www\.[^\s<>\"]+)", re.IGNORECASE)


def classify_url(url: str) -> dict:
    feats = extract_features(url)
    vec = [features_to_vector(feats)]
    proba = url_model.predict_proba(vec)[0]
    phishing_prob = float(proba[1])
    verdict = "malicious" if phishing_prob >= 0.5 else "safe"

    # Surface the handful of reasons a human would actually check
    reasons = []
    if feats["has_ip_address"]:
        reasons.append("Host is a raw IP address instead of a domain name")
    if not feats["has_https"]:
        reasons.append("Not using HTTPS")
    if feats["num_at_symbols"] > 0:
        reasons.append("Contains an '@' symbol (can hide the real destination)")
    if feats["is_shortened"]:
        reasons.append("Uses a URL shortener, which can hide the real destination")
    if feats["has_suspicious_word"]:
        reasons.append("Contains urgency/credential-related keywords (login, verify, secure, etc.)")
    if feats["has_free_tld"]:
        reasons.append("Uses a domain extension commonly abused for phishing (.tk, .xyz, etc.)")
    if feats["num_subdomains"] >= 3:
        reasons.append("Unusually many subdomains")
    if feats["url_length"] > 75:
        reasons.append("Unusually long URL")
    if not reasons and verdict == "malicious":
        reasons.append("Overall structural pattern matches known phishing URLs")
    if not reasons:
        reasons.append("No obvious red flags detected in the URL structure")

    return {
        "input": url,
        "verdict": verdict,
        "confidence": round(phishing_prob if verdict == "malicious" else 1 - phishing_prob, 4),
        "phishing_probability": round(phishing_prob, 4),
        "reasons": reasons,
        "features": feats,
    }


def classify_email(text: str) -> dict:
    vec = email_vectorizer.transform([text])
    proba = email_model.predict_proba(vec)[0]
    phishing_prob = float(proba[1])
    verdict = "malicious" if phishing_prob >= 0.5 else "safe"

    urls_found = URL_RE.findall(text)
    url_results = [classify_url(u) for u in urls_found[:5]]

    reasons = []
    urgency_words = ["urgent", "immediately", "suspended", "verify", "24 hours",
                     "final notice", "act now", "limited time", "click here"]
    lower = text.lower()
    hit_words = [w for w in urgency_words if w in lower]
    if hit_words:
        reasons.append(f"Contains urgency/pressure language: {', '.join(hit_words[:4])}")
    if any(r["verdict"] == "malicious" for r in url_results):
        reasons.append("Contains one or more links flagged as malicious")
    if not reasons and verdict == "malicious":
        reasons.append("Overall language pattern matches known phishing emails")
    if not reasons:
        reasons.append("No obvious phishing language patterns detected")

    return {
        "input": text,
        "verdict": verdict,
        "confidence": round(phishing_prob if verdict == "malicious" else 1 - phishing_prob, 4),
        "phishing_probability": round(phishing_prob, 4),
        "reasons": reasons,
        "links_found": url_results,
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/check-url", methods=["POST"])
def api_check_url():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "Missing 'url' in request body"}), 400
    return jsonify(classify_url(url))


@app.route("/api/check-email", methods=["POST"])
def api_check_email():
    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()
    if not text:
        return jsonify({"error": "Missing 'text' in request body"}), 400
    return jsonify(classify_email(text))


@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
