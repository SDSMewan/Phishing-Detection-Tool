"""
Feature extraction for URL phishing detection.

Every feature here is something a human analyst would actually look at:
length, structure, and a handful of well-known phishing signals
(IP-as-host, @ tricks, excessive subdomains, suspicious keywords, etc).
"""

import re
import math
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "verify", "account", "update", "secure", "banking", "confirm",
    "signin", "sign-in", "password", "billing", "invoice", "suspended",
    "unlock", "urgent", "click", "webscr", "wallet", "reset", "validate",
    "support", "security", "alert", "recover",
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "cutt.ly", "rebrand.ly", "shorte.st", "tiny.cc",
}

FREE_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club", ".work"}

IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def _safe_parse(url: str):
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return urlparse(url)


def extract_features(url: str) -> dict:
    """Return an ordered dict of numeric features for a single URL string."""
    raw = url.strip()
    parsed = _safe_parse(raw)
    host = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    labels = host.split(".") if host else []
    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host

    feats = {
        "url_length": len(raw),
        "hostname_length": len(host),
        "path_length": len(path),
        "num_dots": raw.count("."),
        "num_hyphens": raw.count("-"),
        "num_underscores": raw.count("_"),
        "num_slashes": raw.count("/"),
        "num_at_symbols": raw.count("@"),
        "num_question_marks": raw.count("?"),
        "num_equal_signs": raw.count("="),
        "num_ampersands": raw.count("&"),
        "num_percent": raw.count("%"),
        "num_digits": sum(c.isdigit() for c in raw),
        "num_subdomains": max(len(labels) - 2, 0),
        "has_https": int(parsed.scheme == "https"),
        "has_ip_address": int(bool(IP_RE.match(host))),
        "has_port": int(parsed.port is not None),
        "is_shortened": int(registrable in SHORTENERS),
        "has_suspicious_word": int(
            any(w in raw.lower() for w in SUSPICIOUS_WORDS)
        ),
        "has_free_tld": int(any(raw.lower().endswith(t) for t in FREE_TLDS)),
        "double_slash_in_path": int("//" in path),
        "digit_ratio": (sum(c.isdigit() for c in raw) / len(raw)) if raw else 0,
        "hostname_entropy": _shannon_entropy(host),
        "starts_with_www": int(host.startswith("www.")),
        "tld_length": len(labels[-1]) if labels else 0,
    }
    return feats


FEATURE_NAMES = list(extract_features("http://example.com/").keys())


def features_to_vector(feats: dict):
    return [feats[name] for name in FEATURE_NAMES]
