# PhishGuard — URL & Email Phishing Scanner

A Flask web app that classifies URLs and email text as **safe** or **malicious**
using two locally-trained ML models — no external APIs required to run it.

## What's inside

| Layer      | Tech                                                             |
|------------|-------------------------------------------------------------------|
| URL model  | `RandomForestClassifier` on 24 engineered structural features    |
| Email model| TF-IDF + `MultinomialNB` on raw email text                       |
| Backend    | Flask (`app.py`), two `/api/*` JSON endpoints                    |
| Frontend   | Single-page HTML/CSS/JS console (no framework, no build step)    |

```
phishguard/
├── app.py                  # Flask app + inference logic
├── model/
│   ├── features.py         # URL feature extraction (shared by training & inference)
│   ├── generate_dataset.py # Synthetic dataset generator (see note below)
│   ├── train_model.py      # Trains both models, saves .pkl artifacts
│   ├── url_model.pkl
│   ├── email_model.pkl
│   └── email_vectorizer.pkl
├── data/
│   ├── urls.csv
│   └── emails.csv
├── templates/index.html
├── static/{style.css, script.js}
└── requirements.txt
```

## Run it

```bash
pip install -r requirements.txt

# (Optional) regenerate data & retrain from scratch:
python model/generate_dataset.py
python model/train_model.py

# Start the app:
python app.py
```

Open **http://localhost:5000**. Paste a URL or email body, hit scan, get a
verdict with a confidence score and the specific reasons behind it.

## How the URL model decides

`model/features.py` extracts 24 signals per URL: length, `@` symbols, IP-address
hosts, HTTPS usage, subdomain count, suspicious keywords (`login`, `verify`,
`secure`, ...), known shortener domains, high-risk free TLDs (`.tk`, `.xyz`,
...), hostname entropy, digit ratio, and more. These get fed into a
Random Forest, and the app surfaces the top matching red flags back to the user
in plain English rather than just a score.

## How the email model decides

The email body is vectorized with TF-IDF (unigrams + bigrams) and scored by a
Naive Bayes classifier trained on phishing-style vs. legitimate email language
(urgency, threats of account suspension, fake prize claims, etc.). Any URLs
found inside the email text are additionally run through the URL model, and
their verdicts feed into the overall email verdict.

## ⚠️ About the training data

This environment has no internet access, so `model/generate_dataset.py`
**programmatically generates** phishing-style and legitimate-style
URLs/emails from well-documented patterns (typosquatting, IP hosts, urgency
language, etc.) rather than downloading real data. That's why the training
metrics look like 100% accuracy — the synthetic classes are cleanly separable
by construction. It's good enough to demo the full pipeline end-to-end, but
**do not use this as-is for real security decisions.**

To make this production-grade, swap in real data and retrain:

- **Phishing URLs:** [PhishTank](https://www.phishtank.com/) or [OpenPhish](https://openphish.com/)
- **Legitimate URLs:** [Cisco Umbrella Top 1M](https://s3-us-west-1.amazonaws.com/umbrella-static/index.html)
- **Phishing emails:** the Nazario phishing corpus
- **Legitimate emails:** the [Enron email corpus](https://www.cs.cmu.edu/~enron/) (as "ham")

Only `model/generate_dataset.py` needs to change — point it at CSVs with the
same `url,label` / `text,label` schema and rerun `train_model.py`.
`features.py`, `app.py`, and the frontend all work unchanged.

## Extending with live threat intel

For a defense-in-depth setup, you can call an external reputation API (e.g.
VirusTotal's URL scanning endpoint) alongside the local model in
`classify_url()` in `app.py`, and blend the two signals (e.g. treat a hit from
either source as malicious). This requires an API key and outbound network
access, which aren't included here.

## Notes on production deployment

- Run behind a real WSGI server (gunicorn/uWSGI), not `app.run()`.
- Add rate limiting on `/api/*` — this is a public-facing scanner.
- Log scan requests carefully — email bodies can contain sensitive user data.
- The current models are lightweight enough to run on a single CPU core; no
  GPU needed.
