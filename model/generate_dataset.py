"""
Generates labeled training data for both classifiers.

NOTE ON DATA: This environment has no internet access, so this script
programmatically generates realistic phishing-style and legitimate-style
URLs/emails based on well-documented patterns from phishing research
(IP hosts, @ tricks, typosquats, urgency language, etc).

For a production system, REPLACE this with real data:
  - Phishing URLs: PhishTank (https://www.phishtank.com/), OpenPhish
  - Legit URLs: Cisco Umbrella Top 1M (https://umbrella-static.s3.amazonaws.com/blog/umbrella-top-1m.csv.zip)
  - Phishing emails: Nazario phishing corpus, Enron corpus (for legit ham)
Swap the CSV loading in train_model.py and the rest of the pipeline
(features.py, app.py) works unchanged.
"""

import csv
import random

random.seed(42)

LEGIT_BRANDS = [
    "google", "youtube", "facebook", "amazon", "wikipedia", "twitter",
    "instagram", "linkedin", "netflix", "microsoft", "apple", "github",
    "reddit", "yahoo", "office", "spotify", "dropbox", "zoom", "adobe",
    "paypal", "ebay", "cnn", "bbc", "nytimes", "stackoverflow", "openai",
]
LEGIT_TLDS = [".com", ".org", ".net", ".io", ".co", ".gov", ".edu"]
LEGIT_PATHS = [
    "", "/", "/home", "/about", "/products", "/blog/2025/summer-sale",
    "/docs/getting-started", "/user/settings", "/search?q=weather",
    "/watch?v=dQw4w9WgXcQ", "/news/world", "/contact-us", "/careers",
    "/help/account-recovery", "/api/v2/users",
]

PHISH_KEYWORDS = [
    "login", "verify", "account", "update", "secure", "banking", "confirm",
    "signin", "password", "billing", "invoice", "suspended", "unlock",
    "urgent", "wallet", "reset", "validate", "support", "security-alert",
]
FREE_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly"]


def typosquat(brand: str) -> str:
    """Produce a plausible typosquatted variant of a brand name."""
    ops = [
        lambda b: b + random.choice(["-secure", "-login", "-verify", "-support", "1", "0"]),
        lambda b: b.replace("o", "0") if "o" in b else b + "0",
        lambda b: b.replace("l", "1") if "l" in b else b + "1",
        lambda b: b[:-1] + b[-1] * 2,  # double last letter
        lambda b: b + b[-1],
        lambda b: "".join([b, "-", random.choice(["online", "team", "help", "center"])]),
    ]
    return random.choice(ops)(brand)


def random_ip() -> str:
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def gen_legit_url() -> str:
    brand = random.choice(LEGIT_BRANDS)
    tld = random.choice(LEGIT_TLDS)
    sub = random.choice(["", "www.", "www.", "m.", "docs.", "support."])
    path = random.choice(LEGIT_PATHS)
    scheme = "https"
    return f"{scheme}://{sub}{brand}{tld}{path}"


def gen_phish_url() -> str:
    style = random.choice(["typosquat", "ip", "shortener", "keyword_subdomain", "free_tld", "at_symbol"])
    brand = random.choice(LEGIT_BRANDS)
    kw = random.choice(PHISH_KEYWORDS)

    if style == "typosquat":
        fake = typosquat(brand)
        tld = random.choice([".com", ".net", ".info"] + FREE_TLDS)
        scheme = random.choice(["http", "https"])
        return f"{scheme}://{fake}{tld}/{kw}.php?session={random.randint(1000,9999)}"

    if style == "ip":
        return f"http://{random_ip()}/{brand}/{kw}/index.html"

    if style == "shortener":
        shortener = random.choice(SHORTENERS)
        return f"https://{shortener}/{random.choice('abcdefgh')}{random.randint(10,99)}"

    if style == "keyword_subdomain":
        tld = random.choice([".com", ".net"] + FREE_TLDS)
        return f"http://{kw}-{brand}.{random.choice(['account-center', 'secure-portal'])}{tld}/{kw}"

    if style == "free_tld":
        tld = random.choice(FREE_TLDS)
        return f"http://{brand}-{kw}{tld}/index.php?id={random.randint(1,999)}"

    # at_symbol trick: real host hidden after @
    decoy = random.choice(LEGIT_BRANDS)
    return f"http://{decoy}.com@{typosquat(brand)}.ru/{kw}"


LEGIT_EMAIL_TEMPLATES = [
    "Hi {name}, just confirming our meeting on {day} at {time}. Let me know if that still works for you.",
    "Your order #{num} has shipped and is expected to arrive by {day}. Track it from your account page.",
    "Team, attached is the agenda for this week's sync. Please review before {day}.",
    "Thanks for signing up for our newsletter. Here are this week's top stories from the community.",
    "Reminder: your subscription renews on {day}. No action is needed if you'd like to continue.",
    "Hey, here are the notes from today's call. Let me know if I missed anything.",
    "Your monthly statement is now available in your account dashboard under Billing.",
    "Congrats on the launch! The whole team is excited to see this go live on {day}.",
    "Following up on my last email — any thoughts on the proposal I sent over?",
    "Here's the invoice for last month, PDF attached. Let me know if you have questions.",
]

PHISH_EMAIL_TEMPLATES = [
    "URGENT: Your account has been suspended. Verify your identity now at {url} or lose access permanently.",
    "Dear customer, we detected unusual activity on your account. Click {url} immediately to secure it.",
    "Your payment could not be processed. Update your billing details within 24 hours: {url}",
    "Congratulations! You've won a ${num} gift card. Claim your prize now: {url}",
    "Security Alert: unauthorized login attempt detected. Confirm your password at {url} to avoid lockout.",
    "Your package could not be delivered due to unpaid customs fees. Pay now: {url}",
    "This is your final notice. Your account will be permanently deleted unless you verify here: {url}",
    "We noticed a problem with your recent order. Please confirm your card details at {url} to avoid cancellation.",
    "Your mailbox has exceeded its storage limit. Click {url} now to avoid losing your emails.",
    "IT Support: your password expires today. Reset it immediately using this secure link: {url}",
]

NAMES = ["Alex", "Jordan", "Sam", "Taylor", "Chris", "Morgan", "Jamie", "Priya", "Wei", "Fatima"]
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
TIMES = ["10am", "2pm", "3:30pm", "9am", "11:15am"]


def gen_legit_email() -> str:
    t = random.choice(LEGIT_EMAIL_TEMPLATES)
    return t.format(
        name=random.choice(NAMES), day=random.choice(DAYS),
        time=random.choice(TIMES), num=random.randint(1000, 99999),
    )


def gen_phish_email() -> str:
    t = random.choice(PHISH_EMAIL_TEMPLATES)
    return t.format(url=gen_phish_url(), num=random.choice([50, 100, 250, 500]))


def write_url_dataset(path: str, n_per_class: int = 4000):
    rows = []
    for _ in range(n_per_class):
        rows.append((gen_legit_url(), 0))
        rows.append((gen_phish_url(), 1))
    random.shuffle(rows)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "label"])
        w.writerows(rows)
    print(f"Wrote {len(rows)} URL rows to {path}")


def write_email_dataset(path: str, n_per_class: int = 1500):
    rows = []
    for _ in range(n_per_class):
        rows.append((gen_legit_email(), 0))
        rows.append((gen_phish_email(), 1))
    random.shuffle(rows)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["text", "label"])
        w.writerows(rows)
    print(f"Wrote {len(rows)} email rows to {path}")


if __name__ == "__main__":
    write_url_dataset("/home/claude/phishguard/data/urls.csv")
    write_email_dataset("/home/claude/phishguard/data/emails.csv")
