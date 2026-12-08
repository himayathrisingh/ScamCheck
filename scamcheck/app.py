"""ScamCheck - paste a suspicious message or screenshot, get a risk score.

Hybrid detector: Gemini AI + local link/pattern checks. Works offline too.
"""
import base64
import json
import os
import re
import time
from collections import defaultdict, deque
from urllib.parse import parse_qs, urlparse

import requests
from flask import Flask, jsonify, render_template, request

try:  # optional: load GEMINI_API_KEY from a local .env file
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 7 * 1024 * 1024

API_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
# Tried in order. If one is retired or rate limited, the next one is used.
DEFAULT_MODELS = [
    "gemini-3.8-flash",
    "gemini-3.6-flash",
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
]
LANGUAGES = {"English", "Hindi", "Telugu", "Tamil", "Kannada", "Malayalam", "Marathi", "Bengali",
             "Gujarati", "Punjabi", "Odia", "Urdu", "Assamese"}
CATEGORIES = [
    "Fake KYC / bank",
    "Lottery / prize",
    "Job / loan offer",
    "Courier / delivery",
    "OTP / UPI fraud",
    "Impersonation",
    "Phishing link",
    "Other",
    "None",
]

SYSTEM_PROMPT = f"""You are a scam-message analyst for people in India.
Analyse the message (SMS, WhatsApp, email, call script) or the screenshot of one.
Look for: urgency or threats, fake KYC/bank/UPI alerts, lottery or prize claims,
fake job or loan offers, requests for OTP/PIN/CVV, suspicious links, impersonation
of banks, police, courier or government, and payment demands.

Return ONLY JSON with exactly these keys:
{{
  "score": integer 0-100 (0 = safe, 100 = certain scam),
  "category": one of {json.dumps(CATEGORIES)} (always in English),
  "scam_type": short label in the requested language ("None" equivalent if safe),
  "summary": one plain sentence in the requested language,
  "extracted_text": the message text exactly as written (required when a screenshot is given, otherwise empty string),
  "red_flags": [{{"phrase": exact text copied from the message, "reason": short reason in the requested language}}],
  "advice": [2 to 4 short action steps in the requested language]
}}
Rules:
- Each "phrase" must be copied exactly, character for character, from the message.
- If the message looks legitimate, use a low score and an empty red_flags list.
- Normal OTP or delivery messages with no link and no request for money are usually safe.
- When the score is above 60, advice should mention calling 1930 or reporting at cybercrime.gov.in.
"""

# ---------- local checks ----------
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "is.gd", "rb.gy",
              "shorturl.at", "tiny.cc", "rebrand.ly", "ow.ly"}
BAD_TLDS = {".xyz", ".top", ".click", ".link", ".icu", ".vip", ".buzz", ".cfd", ".sbs",
            ".live", ".site", ".online", ".work", ".rest", ".cyou"}
BRANDS = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbicard.com", "sbi.bank.in"),
    "hdfc": ("hdfcbank.com", "hdfc.com", "hdfcbank.net"),
    "icici": ("icicibank.com", "icicidirect.com"),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "amazon": ("amazon.in", "amazon.com"),
    "flipkart": ("flipkart.com",),
    "airtel": ("airtel.in", "airtel.com"),
    "irctc": ("irctc.co.in",),
    "incometax": ("incometax.gov.in",),
    "uidai": ("uidai.gov.in",),
    "epfo": ("epfindia.gov.in",),
}
# (regex, reason, category, weight)
TEXT_RULES = [
    (r"\bkyc\b", "Asks you to update KYC", "Fake KYC / bank", 25),
    (r"(blocked|suspended|deactivat|expire)", "Threatens to block or expire your account", "Fake KYC / bank", 20),
    (r"\b(otp|pin|cvv)\b", "Mentions OTP, PIN or CVV", "OTP / UPI fraud", 15),
    (r"(you have won|you won|lottery|lucky draw|prize)", "Prize or lottery claim", "Lottery / prize", 35),
    (r"(processing fee|registration fee|claim fee|pay (?:rs|₹|inr)\.? ?[\d,]+)", "Asks you to pay a fee", "Lottery / prize", 30),
    (r"(urgent|immediately|today only|last chance|within 24)", "Creates false urgency", "Other", 15),
    (r"(work from home|part[- ]time job|earn (?:rs|₹)|per day)", "Too-good-to-be-true job offer", "Job / loan offer", 25),
    (r"(parcel|courier|customs|delivery (?:failed|fee))", "Fake courier or customs fee", "Courier / delivery", 20),
    (r"(police|cbi|arrest|digital arrest|narcotics)", "Impersonates police or officials", "Impersonation", 35),
]


def analyse_links(text):
    results = []
    for raw in list(dict.fromkeys(URL_RE.findall(text)))[:5]:
        url = raw.rstrip(".,);]!?")
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = (parsed.hostname or "").lower()
        reasons, risk = [], 0
        if parsed.scheme == "http":
            reasons.append("Not encrypted (http)")
            risk += 10
        if re.fullmatch(r"[\d.]+", host):
            reasons.append("Uses a raw IP address")
            risk += 35
        if host in SHORTENERS:
            reasons.append("Shortened link hides the real site")
            risk += 25
        tld = "." + host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in BAD_TLDS:
            reasons.append(f"Risky domain ending {tld}")
            risk += 25
        if host.count("-") >= 2 or "xn--" in host:
            reasons.append("Unusual domain name")
            risk += 10
        for brand, official in BRANDS.items():
            if brand in host and not any(host == d or host.endswith("." + d) for d in official):
                reasons.append(f"Looks like {brand.upper()} but is not its official site")
                risk += 40
                break
        if re.search(r"(login|verify|kyc|update|secure|claim)", parsed.path + parsed.query, re.I):
            reasons.append("Asks you to log in or verify")
            risk += 10
        results.append({"url": url[:90], "host": host, "risk": min(100, risk), "reasons": reasons})
    return results


def text_signals(text):
    flags, score, category = [], 0, "None"
    for pattern, reason, cat, weight in TEXT_RULES:
        m = re.search(pattern, text, re.I)
        if m:
            flags.append({"phrase": m.group(0), "reason": reason})
            score += weight
            if category in ("None", "Other"):
                category = cat
    return flags, min(100, score), category


def analyse_qr(payload):
    payload = payload.strip()[:500]
    out = {"kind": "text", "payload": payload, "details": [], "reasons": [], "risk": 10, "links": []}
    if payload.lower().startswith("upi://"):
        q = {k: v[0] for k, v in parse_qs(urlparse(payload).query).items()}
        out["kind"], out["risk"] = "upi", 20
        out["details"] = [f"Pays to: {q.get('pa', 'unknown')}", f"Name shown: {q.get('pn', 'none')}"]
        out["reasons"].append("A QR code is only for PAYING. You never scan one or enter your UPI PIN to receive money.")
        if q.get("am"):
            out["details"].append(f"Amount: Rs {q['am']}")
            out["reasons"].append("The amount is already filled in. Check it is what you expect.")
            out["risk"] += 10
        if not q.get("pn"):
            out["reasons"].append("No payee name is shown.")
            out["risk"] += 30
    elif URL_RE.search(payload) or payload.lower().startswith(("http://", "https://")):
        out["kind"] = "link"
        out["links"] = analyse_links(payload)
        out["risk"] = max((link["risk"] for link in out["links"]), default=10)
        out["reasons"] = [r for link in out["links"] for r in link["reasons"]] or ["No known tricks found. Open it only if you expected it."]
    else:
        out["reasons"].append("This QR holds plain text, not a payment or a link.")
    out["risk"] = min(100, out["risk"])
    out["verdict"] = "Dangerous" if out["risk"] >= 50 else "Check carefully" if out["risk"] >= 25 else "No obvious problem"
    return out


def verdict_for(score):
    return "Likely scam" if score >= 70 else "Suspicious" if score >= 40 else "Looks safe"


def fallback_analysis(text, links):
    flags, score, category = text_signals(text)
    if links and max(link["risk"] for link in links) >= 40:
        score = max(score, 60)
        if category == "None":
            category = "Phishing link"
    score = min(95, score)
    return {
        "score": score,
        "category": category,
        "scam_type": category if category != "None" else "",
        "summary": "Basic pattern check. The AI service is unavailable right now.",
        "extracted_text": "",
        "red_flags": flags[:8],
        "advice": [
            "Do not click links or share OTP/PIN.",
            "Call your bank on its official number.",
            "Report scams at cybercrime.gov.in or call 1930.",
        ],
    }


# ---------- Gemini ----------
def model_chain():
    custom = os.environ.get("GEMINI_MODEL", "").strip()
    chain = ([custom] if custom else []) + DEFAULT_MODELS
    return list(dict.fromkeys(chain))


def call_gemini(text, language, image):
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        raise RuntimeError("GEMINI_API_KEY is not set")
    parts = [{"text": f"Language for the answer: {language}\n\nMessage:\n{text or '(see the attached screenshot)'}"}]
    if image:
        parts.append({"inline_data": {"mime_type": image[0], "data": image[1]}})
    body = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": parts}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
    }
    headers = {"x-goog-api-key": key, "Content-Type": "application/json"}
    last_error = None
    for model in model_chain():
        try:
            resp = requests.post(API_URL.format(model=model), headers=headers, json=body, timeout=30)
            if resp.status_code in (401, 403):
                raise RuntimeError("Gemini API key rejected")
            if resp.status_code != 200:
                last_error = f"{model}: HTTP {resp.status_code}"
                continue
            raw = "".join(p.get("text", "") for p in resp.json()["candidates"][0]["content"]["parts"])
            raw = re.sub(r"^```(?:json)?|```$", "", raw.strip(), flags=re.M).strip()
            data = json.loads(raw)
            data["_model"] = model
            return data
        except (requests.RequestException, KeyError, IndexError, ValueError) as exc:
            last_error = f"{model}: {exc}"
    raise RuntimeError(last_error or "No model answered")


def normalise(data):
    try:
        score = int(float(data.get("score", 0)))
    except (TypeError, ValueError):
        score = 0
    category = data.get("category") if data.get("category") in CATEGORIES else "Other"
    flags = [
        {"phrase": str(f["phrase"]).strip(), "reason": str(f.get("reason", "")).strip()}
        for f in (data.get("red_flags") or [])
        if isinstance(f, dict) and f.get("phrase")
    ][:8]
    return {
        "score": max(0, min(100, score)),
        "category": category,
        "scam_type": str(data.get("scam_type") or "")[:80],
        "summary": str(data.get("summary") or "")[:300],
        "extracted_text": str(data.get("extracted_text") or "")[:2000],
        "red_flags": flags,
        "advice": [str(a)[:200] for a in (data.get("advice") or [])][:4],
        "model": data.get("_model", ""),
    }


# ---------- request helpers ----------
HITS = defaultdict(deque)


def rate_limited(ip):
    limit = int(os.environ.get("RATE_LIMIT_PER_MIN", "12"))
    now = time.time()
    q = HITS[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(now)
    return False


def parse_image(data_url):
    if not data_url:
        return None
    m = re.fullmatch(r"data:(image/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)", data_url)
    if not m or len(m.group(2)) > 5_000_000:
        raise ValueError("Use a PNG, JPG or WEBP screenshot under 3 MB.")
    base64.b64decode(m.group(2), validate=True)
    return m.group(1), m.group(2)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/health")
def health():
    return jsonify(status="ok", ai_configured=bool(os.environ.get("GEMINI_API_KEY")))


@app.post("/api/analyze")
def analyze():
    ip = (request.headers.get("X-Forwarded-For", "").split(",")[0].strip()) or request.remote_addr or "unknown"
    if rate_limited(ip):
        return jsonify(error="Too many checks. Wait a minute and try again."), 429

    body = request.get_json(silent=True) or {}
    text = str(body.get("message") or "").strip()
    language = body.get("language") if body.get("language") in LANGUAGES else "English"
    try:
        image = parse_image(body.get("image"))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    if not text and not image:
        return jsonify(error="Paste a message or add a screenshot first."), 400
    if len(text) > 2000:
        return jsonify(error="Message is too long. Keep it under 2000 characters."), 400

    links = analyse_links(text)
    _, local_score, _ = text_signals(text)
    source = "gemini"
    try:
        result = normalise(call_gemini(text, language, image))
    except Exception as exc:  # missing key, quota, network, bad JSON
        app.logger.warning("Gemini failed: %s", exc)
        if image and not text:
            return jsonify(error="Could not read the screenshot right now. Paste the text instead."), 503
        result = fallback_analysis(text, links)
        result["model"] = ""
        source = "offline"

    link_risk = max((link["risk"] for link in links), default=0)
    floor = max(link_risk if link_risk >= 50 else 0, local_score if local_score >= 75 else 0)
    result["score"] = max(result["score"], min(95, floor))
    result["verdict"] = verdict_for(result["score"])
    result["links"] = links
    result["source"] = source
    return jsonify(result)


@app.post("/api/qr")
def qr_check():
    ip = (request.headers.get("X-Forwarded-For", "").split(",")[0].strip()) or request.remote_addr or "unknown"
    if rate_limited(ip):
        return jsonify(error="Too many checks. Wait a minute and try again."), 429
    payload = str((request.get_json(silent=True) or {}).get("payload") or "").strip()
    if not payload:
        return jsonify(error="Scan or paste a QR code first."), 400
    return jsonify(analyse_qr(payload))


@app.errorhandler(413)
def too_large(_):
    return jsonify(error="That file is too large."), 413


@app.errorhandler(500)
def server_error(_):
    return jsonify(error="Something went wrong. Please try again."), 500


if __name__ == "__main__":
    app.run(debug=True, port=int(os.environ.get("PORT", 5000)))
