# ScamCheck

Paste a suspicious SMS/WhatsApp message or upload a screenshot. ScamCheck gives a 0-100 risk score,
highlights the warning phrases, checks links, and answers in 13 languages (English, Hindi, Telugu, Tamil, Kannada,
Malayalam, Marathi, Bengali, Gujarati, Punjabi, Odia, Urdu, Assamese).

**Pages:** Check message (with voice input, screenshot upload and a report summary for cybercrime.gov.in),
Scan QR (UPI and link QR checks), Scam types (8 common scams with examples), Languages (pick your language).

**How it works:** Gemini AI analysis + local link and pattern checks. If the AI is unavailable,
an offline pattern check still gives a result, so a demo never crashes.

## Run locally
1. Get a free key at https://aistudio.google.com
2. `pip install -r requirements.txt`
3. Copy `.env.example` to `.env` and paste your key (or set `GEMINI_API_KEY` in your terminal)
4. `python app.py` then open http://localhost:5000
5. Optional tests: `python -m unittest discover -s tests`

## Deploy (GitHub + Render, free)
GitHub Pages cannot run Python, so host the app on Render and keep the code on GitHub.
1. Push this folder to a GitHub repo (`.env` is ignored, so your key stays private).
2. On render.com: New > Blueprint (or Web Service) > pick your repo.
   - Build: `pip install -r requirements.txt`
   - Start: `gunicorn app:app --timeout 60`
3. Add the environment variable `GEMINI_API_KEY`.
4. Open your Render link once before judging so the free instance is awake.

## Settings (optional environment variables)
- `GEMINI_MODEL` forces a model. Default order: gemini-3.8-flash, 3.6-flash, 3.5-flash-lite, 3.1-flash-lite.
- `RATE_LIMIT_PER_MIN` checks per visitor per minute (default 12).
