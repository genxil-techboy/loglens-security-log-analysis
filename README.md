# LogLens

A simple Apache/Nginx log analyzer built with Flask and React. You upload a `.log` or `.txt` file (or use the built-in demo log), and it parses the lines, checks them against regex attack signatures, and shows a dashboard with attack stats, a timeline chart, top IPs, and a JSON export.

## Live links
## Links

- Frontend: https://loglens-security-log-analysis-9rsj.vercel.app
- Backend: https://loglens-security-log-analysis-1jfl.onrender.com
- GitHub Repo: https://github.com/genxil-techboy/loglens-security-log-analysis

Render's free tier sleeps after inactivity, so the first request might take ~50 seconds to wake up.

## How it works

- `starter/core.py` parses Common and Combined log formats line-by-line without loading the whole file into memory.
- Regex patterns live in `signatures.json` (SQLi, XSS, directory traversal, etc.). Targets are URL-decoded once before matching.
- Brute-force detection tracks 401 responses per IP in a 60-second sliding window (threshold is set to 3 for demo purposes).
- Uploads run in a background thread. `POST /api/upload` returns a `job_id` immediately and the frontend polls `/api/jobs/<job_id>` every 800ms until it's done.
- For large files, Flask streams uploads to a temp file in 1 MB chunks and deletes it when finished (see `PERFORMANCE_NOTE.md`).

Note on deployment: Render sits behind Cloudflare, and Cloudflare's WAF blocks raw `multipart/form-data` uploads with a 403 when a test log contains SQLi/XSS strings. To get around that, the frontend Base64-encodes the file and sends it as JSON to `/api/upload`, where Flask decodes it. Normal multipart uploads still work locally.

## Run locally

Backend:
```bash
pip install -r requirements.txt
py app.py
```

Frontend (in a second terminal):
```bash
cd frontend
npm install
npm run dev
```

Tests:
```bash
pytest
```

## Repo layout

- `app.py` - Flask API
- `starter/core.py` - parser, signature matcher, brute-force & GeoIP logic
- `signatures.json` - regex rules
- `fixtures/` - sample logs and mock GeoIP map
- `frontend/` - React + Vite + Recharts UI
- `tests/` - pytest checks
- `PERFORMANCE_NOTE.md` - notes on streaming and memory