# Performance Note: Handling Large Log Files

Server logs can get huge fast—a single day's Apache or Nginx log can easily hit 500 MB to 1 GB. If you try to read a file that size straight into memory (or parse it directly in the browser), things slow to a crawl and you'll eventually crash with an out-of-memory error.

Here is how I avoided that in LogLens:

* **Chunked uploads instead of buffering in RAM:** In `app.py`, the `/api/upload` endpoint reads incoming files in 1 MB chunks and writes them straight to a temporary file on disk. That keeps memory usage flat whether someone uploads a 10 KB sample or a 500 MB log.
* **Line-by-line streaming in the parser:** `analyze_file()` in `starter/core.py` doesn't call `.read()` or `.readlines()`. It passes the open file iterator directly to `analyze_stream()`, which parses one line at a time, URL-decodes the target once, runs the compiled regex signatures, and updates a few lightweight counters (`Counter` and a sliding `deque` window for brute-force tracking). Once a line is processed, it's dropped.
* **Background processing so the browser doesn't time out:** Uploading a big file shouldn't leave the user staring at a frozen tab. `/api/upload` immediately hands back a `202` with a `job_id` and kicks off a background thread. The React frontend polls `/api/jobs/<job_id>` every 800 ms until the job finishes and then pulls the report.
* **Cleanup:** As soon as analysis finishes (or hits an error), the `finally` block deletes the temp file so uploads don't pile up on disk.
- **Cloudflare WAF workaround (production):** For browser uploads on Render, the frontend Base64-encodes the file and sends it as JSON to `/api/upload` so Cloudflare doesn't block test logs containing SQLi/XSS payloads with a `403`. Flask decodes it before analysis, while still supporting standard 1 MB chunked `multipart/form-data` streaming for local or direct API uploads.