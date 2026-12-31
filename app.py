"""LogLens Flask API with streaming chunked uploads and async job execution."""
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import threading
import uuid

from flask import Flask, Response, jsonify, request
from flask_cors import CORS

from starter.core import analyze_file

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

# Limit uploads to 500 MB (streamed to disk in chunks, not RAM)
app.config["MAX_CONTENT_LENGTH"] = 500 * 1024 * 1024

# In-memory job store (for local/demo single-process runs)
JOBS: dict[str, dict] = {}
JOBS_LOCK = threading.Lock()
CHUNK_SIZE = 1024 * 1024  # 1 MB chunks
ROOT = Path(__file__).resolve().parent


@app.after_request
def add_cors_headers(response):
    """Ensure CORS headers are present on all API responses, including errors."""
    response.headers.setdefault("Access-Control-Allow-Origin", "*")
    response.headers.setdefault("Access-Control-Allow-Headers", "Content-Type, Authorization")
    response.headers.setdefault("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    return response


def _run_analysis_job(job_id: str, file_path: str, cleanup: bool = True) -> None:
    """Background worker that streams a log file line-by-line into analyze_file."""
    with JOBS_LOCK:
        JOBS[job_id]["status"] = "running"

    try:
        report = analyze_file(file_path, job_id=job_id)
        with JOBS_LOCK:
            JOBS[job_id].update(
                {
                    "status": "completed",
                    "lines_processed": report["job"]["lines_processed"],
                    "malformed_count": report["job"]["malformed_count"],
                    "completed_at": report["job"]["completed_at"],
                    "report": report,
                }
            )
    except Exception as exc:
        with JOBS_LOCK:
            JOBS[job_id].update(
                {
                    "status": "failed",
                    "error": str(exc),
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
            )
    finally:
        if cleanup and os.path.exists(file_path):
            try:
                os.remove(file_path)
            except OSError:
                pass


def _create_job(source_label: str) -> str:
    job_id = uuid.uuid4().hex
    now = datetime.now(timezone.utc).isoformat()
    with JOBS_LOCK:
        JOBS[job_id] = {
            "id": job_id,
            "status": "queued",
            "source": source_label,
            "lines_processed": 0,
            "malformed_count": 0,
            "created_at": now,
            "completed_at": None,
            "report": None,
            "error": None,
        }
    return job_id


@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "service": "loglens-api"})


@app.post("/api/demo")
def load_demo():
    """Queue analysis of the bundled fictional combined log fixture."""
    demo_path = ROOT / "fixtures" / "access_combined.log"
    if not demo_path.exists():
        return jsonify({"error": "Demo log fixture not found"}), 404

    job_id = _create_job("fixtures/access_combined.log")
    thread = threading.Thread(
        target=_run_analysis_job,
        args=(job_id, str(demo_path), False),
        daemon=True,
    )
    thread.start()
    return jsonify({"id": job_id, "status": "queued"}), 202


@app.post("/api/upload")
def upload_log():
    """Accept either multipart file upload or Base64-encoded JSON payload."""
    if request.is_json:
        data = request.get_json(silent=True) or {}
        filename = data.get("filename", "upload.log")
        content_b64 = data.get("content_b64", "")
        if not content_b64:
            return jsonify({"error": "No file content provided"}), 400

        ext = Path(filename).suffix.lower()
        if ext not in {".log", ".txt"}:
            return jsonify({"error": "Only .log and .txt files are allowed"}), 400

        try:
            raw_bytes = base64.b64decode(content_b64)
        except Exception:
            return jsonify({"error": "Invalid Base64 file encoding"}), 400

        fd, temp_path = tempfile.mkstemp(prefix="loglens_", suffix=ext)
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(raw_bytes)
        except Exception as exc:
            if os.path.exists(temp_path):
                os.remove(temp_path)
            return jsonify({"error": f"Failed to save upload: {exc}"}), 500
    else:
        if "file" not in request.files:
            return jsonify({"error": "Missing 'file' field in multipart upload"}), 400

        uploaded = request.files["file"]
        if not uploaded.filename:
            return jsonify({"error": "No file selected"}), 400

        ext = Path(uploaded.filename).suffix.lower()
        if ext not in {".log", ".txt"}:
            return jsonify({"error": "Only .log and .txt files are allowed"}), 400

        filename = uploaded.filename
        fd, temp_path = tempfile.mkstemp(prefix="loglens_", suffix=ext)
        try:
            with os.fdopen(fd, "wb") as out:
                while True:
                    chunk = uploaded.stream.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    out.write(chunk)
        except Exception as exc:
            if os.path.exists(temp_path):
                os.remove(temp_path)
            return jsonify({"error": f"Failed to save upload: {exc}"}), 500

    job_id = _create_job(Path(filename).name)
    thread = threading.Thread(
        target=_run_analysis_job,
        args=(job_id, temp_path, True),
        daemon=True,
    )
    thread.start()
    return jsonify({"id": job_id, "status": "queued"}), 202


@app.get("/api/jobs/<job_id>")
def get_job(job_id: str):
    """Poll job status and fetch the full report once completed."""
    with JOBS_LOCK:
        job = JOBS.get(job_id)

    if not job:
        return jsonify({"error": "Job not found"}), 404

    payload = {
        "id": job["id"],
        "status": job["status"],
        "source": job["source"],
        "lines_processed": job["lines_processed"],
        "malformed_count": job["malformed_count"],
        "created_at": job["created_at"],
        "completed_at": job["completed_at"],
        "error": job["error"],
    }
    if job["status"] == "completed":
        payload["report"] = job["report"]
    return jsonify(payload)


@app.get("/api/jobs/<job_id>/export")
def export_job(job_id: str):
    """Export the completed job report as a downloadable JSON file."""
    with JOBS_LOCK:
        job = JOBS.get(job_id)

    if not job:
        return jsonify({"error": "Job not found"}), 404
    if job["status"] != "completed" or not job["report"]:
        return jsonify({"error": "Report is not ready yet"}), 409

    body = json.dumps(job["report"], indent=2)
    return Response(
        body,
        mimetype="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="loglens-report-{job_id}.json"'
        },
    )


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=os.environ.get("FLASK_DEBUG") == "1",
    )