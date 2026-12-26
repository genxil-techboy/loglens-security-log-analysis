"""LogLens core parser, threat detection, and streaming aggregation."""
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from urllib.parse import unquote
import uuid

ROOT = Path(__file__).resolve().parents[1]

# Combined Log Format (CLF + referer + user_agent)
COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<target>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)\s+'
    r'"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)"$'
)

# Common Log Format (no referer / user_agent)
COMMON_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<target>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)$'
)

BRUTE_FORCE_THRESHOLD = 3
BRUTE_FORCE_WINDOW_SECONDS = 60


def load_fixture(relative_path):
    """Safely load a fixture file inside the project root."""
    path = (ROOT / relative_path).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("Path outside project")
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else text


def load_signatures(relative_path="signatures.json"):
    """Load and pre-compile regex signatures from JSON."""
    raw = load_fixture(relative_path)
    return [
        {
            "id": sig["id"],
            "pattern": re.compile(sig["pattern"]),
            "severity": sig.get("severity", "medium"),
        }
        for sig in raw
    ]


def parse_log_time(raw_time: str) -> str:
    """Convert Apache/Nginx timestamp to UTC ISO-8601 string."""
    dt = datetime.strptime(raw_time, "%d/%b/%Y:%H:%M:%S %z")
    return dt.astimezone(timezone.utc).isoformat()


def parse_line(line: str):
    """Parse a single Common or Combined log line. Returns dict or None if malformed."""
    stripped = line.strip()
    if not stripped:
        return None

    match = COMBINED_RE.match(stripped)
    if match:
        data = match.groupdict()
        user_agent = data["user_agent"]
    else:
        match = COMMON_RE.match(stripped)
        if not match:
            return None
        data = match.groupdict()
        user_agent = None  # CLF has no user-agent field

    try:
        iso_time = parse_log_time(data["time"])
    except ValueError:
        return None

    raw_bytes = data["bytes"]
    byte_count = 0 if raw_bytes == "-" else int(raw_bytes)

    return {
        "ip": data["ip"],
        "time": iso_time,
        "method": data["method"],
        "target": data["target"],
        "status": int(data["status"]),
        "bytes": byte_count,
        "user_agent": user_agent,
    }


def detect_signatures(record: dict, compiled_signatures: list) -> list:
    """URL-decode target once and match against compiled regex signatures."""
    decoded_target = unquote(record["target"])
    hits = []
    for sig in compiled_signatures:
        if sig["pattern"].search(decoded_target):
            hits.append(
                {
                    "type": sig["id"],
                    "severity": sig["severity"],
                    "matched_target": decoded_target,
                }
            )
    return hits


def process_record(record, compiled_signatures=None):
    """Validate/transform a single log line (str) or parsed record (dict)."""
    if isinstance(record, str):
        parsed = parse_line(record)
        if parsed is None:
            return None
    elif isinstance(record, dict):
        parsed = record
    else:
        raise ValueError("Record must be a log line string or dict")

    if compiled_signatures is None:
        compiled_signatures = load_signatures()

    hits = detect_signatures(parsed, compiled_signatures)
    return {**parsed, "findings": hits}


def analyze_stream(
    lines,
    signatures=None,
    geo_map=None,
    brute_force_threshold: int = BRUTE_FORCE_THRESHOLD,
    brute_force_window: int = BRUTE_FORCE_WINDOW_SECONDS,
    job_id: str | None = None,
) -> dict:
    """Stream log lines one-by-one without loading the full file into memory."""
    if signatures is None:
        signatures = load_signatures()
    if geo_map is None:
        try:
            geo_map = load_fixture("fixtures/geo_mock.json")
        except (FileNotFoundError, ValueError):
            geo_map = {}

    job_id = job_id or uuid.uuid4().hex
    started_at = datetime.now(timezone.utc).isoformat()

    lines_processed = 0
    malformed_count = 0
    malformed_samples = []
    findings = []
    attacker_counts = Counter()
    attack_types = Counter()
    hourly_buckets = Counter()
    geo_counts = Counter()

    # Sliding window of 401 timestamps per IP for brute-force detection
    unauthorized_windows = defaultdict(deque)
    brute_force_alerts = []

    for raw_line in lines:
        if not raw_line.strip():
            continue

        lines_processed += 1
        record = parse_line(raw_line)
        if record is None:
            malformed_count += 1
            if len(malformed_samples) < 20:
                malformed_samples.append(raw_line.strip()[:300])
            continue

        hour_key = record["time"][:13] + ":00:00Z"
        ip = record["ip"]
        country = geo_map.get(ip, {}).get("country", "Unknown")

        # 1. Regex signature detection (decoded once)
        sig_hits = detect_signatures(record, signatures)
        for hit in sig_hits:
            findings.append(
                {
                    "ip": ip,
                    "time": record["time"],
                    "method": record["method"],
                    "target": record["target"],
                    "decoded_target": hit["matched_target"],
                    "status": record["status"],
                    "type": hit["type"],
                    "severity": hit["severity"],
                    "country": country,
                }
            )
            attacker_counts[ip] += 1
            attack_types[hit["type"]] += 1
            hourly_buckets[hour_key] += 1
            geo_counts[country] += 1

        # 2. Brute-force 401 detection (demo threshold: 3 in 60s)
        if record["status"] == 401:
            ts = datetime.fromisoformat(record["time"]).timestamp()
            window = unauthorized_windows[ip]
            window.append(ts)
            while window and ts - window[0] > brute_force_window:
                window.popleft()

            if len(window) >= brute_force_threshold:
                brute_force_alerts.append(
                    {
                        "ip": ip,
                        "time": record["time"],
                        "type": "brute_force",
                        "severity": "high",
                        "count": len(window),
                        "window_seconds": brute_force_window,
                        "country": country,
                    }
                )
                attacker_counts[ip] += 1
                attack_types["brute_force"] += 1
                hourly_buckets[hour_key] += 1
                geo_counts[country] += 1

    completed_at = datetime.now(timezone.utc).isoformat()

    top_attackers = [
        {
            "ip": ip,
            "count": count,
            "country": geo_map.get(ip, {}).get("country", "Unknown"),
        }
        for ip, count in attacker_counts.most_common(10)
    ]

    timeline = [
        {"hour": hour, "attacks": count}
        for hour, count in sorted(hourly_buckets.items())
    ]

    geo_breakdown = [
        {"country": country, "count": count}
        for country, count in geo_counts.most_common()
    ]

    return {
        "job": {
            "id": job_id,
            "status": "completed",
            "lines_processed": lines_processed,
            "malformed_count": malformed_count,
            "started_at": started_at,
            "completed_at": completed_at,
        },
        "summary": {
            "total_findings": len(findings),
            "brute_force_alerts": len(brute_force_alerts),
            "attack_types": dict(attack_types),
            "brute_force_config": {
                "threshold": brute_force_threshold,
                "window_seconds": brute_force_window,
                "note": "Teaching/demo setting, not a production default.",
            },
        },
        "top_attackers": top_attackers,
        "timeline": timeline,
        "geo": geo_breakdown,
        "findings": findings,
        "brute_force_alerts": brute_force_alerts,
        "malformed_samples": malformed_samples,
    }


def analyze_file(file_path, **kwargs) -> dict:
    """Open a log file and stream it line-by-line into analyze_stream."""
    path = Path(file_path)
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return analyze_stream(fh, **kwargs)