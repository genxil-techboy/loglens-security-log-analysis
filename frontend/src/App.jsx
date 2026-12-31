import { useState, useEffect } from "react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";

const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:5000";

const toBase64 = (file) =>
  new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || "");
      resolve(result.includes(",") ? result.split(",")[1] : result);
    };
    reader.onerror = reject;
    reader.readAsDataURL(file);
  });

export default function App() {
  const [jobId, setJobId] = useState(null);
  const [status, setStatus] = useState("idle");
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");
  const [selectedFile, setSelectedFile] = useState(null);

  // Poll job status until completed or failed
  useEffect(() => {
    if (!jobId || (status !== "queued" && status !== "running")) return;

    const timer = setInterval(async () => {
      try {
        const res = await fetch(`${API_BASE}/api/jobs/${jobId}`);
        const data = await res.json();
        if (!res.ok) {
          setError(data.error || "Failed to fetch job status");
          setStatus("failed");
          return;
        }
        setStatus(data.status);
        if (data.status === "completed") {
          setReport(data.report);
        } else if (data.status === "failed") {
          setError(data.error || "Analysis failed");
        }
      } catch {
        setError("Could not reach Flask API on port 5000.");
        setStatus("failed");
      }
    }, 800);

    return () => clearInterval(timer);
  }, [jobId, status]);

  async function handleDemo() {
    setError("");
    setReport(null);
    setStatus("queued");
    try {
      const res = await fetch(`${API_BASE}/api/demo`, { method: "POST" });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Demo request failed");
        setStatus("idle");
        return;
      }
      setJobId(data.id);
    } catch {
      setError("Could not connect to backend. Make sure `py app.py` is running.");
      setStatus("idle");
    }
  }

  async function handleUpload(e) {
    e.preventDefault();
    if (!selectedFile) {
      setError("Choose a .log or .txt file first.");
      return;
    }
    setError("");
    setReport(null);
    setStatus("queued");

    try {
      const content_b64 = await toBase64(selectedFile);
      const res = await fetch(`${API_BASE}/api/upload`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: selectedFile.name,
          content_b64,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Upload failed");
        setStatus("idle");
        return;
      }
      setJobId(data.id);
    } catch {
      setError("Upload failed. Check that Flask is running.");
      setStatus("idle");
    }
  }

  return (
    <div style={styles.page}>
      <header style={styles.header}>
        <h1 style={styles.title}>LogLens</h1>
        <p style={styles.subtitle}>
          SIEM-lite Apache/Nginx log analyzer (streaming regex parser + demo GeoIP)
        </p>
        {report && (
          <a
            href={`${API_BASE}/api/jobs/${jobId}/export`}
            style={styles.exportBtn}
            download
          >
            Export JSON Report
          </a>
        )}
      </header>

      <section style={styles.card}>
        <div style={styles.controlsRow}>
          <form onSubmit={handleUpload} style={styles.uploadForm}>
            <input
              type="file"
              accept=".log,.txt"
              style={{ maxWidth: 210 }}
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
            />
            <button type="submit" style={styles.primaryBtn}>
              Analyze Log
            </button>
          </form>

          <button onClick={handleDemo} style={styles.demoBtn}>
            Load Demo Log
          </button>
        </div>

        {(status === "queued" || status === "running") && (
          <p style={styles.infoText}>Job {jobId}: {status}...</p>
        )}
        {error && <p style={styles.errorText}>{error}</p>}
      </section>

      {report && (
        <>
          <section style={styles.statsGrid}>
            <div style={styles.statBox}>
              <span style={styles.statLabel}>Lines Processed</span>
              <strong style={styles.statValue}>{report.job.lines_processed}</strong>
            </div>
            <div style={styles.statBox}>
              <span style={styles.statLabel}>Signature Findings</span>
              <strong style={styles.statValue}>{report.summary.total_findings}</strong>
            </div>
            <div style={styles.statBox}>
              <span style={styles.statLabel}>Brute-Force Alerts (3/60s)</span>
              <strong style={styles.statValue}>{report.summary.brute_force_alerts}</strong>
            </div>
            <div style={styles.statBox}>
              <span style={styles.statLabel}>Malformed Rows</span>
              <strong style={styles.statValue}>{report.job.malformed_count}</strong>
            </div>
          </section>

          <section style={styles.card}>
            <h2 style={styles.sectionTitle}>Attacks per Hour (UTC)</h2>
            <div style={{ width: "100%", height: 260 }}>
              <ResponsiveContainer>
                <LineChart data={report.timeline}>
                  <CartesianGrid strokeDasharray="3 3" />
                  <XAxis dataKey="hour" />
                  <YAxis allowDecimals={false} />
                  <Tooltip />
                  <Line type="monotone" dataKey="attacks" stroke="#d9534f" strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </section>

          <div style={styles.twoCol}>
            <section style={styles.card}>
              <h2 style={styles.sectionTitle}>Top Attackers</h2>
              <table style={styles.table}>
                <thead>
                  <tr>
                    <th style={styles.th}>IP Address</th>
                    <th style={styles.th}>Country (Mock GeoIP)</th>
                    <th style={styles.th}>Hits</th>
                  </tr>
                </thead>
                <tbody>
                  {report.top_attackers.map((row) => (
                    <tr key={row.ip}>
                      <td style={styles.td}>{row.ip}</td>
                      <td style={styles.td}>{row.country}</td>
                      <td style={styles.td}>{row.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>

            <section style={styles.card}>
              <h2 style={styles.sectionTitle}>GeoIP Breakdown</h2>
              <table style={styles.table}>
                <thead>
                  <tr>
                    <th style={styles.th}>Region</th>
                    <th style={styles.th}>Events</th>
                  </tr>
                </thead>
                <tbody>
                  {report.geo.map((row) => (
                    <tr key={row.country}>
                      <td style={styles.td}>{row.country}</td>
                      <td style={styles.td}>{row.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p style={styles.note}>
                Note: Documentation IPs (192.0.2.x) use the fictional{" "}
                <code>geo_mock.json</code> fixture or show <code>Unknown</code>.
              </p>
            </section>
          </div>

          <section style={styles.card}>
            <h2 style={styles.sectionTitle}>Detected Events</h2>
            <table style={styles.table}>
              <thead>
                <tr>
                  <th style={styles.th}>Time (UTC)</th>
                  <th style={styles.th}>IP</th>
                  <th style={styles.th}>Type</th>
                  <th style={styles.th}>Severity</th>
                  <th style={styles.th}>Decoded Target</th>
                </tr>
              </thead>
              <tbody>
                {report.findings.map((f, i) => (
                  <tr key={i}>
                    <td style={styles.td}>{f.time}</td>
                    <td style={styles.td}>{f.ip}</td>
                    <td style={styles.td}>{f.type}</td>
                    <td style={styles.td}>{f.severity}</td>
                    <td style={styles.td}><code>{f.decoded_target}</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </>
      )}
    </div>
  );
}

const styles = {
  page: {
    fontFamily: "system-ui, sans-serif",
    maxWidth: 1100,
    width: "100%",
    margin: "0 auto",
    padding: 24,
    background: "#f7f8fa",
    minHeight: "100vh",
    color: "#1f2937",
  },
  header: {
    display: "flex",
    flexDirection: "column",
    alignItems: "center",
    textAlign: "center",
    marginBottom: 28,
    gap: 8,
  },
  title: {
    margin: 0,
    fontSize: 48,
    fontWeight: 800,
    letterSpacing: "-0.02em",
    color: "#111827",
  },
  subtitle: {
    margin: 0,
    color: "#6b7280",
    fontSize: 16,
  },
  card: {
    background: "#fff",
    borderRadius: 10,
    padding: 20,
    marginBottom: 16,
    boxShadow: "0 1px 3px rgba(0,0,0,0.08)",
  },
  controlsRow: {
    display: "flex",
    flexWrap: "wrap",
    gap: 12,
    justifyContent: "center",
    alignItems: "center",
  },
  uploadForm: {
    display: "flex",
    flexWrap: "wrap",
    gap: 10,
    alignItems: "center",
    justifyContent: "center",
  },
  primaryBtn: {
    padding: "8px 16px",
    background: "#2563eb",
    color: "#fff",
    border: "none",
    borderRadius: 6,
    cursor: "pointer",
  },
  demoBtn: {
    padding: "8px 16px",
    background: "#16a34a",
    color: "#fff",
    border: "none",
    borderRadius: 6,
    cursor: "pointer",
  },
  exportBtn: {
    marginTop: 8,
    padding: "8px 14px",
    background: "#111827",
    color: "#fff",
    textDecoration: "none",
    borderRadius: 6,
    fontSize: 14,
  },
  statsGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
    gap: 12,
    marginBottom: 16,
  },
  statBox: {
    background: "#fff",
    padding: 16,
    borderRadius: 10,
    boxShadow: "0 1px 3px rgba(0,0,0,0.08)",
    display: "flex",
    flexDirection: "column",
    gap: 4,
  },
  statLabel: { fontSize: 13, color: "#6b7280" },
  statValue: { fontSize: 26 },
  sectionTitle: { marginTop: 0, fontSize: 18 },
  twoCol: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
    gap: 16,
  },
  table: { width: "100%", borderCollapse: "collapse", fontSize: 14 },
  th: {
    textAlign: "left",
    borderBottom: "1px solid #e5e7eb",
    padding: "8px 6px",
    color: "#4b5563",
  },
  td: { borderBottom: "1px solid #f3f4f6", padding: "8px 6px" },
  infoText: { margin: "12px 0 0", color: "#2563eb", fontSize: 14, textAlign: "center" },
  errorText: { margin: "12px 0 0", color: "#dc2626", fontSize: 14, textAlign: "center" },
  note: { marginTop: 10, fontSize: 12, color: "#6b7280" },
};