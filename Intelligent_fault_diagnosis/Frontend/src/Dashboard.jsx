import { useEffect, useRef, useState } from "react";
import "./Dashboard.css";

const API_BASE = "http://localhost:5000/api";

function formatDisplayTime(value) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
}

function getStatusClass(status) {
  const normalized = String(status || "").toLowerCase();
  if (normalized === "processed") return "processed";
  if (normalized === "processing") return "status-processing";
  if (normalized === "failed") return "status-failed";
  return "status-uploaded";
}

function getSeverityMeta(severity) {
  const sev = String(severity || "").toUpperCase();
  if (sev === "CRITICAL" || sev === "HIGH") {
    return {
      cardClass: "critical-fault",
      symbol: "✖",
      badgeClass: "high",
      badgeLabel: sev === "CRITICAL" ? "Critical" : "High",
    };
  }
  if (sev === "MEDIUM") {
    return {
      cardClass: "medium-fault",
      symbol: "▲",
      badgeClass: "medium",
      badgeLabel: "Medium",
    };
  }
  return {
    cardClass: "low-fault",
    symbol: "▲",
    badgeClass: "low",
    badgeLabel: "Low",
  };
}

function Dashboard() {
  const [activeMenu, setActiveMenu] = useState("Dashboard");
  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [uploadMessage, setUploadMessage] = useState(null);

  const [uploadedFiles, setUploadedFiles] = useState([]);
  const [recentFaults, setRecentFaults] = useState([]);
  const [severitySummary, setSeveritySummary] = useState({
    highestSeverity: "Normal",
    totalActive: 0,
    counts: { critical: 0, medium: 0, low: 0 },
    descriptions: {
      critical: "No critical or high-severity faults active.",
  const [allFaults, setAllFaults] = useState([]);
  const [severitySummary, setSeveritySummary] = useState({
    highestSeverity: "Normal",
    totalActive: 0,
    counts: { critical: 0, high: 0, medium: 0, low: 0 },
    descriptions: {
      critical: "No critical faults active.",
      high: "No high-severity faults active.",
      medium: "No medium-severity faults active.",
      low: "No low-severity faults active.",
    },
  });

  const pollTimerRef = useRef(null);

  const fetchDashboardOverview = async () => {
    try {
      const token = localStorage.getItem("token");
      const headers = token ? { Authorization: `Bearer ${token}` } : {};
      const res = await fetch(`${API_BASE}/dashboard/overview?limit=30`, {
        headers,
      });
      if (!res.ok) return false;
      const json = await res.json();
      if (!json.success || !json.data) return false;

      const files = (json.data.uploadedFiles || []).map((f) => ({
        file_id: f.file_id,
        time: formatDisplayTime(f.upload_time),
        protocol: f.protocol || "Unknown",
        fault: f.fault || "Pending Analysis",
        status: f.status || "Processed",
        raw_status: f.raw_status || "PROCESSED",
        source: f.source,
      }));

      setUploadedFiles(files);
      setRecentFaults(json.data.recentFaults || []);
      setAllFaults(json.data.allFaults || json.data.recentFaults || []);
      if (json.data.severitySummary) {
        setSeveritySummary(json.data.severitySummary);
      }

      const hasPending = files.some((f) =>
        ["UPLOADED", "QUEUED", "PROCESSING"].includes(
          String(f.raw_status || "").toUpperCase()
        )
      );

      if (!hasPending) {
        setUploadMessage((prev) =>
          prev && prev.pending
            ? { ...prev, pending: false, completed: true }
            : prev
        );
      }

      return hasPending;
    } catch {
      return false;
    }
  };

  useEffect(() => {
    let active = true;

    const init = async () => {
      const hasPending = await fetchDashboardOverview();
      if (active && hasPending) {
        startPolling();
      }
    };

    const startPolling = () => {
      if (pollTimerRef.current) return;
      pollTimerRef.current = setInterval(async () => {
        const stillPending = await fetchDashboardOverview();
        if (!stillPending && pollTimerRef.current) {
          clearInterval(pollTimerRef.current);
          pollTimerRef.current = null;
        }
      }, 1500);
    };

    init();

    return () => {
      active = false;
      if (pollTimerRef.current) {
        clearInterval(pollTimerRef.current);
        pollTimerRef.current = null;
      }
    };
  }, []);

  const ensurePolling = () => {
    if (pollTimerRef.current) return;
    pollTimerRef.current = setInterval(async () => {
      const stillPending = await fetchDashboardOverview();
      if (!stillPending && pollTimerRef.current) {
        clearInterval(pollTimerRef.current);
        pollTimerRef.current = null;
      }
    }, 1500);
  };

  // Validate, upload, and trigger background protocol + fault detection
  const handleUpload = async (e) => {
    const selectedFiles = Array.from(e.target.files || []);

    if (selectedFiles.length === 0) return;

    const unsupportedFiles = selectedFiles.filter(
      (file) => !file.name.toLowerCase().endsWith(".log")
    );

    if (unsupportedFiles.length > 0) {
      setUploadMessage(null);

      alert(
        "File type not supported!\n\n" +
          "Only .log files are allowed.\n\n" +
          "Unsupported files:\n" +
          unsupportedFiles.map((file) => file.name).join("\n")
      );

      e.target.value = "";
      return;
    }

    const currentTime = new Date().toLocaleString();

    const optimisticRows = selectedFiles.map((file) => ({
      time: currentTime,
      protocol: "Detecting...",
      fault: "Pending Analysis",
      status: "Uploaded",
      raw_status: "UPLOADED",
      source: file.name,
    }));

    setUploadedFiles((prev) => [...optimisticRows, ...prev]);

    setUploadMessage({
      files: selectedFiles.map((file) => file.name),
      time: currentTime,
      pending: true,
      completed: false,
    });

    e.target.value = "";

    try {
      const filesPayload = await Promise.all(
        selectedFiles.map(async (file) => ({
          fileName: file.name,
          fileSize: file.size,
          content: await file.text(),
        }))
      );

      const token = localStorage.getItem("token");
      const response = await fetch(`${API_BASE}/dashboard/upload`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ files: filesPayload }),
      });

      if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(
          errData?.error?.message || "Failed to upload log file(s)."
        );
      }

      await fetchDashboardOverview();
      ensurePolling();
    } catch (err) {
      setUploadedFiles((prev) =>
        prev.map((row) =>
          optimisticRows.some(
            (opt) => opt.source === row.source && opt.time === row.time
          )
            ? {
                ...row,
                status: "Failed",
                raw_status: "FAILED",
                fault: err.message || "Upload failed",
              }
            : row
        )
      );
      setUploadMessage(null);
      alert(err.message || "Unable to connect to the backend.");
    }
  };

  const handleSearch = (e) => {
    e.preventDefault();
    setSearchQuery(searchInput.trim().toLowerCase());
  };

  const handleClearSearch = () => {
    setSearchInput("");
    setSearchQuery("");
  };

  const filteredFiles = uploadedFiles.filter((file) => {
    const searchableText = [
      file.time,
      file.protocol,
      file.fault,
      file.status,
      file.source,
    ]
      .join(" ")
      .toLowerCase();

    return searchableText.includes(searchQuery);
  });

  const menuItems = [
    { name: "Dashboard", icon: "⌂" },
    { name: "Protocols", icon: "◇" },
    { name: "Faults", icon: "⚠" },
    { name: "Alerts", icon: "♧" },
    { name: "Settings", icon: "⚙" },
  ];

  return (
    <div className="dashboard">
      <header className="topbar">
        <div className="brand">▦ Network Fault Diagnosis</div>

        <div className="top-actions">
          <span className="notification">
          <span
            className="notification"
            style={{ cursor: "pointer" }}
            onClick={() => setActiveMenu("Alerts")}
            title="View Alerts"
          >
            ♧ <span className="notification-count">{severitySummary.totalActive}</span>
          </span>
          <span className="admin">♙ Admin ▾</span>
        </div>
      </header>

      <div className="dashboard-layout">
        <aside className="sidebar">
          {menuItems.map((item) => (
            <button
              key={item.name}
              className={`menu-item ${
                activeMenu === item.name ? "active" : ""
              }`}
              onClick={() => setActiveMenu(item.name)}
            >
              <span className="menu-icon">{item.icon}</span>
              {item.name}

              {item.name === "Alerts" && (
                <span className="alert-count">{severitySummary.totalActive}</span>
              )}
            </button>
          ))}
        </aside>

        <main className="main-content">
          {activeMenu === "Dashboard" ? (
            <>
              {uploadMessage && (
                <section className="upload-success">
                  <div className="success-icon">✓</div>

                  <div className="upload-info">
                    <strong>
                      {uploadMessage.pending
                        ? "Log File Uploaded — Processing Protocol & Fault Diagnosis..."
                        : "Log File Uploaded & Processed Successfully"}
                    </strong>
                    <p>
                      Files: {uploadMessage.files.join(", ")}
                    </p>
                  </div>

                  <div className="date-time">
                    ▣ {uploadMessage.time}
                  </div>
                </section>
              )}

              <section className="dashboard-search-panel">
                <form
                  className="dashboard-search-form"
                  onSubmit={handleSearch}
                >
                  <div className="search-input-wrapper">
                    <span className="search-icon">⌕</span>

                    <input
                      type="text"
                      placeholder="Search IP address, protocol, fault, log ID or file name..."
                      value={searchInput}
                      onChange={(e) => setSearchInput(e.target.value)}
                    />
                  </div>

                  <button type="submit" className="search-button">
                    Search
                  </button>

                  <button
                    type="button"
                    className="clear-search-button"
                    onClick={handleClearSearch}
                  >
                    Clear
                  </button>
                </form>

                <p className="search-description">
                  Search through uploaded files by protocol, fault, status,
                  time or file name.
                </p>
              </section>

              <div className="dashboard-grid">
                <section className="diagnosis-panel panel">
                  <h3>Probable Fault (Diagnosis)</h3>

                  {recentFaults.length > 0 ? (
                    recentFaults.slice(0, 3).map((fault, index) => {
                      const meta = getSeverityMeta(fault.severity);
                      return (
                        <div
                          key={fault.diagnosis_id || `${fault.fault_name}-${index}`}
                          className={`fault-card ${meta.cardClass}`}
                        >
                          <div className="fault-heading">
                            <span className="fault-symbol">{meta.symbol}</span>
                            <div>
                              <small>Fault {index + 1}</small>
                              <strong>{fault.fault_name}</strong>
                            </div>
                          </div>

                          <p>
                            Severity:{" "}
                            <span className={`severity-badge ${meta.badgeClass}`}>
                              {meta.badgeLabel}
                            </span>
                          </p>
                          <p>Affected Protocol: {fault.protocol_name}</p>
                          <p>Diagnostic Reason: {fault.description}</p>
                        </div>
                      );
                    })
                  ) : (
                    <div className="fault-card low-fault">
                      <div className="fault-heading">
                        <span className="fault-symbol">●</span>
                        <div>
                          <small>Status</small>
                          <strong>No Active Faults Detected</strong>
                        </div>
                      </div>
                      <p>Upload a network .log file below to analyze protocol traffic and detect faults.</p>
                    </div>
                  )}
                </section>

                <section className="severity-panel panel">
                  <div className="severity-title">
                    <h3>Severity</h3>
                    <span className="critical-label">
                      {severitySummary.highestSeverity}
                    </span>
                  </div>

                  <div className="severity-box critical-box">
                    <div className="severity-box-header">
                      <strong>✖ Critical</strong>
                      <span>{severitySummary.counts.critical} Active</span>
                      <span>{severitySummary.counts.critical || 0} Active</span>
                    </div>
                    <p>{severitySummary.descriptions.critical}</p>
                  </div>

                  <div className="severity-box medium-box">
                    <div className="severity-box-header">
                      <strong>▲ Medium</strong>
                      <span>{severitySummary.counts.medium} Active</span>
                  <div className="severity-box critical-box">
                    <div className="severity-box-header">
                      <strong>▲ High</strong>
                      <span>{severitySummary.counts.high || 0} Active</span>
                    </div>
                    <p>{severitySummary.descriptions.high || "No high-severity faults active."}</p>
                  </div>

                  <div className="severity-box medium-box">
                    <div className="severity-box-header">
                      <strong>▲ Medium</strong>
                      <span>{severitySummary.counts.medium || 0} Active</span>
                    </div>
                    <p>{severitySummary.descriptions.medium}</p>
                  </div>

                  <div className="severity-box low-box">
                    <div className="severity-box-header">
                      <strong>● Low</strong>
                      <span>{severitySummary.counts.low} Active</span>
                      <span>{severitySummary.counts.low || 0} Active</span>
                    </div>
                    <p>{severitySummary.descriptions.low}</p>
                  </div>
                </section>
              </div>

              <section className="files-panel panel">
                <div className="files-header">
                  <h3>♧ Uploaded Files</h3>

                  <label className="upload-button">
                    + Upload Logs

                    <input
                      type="file"
                      multiple
                      onChange={handleUpload}
                    />
                  </label>
                </div>

                <div className="table-wrapper">
                  <table>
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Protocol</th>
                        <th>Fault</th>
                        <th>Status</th>
                        <th>Source File</th>
                      </tr>
                    </thead>

                    <tbody>
                      {filteredFiles.length > 0 ? (
                        filteredFiles.map((file, index) => (
                          <tr key={file.file_id || `${file.source}-${index}`}>
                            <td>{file.time}</td>
                            <td>{file.protocol}</td>
                            <td>{file.fault}</td>
                            <td>
                              <span className={getStatusClass(file.status)}>
                                {file.status}
                              </span>
                            </td>
                            <td>{file.source}</td>
                          </tr>
                        ))
                      ) : (
                        <tr>
                          <td colSpan="5" className="no-search-results">
                            {uploadedFiles.length === 0
                              ? "No files uploaded yet. Click \"+ Upload Logs\" to upload a .log file."
                              : "No matching files found."}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          ) : activeMenu === "Faults" ? (
            <section className="diagnosis-panel panel">
              <h3>Detected Faults ({allFaults.length})</h3>

              {allFaults.length > 0 ? (
                allFaults.map((fault, index) => {
                  const meta = getSeverityMeta(fault.severity);
                  return (
                    <div
                      key={fault.diagnosis_id || `${fault.fault_name}-${index}`}
                      className={`fault-card ${meta.cardClass}`}
                    >
                      <div className="fault-heading">
                        <span className="fault-symbol">{meta.symbol}</span>
                        <div>
                          <small>Fault {index + 1}</small>
                          <strong>{fault.fault_name}</strong>
                        </div>
                      </div>

                      <p>
                        Severity:{" "}
                        <span className={`severity-badge ${meta.badgeClass}`}>
                          {meta.badgeLabel}
                        </span>
                      </p>
                      <p>Affected Protocol: {fault.protocol_name}</p>
                      <p>Diagnostic Reason: {fault.description}</p>
                      {fault.remediation && (
                        <p>Remediation: {fault.remediation}</p>
                      )}
                    </div>
                  );
                })
              ) : (
                <div className="fault-card low-fault">
                  <div className="fault-heading">
                    <span className="fault-symbol">●</span>
                    <div>
                      <small>Status</small>
                      <strong>No Active Faults Detected</strong>
                    </div>
                  </div>
                  <p>Upload a network .log file on the Dashboard tab to detect protocol faults.</p>
                </div>
              )}
            </section>
          ) : activeMenu === "Alerts" ? (
            <>
              <section className="severity-panel panel" style={{ marginBottom: "14px" }}>
                <div className="severity-title">
                  <h3>Active Alerts Summary</h3>
                  <span className="critical-label">
                    {severitySummary.highestSeverity}
                  </span>
                </div>

                <div className="severity-box critical-box">
                  <div className="severity-box-header">
                    <strong>✖ Critical</strong>
                    <span>{severitySummary.counts.critical || 0} Active</span>
                  </div>
                  <p>{severitySummary.descriptions.critical}</p>
                </div>

                <div className="severity-box critical-box">
                  <div className="severity-box-header">
                    <strong>▲ High</strong>
                    <span>{severitySummary.counts.high || 0} Active</span>
                  </div>
                  <p>{severitySummary.descriptions.high || "No high-severity faults active."}</p>
                </div>

                <div className="severity-box medium-box">
                  <div className="severity-box-header">
                    <strong>▲ Medium</strong>
                    <span>{severitySummary.counts.medium || 0} Active</span>
                  </div>
                  <p>{severitySummary.descriptions.medium}</p>
                </div>

                <div className="severity-box low-box">
                  <div className="severity-box-header">
                    <strong>● Low</strong>
                    <span>{severitySummary.counts.low || 0} Active</span>
                  </div>
                  <p>{severitySummary.descriptions.low}</p>
                </div>
              </section>

              <section className="diagnosis-panel panel">
                <h3>Alert Feed ({allFaults.length})</h3>

                {allFaults.length > 0 ? (
                  allFaults.map((alertItem, index) => {
                    const meta = getSeverityMeta(alertItem.severity);
                    return (
                      <div
                        key={alertItem.diagnosis_id || `${alertItem.fault_name}-${index}`}
                        className={`fault-card ${meta.cardClass}`}
                      >
                        <div className="fault-heading">
                          <span className="fault-symbol">{meta.symbol}</span>
                          <div>
                            <small>
                              ALERT [{meta.badgeLabel.toUpperCase()}] • {alertItem.protocol_name}
                            </small>
                            <strong>{alertItem.fault_name}</strong>
                          </div>
                        </div>

                        <p>
                          Severity:{" "}
                          <span className={`severity-badge ${meta.badgeClass}`}>
                            {meta.badgeLabel}
                          </span>
                        </p>
                        <p>Time: {formatDisplayTime(alertItem.diagnosis_time)}</p>
                        <p>Details: {alertItem.description}</p>
                        {alertItem.remediation && (
                          <p>Recommended Action: {alertItem.remediation}</p>
                        )}
                      </div>
                    );
                  })
                ) : (
                  <div className="fault-card low-fault">
                    <div className="fault-heading">
                      <span className="fault-symbol">●</span>
                      <div>
                        <small>Status</small>
                        <strong>No Active Alerts</strong>
                      </div>
                    </div>
                    <p>Upload a network .log file on the Dashboard tab to generate protocol alerts.</p>
                  </div>
                )}
              </section>
            </>
          ) : (
            <section className="placeholder-panel panel">
              <h2>{activeMenu}</h2>
              <p>{activeMenu} section selected.</p>
              <p>
                This section will be connected to your fault diagnosis system.
              </p>
            </section>
          )}
        </main>
      </div>
    </div>
  );
}

export default Dashboard;