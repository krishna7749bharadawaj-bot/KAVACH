import React, { useCallback, useEffect, useState } from "react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer
} from "recharts";
import "./App.css";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";
function App() {
  // Authentication
  const [token, setToken] = useState(
    () => sessionStorage.getItem("kavach_token") || ""
  );
  const [loginUsername, setLoginUsername] = useState("kavach_admin");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginError, setLoginError] = useState("");
  const [findings, setFindings] = useState([]);
  const [scanCoverage, setScanCoverage] = useState(null);
  const [expandedFindings, setExpandedFindings] = useState({});
  const [searchTerm, setSearchTerm] = useState("");
  const [severityFilter, setSeverityFilter] = useState("All");
  const [aiAnalysis, setAiAnalysis] = useState({});
  const [analyzing, setAnalyzing] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [uploading, setUploading] = useState(false);
  const [uploadMessage, setUploadMessage] = useState("");
  // Scan History and Comparison
  const [scanHistory, setScanHistory] = useState([]);
  const [selectedOldScanId, setSelectedOldScanId] = useState("");
  const [selectedNewScanId, setSelectedNewScanId] = useState("");
  const [scanComparison, setScanComparison] = useState(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState("");
  // Security Trend Visualization
  const [securityTrends, setSecurityTrends] = useState([]);
  const [trendLoading, setTrendLoading] = useState(true);
  const [trendError, setTrendError] = useState("");
  // Security Assessment Insights
  const [assessmentInsights, setAssessmentInsights] = useState(null);
  const [insightsLoading, setInsightsLoading] = useState(true);
  const [insightsError, setInsightsError] = useState("");

  // Escape text before placing it inside the downloadable HTML report.
  // Authenticate user and receive JWT token.
  const handleLogin = async (event) => {
    event.preventDefault();
    setLoginError("");

    try {
      const response = await fetch(`${API_BASE}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          username: loginUsername,
          password: loginPassword
        })
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Login failed.");
      }

      sessionStorage.setItem("kavach_token", data.access_token);
      setToken(data.access_token);
      setLoginPassword("");
    } catch (err) {
      setLoginError(err.message || "Unable to login.");
    }
  };
  // Send authenticated requests to the backend.
 const apiFetch = useCallback(async (url, options = {}) => {
  const currentToken = sessionStorage.getItem("kavach_token");

  const response = await fetch(url, {
    ...options,
    headers: {
      ...options.headers,
      Authorization: `Bearer ${currentToken}`
    }
  });

  if (response.status === 401) {
    sessionStorage.removeItem("kavach_token");
    setToken("");
    setLoginError("Session expired. Please login again.");
  }

  return response;
}, []);
    // Logout and clear the current authentication session.
  const handleLogout = () => {
    sessionStorage.removeItem("kavach_token");
    setToken("");
    setLoginPassword("");
    setLoginError("");
  };
  const escapeHTML = (value) =>
    String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");

 // Generate a professional, evidence-driven security assessment report.
  const handleDownloadReport = () => {
    const formatValue = (value, fallback = "Not available") => {
      if (value === null || value === undefined || value === "") {
        return fallback;
      }

      if (typeof value === "object") {
        return JSON.stringify(value, null, 2);
      }

      return String(value);
    };

    const countSeverity = (severity) =>
      findings.filter(
        (item) =>
          String(item.severity || "").toLowerCase() ===
          severity.toLowerCase()
      ).length;

    const totalInstances = findings.reduce(
      (total, item) =>
        total +
        (Array.isArray(item.instances)
          ? item.instances.length
          : Number(item.instance_count || 0)),
      0
    );

    const uniqueInstances = findings.reduce(
      (total, item) =>
        total + Number(item.unique_instance_count ?? 0),
      0
    );

    const duplicateInstances = findings.reduce(
      (total, item) =>
        total + Number(item.duplicate_count ?? 0),
      0
    );

const compactEvidence = (value, maxLength = 220) => {
  const text = String(formatValue(value, "Not available"))
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .trim();

  if (!text || text === "Not available") {
    return "Not available";
  }

  if (text.length > maxLength) {
    return (
      text.slice(0, maxLength) +
      "... [truncated in report; full evidence preserved in JSON]"
    );
  }

  return text;
};
const renderInstances = (item) => {
  const instances = Array.isArray(item.instances)
    ? item.instances
    : [];

  if (instances.length === 0) {
    return "<p>No individual instance details available.</p>";
  }

  return instances
    .map((instance, instanceIndex) => {
      const fields = [
        ["URL", instance.url],
        ["Evidence", compactEvidence(instance.evidence)],
        ["Attack", instance.attack],
        ["Parameter", instance.parameter],
        ["HTTP Method", instance.method],
      ];

      const availableFields = fields.filter(
        ([, value]) =>
          value !== null &&
          value !== undefined &&
          String(value).trim() !== ""
      );

      const fieldHTML = availableFields
        .map(([label, value]) => `
          <div class="instance-field">
            <strong>${escapeHTML(label)}:</strong>
            <p>${escapeHTML(label === "Evidence" ? compactEvidence(value) : formatValue(value))}</p>
          </div>
        `)
        .join("");

      return `
        <div class="instance">
          <h4>Instance ${instanceIndex + 1}</h4>

          ${fieldHTML || "<p>No individual evidence fields available.</p>"}

          <p class="evidence-note">
            Full HTTP request, response, and original ZAP instance data
            are preserved in the companion JSON evidence export.
          </p>
        </div>
      `;
    })
    .join("");
};


    const reportFindings = findings
      .map((item, index) => {
       const findingKey = getFindingKey(item);
        const instances = Array.isArray(item.instances)
          ? item.instances
          : [];

        const aiResult =
          aiAnalysis[findingKey] || "AI analysis was not generated for this finding.";
        return `
          <section class="finding">
            <h3>${index + 1}. ${escapeHTML(
              formatValue(item.name, "Unknown Finding")
            )}</h3>

            <p>
              <strong>Severity:</strong>
              ${escapeHTML(formatValue(item.severity, "Unknown"))}
            </p>

            <p>
              <strong>URL:</strong>
              ${escapeHTML(formatValue(item.url))}
            </p>

            <p>
              <strong>Description:</strong><br>
             ${escapeHTML(
  String(formatValue(item.description))
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .trim()
)}
            </p>

            <p>
              <strong>Evidence:</strong><br>
             ${escapeHTML(compactEvidence(item.evidence))}
            </p>

            <p>
              <strong>CWE:</strong>
              ${escapeHTML(formatValue(item.cwe, "Not mapped"))}
            </p>

            <p>
              <strong>OWASP:</strong>
              ${escapeHTML(formatValue(item.owasp, "Not mapped"))}
            </p>

            <div class="metrics">
              <strong>Instance Count:</strong>
              ${escapeHTML(formatValue(item.instance_count, instances.length))}

              &nbsp; | &nbsp;

              <strong>Unique Instances:</strong>
              ${escapeHTML(formatValue(item.unique_instance_count))}

              &nbsp; | &nbsp;

              <strong>Duplicates:</strong>
              ${escapeHTML(formatValue(item.duplicate_count))}
            </div>

           <h4>AI Security Analysis</h4>
<div class="ai-report">
  ${String(aiResult)
    .split(/\n+/)
    .filter((line) => line.trim())
    .map((line) => {
      const text = line
        .replace(/^#{1,6}\s*/, "")
        .replace(/\*\*/g, "")
        .replace(/^\*\s+/, "")
        .replace(/^-\s+/, "")
        .trim();

      const isHeading =
        /^(\d+\.\s*)?(what the finding means|its possible impact|possible impact|how to fix it)/i.test(text);

      return isHeading
        ? `<h5>${escapeHTML(text)}</h5>`
        : `<p>${escapeHTML(text)}</p>`;
    })
    .join("")}
</div>

            <p class="evidence-note">
  Individual instance details and original scanner evidence
  are provided in the Technical Evidence Appendix.
</p>
          </section>
        `;
      })
      .join("");
      const reportEvidenceAppendix = findings
     .map((item, index) => {

        return `
          <section class="finding">
            <h3>${index + 1}. ${escapeHTML(
              formatValue(item.name, "Unknown Finding")
            )}</h3>

            <p>
              <strong>Severity:</strong>
              ${escapeHTML(formatValue(item.severity, "Unknown"))}
            </p>

            <h4>Technical Evidence</h4>
            ${renderInstances(item)}
          </section>
        `;
      })
      .join("");

    const evidenceAppendixSection = `
      <h2>Technical Evidence Appendix</h2>
     <p>
  This appendix contains concise individual scanner evidence
  including URLs, attack details, parameters, and HTTP methods.
  Complete HTTP requests, responses, and original ZAP instance
  data are preserved in the companion JSON evidence export.
</p>
      ${
        reportEvidenceAppendix ||
        "<p>No individual technical evidence available.</p>"
      }
    `;

    const coverage = scanCoverage;

    const coverageSection = coverage
      ? `
        <h2>Scan Coverage & Assessment Metadata</h2>

        <table>
          <tbody>
            <tr>
              <th>ZAP Version</th>
              <td>${escapeHTML(formatValue(coverage.report_version))}</td>
            </tr>

            <tr>
              <th>Original Report Generated</th>
              <td>${escapeHTML(formatValue(coverage.report_generated))}</td>
            </tr>

            <tr>
              <th>Spider URLs Discovered</th>
              <td>${escapeHTML(formatValue(
                coverage.discovery?.spider_urls_discovered
              ))}</td>
            </tr>

            <tr>
              <th>Endpoints Identified</th>
              <td>${escapeHTML(formatValue(
                coverage.discovery?.endpoint_count
              ))}</td>
            </tr>

            <tr>
              <th>Spider Started</th>
              <td>${escapeHTML(formatValue(
                coverage.discovery?.spider_started
              ))}</td>
            </tr>

            <tr>
              <th>Spider Duration (ms)</th>
              <td>${escapeHTML(formatValue(
                coverage.discovery?.spider_time_ms
              ))}</td>
            </tr>

            <tr>
              <th>Active Scan URLs</th>
              <td>${escapeHTML(formatValue(
                coverage.active_scan?.urls_scanned
              ))}</td>
            </tr>

            <tr>
              <th>Active Scan Duration (ms)</th>
              <td>${escapeHTML(formatValue(
                coverage.active_scan?.time_ms
              ))}</td>
            </tr>

            <tr>
              <th>Client Spider Nodes</th>
              <td>${escapeHTML(formatValue(
                coverage.client_spider?.nodes
              ))}</td>
            </tr>

            <tr>
              <th>Client Spider URLs</th>
              <td>${escapeHTML(formatValue(
                coverage.client_spider?.urls
              ))}</td>
            </tr>

            <tr>
              <th>Client Spider Failed Tasks</th>
              <td>${escapeHTML(formatValue(
                coverage.client_spider?.failed_tasks
              ))}</td>
            </tr>

            <tr>
              <th>ZAP Errors</th>
              <td>${escapeHTML(formatValue(
                coverage.zap_diagnostics?.errors
              ))}</td>
            </tr>

            <tr>
              <th>ZAP Warnings</th>
              <td>${escapeHTML(formatValue(
                coverage.zap_diagnostics?.warnings
              ))}</td>
            </tr>

            <tr>
              <th>Insight Errors</th>
              <td>${escapeHTML(formatValue(
                coverage.zap_diagnostics?.insight_errors
              ))}</td>
            </tr>

            <tr>
              <th>Insight Warnings</th>
              <td>${escapeHTML(formatValue(
                coverage.zap_diagnostics?.insight_warnings
              ))}</td>
            </tr>

            <tr>
              <th>Uncaught Errors</th>
              <td>${escapeHTML(formatValue(
                coverage.zap_diagnostics?.uncaught_errors
              ))}</td>
            </tr>
          </tbody>
        </table>

        <h3>Assessment Limitations</h3>

        <p>
          Scan discovery, endpoint identification and active scanning
          are separate measurements. They must not be treated as
          interchangeable metrics or used to calculate an unsupported
          coverage percentage.
        </p>

        <p>
          Client-side spider failures and ZAP diagnostics may indicate
          limitations or issues during scanning. Review these details
          before drawing conclusions about assessment completeness.
        </p>
      `
      : `
        <h2>Scan Coverage</h2>
        <p>Scan coverage metadata was not available in the uploaded report.</p>
      `;

    const generatedAt = new Date().toLocaleString();

    const reportHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">

  <title>KAVACH Security Assessment Report</title>

<style>
  * {
    box-sizing: border-box;
  }

  body {
    font-family: Arial, sans-serif;
    margin: 35px;
    color: #1f2937;
    line-height: 1.6;
    background: #ffffff;
  }

  h1, h2, h3, h4, h5 {
    color: #1d4ed8;
  }

  h1 {
    font-size: 30px;
    margin-bottom: 5px;
  }

  h2 {
    border-bottom: 2px solid #dbeafe;
    padding-bottom: 8px;
    margin-top: 35px;
  }

  .cover {
    padding: 35px 0;
    border-bottom: 3px solid #1d4ed8;
    margin-bottom: 30px;
  }

  .subtitle {
    color: #64748b;
    font-size: 17px;
  }

  .summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 12px;
    margin: 20px 0;
  }

  .card {
    border: 1px solid #d1d5db;
    padding: 16px;
    border-radius: 8px;
    background: #f8fafc;
  }

  .card strong {
    display: block;
    font-size: 25px;
    margin-top: 5px;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    margin: 20px 0;
  }

  th, td {
    border: 1px solid #d1d5db;
    padding: 10px;
    text-align: left;
    vertical-align: top;
    overflow-wrap: anywhere;
  }

  th {
    background: #eff6ff;
  }

  .finding {
    border: 1px solid #d1d5db;
    border-radius: 8px;
    padding: 20px;
    margin: 25px 0;
  }

  .instance {
    border-left: 3px solid #93c5fd;
    padding: 12px 16px;
    margin: 15px 0;
    background: #f8fafc;
  }

  .instance-field {
    margin: 8px 0;
  }

  .instance-field p {
    margin: 4px 0;
    font-size: 11px;
    overflow-wrap: anywhere;
    word-break: break-word;
    white-space: pre-wrap;
    max-height: 5.5em;
    overflow: hidden;
  }

  .evidence-note {
    color: #64748b;
    font-size: 10px;
    font-style: italic;
  }

  .ai-report {
    line-height: 1.6;
  }

  .ai-report h5 {
    margin: 14px 0 4px;
    font-size: 13px;
  }

  .ai-report p {
    margin: 4px 0 10px;
  }

  .metrics {
    background: #eff6ff;
    padding: 12px;
    border-radius: 6px;
    margin: 15px 0;
  }

  pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
    background: #f1f5f9;
    border: 1px solid #e2e8f0;
    padding: 12px;
    border-radius: 5px;
    font-size: 12px;
  }

  details {
    margin: 12px 0;
  }

  summary {
    cursor: pointer;
    font-weight: bold;
  }

  .note {
    color: #64748b;
    font-size: 13px;
    margin-top: 35px;
    border-top: 1px solid #d1d5db;
    padding-top: 15px;
  }

  .print-button {
    padding: 10px 18px;
    background: #1d4ed8;
    color: white;
    border: none;
    border-radius: 5px;
    cursor: pointer;
    margin-bottom: 20px;
  }

  @media print {
    body {
      margin: 12px;
      font-size: 11px;
    }

    .print-button {
      display: none !important;
    }

    .finding,
    .instance {
      page-break-inside: auto;
      break-inside: auto;
    }

    .technical-data {
      display: block !important;
    }

    details {
      display: block !important;
    }

    details summary {
      display: none !important;
    }

    details pre {
      display: block !important;
    }

    .instance-field p {
      max-height: 5.5em;
      overflow: hidden;
    }

    .ai-report h5 {
      page-break-after: avoid;
      break-after: avoid;
    }
  }
</style>

</head>

<body>

  <button class="print-button" onclick="window.print()">
    Print / Save as PDF
  </button>

  <header class="cover">
    <h1>KAVACH</h1>

    <p class="subtitle">
      AI-Assisted, Evidence-Driven Security Assessment Platform
    </p>

    <h2>Security Assessment Report</h2>

    <p><strong>Generated:</strong> ${escapeHTML(generatedAt)}</p>

    <p><strong>Platform Version:</strong> 5.0.0</p>
  </header>

  <h2>Executive Summary</h2>

  <p>
    This report presents security findings extracted from the uploaded
    OWASP ZAP assessment report. Findings, evidence, scan metadata and
    available AI analysis are documented for review.
  </p>

  <div class="summary">

    <div class="card">
      Total Findings
      <strong>${findings.length}</strong>
    </div>

    <div class="card">
      High
      <strong>${countSeverity("High")}</strong>
    </div>

    <div class="card">
      Medium
      <strong>${countSeverity("Medium")}</strong>
    </div>

    <div class="card">
      Low
      <strong>${countSeverity("Low")}</strong>
    </div>

    <div class="card">
      Informational
      <strong>${countSeverity("Informational")}</strong>
    </div>

    <div class="card">
      Total Instances
      <strong>${totalInstances}</strong>
    </div>

    <div class="card">
      Unique Instances
      <strong>${uniqueInstances}</strong>
    </div>

    <div class="card">
      Duplicate Instances
      <strong>${duplicateInstances}</strong>
    </div>

  </div>

  ${coverageSection}

  <h2>Detailed Security Findings</h2>

 ${
    reportFindings ||
    "<p>No findings were available in the assessment report.</p>"
  }

  ${evidenceAppendixSection}

  <h2>Assessment Notes</h2>
  <p>
    Severity classifications and scanner output are reported as supplied
    by the assessment data. AI-generated analysis is advisory and must be
    validated against the underlying evidence.
  </p>

  <p>
    The presence of a scanner finding does not by itself establish
    exploitability. Assessment completeness depends on scan scope,
    configuration, discovered endpoints and execution diagnostics.
  </p>

  <footer class="note">
   KAVACH - AI-Assisted, Evidence-Driven Security Assessment Platform.
    This report is intended for authorized security assessment and
    remediation review.
  </footer>

</body>
</html>`;

    const blob = new Blob([reportHTML], {
      type: "text/html;charset=utf-8",
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "KAVACH-Professional-Security-Report.html";

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
        // Export complete technical evidence as JSON.
    const evidenceExport = {
      export_metadata: {
        platform: "KAVACH",
        platform_version: "5.0.0",
        exported_at: generatedAt,
        description:
          "Complete technical evidence from the security assessment."
      },
      scan_coverage: scanCoverage ?? null,
      findings: findings,
      ai_analysis: aiAnalysis
    };

    const evidenceBlob = new Blob(
      [JSON.stringify(evidenceExport, null, 2)],
      { type: "application/json;charset=utf-8" }
    );

    const evidenceURL = URL.createObjectURL(evidenceBlob);
    const evidenceLink = document.createElement("a");

    evidenceLink.href = evidenceURL;
    evidenceLink.download = "KAVACH-Complete-Technical-Evidence.json";

    document.body.appendChild(evidenceLink);
    evidenceLink.click();
    evidenceLink.remove();

    setTimeout(() => URL.revokeObjectURL(evidenceURL), 1000);
  };

  // Upload an OWASP ZAP JSON report.
  const handleUpload = async (event) => {
    const file = event.target.files?.[0];

    if (!file) return;

    if (!file.name.toLowerCase().endsWith(".json")) {
      setUploadMessage("Please select a ZAP JSON report.");
      event.target.value = "";
      return;
    }

    const formData = new FormData();
    formData.append("file", file);

    setUploading(true);
    setUploadMessage("");

    try {
      const response = await apiFetch(`${API_BASE}/upload`, {
        method: "POST",
        body: formData,
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Upload failed.");
      }

      if (!Array.isArray(data.findings)) {
        throw new Error("The backend response did not contain a findings array.");
      }

      setFindings(data.findings);
      setScanCoverage(data.scan_coverage || null);
      setAiAnalysis({});
      setExpandedFindings({});
      setError("");
      setUploadMessage("Report uploaded successfully!");
      await loadScanHistory();
      await loadSecurityTrends();
      await loadAssessmentInsights();
    } catch (err) {
      setUploadMessage(err.message || "Could not upload report.");
    } finally {
      setUploading(false);
      event.target.value = "";
    }
  };

  // Request AI analysis from the backend.
  const handleAnalyze = async (finding, findingKey) => {
    setAnalyzing((prev) => ({ ...prev, [findingKey]: true }));
    setAiAnalysis((prev) => ({ ...prev, [findingKey]: "" }));

    try {
      const response = await apiFetch(`${API_BASE}/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(finding),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "AI analysis failed.");
      }

      setAiAnalysis((prev) => ({
        ...prev,
        [findingKey]: data.ai_analysis || "No analysis was returned.",
      }));
    } catch (err) {
      setAiAnalysis((prev) => ({
        ...prev,
        [findingKey]: `Error: ${err.message}. Check that the backend and Ollama are running.`,
      }));
    } finally {
      setAnalyzing((prev) => ({ ...prev, [findingKey]: false }));
    }
  };
  // Fetch saved scan history from the backend.
 const loadScanHistory = useCallback(async () => {
    setHistoryLoading(true);
    setHistoryError("");

    try {
     const response = await apiFetch(`${API_BASE}/scan-history`);

      if (!response.ok) {
        throw new Error("Could not load scan history.");
      }

      const data = await response.json();

      setScanHistory(
        Array.isArray(data?.scans) ? data.scans : []
      );
    } catch (err) {
      setHistoryError(err.message || "Failed to load scan history.");
    } finally {
      setHistoryLoading(false);
    }
  }, [apiFetch]);

  // Load security trends for visualization.
  const loadSecurityTrends = useCallback(async () => {
    setTrendLoading(true);
    setTrendError("");

    try {
     const response = await apiFetch(`${API_BASE}/security-trends`);

      if (!response.ok) {
        throw new Error("Could not load security trends.");
      }

      const data = await response.json();

      setSecurityTrends(Array.isArray(data?.trends) ? data.trends : []);
    } catch (err) {
      setTrendError(err.message || "Failed to load security trends.");
    } finally {
      setTrendLoading(false);
    }
  }, [apiFetch]);
  // Load current and historical assessment insights.
  const loadAssessmentInsights = useCallback(async () => {
    setInsightsLoading(true);
    setInsightsError("");

    try {
     const response = await apiFetch(`${API_BASE}/assessment-insights`);
      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Could not load assessment insights.");
      }

      setAssessmentInsights(data);
    } catch (err) {
      setInsightsError(err.message || "Failed to load assessment insights.");
    } finally {
      setInsightsLoading(false);
    }
  }, [apiFetch]);
  // Compare two saved security scans.
  const handleCompareScans = async () => {
    if (!selectedOldScanId || !selectedNewScanId) {
      setHistoryError("Please select both scans.");
      return;
    }

    if (selectedOldScanId === selectedNewScanId) {
      setHistoryError("Please select two different scans.");
      return;
    }

    setHistoryLoading(true);
    setHistoryError("");
    setScanComparison(null);

    try {
     const response = await apiFetch(
  `${API_BASE}/compare-scans?old_scan_id=${selectedOldScanId}&new_scan_id=${selectedNewScanId}`
);

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Scan comparison failed.");
      }

      setScanComparison(data);
    } catch (err) {
      setHistoryError(err.message || "Could not compare scans.");
    } finally {
      setHistoryLoading(false);
    }
  };

  // Load findings when the dashboard opens.
   // Load dashboard data only after successful authentication.
  useEffect(() => {
    if (!token) {
      setLoading(false);
      setTrendLoading(false);
      setInsightsLoading(false);
      setHistoryLoading(false);
      return;
    }

    let cancelled = false;

    loadScanHistory();
    loadSecurityTrends();
    loadAssessmentInsights();

    apiFetch(`${API_BASE}/findings`)
      .then((response) => {
        if (!response.ok) {
          throw new Error("Backend request failed.");
        }

        return response.json();
      })
      .then((data) => {
        if (!cancelled) {
          setFindings(
            Array.isArray(data?.findings) ? data.findings : []
          );
          setScanCoverage(data?.scan_coverage || null);
          setError("");
        }
      })
      .catch(() => {
        if (!cancelled) {
          setError("Backend se connect nahi ho pa raha.");
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
 }, [
  token,
  loadScanHistory,
  loadSecurityTrends,
  loadAssessmentInsights,
  apiFetch,
]);

  const high = findings.filter(
    (item) => (item.severity || "").toLowerCase() === "high".toLowerCase()
  ).length;

  const medium = findings.filter(
    (item) => (item.severity || "").toLowerCase() === "medium"
  ).length;

  const low = findings.filter(
    (item) => (item.severity || "").toLowerCase() === "low"
  ).length;

  const informational = findings.filter(
    (item) => (item.severity || "").toLowerCase() === "informational"
  ).length;
  const highPriority = findings.filter(
    (item) =>
      String(item.risk_priority || "").toLowerCase() === "high priority"
  ).length;

  const mediumPriority = findings.filter(
    (item) =>
      String(item.risk_priority || "").toLowerCase() === "medium priority"
  ).length;

  const lowPriority = findings.filter(
    (item) =>
      String(item.risk_priority || "").toLowerCase() === "low priority"
  ).length;

  const needsVerification = findings.filter(
    (item) =>
      String(item.risk_priority || "").toLowerCase() === "needs verification"
  ).length;

  const informationalReview = findings.filter(
    (item) =>
      String(item.risk_priority || "").toLowerCase() === "informational review"
  ).length;

  const assessmentSummary =
    findings.length === 0
      ? "No findings are currently available for assessment."
      : `${findings.length} findings loaded. ${needsVerification} need verification, ${highPriority} are high priority, and ${mediumPriority} are medium priority.`;

  const filteredFindings = findings.filter((item) => {
    const matchesSearch = (item.name || "")
      .toLowerCase()
      .includes(searchTerm.toLowerCase());
const matchesSeverity =
  severityFilter === "All" ||
  String(item.severity || "").toLowerCase() ===
    severityFilter.toLowerCase();

    return matchesSearch && matchesSeverity;
  });

  // Stable key for each finding across dashboard and report.
const getFindingKey = (item) =>
  String(
    item.id ??
    `${item.name || "finding"}-${item.url || ""}`
  );

  const toggleFinding = (findingKey) => {
    setExpandedFindings((prev) => ({
      ...prev,
      [findingKey]: !prev[findingKey],
    }));
  };

    // Show login screen before opening the dashboard.
  if (!token) {
    return (
      <div className="login-page">
        <div className="login-card">
          <div className="login-brand">
            <div className="login-logo">K</div>
            <h1>KAVACH</h1>
            <p>AI-Assisted Security Assessment Platform</p>
          </div>

          <form className="login-form" onSubmit={handleLogin}>
            <label>
              Username
              <input
                type="text"
                value={loginUsername}
                onChange={(e) => setLoginUsername(e.target.value)}
                required
              />
            </label>

            <label>
              Password
              <input
                type="password"
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.target.value)}
                required
              />
            </label>

            {loginError && (
              <p className="login-error">{loginError}</p>
            )}

            <button
              type="submit"
              className="login-button"
            >
              Login to KAVACH
            </button>
          </form>
        </div>
      </div>
    );
  }
  return (
    <div className="app">

      <header className="header">
        <div className="brand">
          <div className="logo">K</div>
          <div>
            <h1>KAVACH</h1>
            <p>AI-Assisted Security Assessment</p>
          </div>
        </div>

       <div className="header-actions">
  <span className="status">● Security Dashboard</span>
  <button
    type="button"
    className="logout-button"
    onClick={handleLogout}
  >
    Logout
  </button>
</div>
      </header>

      <main className="main">
        <section className="welcome">
          <p className="eyebrow">SECURITY INTELLIGENCE PLATFORM</p>
          <h2>Security Assessment Dashboard</h2>
          <p>
            Transforming raw security findings into actionable security
            intelligence.
          </p>
        </section>

       <section className="stats severity-stats">
         <div
  className={`stat total ${severityFilter === "All" ? "active" : ""}`}
  onClick={() => setSeverityFilter("All")}
  role="button"
  tabIndex={0}
>
  <span>Total Findings</span>
  <strong>{findings.length}</strong>
</div>
          <div
  className={`stat high ${severityFilter === "High" ? "active" : ""}`}
  onClick={() => setSeverityFilter("High")}
  role="button"
  tabIndex={0}
>
  <span>High</span>
  <strong>{high}</strong>
</div>
          <div
  className={`stat medium ${severityFilter === "Medium" ? "active" : ""}`}
  onClick={() => setSeverityFilter("Medium")}
  role="button"
  tabIndex={0}
>
  <span>Medium</span>
  <strong>{medium}</strong>
</div>
          <div
  className={`stat low ${severityFilter === "Low" ? "active" : ""}`}
  onClick={() => setSeverityFilter("Low")}
  role="button"
  tabIndex={0}
>
  <span>Low</span>
  <strong>{low}</strong>
</div>
          <div
  className={`stat informational ${severityFilter === "Informational" ? "active" : ""}`}
  onClick={() => setSeverityFilter("Informational")}
  role="button"
  tabIndex={0}
>
  <span>Informational</span>
  <strong>{informational}</strong>
</div>
        </section>
        <section className="panel posture-panel">
          <h2>Security Posture Overview</h2>
          <p>
            Investigation priorities based on scanner severity,
            confidence, and available evidence.
          </p>

          <div className="stats">
            <div className="stat">
              <span>High Priority</span>
              <strong>{highPriority}</strong>
            </div>

            <div className="stat">
              <span>Medium Priority</span>
              <strong>{mediumPriority}</strong>
            </div>

            <div className="stat">
              <span>Low Priority</span>
              <strong>{lowPriority}</strong>
            </div>

            <div className="stat">
              <span>Needs Verification</span>
              <strong>{needsVerification}</strong>
            </div>

            <div className="stat">
              <span>Informational Review</span>
              <strong>{informationalReview}</strong>
            </div>
          </div>

          <div className="assessment-summary">
            <strong>Assessment Summary</strong>
            <p>{assessmentSummary}</p>
          </div>
        </section>
        {/* Security Assessment Insights */}
        <section className="panel assessment-insights-panel">
          <h2>Security Assessment Insights</h2>
          <p>
            Evidence-grounded current findings, historical changes, and recommendations.
          </p>

          {insightsLoading && <p>Loading assessment insights...</p>}

          {insightsError && (
            <p className="history-error">{insightsError}</p>
          )}

          {!insightsLoading && !insightsError && assessmentInsights && (
            <>
              <div className="assessment-summary">
                <strong>
                  Assessment Status: {assessmentInsights.status}
                </strong>
                <p>
                  {assessmentInsights.assessment_summary?.next_action}
                </p>
              </div>

              {assessmentInsights.current_assessment && (
                <>
                  <h3>Current Assessment</h3>

                  <p>
                    Scan #{assessmentInsights.current_assessment.scan_id} —{" "}
                    {assessmentInsights.current_assessment.filename || "Unnamed report"}
                  </p>

                  <p>
                    Total findings:{" "}
                    {assessmentInsights.current_assessment.total_findings}
                  </p>

                  <div className="stats">
                    {Object.entries(
                      assessmentInsights.current_assessment.priority_distribution || {}
                    ).map(([priority, count]) => (
                      <div className="stat" key={priority}>
                        <span>{priority}</span>
                        <strong>{count}</strong>
                      </div>
                    ))}
                  </div>

                  <h3>Finding Recommendations</h3>

                  <div className="insights-findings">
                    {(assessmentInsights.current_assessment.findings || []).map(
                      (finding, index) => (
                        <div
                          className="history-item"
                          key={`${finding.name}-${index}`}
                        >
                          <strong>{finding.name}</strong>

                          <p>
                            Severity: {finding.severity} | Priority:{" "}
                            {finding.risk_priority}
                          </p>

                          <p>{finding.priority_reason}</p>

                          <p>Instances: {finding.instances_count}</p>

                         <p>
  <strong>Recommendation:</strong>{" "}
  {(finding.recommendation?.recommendation ||
    "No recommendation available.")
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .trim()}
</p>
                          <small>
                            Source: {finding.recommendation?.source || "Not available"}
                            {" — "}
                            Verification required:{" "}
                            {finding.recommendation?.verification_required
                              ? "Yes"
                              : "No"}
                          </small>

                          {finding.evidence?.length > 0 && (
                            <details>
                              <summary>View evidence</summary>

                              {finding.evidence.map((item, evidenceIndex) => (
                                <pre key={evidenceIndex}>{item}</pre>
                              ))}
                            </details>
                          )}
                        </div>
                      )
                    )}
                  </div>
                </>
              )}

              <h3>Historical Insights</h3>

              {assessmentInsights.historical_insights?.available ? (
                <>
                  <p>
                    Comparison type:{" "}
                    {assessmentInsights.historical_insights.comparison_type}
                  </p>

                  <div className="stats">
                    <div className="stat">
                      <span>New instances</span>
                      <strong>
                        {assessmentInsights.historical_insights.new_count}
                      </strong>
                    </div>

                    <div className="stat">
                      <span>Resolved instances</span>
                      <strong>
                        {assessmentInsights.historical_insights.resolved_count}
                      </strong>
                    </div>

                    <div className="stat">
                      <span>Still present</span>
                      <strong>
                        {assessmentInsights.historical_insights.still_present_count}
                      </strong>
                    </div>
                  </div>

                  <p>{assessmentInsights.historical_insights.message}</p>
                </>
              ) : (
                <p>
                  {assessmentInsights.historical_insights?.message ||
                    "Historical comparison unavailable."}
                </p>
              )}

              <h3>Assessment Limitations</h3>

              <ul>
                {(assessmentInsights.assessment_summary?.limitations || []).map(
                  (item, index) => (
                    <li key={index}>{item}</li>
                  )
                )}
              </ul>
            </>
          )}
        </section>
        {/* Scan History and Security Trends */}
        <section className="panel history-panel">
          <h2>Scan History & Security Trends</h2>

          <p>
            Review previous security scans and compare findings
            to track security improvements.
          </p>

          {historyLoading && <p>Loading scan history...</p>}

          {historyError && (
            <p className="history-error">{historyError}</p>
          )}

          <h3>Previous Scans</h3>

          {scanHistory.length === 0 ? (
            <p>No saved scans available yet.</p>
          ) : (
            <div className="history-list">
              {scanHistory.map((scan) => (
                <div className="history-item" key={scan.scan_id}>
                  <strong>Scan #{scan.scan_id}</strong>
                  <span>{scan.filename || "Unnamed report"}</span>
                  <small>
                    {new Date(scan.scan_time).toLocaleString()}
                  </small>
                </div>
              ))}
            </div>
          )}

          <h3>Compare Security Scans</h3>

          <div className="comparison-controls">
            <select
              value={selectedOldScanId}
              onChange={(event) =>
                setSelectedOldScanId(event.target.value)
              }
            >
              <option value="">Select Previous Scan</option>
              {scanHistory.map((scan) => (
                <option key={scan.scan_id} value={scan.scan_id}>
                  Scan #{scan.scan_id}
                </option>
              ))}
            </select>

            <select
              value={selectedNewScanId}
              onChange={(event) =>
                setSelectedNewScanId(event.target.value)
              }
            >
              <option value="">Select New Scan</option>
              {scanHistory.map((scan) => (
                <option key={scan.scan_id} value={scan.scan_id}>
                  Scan #{scan.scan_id}
                </option>
              ))}
            </select>

            <button
              onClick={handleCompareScans}
              disabled={historyLoading || scanHistory.length < 2}
            >
              Compare Scans
            </button>
          </div>

          {scanComparison && (
            <div className="comparison-results">
              <h3>Comparison Results</h3>

              <div className="stats">
                <div className="stat">
                  <span>New Findings</span>
                  <strong>{scanComparison.summary?.new ?? 0}</strong>
                </div>

                <div className="stat">
                  <span>Resolved Findings</span>
                  <strong>{scanComparison.summary?.resolved ?? 0}</strong>
                </div>

                <div className="stat">
                  <span>Still Present</span>
                  <strong>{scanComparison.summary?.still_present ?? 0}</strong>
                </div>
              </div>

              {[
                {
                  title: "New Findings",
                  items: scanComparison.new_findings || [],
                },
                {
                  title: "Resolved Findings",
                  items: scanComparison.resolved_findings || [],
                },
                {
                  title: "Still Present Findings",
                  items: scanComparison.still_present || [],
                },
              ].map((group) => (
                <div key={group.title}>
                  <h4>{group.title}</h4>

                  {group.items.length === 0 ? (
                    <p>No findings in this category.</p>
                  ) : (
                    <ul>
                      {group.items.map((finding, index) => (
                        <li key={`${group.title}-${finding.plugin_id}-${finding.url}-${index}`}>
                          <strong>{finding.name}</strong>
                          {" — "}
                          {finding.severity || "Unknown severity"}
                          <br />
                          <small>
                            {finding.method || "N/A"} {finding.url}
                          </small>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              ))}
            </div>
          )}
        {/* Security Trend Visualization */}
          <div className="trend-section">
            <h3>Security Trend Visualization</h3>

            {trendLoading && <p>Loading security trends...</p>}

            {trendError && (
              <p className="history-error">{trendError}</p>
            )}

            {!trendLoading && !trendError && securityTrends.length === 0 && (
              <p>No security trend data available yet.</p>
            )}

            {!trendLoading && securityTrends.length > 0 && (
              <div style={{ width: "100%", height: 320 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart
                    data={securityTrends.map((scan) => ({
                      scanLabel: `Scan #${scan.scan_id}`,
                      high: scan.severity_counts?.high ?? 0,
                      medium: scan.severity_counts?.medium ?? 0,
                      low: scan.severity_counts?.low ?? 0,
                      informational:
                        scan.severity_counts?.informational ?? 0,
                    }))}
                  >
                    <CartesianGrid strokeDasharray="3 3" />
                    <XAxis dataKey="scanLabel" />
                    <YAxis allowDecimals={false} />
                    <Tooltip />
                    <Legend />

                    <Line
                      type="monotone"
                      dataKey="high"
                      name="High"
                      stroke="#dc2626"
                      strokeWidth={2}
                    />

                    <Line
                      type="monotone"
                      dataKey="medium"
                      name="Medium"
                      stroke="#f59e0b"
                      strokeWidth={2}
                    />

                    <Line
                      type="monotone"
                      dataKey="low"
                      name="Low"
                      stroke="#16a34a"
                      strokeWidth={2}
                    />

                    <Line
                      type="monotone"
                      dataKey="informational"
                      name="Informational"
                      stroke="#2563eb"
                      strokeWidth={2}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </section>
        {/* Historical Risk-Priority Analytics */}
        <div className="trend-section">
          <h3>Historical Risk-Priority Trend</h3>
          <p>
            Tracks investigation-priority classifications across saved scans.
            These categories indicate review priority, not confirmed exploitability.
          </p>

          {!trendLoading && !trendError && securityTrends.length > 0 && (
            <>
              <div style={{ width: "100%", height: 320 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart
                    data={securityTrends.map((scan) => ({
                      scanLabel: `Scan #${scan.scan_id}`,
                      highPriority: scan.priority_counts?.high_priority ?? 0,
                      mediumPriority: scan.priority_counts?.medium_priority ?? 0,
                      lowPriority: scan.priority_counts?.low_priority ?? 0,
                      needsVerification: scan.priority_counts?.needs_verification ?? 0,
                      informationalReview: scan.priority_counts?.informational_review ?? 0,
                    }))}
                  >
                    <CartesianGrid strokeDasharray="3 3" />
                    <XAxis dataKey="scanLabel" />
                    <YAxis allowDecimals={false} />
                    <Tooltip />
                    <Legend />

                    <Line type="monotone" dataKey="highPriority" name="High Priority" stroke="#dc2626" strokeWidth={2} />
                    <Line type="monotone" dataKey="mediumPriority" name="Medium Priority" stroke="#f59e0b" strokeWidth={2} />
                    <Line type="monotone" dataKey="lowPriority" name="Low Priority" stroke="#16a34a" strokeWidth={2} />
                    <Line type="monotone" dataKey="needsVerification" name="Needs Verification" stroke="#9333ea" strokeWidth={2} />
                    <Line type="monotone" dataKey="informationalReview" name="Informational Review" stroke="#2563eb" strokeWidth={2} />
                  </LineChart>
                </ResponsiveContainer>
              </div>

              <h4>High-Priority Change Between Scans</h4>
              <div className="comparison-results">
                {securityTrends.map((scan) => (
                  <div className="stat" key={scan.scan_id}>
                    <span>Scan #{scan.scan_id}</span>
                    <strong>
                      {scan.high_priority_change === null
                        ? "Baseline"
                        : scan.high_priority_change > 0
                        ? `+${scan.high_priority_change}`
                        : scan.high_priority_change}
                    </strong>
                    <small>
                      {scan.high_priority_change_percent === null
                        ? "Percentage unavailable"
                        : `${scan.high_priority_change_percent}% change`}
                    </small>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>


        <section className="panel upload-panel">

          <h2>Upload ZAP Report</h2>
          <p>Select your OWASP ZAP JSON report to update the dashboard.</p>

          <input
            type="file"
            accept=".json,application/json"
            onChange={handleUpload}
            disabled={uploading}
          />

          {uploading && <p>Uploading report...</p>}
          {uploadMessage && <p>{uploadMessage}</p>}
        </section>
        {scanCoverage && (
          <section className="panel">
            <h2>Scan Coverage & Assessment Status</h2>

            <p>
              <strong>ZAP Version:</strong>{" "}
              {scanCoverage.report_version || "Unknown"}
            </p>

            <p>
              <strong>Report Generated:</strong>{" "}
              {scanCoverage.report_generated || "Unknown"}
            </p>

            <div className="stats">
              <div className="stat">
                <span>Spider URLs Discovered</span>
                <strong>
                  {scanCoverage.discovery?.spider_urls_discovered ?? "N/A"}
                </strong>
              </div>

              <div className="stat">
                <span>Endpoints Identified</span>
                <strong>
                  {scanCoverage.discovery?.endpoint_count ?? "N/A"}
                </strong>
              </div>

              <div className="stat">
                <span>Active Scan URLs</span>
                <strong>
                  {scanCoverage.active_scan?.urls_scanned ?? "N/A"}
                </strong>
              </div>

              <div className="stat">
                <span>Client Spider Failed Tasks</span>
                <strong>
                  {scanCoverage.client_spider?.failed_tasks ?? "N/A"}
                </strong>
              </div>

              <div className="stat">
                <span>ZAP Errors</span>
                <strong>
                  {scanCoverage.zap_diagnostics?.errors ?? "N/A"}
                </strong>
              </div>

              <div className="stat">
                <span>ZAP Warnings</span>
                <strong>
                  {scanCoverage.zap_diagnostics?.warnings ?? "N/A"}
                </strong>
              </div>
            </div>

            <h3>Assessment Limitations</h3>

            <p>
              This scan has limited coverage. Client-side spider tasks
              failed, and active scanning covered only 2 reported URLs.
              Discovered URLs and identified endpoints are different
              metrics and cannot be used directly to calculate a
              coverage percentage.
            </p>
          </section>
        )}


        <section className="panel">
          <h2>Security Findings</h2>

          <div className="filter-controls">
            <input
              type="text"
              placeholder="Search vulnerability..."
              value={searchTerm}
              onChange={(event) => setSearchTerm(event.target.value)}
            />

            <select
              value={severityFilter}
              onChange={(event) => setSeverityFilter(event.target.value)}
            >
              <option value="All">All Severities</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Informational">Informational</option>
            </select>
          </div>

          <button
            type="button"
            onClick={handleDownloadReport}
            disabled={findings.length === 0}
          >
            Download Security Report
          </button>

          {loading && <p>Loading findings...</p>}
          {error && <p className="error">{error}</p>}

          {!loading && !error && findings.length === 0 && (
            <p>No findings found in the report.</p>
          )}

          {!loading && !error && findings.length > 0 && (
            <div className="table-wrap">
              <table className="findings-table">
                <thead>
                  <tr>
                    <th>Vulnerability</th>
<th>Severity</th>
<th>Risk Priority</th>
<th>URL</th>
                    <th>Instances</th>
                    <th>Details</th>
                    <th>CWE</th>
                    <th>OWASP</th>
                    <th>AI Analysis</th>
                  </tr>
                </thead>

                <tbody>
                  {filteredFindings.map((item) => {
                    const findingKey = getFindingKey(item);
                    const instances = Array.isArray(item.instances)
                      ? item.instances
                      : [];

                    return (
                      <React.Fragment key={findingKey}>
                        <tr>
                          <td>
                            <strong>{item.name || "Unknown finding"}</strong>
                            <p className="evidence">
                              {item.evidence ||
                                item.description ||
                                "No evidence"}
                            </p>
                          </td>

                          <td>
                            <span
                              className={`badge ${(item.severity || "unknown").toLowerCase()}`}
                            >
                              {item.severity || "Unknown"}
                            </span>
                          </td>
                          <td>
  <span
    className={`badge priority-${String(
      item.risk_priority || "unknown"
    )
      .toLowerCase()
      .replace(/\s+/g, "-")}`}
    title={item.priority_reason || "No priority explanation available"}
  >
    {item.risk_priority || "Needs Verification"}
  </span>
</td>

                          <td className="url">
                            {instances.length > 0 ? (
                              <ul className="url-list">
                                {instances.map((instance, instanceIndex) => (
                                  <li key={instanceIndex}>
                                    {instance.url || "—"}
                                  </li>
                                ))}
                              </ul>
                            ) : (
                              item.url || "—"
                            )}
                          </td>

                          <td>
                            {item.instance_count ?? instances.length ?? 1}
                          </td>

                          <td>
                           <button
  className="details-toggle"
  type="button"
  aria-expanded={Boolean(
    expandedFindings[findingKey]
  )}
                              onClick={() => toggleFinding(findingKey)}
                            >
                              {expandedFindings[findingKey]
                                ? "Hide Details ▲"
                                : "View Instances ▼"}
                            </button>
                          </td>

                          <td>{item.cwe || "Not mapped"}</td>
                          <td>{item.owasp || "Not mapped"}</td>

                          <td>
                           <button
  className="ai-analyze-btn"
  type="button"
  disabled={Boolean(analyzing[findingKey])}
                              onClick={() =>
                                handleAnalyze(item, findingKey)
                              }
                            >
                              {analyzing[findingKey]
                                ? "Analyzing..."
                                : "Analyze with AI"}
                            </button>

                            {aiAnalysis[findingKey] && (
                              <div className="ai-result">
                                {aiAnalysis[findingKey]
                                  .split(/\n+/)
                                  .filter((line) => line.trim())
                                  .map((line, lineIndex) => {
                                    const text = line
                                      .replace(/^#{1,6}\s*/, "")
                                      .replace(/\*\*/g, "")
                                      .replace(/^\*\s+/, "")
                                      .replace(/^-\s+/, "")
                                      .trim();

                                    const isHeading =
                                      /^(\d+\.\s*)?(what the finding means|its possible impact|possible impact|how to fix it)/i.test(
                                        text
                                      );

                                    return isHeading ? (
                                      <h4 key={lineIndex}>{text}</h4>
                                    ) : (
                                      <p key={lineIndex}>{text}</p>
                                    );
                                  })}
                              </div>
                            )}
                          </td>
                        </tr>

                        {expandedFindings[findingKey] && (
                          <tr className="details-row">
                            <td colSpan={8}>
                              <div className="instance-details">
                                <h3>Instance Details</h3>

                                {instances.length === 0 ? (
                                  <p>
                                    No individual instance details were
                                    included in this finding.
                                  </p>
                                ) : (
                                  instances.map((instance, instanceIndex) => (
                                    <div
                                      key={instanceIndex}
                                      className="instance-detail"
                                    >
                                      <h4>Instance {instanceIndex + 1}</h4>

                                      <p>
                                        <strong>URL:</strong>{" "}
                                        {instance.url || "Not available"}
                                      </p>
                                      <p>
                                        <strong>Evidence:</strong>{" "}
                                        {instance.evidence || "Not available"}
                                      </p>
                                      <p>
                                        <strong>HTTP Method:</strong>{" "}
                                        {instance.method || "Not available"}
                                      </p>
                                      <p>
                                        <strong>Parameter:</strong>{" "}
                                        {instance.parameter || "Not available"}
                                      </p>
                                      <p>
                                        <strong>Attack:</strong>{" "}
                                        {instance.attack || "Not available"}
                                      </p>

                                      <p>
                                        <strong>Request:</strong>
                                      </p>
                                      <pre>
                                        {instance.request || "Not available"}
                                      </pre>

                                      <p>
                                        <strong>Response:</strong>
                                      </p>
                                      <pre>
                                        {instance.response || "Not available"}
                                      </pre>
                                    </div>
                                  ))
                                )}
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <footer>KAVACH · AI Hypothesizes. Evidence Confirms.</footer>
      </main>
    </div>
  );
}

export default App;