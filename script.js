let overallChart = null;
let categoryChart = null;

const PHISHING_KEYWORDS = [
  "urgent",
  "verify your account",
  "account suspended",
  "reset password",
  "unusual activity",
  "click here",
  "login now",
  "confirm your identity",
  "security alert",
  "limited time",
  "update your information"
];

const SUSPICIOUS_TLDS = [".xyz", ".top", ".shop", ".ru", ".cn"];

const FREE_EMAIL_DOMAINS = ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com"];

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("analyzeBtn").addEventListener("click", analyzeEmail);
  document.getElementById("copyReportBtn").addEventListener("click", copyReportToClipboard);
  document.getElementById("downloadPdfBtn").addEventListener("click", downloadReportPDF);

  document.querySelectorAll(".accordion-header").forEach((header) => {
    header.addEventListener("click", () => {
      const targetId = header.getAttribute("data-target");
      const body = document.getElementById(targetId);
      const isOpen = body.classList.contains("open");

      document.querySelectorAll(".accordion-body").forEach((b) => {
        b.classList.remove("open");
        b.style.maxHeight = null;
      });
      document.querySelectorAll(".accordion-header").forEach((h) =>
        h.classList.remove("open")
      );

      if (!isOpen) {
        header.classList.add("open");
        body.classList.add("open");
        body.style.maxHeight = body.scrollHeight + "px";
      }
    });
  });
});

async function analyzeEmail() {
  const emailText = document.getElementById("emailInput").value || "";
  const headerText = document.getElementById("headerInput").value || "";

  if (!emailText.trim() && !headerText.trim()) {
    alert("Please paste at least an email body or some headers to analyze.");
    return;
  }

  resetResultsUI();

  await runSandboxSimulation();

  const analysis = performAnalysis(emailText, headerText);

  renderRiskSummary(analysis);
  renderLinkResults(analysis);
  renderHeaderResults(analysis);
 renderFormattingResults(analysis.formattingAnalysis);


  renderHeatmap(emailText, analysis.keywordHits);
  renderCharts(analysis);

  const firstHeader = document.querySelector(".accordion-header");
  if (firstHeader) firstHeader.click();
}

function runSandboxSimulation() {
  return new Promise((resolve) => {
    const sandboxStepsEl = document.getElementById("sandboxSteps");
    const progressEl = document.getElementById("sandboxProgress");

    sandboxStepsEl.innerHTML = "";

    const steps = [
      "Initializing sandbox environment...",
      "Scanning links and domains...",
      "Analyzing email headers...",
      "Evaluating sender authenticity...",
      "Inspecting content and formatting...",
      "Computing overall phishing risk score..."
    ];

    steps.forEach((step) => {
      const li = document.createElement("li");
      li.innerHTML = `<span class="dot"></span><span>${step}</span>`;
      sandboxStepsEl.appendChild(li);
    });

    const stepItems = sandboxStepsEl.querySelectorAll("li");
    let currentStep = 0;
    let progress = 0;

    const interval = setInterval(() => {
      if (currentStep < stepItems.length) {
        if (currentStep > 0) stepItems[currentStep - 1].classList.add("done");
        stepItems[currentStep].classList.add("active");
      }

      progress += 100 / (steps.length + 1);
      progressEl.style.width = Math.min(Math.round(progress), 100) + "%";

      currentStep++;
      if (currentStep > steps.length) {
        clearInterval(interval);
        stepItems.forEach((li) => li.classList.add("done"));
        resolve();
      }
    }, 450); 
  });
}

function performAnalysis(emailText, headerText) {
  const linkAnalysis = analyzeLinksAndDomains(emailText);
  const headerAnalysis = analyzeHeadersAndSender(headerText, emailText);
  const formattingAnalysis = analyzeFormatting(emailText);

  const totalRisk =
    linkAnalysis.risk +
    headerAnalysis.risk +
    formattingAnalysis.risk;

  const riskPercent = Math.min(99, totalRisk * 7);

  const categoryRisk = {
    Links: linkAnalysis.risk,
    Headers: headerAnalysis.risk,
    Formatting: formattingAnalysis.risk
  };

  const keywordHits = formattingAnalysis.keywordHits;

  return {
    totalRisk,
    riskPercent,
    categoryRisk,
    linkAnalysis,
    headerAnalysis,
    formattingAnalysis,
    keywordHits
  };
}

function analyzeLinksAndDomains(emailText) {
  const linkResults = [];
  let risk = 0;

  const urlRegex = /(https?:\/\/[^\s<>"')]+)/gi;
  const links = emailText.match(urlRegex) || [];

  const tempDiv = document.createElement("div");
  tempDiv.innerHTML = emailText;
  const anchors = Array.from(tempDiv.querySelectorAll("a"));

  anchors.forEach((a) => {
    const text = (a.textContent || "").trim();
    const href = a.getAttribute("href") || "";
    if (!href) return;
    if (text && !href.includes(text) && !text.startsWith("http")) {
      linkResults.push({
        severity: "danger",
        title: "Mismatched link text vs destination URL",
        detail: `Text: "${text}" – URL: ${href}`
      });
      risk += 3;
    }
  });

  links.forEach((rawUrl) => {
    let localRisk = 0;
    const reasons = [];

    const url = rawUrl.trim();

    if (url.startsWith("http://")) {
      localRisk += 1;
      reasons.push("Insecure protocol (HTTP instead of HTTPS).");
    }

    let host = null;
    try {
      const u = new URL(url);
      host = u.host.toLowerCase();
    } catch {
    }

    if (host) {
      if (url.length > 50) {
        localRisk += 1;
        reasons.push("Unusually long URL.");
      }

      const parts = host.split(".");
      if (parts.length > 3) {
        localRisk += 2;
        reasons.push("Too many subdomains in host name.");
      }

      if (SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
        localRisk += 2;
        reasons.push("Suspicious top-level domain.");
      }

      if (/[a-zA-Z](0|1|3|5|7)[a-zA-Z]/.test(host)) {
        localRisk += 1;
        reasons.push("Domain contains numbers where letters are expected.");
      }

      if (host.includes("paypal") && !host.endsWith("paypal.com")) {
        localRisk += 3;
        reasons.push("Domain uses 'paypal' but is not the official paypal.com.");
      }
      if (host.includes("facebook") && !host.endsWith("facebook.com")) {
        localRisk += 3;
        reasons.push("Domain uses 'facebook' but is not the official facebook.com.");
      }
      if (host.includes("microsoft") && !host.endsWith("microsoft.com")) {
        localRisk += 3;
        reasons.push("Domain uses 'microsoft' but is not the official microsoft.com.");
      }

      const lowerUrl = url.toLowerCase();
      ["login", "verify", "secure", "update"].forEach((kw) => {
        if (lowerUrl.includes(kw)) {
          localRisk += 2;
          reasons.push(`URL contains keyword: "${kw}".`);
        }
      });
    }

    if (localRisk > 0) {
      risk += localRisk;
      linkResults.push({
        severity: localRisk >= 5 ? "danger" : "warning",
        title: "Suspicious link detected",
        detail: `${url}\nReasons: ${reasons.join(" ")}`
      });
    }
  });

  return {
    risk,
    linkResults,
    totalLinks: links.length
  };
}

function analyzeHeadersAndSender(headerText, emailText) {
  if (!headerText.trim()) {
    return {
      risk: 0,
      headerResults: [
        {
          severity: "info",
          title: "No headers provided",
          detail: "For deeper analysis, paste the raw email headers."
        }
      ]
    };
  }

  const headerResults = [];
  let risk = 0;

  const fromMatch = headerText.match(/^From:\s*(.+)$/im);
  const replyMatch = headerText.match(/^Reply-To:\s*(.+)$/im);
  const returnPathMatch = headerText.match(/^Return-Path:\s*(.+)$/im);
  const messageIdMatch = headerText.match(/^Message-ID:\s*(.+)$/im);
  const receivedLines = headerText.match(/^Received:.*$/gim) || [];
  const spfMatch = headerText.match(/spf=([a-zA-Z]+)/i);

  const emailRegex = /[\w.\-]+@[\w.\-]+\.\w+/g;

  const fromEmail = fromMatch ? (fromMatch[1].match(emailRegex) || [null])[0] : null;
  const replyEmail = replyMatch ? (replyMatch[1].match(emailRegex) || [null])[0] : null;
  const returnEmail = returnPathMatch ? (returnPathMatch[1].match(emailRegex) || [null])[0] : null;

  const getDomain = (addr) => (addr ? addr.split("@")[1].toLowerCase() : null);

  const fromDomain = getDomain(fromEmail);
  const replyDomain = getDomain(replyEmail);
  const returnDomain = getDomain(returnEmail);

  if (fromDomain && FREE_EMAIL_DOMAINS.includes(fromDomain)) {
    headerResults.push({
      severity: "warning",
      title: "Free email provider used as sender",
      detail: `Sender domain ${fromDomain} may be suspicious for an official message.`
    });
    risk += 1;
  }

  if (fromDomain && replyDomain && fromDomain !== replyDomain) {
    headerResults.push({
      severity: "danger",
      title: "Reply-To domain differs from From domain",
      detail: `From: ${fromEmail} | Reply-To: ${replyEmail}`
    });
    risk += 3;
  }

  if (fromDomain && returnDomain && fromDomain !== returnDomain) {
    headerResults.push({
      severity: "danger",
      title: "Return-Path domain differs from From domain",
      detail: `From: ${fromEmail} | Return-Path: ${returnEmail}`
    });
    risk += 3;
  }

  if (!messageIdMatch) {
    headerResults.push({
      severity: "warning",
      title: "Missing Message-ID header",
      detail: "Legitimate emails usually include a Message-ID header."
    });
    risk += 1;
  }

  const ipRegex = /\b\d{1,3}(\.\d{1,3}){3}\b/g;
  const ips = [];
  receivedLines.forEach((line) => {
    const matches = line.match(ipRegex) || [];
    matches.forEach((ip) => ips.push(ip));
  });
  if (ips.length > 0) {
    headerResults.push({
      severity: "info",
      title: "Sender IP addresses found in Received headers",
      detail: `IPs: ${Array.from(new Set(ips)).join(", ")} (review if expected)`
    });
  }

  if (spfMatch) {
    const status = spfMatch[1].toLowerCase();
    if (status === "fail" || status === "softfail") {
      headerResults.push({
        severity: "danger",
        title: "SPF result indicates failure",
        detail: `SPF appears as "${spfMatch[0]}".`
      });
      risk += 3;
    } else {
      headerResults.push({
        severity: "info",
        title: "SPF result present",
        detail: `Found SPF indication: "${spfMatch[0]}".`
      });
    }
  }

  if (fromMatch && fromEmail) {
    const fromLine = fromMatch[1].toLowerCase();
    if (fromLine.includes("paypal") && (!fromDomain || !fromDomain.endsWith("paypal.com"))) {
      headerResults.push({
        severity: "danger",
        title: "Brand name mismatch in From header (PayPal)",
        detail: `From: ${fromMatch[1]}`
      });
      risk += 3;
    }
    if (fromLine.includes("microsoft") && (!fromDomain || !fromDomain.endsWith("microsoft.com"))) {
      headerResults.push({
        severity: "danger",
        title: "Brand name mismatch in From header (Microsoft)",
        detail: `From: ${fromMatch[1]}`
      });
      risk += 3;
    }
    if (fromLine.includes("facebook") && (!fromDomain || !fromDomain.endsWith("facebook.com"))) {
      headerResults.push({
        severity: "danger",
        title: "Brand name mismatch in From header (Facebook)",
        detail: `From: ${fromMatch[1]}`
      });
      risk += 3;
    }
  }

  if (!headerResults.length) {
    headerResults.push({
      severity: "info",
      title: "No obvious header anomalies detected",
      detail: "Note: this is a simple pattern-based check, not a full email authentication engine."
    });
  }

  return {
    risk,
    headerResults
  };
}

function analyzeFormatting(emailText) {
  const results = [];
  let risk = 0;

  const text = emailText || "";
  const lower = text.toLowerCase();

  const exclamations = (text.match(/!/g) || []).length;
  if (exclamations > 5) {
    results.push({
      severity: "warning",
      title: "Excessive use of exclamation marks",
      detail: `Found ${exclamations} exclamation marks in the email.`
    });
    risk += 1;
  }

  const words = text.split(/\s+/);
  const allCapsWords = words.filter((w) => w.length >= 4 && w === w.toUpperCase() && /[A-Z]/.test(w));
  if (allCapsWords.length > 3) {
    results.push({
      severity: "warning",
      title: "Aggressive tone / many ALL CAPS words",
      detail: `Examples: ${allCapsWords.slice(0, 5).join(", ")}`
    });
    risk += 1;
  }

  const suspiciousSignatures = ["it support team", "security team", "account team", "verification team"];
  suspiciousSignatures.forEach((sig) => {
    if (lower.includes(sig)) {
      results.push({
        severity: "warning",
        title: "Generic / suspicious signature",
        detail: `Signature phrase found: "${sig}".`
      });
      risk += 1;
    }
  });

  const keywordHits = {};
  PHISHING_KEYWORDS.forEach((kw) => {
    const pattern = new RegExp(escapeRegExp(kw), "gi");
    const matches = text.match(pattern);
    if (matches && matches.length > 0) {
      keywordHits[kw] = matches.length;
      results.push({
        severity: "warning",
        title: "Phishing keyword detected",
        detail: `"${kw}" appears ${matches.length} time(s) in the email.`
      });
      risk += 1;
    }
  });

  if (!results.length) {
    results.push({
      severity: "info",
      title: "No suspicious formatting patterns detected",
      detail: "Basic checks for exclamation marks, all-caps words, and generic signatures did not show anomalies."
    });
  }

  return {
    risk,
    formatResults: results,
    keywordHits
  };
}

function resetResultsUI() {
  document.getElementById("riskPercent").textContent = "0%";
  const label = document.getElementById("riskLabel");
  label.textContent = "Low";
  label.className = "badge badge-low";

  document.getElementById("riskText").textContent =
    "Analyzing... please wait for the sandbox simulation to finish.";

  document.getElementById("linkResults").innerHTML = "";
  document.getElementById("headerResults").innerHTML = "";
  document.getElementById("formatResults").innerHTML = "";
  document.getElementById("heatmapOutput").innerHTML = "";

  if (overallChart) {
    overallChart.destroy();
    overallChart = null;
  }
  if (categoryChart) {
    categoryChart.destroy();
    categoryChart = null;
  }
}

function renderRiskSummary(analysis) {
  const p = Math.round(analysis.riskPercent);
  document.getElementById("riskPercent").textContent = p + "%";

  const label = document.getElementById("riskLabel");
  label.classList.remove("badge-low", "badge-medium", "badge-high");

  let levelText = "Low";
  if (p >= 70) {
    levelText = "High";
    label.classList.add("badge-high");
  } else if (p >= 35) {
    levelText = "Medium";
    label.classList.add("badge-medium");
  } else {
    label.classList.add("badge-low");
  }
  label.textContent = levelText;

  let description =
    "Low risk score based on the current indicators. Still, always verify unexpected emails from unknown senders.";
  if (levelText === "Medium") {
    description =
      "Medium risk: several suspicious indicators were found. Handle this email with caution and verify with the organization through known channels.";
  } else if (levelText === "High") {
    description =
      "High risk: multiple phishing-like indicators have been detected. Do not click links or provide any information.";
  }
  document.getElementById("riskText").textContent = description;
}

function renderLinkResults(analysis) {
  const container = document.getElementById("linkResults");
  container.innerHTML = "";
  const { linkResults, totalLinks } = analysis.linkAnalysis;

  if (totalLinks > 0) {
    const info = document.createElement("div");
    info.className = "result-item";
    info.innerHTML = `<span class="tag tag-info">Info</span>
      <span class="result-detail">Total links found in email: ${totalLinks}</span>`;
    container.appendChild(info);
  }

  if (!linkResults.length) {
    const item = document.createElement("div");
    item.className = "result-item";
    item.innerHTML = `<span class="tag tag-info">Info</span>
      <span class="result-detail">No suspicious link patterns detected by the current rules.</span>`;
    container.appendChild(item);
    return;
  }

  linkResults.forEach((res) => {
    const item = document.createElement("div");
    item.className = "result-item";
    const tagClass = res.severity === "danger" ? "tag-danger" : "tag-warning";
    const label = res.severity === "danger" ? "High" : "Warn";
    item.innerHTML = `<span class="tag ${tagClass}">${label}</span>
      <strong>${res.title}</strong><br/>
      <span class="result-detail">${res.detail.replace(/\n/g, "<br/>")}</span>`;
    container.appendChild(item);
  });
}

function renderHeaderResults(analysis) {
  const container = document.getElementById("headerResults");
  container.innerHTML = "";
  const { headerResults } = analysis.headerAnalysis;

  headerResults.forEach((res) => {
    const item = document.createElement("div");
    item.className = "result-item";
    let tagClass = "tag-info";
    let label = "Info";
    if (res.severity === "danger") {
      tagClass = "tag-danger";
      label = "High";
    } else if (res.severity === "warning") {
      tagClass = "tag-warning";
      label = "Warn";
    }
    item.innerHTML = `<span class="tag ${tagClass}">${label}</span>
      <strong>${res.title}</strong><br/>
      <span class="result-detail">${res.detail}</span>`;
    container.appendChild(item);
  });
}

function renderFormattingResults(formattingAnalysis) {
  const container = document.getElementById("formatResults");
  container.innerHTML = "";

  const { formatResults } = formattingAnalysis;

  formatResults.forEach((res) => {
    const item = document.createElement("div");
    item.className = "result-item";
    let tagClass = "tag-info";
    let label = "Info";

    if (res.severity === "danger") {
      tagClass = "tag-danger";
      label = "High";
    } else if (res.severity === "warning") {
      tagClass = "tag-warning";
      label = "Warn";
    }

    item.innerHTML = `<span class="tag ${tagClass}">${label}</span>
      <strong>${res.title}</strong><br/>
      <span class="result-detail">${res.detail}</span>`;
    container.appendChild(item);
  });
}


function renderHeatmap(emailText, keywordHits) {
  const container = document.getElementById("heatmapOutput");
  let text = emailText || "";

  const entries = Object.entries(keywordHits || {}).sort((a, b) => b[1] - a[1]);


  entries.forEach(([kw], index) => {
    const cls =
      index === 0 ? "heat-high" : index <= 2 ? "heat-medium" : "heat-low";
    const regex = new RegExp(escapeRegExp(kw), "gi");
    text = text.replace(regex, (m) => `<span class="${cls}">${m}</span>`);
  });

  container.innerHTML = text || "<span class='result-detail'>No content provided.</span>";
}

function renderCharts(analysis) {
  const overallCtx = document.getElementById("overallChart").getContext("2d");
  const categoryCtx = document.getElementById("categoryChart").getContext("2d");

  if (overallChart) overallChart.destroy();
  if (categoryChart) categoryChart.destroy();

  overallChart = new Chart(overallCtx, {
    type: "doughnut",
    data: {
      labels: ["Risk", "Safe"],
      datasets: [
        {
          data: [analysis.riskPercent, 100 - analysis.riskPercent],
          borderWidth: 0
        }
      ]
    },
    options: {
      plugins: {
        legend: { display: false }
      },
      cutout: "68%"
    }
  });

  const cats = analysis.categoryRisk;
  categoryChart = new Chart(categoryCtx, {
    type: "bar",
    data: {
      labels: Object.keys(cats),
      datasets: [
        {
          data: Object.values(cats),
          borderWidth: 1
        }
      ]
    },
    options: {
      plugins: {
        legend: { display: false }
      },
      scales: {
        x: {
          ticks: { color: "#9ca3af" },
          grid: { display: false }
        },
        y: {
          ticks: { color: "#9ca3af" },
          grid: { color: "#111827" }
        }
      }
    }
  });
}

function buildTextReport() {
  const emailText = document.getElementById("emailInput").value || "";
  const headerText = document.getElementById("headerInput").value || "";

  const riskPercent = document.getElementById("riskPercent").textContent || "0%";
  const riskLabel = document.getElementById("riskLabel").textContent || "Low";
  const riskExplanation = document.getElementById("riskText").textContent || "";

  const linkHtml = document.getElementById("linkResults").innerText;
  const headerHtml = document.getElementById("headerResults").innerText;
  const formatHtml = document.getElementById("formatResults").innerText;

  return [
    "Phishing Email Analyzer Report",
    "================================",
    "",
    `Overall Risk: ${riskPercent} (${riskLabel})`,
    riskExplanation,
    "",
    "---- Links & Domains ----",
    linkHtml,
    "",
    "---- Headers & Sender ----",
    headerHtml,
    "",
    "---- Content & Formatting ----",
    formatHtml,
    "",
    "---- Raw Email Body ----",
    emailText,
    "",
    "---- Raw Headers (if provided) ----",
    headerText
  ].join("\n");
}

function copyReportToClipboard() {
  const report = buildTextReport();
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard
      .writeText(report)
      .then(() => alert("Report copied to clipboard."))
      .catch(() =>
        alert("Unable to copy using Clipboard API. Try manually from the PDF report.")
      );
  } else {
    alert("Clipboard API not available in this browser.");
  }
}

function downloadReportPDF() {
  const report = buildTextReport();
  const { jsPDF } = window.jspdf || {};
  if (!jsPDF) {
    alert("jsPDF library not loaded. Check your internet connection.");
    return;
  }

  const doc = new jsPDF({ unit: "pt", format: "a4" });

  doc.setFont("helvetica", "bold");
  doc.setFontSize(16);
  doc.text("Phishing Email Analyzer Report", 40, 50);

  doc.setFont("helvetica", "normal");
  doc.setFontSize(11);
  const lines = doc.splitTextToSize(report, 515);
  doc.text(lines, 40, 80);

  const canvas = document.getElementById("categoryChart");
  if (canvas) {
    const imgData = canvas.toDataURL("image/png");
    doc.addPage();
    doc.setFontSize(14);
    doc.text("Indicators by Category (Chart)", 40, 40);
    doc.addImage(imgData, "PNG", 60, 60, 480, 260);
  }

  doc.save("phishing_email_report.pdf");
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
