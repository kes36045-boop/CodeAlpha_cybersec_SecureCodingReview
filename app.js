"use strict";

const examples = {
  python: `from flask import request
import sqlite3
import subprocess

DB = sqlite3.connect("app.db")
API_SECRET = "sk_live_demo_key_12345"

def search_users():
    name = request.args.get("name", "")
    return DB.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall()

def render_preview(user_input):
    return eval(user_input)

def convert_file(filename):
    subprocess.run("convert " + filename, shell=True)
`,
  javascript: `const express = require("express");
const { exec } = require("child_process");
const app = express();
const API_SECRET = "sk_live_demo_key_12345";

app.get("/users", async (req, res) => {
  const users = await db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");
  res.send("<h1>" + req.query.name + "</h1>");
});

app.post("/preview", (req, res) => {
  res.send(eval(req.body.template));
});

app.get("/convert", (req, res) => {
  exec("convert " + req.query.file, (err, output) => res.send(output));
});
`,
};

const rules = {
  python: [
    {
      id: "py-sql-format", severity: "critical", category: "Injection · CWE-89",
      title: "SQL query built with string formatting",
      pattern: /(?:execute|executemany)\s*\(.*(?:%s|\.format\s*\(|f["']|%\s*(?:\(|[a-zA-Z_])|["'][^"']*["']\s*\+)/i,
      explanation: "User-controlled values appear to be interpolated into a SQL statement. An attacker may alter the query's structure and access or modify data.",
      recommendation: "Use parameterized queries (for example, cursor.execute(\"SELECT … WHERE name = ?\", (name,))). Never build SQL by concatenating or formatting untrusted values.",
      cwe: "CWE-89",
    },
    {
      id: "py-eval", severity: "critical", category: "Code execution · CWE-95",
      pattern: /\b(?:eval|exec)\s*\(/,
      title: "Dynamic code execution",
      explanation: "eval() or exec() executes a string as code. If any part of that string can be influenced by a user, this can lead to arbitrary code execution.",
      recommendation: "Remove dynamic evaluation. Parse input as data with a strict schema or use a safe, purpose-built parser for the expected format.",
      cwe: "CWE-95",
    },
    {
      id: "py-secret", severity: "high", category: "Secrets management · CWE-798",
      pattern: /\b[\w-]*(?:api[_-]?key|secret|password|token|access[_-]?key)\b\s*=\s*["'][^"'\s]{6,}["']/i,
      title: "Possible hard-coded credential",
      explanation: "A credential-like value is assigned directly in source. Committed secrets can be exposed through source control, logs, or packaged releases.",
      recommendation: "Revoke and rotate any real exposed credential. Load secrets from a managed secret store or environment at runtime; keep secret values out of source control.",
      cwe: "CWE-798",
    },
    {
      id: "py-shell", severity: "high", category: "Command injection · CWE-78",
      pattern: /\b(?:subprocess\.(?:run|call|Popen|check_output)\s*\([^)]*shell\s*=\s*True|os\.system\s*\()/i,
      title: "Shell command uses unsafe execution",
      explanation: "Shell-enabled process execution or os.system() can interpret shell metacharacters in data. Risk is elevated when command arguments include user-controlled values.",
      recommendation: "Use subprocess.run() with a list of arguments and shell=False (the default). Validate each argument against an allowlist and avoid passing user input to a shell.",
      cwe: "CWE-78",
    },
    {
      id: "py-pickle", severity: "critical", category: "Unsafe deserialization · CWE-502",
      pattern: /\bpickle\.(?:loads?|Unpickler)\s*\(/,
      title: "Potentially unsafe pickle deserialization",
      explanation: "Unpickling untrusted or tampered data can execute code during deserialization.",
      recommendation: "Never unpickle data from untrusted sources. Prefer JSON or another non-executable format, and authenticate data before processing.",
      cwe: "CWE-502",
    },
    {
      id: "py-yaml", severity: "high", category: "Unsafe deserialization · CWE-502",
      pattern: /\byaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)/,
      title: "YAML loaded without a safe loader",
      explanation: "The default YAML loader may construct arbitrary Python objects from crafted documents.",
      recommendation: "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader) for untrusted YAML input.",
      cwe: "CWE-502",
    },
  ],
  javascript: [
    {
      id: "js-eval", severity: "critical", category: "Code execution · CWE-95",
      pattern: /\b(?:eval\s*\(|new\s+Function\s*\()/,
      title: "Dynamic code execution",
      explanation: "eval() and Function() compile and execute strings as code. User-controlled input can become arbitrary JavaScript execution.",
      recommendation: "Remove dynamic evaluation. Treat input as data, validate it against an expected schema, and use a safe parser or explicit operation mapping.",
      cwe: "CWE-95",
    },
    {
      id: "js-sql", severity: "critical", category: "Injection · CWE-89",
      pattern: /(?:query|execute)\s*\(\s*[`"'][^;]*(?:\$\{|["']\s*\+|%\s*s)/i,
      title: "SQL query may include interpolated input",
      explanation: "A SQL query appears to be constructed using string interpolation or concatenation. If a value is user-controlled, it may alter the query.",
      recommendation: "Use your database driver's parameterized query API (for example, query(\"… WHERE id = ?\", [id])). Keep values separate from SQL syntax.",
      cwe: "CWE-89",
    },
    {
      id: "js-html", severity: "high", category: "Cross-site scripting · CWE-79",
      pattern: /\.innerHTML\s*=|\.insertAdjacentHTML\s*\(|(?:res|response)\.send\s*\(\s*["'`][^;]*(?:\+|\$\{)/i,
      title: "HTML inserted through an unsafe DOM sink",
      explanation: "Assigning strings to innerHTML or insertAdjacentHTML parses them as markup. Untrusted values can inject executable HTML or script.",
      recommendation: "Use textContent for plain text and safe DOM construction methods. If HTML is essential, sanitize with a maintained allowlist sanitizer immediately before insertion.",
      cwe: "CWE-79",
    },
    {
      id: "js-secret", severity: "high", category: "Secrets management · CWE-798",
      pattern: /\b[\w-]*(?:api[_-]?key|secret|password|token|access[_-]?key)\b\s*[:=]\s*["'`][^"'`\s]{6,}["'`]/i,
      title: "Possible hard-coded credential",
      explanation: "A credential-like value is assigned directly in source. Client-side secrets are especially easy to extract from shipped code.",
      recommendation: "Revoke and rotate any real exposed credential. Store server credentials in a managed secret store and never ship private keys or tokens to browsers.",
      cwe: "CWE-798",
    },
    {
      id: "js-shell", severity: "high", category: "Command injection · CWE-78",
      pattern: /\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*(?:[`'"]|[a-zA-Z_$])/,
      title: "Shell command constructed dynamically",
      explanation: "A process execution call appears to receive a command string. If user-controlled data is included, shell metacharacters may alter the command.",
      recommendation: "Avoid shell command construction. Prefer spawn/execFile with a fixed executable and separate argument array; validate arguments against a strict allowlist.",
      cwe: "CWE-78",
    },
    {
      id: "js-weak-hash", severity: "medium", category: "Cryptography · CWE-328",
      pattern: /(?:createHash|createHmac)\s*\(\s*["'](?:md5|sha1)["']/i,
      title: "Weak hash algorithm",
      explanation: "MD5 and SHA-1 are collision-broken and should not be used where collision resistance or integrity matters.",
      recommendation: "For file integrity, prefer SHA-256 or stronger. For passwords, use a dedicated password-hashing function such as Argon2id, scrypt, or bcrypt with per-password salts.",
      cwe: "CWE-328",
    },
  ],
};

const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
const elements = {
  language: document.querySelector("#language"),
  appType: document.querySelector("#appType"),
  projectName: document.querySelector("#projectName"),
  code: document.querySelector("#codeInput"),
  lines: document.querySelector("#lineNumbers"),
  fileLabel: document.querySelector("#fileLabel"),
  fileIcon: document.querySelector("#fileIcon"),
  languageLabel: document.querySelector("#languageLabel"),
  lineCount: document.querySelector("#lineCount"),
  analyze: document.querySelector("#analyzeButton"),
  empty: document.querySelector("#emptyState"),
  results: document.querySelector("#resultsContent"),
  title: document.querySelector("#resultsTitle"),
  download: document.querySelector("#downloadReport"),
  filter: document.querySelector("#severityFilter"),
  list: document.querySelector("#findingList"),
  clean: document.querySelector("#cleanState"),
};
let latestFindings = null;
let latestContext = null;

function updateEditorMeta() {
  const language = elements.language.value;
  const codeLines = elements.code.value.split("\n");
  elements.lines.textContent = codeLines.map((_, index) => String(index + 1)).join("\n");
  const lineTotal = elements.code.value ? codeLines.length : 0;
  elements.lineCount.textContent = `${lineTotal} ${lineTotal === 1 ? "line" : "lines"}`;
  elements.fileLabel.textContent = language === "python" ? "sample.py" : "sample.js";
  elements.fileIcon.textContent = language === "python" ? "Py" : "JS";
  elements.languageLabel.textContent = language.toUpperCase();
}

function makeFinding(rule, lineNumber, sourceLine) {
  return {
    id: `${rule.id}-${lineNumber}`,
    severity: rule.severity,
    category: rule.category,
    title: rule.title,
    line: lineNumber,
    evidence: sourceLine.trim().slice(0, 180),
    explanation: rule.explanation,
    recommendation: rule.recommendation,
    cwe: rule.cwe,
  };
}

function analyze(source, language) {
  const findings = [];
  const lines = source.split(/\r?\n/);
  for (const rule of rules[language]) {
    lines.forEach((line, index) => {
      if (rule.pattern.test(line)) findings.push(makeFinding(rule, index + 1, line));
    });
  }
  return findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity] || a.line - b.line);
}

function appendText(parent, tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.textContent = text;
  parent.append(element);
  return element;
}

function createFindingCard(finding) {
  const details = document.createElement("details");
  details.className = `finding-card severity-${finding.severity}`;
  const summary = document.createElement("summary");
  summary.className = "finding-summary";
  appendText(summary, "span", "severity-bar", "");
  appendText(summary, "span", "severity-tag", finding.severity);
  const main = appendText(summary, "span", "finding-main", "");
  appendText(main, "strong", "", finding.title);
  const meta = appendText(main, "span", "finding-meta", "");
  appendText(meta, "span", "", `Line ${finding.line}`);
  appendText(meta, "span", "", finding.category);
  appendText(summary, "span", "finding-chevron", "⌄");
  details.append(summary);

  const body = appendText(details, "div", "finding-body", "");
  appendText(body, "h4", "", "Why this matters");
  appendText(body, "p", "", finding.explanation);
  if (finding.evidence) {
    appendText(body, "h4", "", "Code evidence");
    appendText(body, "code", "code-evidence", finding.evidence);
  }
  appendText(body, "h4", "", "Recommended remediation");
  const recommendation = appendText(body, "p", "recommendation", "");
  const prefix = document.createElement("strong");
  prefix.textContent = "Fix: ";
  recommendation.append(prefix, document.createTextNode(finding.recommendation));
  return details;
}

function renderFindings() {
  const selectedSeverity = elements.filter.value;
  const visible = latestFindings.filter(item => selectedSeverity === "all" || item.severity === selectedSeverity);
  elements.list.replaceChildren(...visible.map(createFindingCard));
  elements.clean.classList.toggle("hidden", visible.length !== 0);
  document.querySelector("#findingCount").textContent = String(visible.length);
}

function displayResults(findings) {
  latestFindings = findings;
  elements.empty.classList.add("hidden");
  elements.results.classList.remove("hidden");
  elements.download.disabled = false;
  elements.title.textContent = findings.length ? "Review complete — findings to address" : "Review complete — no patterns detected";

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  findings.forEach(finding => counts[finding.severity]++);
  document.querySelector("#criticalCount").textContent = String(counts.critical);
  document.querySelector("#highCount").textContent = String(counts.high);
  document.querySelector("#mediumCount").textContent = String(counts.medium);
  document.querySelector("#lowCount").textContent = String(counts.low);
  document.querySelector("#totalCount").textContent = String(findings.length);

  const deductions = counts.critical * 25 + counts.high * 15 + counts.medium * 8 + counts.low * 3;
  const score = Math.max(0, 100 - deductions);
  document.querySelector("#scoreValue").textContent = String(score);
  document.querySelector("#scoreLabel").textContent = findings.length ? "Heuristic score" : "No patterns found";
  document.querySelector("#scoreCaption").textContent = "Not a measure of overall security";
  document.querySelector("#scoreRing").style.setProperty("--score-angle", `${score * 3.6}deg`);
  elements.filter.value = "all";
  renderFindings();
  document.querySelector("#findings").scrollIntoView({ behavior: "smooth", block: "start" });
}

function makeReport() {
  const context = latestContext;
  const lines = [
    "# Secure Coding Review",
    "",
    `- **Project:** ${context.project || "Unnamed project"}`,
    `- **Language:** ${context.language}`,
    `- **Application type:** ${context.appType}`,
    `- **Reviewed:** ${context.reviewedAt}`,
    `- **Method:** Client-side heuristic static pattern checks`,
    `- **Findings:** ${latestFindings.length}`,
    "",
    "> This report contains heuristic indicators, not verified vulnerabilities. A clean result does not prove security. Perform manual review, test in context, and use language-specific static analysis.",
  ];
  if (!latestFindings.length) lines.push("", "No matching patterns were detected by the configured checks.");
  latestFindings.forEach(finding => {
    lines.push("", `## [${finding.severity.toUpperCase()}] ${finding.title}`, "", `- **Location:** Line ${finding.line}`, `- **Category:** ${finding.category}`, `- **Identifier:** ${finding.cwe}`, "", `**Why it matters:** ${finding.explanation}`, "", `**Evidence:** \`${finding.evidence.replace(/`/g, "'")}\``, "", `**Recommended remediation:** ${finding.recommendation}`);
  });
  lines.push("", "## Secure coding reminders", "", "- Validate input at trust boundaries and use allowlists where appropriate.", "- Prefer parameterized database operations and safe framework APIs.", "- Keep credentials in a managed secret store; rotate any exposed credentials.", "- Keep dependencies updated and run a language-specific SAST tool in CI.", "- Require peer review and security tests for sensitive changes.", "");
  return lines.join("\n");
}

document.querySelector("#loadExample").addEventListener("click", () => {
  elements.code.value = examples[elements.language.value];
  updateEditorMeta();
});

document.querySelector("#clearCode").addEventListener("click", () => {
  elements.code.value = "";
  updateEditorMeta();
  elements.code.focus();
});

elements.language.addEventListener("change", () => {
  updateEditorMeta();
});

elements.code.addEventListener("input", updateEditorMeta);
elements.filter.addEventListener("change", renderFindings);

elements.analyze.addEventListener("click", () => {
  const source = elements.code.value;
  if (!source.trim()) {
    elements.code.focus();
    elements.code.setCustomValidity("Paste code or load the example before running a review.");
    elements.code.reportValidity();
    elements.code.addEventListener("input", () => elements.code.setCustomValidity(""), { once: true });
    return;
  }
  elements.code.setCustomValidity("");
  elements.analyze.disabled = true;
  elements.analyze.innerHTML = "<span class=\"button-spark\">✳</span> Reviewing…";
  window.setTimeout(() => {
    const language = elements.language.value;
    latestContext = {
      project: elements.projectName.value.trim(),
      language: language === "python" ? "Python" : "JavaScript",
      appType: elements.appType.options[elements.appType.selectedIndex].text,
      reviewedAt: new Date().toLocaleString(),
    };
    displayResults(analyze(source, language));
    elements.analyze.disabled = false;
    elements.analyze.innerHTML = "<span class=\"button-spark\">✳</span> Analyze code <span class=\"button-arrow\">→</span>";
  }, 140);
});

elements.download.addEventListener("click", () => {
  if (!latestFindings || !latestContext) return;
  const blob = new Blob([makeReport()], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const baseName = (latestContext.project || "secure-coding-review").replace(/[^a-z0-9_-]+/gi, "-").replace(/^-|-$/g, "").toLowerCase();
  link.href = url;
  link.download = `${baseName || "secure-coding-review"}-report.md`;
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
});

updateEditorMeta();
