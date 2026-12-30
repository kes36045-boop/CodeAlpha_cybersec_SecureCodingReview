# Sentinel — Secure Coding Review

A lightweight, browser-based secure coding review tool. Select Python or JavaScript, choose an application context, paste a snippet, and review heuristic security findings with line references and remediation guidance. Reports can be downloaded as Markdown.

## Run locally

Open `index.html` in a modern browser. No build step, dependencies, backend, or account is required.

## What it checks

- **Python:** SQL string interpolation, `eval` / `exec`, hard-coded credential-like assignments, shell-enabled process execution, pickle deserialization, and unsafe YAML loading.
- **JavaScript:** `eval` / `Function`, interpolated SQL, unsafe HTML insertion, hard-coded credential-like assignments, dynamic process execution, and weak MD5 / SHA-1 hashes.

The application type is captured in the exported review context; it does not change the check set. Findings include a severity, source line, CWE category, explanation, and suggested remediation.

## Scope and limitations

Analysis runs entirely in the browser. The checker uses simple line-based patterns, not a compiler, full static analyzer, or vulnerability proof. It can miss issues, flag safe code, or lack context needed to assess a match. It does not execute submitted code or send it to a server. A clean result is not proof of security. Review findings manually, examine surrounding code and framework behavior, and use maintained language-specific SAST tools, dependency auditing, tests, and peer review before release.

The score is only a rough presentation of the detected patterns; do not use it as a security rating or release gate. Never paste production credentials or sensitive source into tools unless your organization has approved their use.

