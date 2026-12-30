
import os
import json
import re
import httpx
import subprocess
import tempfile
import sys
import shutil
from ml_analyzer import analyze_ml
from models import AnalysisResponse, Vulnerability, SecurityMetrics
from language_detector import detect_language, count_lines

def run_external_scanners(code: str, filename: str):
    """Run Bandit and Semgrep and convert findings into SecureGen format."""

    findings = []
    ext = os.path.splitext(filename)[1].lower()

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=ext,
            encoding="utf-8",
            delete=False
        ) as temp_file:
            temp_file.write(code)
            temp_path = temp_file.name

        # BANDIT: Python security scanner
        if ext == ".py":
            try:
                result = subprocess.run(
                    [
                        sys.executable, "-m", "bandit",
                        "-f", "json", "-q", temp_path
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20
                )

                if result.stdout.strip():
                    data = json.loads(result.stdout)

                    for item in data.get("results", []):
                        severity = item.get(
                            "issue_severity", "MEDIUM"
                        ).upper()

                        cwe_data = item.get("issue_cwe") or {}
                        cwe_id = cwe_data.get("id")

                        findings.append(Vulnerability(
                            id=f"BANDIT-{len(findings)+1:03d}",
                            cwe_id=f"CWE-{cwe_id}" if cwe_id else None,
                            title=item.get("test_name", "Bandit Security Finding"),
                            severity=severity,
                            cvss_score={
                                "HIGH": 7.5,
                                "MEDIUM": 5.5,
                                "LOW": 2.5
                            }.get(severity, 5.0),
                            line_number=item.get("line_number"),
                            line_snippet=str(item.get("code", ""))[:120],
                            description=item.get("issue_text", ""),
                            recommendation=(
                                "Review this finding and apply the recommended "
                                "secure coding practice."
                            ),
                            category="Bandit Security Analysis"
                        ))

            except subprocess.TimeoutExpired:
                print("Bandit scan timed out.")
            except Exception as error:
                print("Bandit scan error:", error)

        # SEMGREP: Multi-language security scanner
        try:
            semgrep_path = shutil.which("semgrep")

            command = (
                [semgrep_path] if semgrep_path else
                [sys.executable, "-m", "semgrep"]
            )

            command += [
                "scan",
                "--json",
                "--quiet",
                "--config", "auto",
                temp_path
            ]

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=25
            )

            if result.stdout.strip():
                data = json.loads(result.stdout)

                for item in data.get("results", []):
                    extra = item.get("extra", {})
                    metadata = extra.get("metadata", {})

                    severity = extra.get("severity", "WARNING").upper()

                    if severity == "ERROR":
                        severity = "HIGH"
                    elif severity == "WARNING":
                        severity = "MEDIUM"
                    elif severity == "INFO":
                        severity = "LOW"

                    if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                        severity = "MEDIUM"

                    cwe_value = metadata.get("cwe")
                    if isinstance(cwe_value, list):
                        cwe_value = cwe_value[0] if cwe_value else None

                    cwe_match = re.search(
                        r"CWE-\d+",
                        str(cwe_value),
                        re.IGNORECASE
                    ) if cwe_value else None

                    cwe_id = cwe_match.group(0).upper() if cwe_match else None

                    findings.append(Vulnerability(
                        id=f"SEMGREP-{len(findings)+1:03d}",
                        cwe_id=cwe_id,
                        title=item.get("check_id", "Semgrep Security Finding"),
                        severity=severity,
                        cvss_score={
                            "CRITICAL": 9.5,
                            "HIGH": 7.5,
                            "MEDIUM": 5.5,
                            "LOW": 2.5
                        }.get(severity, 5.0),
                        line_number=item.get("start", {}).get("line"),
                        line_snippet=str(extra.get("lines", ""))[:120],
                        description=extra.get("message", ""),
                        recommendation=(
                            "Review the Semgrep finding and follow its "
                            "secure coding recommendation."
                        ),
                        category="Semgrep Security Analysis"
                    ))

        except subprocess.TimeoutExpired:
            print("Semgrep scan timed out.")
        except Exception as error:
            print("Semgrep scan error:", error)

    finally:
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass

    return findings


def merge_scanner_findings(existing, code, filename):
    """Combine rule-based, Bandit and Semgrep findings without duplicates."""

    external = run_external_scanners(code, filename)
    combined = list(existing)

    seen = {
        (v.cwe_id, v.line_number, v.title)
        for v in combined
    }

    for finding in external:
        key = (
            finding.cwe_id,
            finding.line_number,
            finding.title
        )

        if key not in seen:
            combined.append(finding)
            seen.add(key)

    for index, finding in enumerate(combined, start=1):
        finding.id = f"VULN-{index:03d}"

    print(
        f"External scanner findings: {len(external)} | "
        f"Combined findings: {len(combined)}"
    )

    return combined

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")

SYSTEM_PROMPT = """You are SecureGen, an expert static code analysis engine specializing in security vulnerabilities in AI-generated code.

Analyze code for these vulnerability categories:
- Injection: SQL injection, command injection, LDAP injection, XPath injection
- Cryptography: weak algorithms, hardcoded secrets, insecure random
- Authentication and Authorization
- Input Validation: XSS, path traversal, buffer overflow
- Information Disclosure
- Dependency and Configuration
- Memory Safety
- Concurrency
- Insecure Deserialization
- SSRF and Open Redirect
- File Operations
- API Security

Map each finding to the appropriate CWE ID.
Assign CVSS v3 scores:
CRITICAL (9.0-10.0), HIGH (7.0-8.9), MEDIUM (4.0-6.9), LOW (0.1-3.9), INFO (0.0).

Respond ONLY with a valid JSON object using this schema:
{
  "language": "string",
  "vulnerabilities": [
    {
      "id": "VULN-001",
      "cwe_id": "CWE-89",
      "title": "string",
      "severity": "HIGH",
      "cvss_score": 7.5,
      "line_number": 12,
      "line_snippet": "string",
      "description": "string",
      "recommendation": "string",
      "category": "Injection"
    }
  ],
  "summary": "string",
  "recommendations": ["string"],
  "ai_insights": "string"
}

If no vulnerabilities are found, return an empty vulnerabilities array.
Be precise and include line numbers whenever possible.
"""


async def analyze_code(code: str, filename: str, ext: str) -> AnalysisResponse:
    language = detect_language(ext)
    total_lines, code_lines = count_lines(code)

    if not ANTHROPIC_API_KEY:
        return _fallback_analysis(code, filename, language, total_lines, code_lines)

    prompt = f"""Analyze this {language} file for security vulnerabilities.

Filename: {filename}
Language: {language}
Total Lines: {total_lines}

CODE:
```{language.lower()}
{code[:15000]}
```

Return ONLY the JSON response as specified."""

    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            response = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": ANTHROPIC_API_KEY,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": "claude-sonnet-4-6",
                    "max_tokens": 4096,
                    "system": SYSTEM_PROMPT,
                    "messages": [{"role": "user", "content": prompt}],
                },
            )

        if response.status_code != 200:
            return _fallback_analysis(code, filename, language, total_lines, code_lines)

        data = response.json()
        text = data["content"][0]["text"].strip()

        text = re.sub(r"^```json\s*", "", text)
        text = re.sub(r"\s*```$", "", text)

        parsed = json.loads(text)

        return _build_response(
            parsed, filename, language, total_lines, code_lines, code
        )

    except Exception as e:
        print(f"Analysis error: {e}")
        return _fallback_analysis(code, filename, language, total_lines, code_lines)


def _build_response(
    parsed: dict,
    filename: str,
    language: str,
    total_lines: int,
    code_lines: int,
    code: str
) -> AnalysisResponse:

    vulns = []

    for i, v in enumerate(parsed.get("vulnerabilities", [])):
        vulns.append(Vulnerability(
            id=v.get("id", f"VULN-{i+1:03d}"),
            cwe_id=v.get("cwe_id"),
            title=v.get("title", "Unknown Vulnerability"),
            severity=v.get("severity", "MEDIUM").upper(),
            cvss_score=v.get("cvss_score"),
            line_number=v.get("line_number"),
            line_snippet=v.get("line_snippet"),
            description=v.get("description", ""),
            recommendation=v.get("recommendation", ""),
            category=v.get("category", "General"),
        ))
    vulns = merge_scanner_findings(vulns, code, filename)
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    for v in vulns:
        counts[v.severity] = counts.get(v.severity, 0) + 1

    score = _calculate_score(counts)
    risk = _risk_level(counts)

    metrics = SecurityMetrics(
        total_lines=total_lines,
        code_lines=code_lines,
        vulnerability_count=len(vulns),
        critical_count=counts["CRITICAL"],
        high_count=counts["HIGH"],
        medium_count=counts["MEDIUM"],
        low_count=counts["LOW"],
        info_count=counts["INFO"],
        security_score=score,
        risk_level=risk,
    )

    return AnalysisResponse(
        filename=filename,
        language=language,
        metrics=metrics,
        vulnerabilities=vulns,
        summary=parsed.get("summary", "Analysis complete."),
        recommendations=parsed.get("recommendations", []),
        ai_insights=parsed.get("ai_insights", ""),
        ml_insights=analyze_ml(code),
    )


def _calculate_score(counts: dict) -> int:
    penalty = (
        counts.get("CRITICAL", 0) * 25 +
        counts.get("HIGH", 0) * 15 +
        counts.get("MEDIUM", 0) * 7 +
        counts.get("LOW", 0) * 3 +
        counts.get("INFO", 0) * 1
    )
    return max(0, 100 - penalty)


def _risk_level(counts: dict) -> str:
    if counts.get("CRITICAL", 0) > 0:
        return "CRITICAL"
    if counts.get("HIGH", 0) > 0:
        return "HIGH"
    if counts.get("MEDIUM", 0) > 0:
        return "MEDIUM"
    if counts.get("LOW", 0) > 0:
        return "LOW"
    return "SECURE"


def _fallback_analysis(
    code: str,
    filename: str,
    language: str,
    total_lines: int,
    code_lines: int
) -> AnalysisResponse:

    vulns = []
    ml_result = analyze_ml(code)

    print("ML Analysis Result:", ml_result)

    lines = code.split("\n")

    patterns = [
        (r"eval\s*\(", "CRITICAL", "CWE-95", "Dangerous eval() Usage", "Code Execution",
         "eval() executes arbitrary code and is extremely dangerous with user input.",
         "Replace eval() with safer alternatives like ast.literal_eval()."),

        (r"(password|secret|api_key|token|passwd)\s*=\s*['\"][^'\"]{4,}", "HIGH", "CWE-798",
         "Hardcoded Credential", "Authentication",
         "Hardcoded credentials found in source code.",
         "Use environment variables or a secrets manager."),

        (r"md5|sha1\b", "MEDIUM", "CWE-327", "Weak Cryptographic Algorithm", "Cryptography",
         "MD5/SHA1 are cryptographically broken.",
         "Use SHA-256 or SHA-3. Use bcrypt/argon2 for passwords."),

        (r"subprocess\.call|os\.system|exec\(", "HIGH", "CWE-78",
         "Potential Command Injection", "Injection",
         "Shell commands with user-controlled input can lead to command injection.",
         "Use subprocess with a list of arguments and shell=False."),

        (r"pickle\.loads|pickle\.load", "HIGH", "CWE-502",
         "Insecure Deserialization", "Deserialization",
         "Deserializing untrusted data with pickle can execute arbitrary code.",
         "Use JSON or other safe serialization formats."),

        (r"random\.(random|randint|choice)\(\)", "LOW", "CWE-330",
         "Weak Pseudo-Random Number", "Cryptography",
         "The random module is not cryptographically secure.",
         "Use secrets module or os.urandom()."),

        (r"SELECT.+WHERE.+['\"].*\+", "CRITICAL", "CWE-89",
         "SQL Injection Risk", "Injection",
         "String concatenation in SQL queries can lead to SQL injection.",
         "Use parameterized queries or an ORM."),

        (r"innerHTML\s*=|document\.write\(", "HIGH", "CWE-79",
         "Cross-Site Scripting (XSS)", "Injection",
         "Directly inserting user data can enable XSS.",
         "Sanitize input and use textContent instead of innerHTML."),

        (r"verify\s*=\s*False", "MEDIUM", "CWE-295",
         "SSL Certificate Verification Disabled", "Configuration",
         "Disabling SSL verification can allow man-in-the-middle attacks.",
         "Always enable SSL verification in production."),

        (r"DEBUG\s*=\s*True", "LOW", "CWE-489",
         "Debug Mode Enabled", "Configuration",
         "Debug mode can expose sensitive information.",
         "Set DEBUG=False in production."),
    ]

    for line_num, line in enumerate(lines, start=1):
        for pattern, severity, cwe, title, category, desc, rec in patterns:
            if re.search(pattern, line, re.IGNORECASE):
                vuln_id = f"VULN-{len(vulns)+1:03d}"

                vulns.append(Vulnerability(
                    id=vuln_id,
                    cwe_id=cwe,
                    title=title,
                    severity=severity,
                    cvss_score={
                        "CRITICAL": 9.5,
                        "HIGH": 7.5,
                        "MEDIUM": 5.5,
                        "LOW": 2.5
                    }.get(severity, 5.0),
                    line_number=line_num,
                    line_snippet=line.strip()[:120],
                    description=desc,
                    recommendation=rec,
                    category=category,
                ))
    vulns = merge_scanner_findings(vulns, code, filename)
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    for v in vulns:
        counts[v.severity] = counts.get(v.severity, 0) + 1

    score = _calculate_score(counts)
    risk = _risk_level(counts)

    summary = (
        f"Rule-based scan of {filename} ({language}) completed. "
        f"Found {len(vulns)} potential issue(s). "
        f"Set ANTHROPIC_API_KEY for deep AI-powered analysis."
    ) if vulns else (
        f"No common vulnerability patterns detected in {filename} by rule-based scan. "
        f"Set ANTHROPIC_API_KEY for comprehensive AI-powered analysis."
    )

    return AnalysisResponse(
        filename=filename,
        language=language,
        metrics=SecurityMetrics(
            total_lines=total_lines,
            code_lines=code_lines,
            vulnerability_count=len(vulns),
            critical_count=counts["CRITICAL"],
            high_count=counts["HIGH"],
            medium_count=counts["MEDIUM"],
            low_count=counts["LOW"],
            info_count=counts["INFO"],
            security_score=score,
            risk_level=risk,
        ),
        vulnerabilities=vulns,
        summary=summary,
        recommendations=[
            "Set the ANTHROPIC_API_KEY environment variable for full AI-powered analysis.",
            "Review all flagged lines manually.",
            "Run additional tools like bandit or semgrep for deeper coverage.",
        ],
        ai_insights=(
            "AI-powered insights are unavailable without an Anthropic API key. "
            "The rule-based scan covers common vulnerability patterns."
        ),
        ml_insights=ml_result,
    )
