import re
from datetime import datetime, timezone


def extract_findings(scan_text):
    """Parse warning and vulnerability lines from NetSentry scan output."""
    findings = []
    for idx, line in enumerate((scan_text or "").splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("[!]") or stripped.startswith("[-]"):
            level = "error" if stripped.startswith("[-]") else "warning"
            findings.append({
                "line": idx,
                "level": level,
                "message": stripped[3:].strip(),
            })
    return findings


def build_json_report(target, scan_text, mode="basic"):
    """Build a structured JSON-serializable dictionary from scan output."""
    score_match = re.search(r"RISK SCORE:\s*(\d+)/100", scan_text or "")
    risk_score = int(score_match.group(1)) if score_match else 0
    findings = extract_findings(scan_text)

    return {
        "tool": "NetSentry-Framework",
        "version": "2.1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "mode": mode,
        "risk_score": risk_score,
        "findings_count": len(findings),
        "findings": findings,
    }


def build_sarif_report(target, scan_text, mode="basic"):
    """Build a SARIF v2.1.0 report dictionary compatible with GitHub Code Scanning & IDEs."""
    findings = extract_findings(scan_text)
    results = []

    for i, item in enumerate(findings, start=1):
        results.append({
            "ruleId": f"NETSENTRY-{i:03d}",
            "level": item["level"],
            "message": {"text": item["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": target or "target"},
                        "region": {"startLine": item["line"]},
                    }
                }
            ],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "NetSentry-Framework",
                        "version": "2.1.0",
                        "informationUri": "https://github.com/trmxvibs/NetSentry-Framework",
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "properties": {"target": target, "mode": mode},
                "results": results,
            }
        ],
    }
