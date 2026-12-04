import ipaddress
import dns.resolver


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def evaluate_dns_records(spf_records, dmarc_records, caa_records):
    """Evaluate SPF, DMARC, and CAA records and return structured findings."""
    findings = []

    if not spf_records:
        findings.append(("WARN", "Missing SPF record — domain may be vulnerable to email spoofing."))
    else:
        spf = spf_records[0]
        if "+all" in spf:
            findings.append(("HIGH", f"Permissive SPF (+all) allows any sender: {spf}"))
        elif "~all" in spf:
            findings.append(("INFO", f"SPF configured (softfail ~all): {spf}"))
        elif "-all" in spf:
            findings.append(("PASS", f"Strict SPF (-all) configured: {spf}"))
        else:
            findings.append(("INFO", f"SPF record found: {spf}"))

    if not dmarc_records:
        findings.append(("WARN", "Missing DMARC record (_dmarc) — no spoofing enforcement policy."))
    else:
        dmarc = dmarc_records[0]
        if "p=none" in dmarc.lower():
            findings.append(("WARN", f"DMARC in monitor-only mode (p=none): {dmarc}"))
        else:
            findings.append(("PASS", f"DMARC policy configured: {dmarc}"))

    if not caa_records:
        findings.append(("INFO", "No CAA record found (any CA can issue certificates)."))
    else:
        findings.append(("PASS", f"CAA record(s) present: {', '.join(caa_records)}"))

    return findings


def _query_txt(name):
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=4.0)
        return ["".join(part.decode("utf-8", errors="ignore") for part in r.strings) for r in answers]
    except Exception:
        return []


def _query_caa(name):
    try:
        answers = dns.resolver.resolve(name, "CAA", lifetime=4.0)
        return [r.to_text() for r in answers]
    except Exception:
        return []


def audit_email_dns_security(target):
    """Audit SPF, DMARC, and CAA DNS security posture for a domain target."""
    host = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    if not host or host == "localhost" or _is_ip(host):
        return "[*] EMAIL & DNS SECURITY POSTURE:\n   [i] Skipped (IP/localhost target has no public DNS records)."

    root_txt = _query_txt(host)
    spf_records = [r for r in root_txt if r.lower().startswith("v=spf1")]
    dmarc_txt = _query_txt(f"_dmarc.{host}")
    dmarc_records = [r for r in dmarc_txt if r.lower().startswith("v=dmarc1")]
    caa_records = _query_caa(host)

    findings = evaluate_dns_records(spf_records, dmarc_records, caa_records)
    lines = [f"[*] EMAIL & DNS SECURITY POSTURE ({host}):"]
    tag_map = {"PASS": "[+]", "INFO": "[i]", "WARN": "[!]", "HIGH": "[-]"}
    for level, msg in findings:
        lines.append(f"   {tag_map.get(level, '[i]')} {msg}")

    return "\n".join(lines)
