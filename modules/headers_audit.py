import requests

REQUIRED_HEADERS = (
    ("Strict-Transport-Security", 20, "Enforces HTTPS connections (HSTS)"),
    ("Content-Security-Policy", 25, "Mitigates XSS and data injection"),
    ("X-Content-Type-Options", 15, "Prevents MIME-type sniffing"),
    ("X-Frame-Options", 15, "Protects against clickjacking"),
    ("Referrer-Policy", 15, "Controls referrer leakage"),
    ("Permissions-Policy", 10, "Restricts browser feature access"),
)


def evaluate_headers(headers, set_cookie_headers=None):
    """Evaluate HTTP response headers and return score, grade, present, and missing lists."""
    normalized = {k.lower(): v for k, v in (headers or {}).items()}
    score = 0
    present = []
    missing = []

    for header_name, weight, purpose in REQUIRED_HEADERS:
        val = normalized.get(header_name.lower())
        if val:
            score += weight
            present.append((header_name, val))
        else:
            missing.append((header_name, purpose))

    cookie_issues = []
    for cookie in set_cookie_headers or []:
        lower_c = cookie.lower()
        name = cookie.split("=", 1)[0].strip()
        flags_missing = []
        if "httponly" not in lower_c:
            flags_missing.append("HttpOnly")
        if "secure" not in lower_c:
            flags_missing.append("Secure")
        if "samesite" not in lower_c:
            flags_missing.append("SameSite")
        if flags_missing:
            cookie_issues.append((name, flags_missing))

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "present": present,
        "missing": missing,
        "cookie_issues": cookie_issues,
    }


def audit_security_headers(target, timeout=6):
    """Fetch target headers (HTTPS then HTTP fallback) and format a security posture report."""
    host = target.replace("https://", "").replace("http://", "").split("/")[0]
    response = None
    used_url = None

    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            response = requests.get(url, timeout=timeout, verify=False, allow_redirects=True)
            used_url = url
            break
        except requests.RequestException:
            continue

    if response is None:
        return "[*] SECURITY HEADERS AUDIT:\n   [-] Target unreachable over HTTP/HTTPS."

    raw_cookies = []
    if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist"):
        raw_cookies = response.raw.headers.getlist("Set-Cookie")
    elif "Set-Cookie" in response.headers:
        raw_cookies = [response.headers["Set-Cookie"]]

    result = evaluate_headers(dict(response.headers), raw_cookies)
    lines = [
        f"[*] SECURITY HEADERS & COOKIE AUDIT ({used_url}):",
        f"   [+] Header Grade: {result['grade']} ({result['score']}/100)",
    ]

    for name, val in result["present"]:
        lines.append(f"   [+] {name}: {val[:80]}")
    for name, purpose in result["missing"]:
        lines.append(f"   [!] Missing {name} — {purpose}")
    for cookie_name, flags in result["cookie_issues"]:
        lines.append(f"   [!] Cookie '{cookie_name}' missing flags: {', '.join(flags)}")

    return "\n".join(lines)
