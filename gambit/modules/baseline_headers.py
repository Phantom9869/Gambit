"""Baseline: check a site's HTTP security headers."""

import re

import requests

from gambit.http import TIMEOUT, USER_AGENT, annotate_findings, get_for_host
from gambit.models import Finding, Severity

# Re-exported for backwards compatibility; canonical values live in gambit.http.
__all__ = ["EXPECTED_HEADERS", "USER_AGENT", "TIMEOUT", "check_headers", "csp_frame_ancestors_allow_any", "hsts_max_age", "run"]

# header name (lowercase) -> (severity if missing, why it matters, next step)
# Severities are judgment calls; adjust them as you learn more.
EXPECTED_HEADERS = {
    "strict-transport-security": (
        Severity.MED,
        "Without HSTS, browsers can be tricked into using plain HTTP, "
        "which enables downgrade and interception attacks.",
        "Check whether HTTP redirects to HTTPS and whether cookies lack the Secure flag.",
    ),
    "content-security-policy": (
        Severity.MED,
        "With no CSP, the browser has no second line of defense if an XSS bug exists.",
        "Look for injection points; a missing CSP makes XSS easier to exploit.",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "Browsers may MIME-sniff responses, which can turn uploaded files into scripts.",
        "Check upload and user-content endpoints.",
    ),
    "x-frame-options": (
        Severity.LOW,
        "The site may be framed by other origins, which enables clickjacking.",
        "Test whether sensitive actions (login, payments, settings) can be framed.",
    ),
    "referrer-policy": (
        Severity.INFO,
        "Full URLs, possibly containing tokens, may leak to other sites via the Referer header.",
        "Check whether URLs on this site ever contain sensitive values.",
    ),
}


_HSTS_MAX_AGE = re.compile(r'(?:^|;)\s*max-age\s*=\s*(?:"(\d+)"|(\d+))\s*(?:;|$)', re.IGNORECASE)


def hsts_max_age(value: str) -> int | None:
    """Return the max-age of an HSTS header, or None if it has no valid one.

    RFC 6797 requires the max-age directive, and a user agent must ignore a
    Strict-Transport-Security header that lacks it, so such a header gives no
    protection even though it is present.
    """
    match = _HSTS_MAX_AGE.search(str(value))
    if match is None:
        return None
    return int(match.group(1) if match.group(1) is not None else match.group(2))


def _csp_directives(policy: str) -> dict:
    """Split a CSP into directive name -> list of lowercase source tokens.

    If a directive is repeated, browsers use the first occurrence.
    """
    directives: dict = {}
    for part in str(policy).split(";"):
        tokens = part.split()
        if not tokens:
            continue
        directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def _is_nonce_or_hash(token: str) -> bool:
    return token.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))


def csp_allows_inline_script(policy: str) -> bool:
    """True if *policy* lets inline scripts run through 'unsafe-inline'.

    Scripts are governed by script-src, falling back to default-src. With
    neither, inline scripts are unrestricted anyway, which is reported
    separately. In CSP Level 2 and later, a nonce or hash source makes the
    browser ignore 'unsafe-inline', so that combination is not flagged.
    """
    directives = _csp_directives(policy)
    sources = directives.get("script-src", directives.get("default-src"))
    if sources is None or "'unsafe-inline'" not in sources:
        return False
    return not any(_is_nonce_or_hash(token) for token in sources)


def csp_has_no_script_restriction(policy: str) -> bool:
    """True if *policy* has neither script-src nor default-src."""
    directives = _csp_directives(policy)
    return "script-src" not in directives and "default-src" not in directives


def _allows_any_ancestor(source: str) -> bool:
    """True if a frame-ancestors source matches every possible ancestor."""
    if source in ("*", "http:", "https:"):
        return True
    # A host source whose host is just "*": https://*, *:* and so on.
    _, sep, rest = source.partition("://")
    host = rest if sep else source
    host = host.split("/", 1)[0]
    return host == "*" or host.startswith("*:")


def csp_frame_ancestors_allow_any(policy: str) -> bool:
    """True if *policy* has frame-ancestors directives that let any site frame the page.

    frame-ancestors replaces X-Frame-Options in browsers that support CSP.
    A source list of '*', or a bare scheme such as 'https:', matches every
    ancestor, so the directive is present but gives no clickjacking
    protection. When several policies are sent (comma-separated), each is
    enforced, so one restrictive frame-ancestors is enough. 'none' allows
    no ancestors at all.
    """
    lists = []
    for single in str(policy).split(","):
        directives = _csp_directives(single)
        if "frame-ancestors" in directives:
            lists.append(directives["frame-ancestors"])
    if not lists:
        return False
    for sources in lists:
        if "'none'" in sources:
            return False
        if not any(_allows_any_ancestor(src) for src in sources):
            return False
    return True


def check_headers(host: str, headers: dict) -> list[Finding]:
    """Compare response headers against EXPECTED_HEADERS. No network access."""
    present = {name.lower(): value for name, value in headers.items()}
    findings = []

    for name, (severity, why, next_step) in EXPECTED_HEADERS.items():
        if name in present:
            continue
        # CSP's frame-ancestors directive replaces X-Frame-Options.
        if name == "x-frame-options" and "frame-ancestors" in present.get(
            "content-security-policy", ""
        ):
            continue
        findings.append(
            Finding(
                severity=severity,
                host=host,
                title=f"Missing {name} header",
                evidence=f"Header '{name}' not present in the response",
                why=why,
                next_step=next_step,
            )
        )
    # The only value browsers act on is "nosniff" (case-insensitive, optional
    # surrounding whitespace). Any other value is ignored, so the header being
    # present does not stop MIME sniffing.
    xcto = present.get("x-content-type-options")
    if xcto is not None and str(xcto).strip().lower() != "nosniff":
        findings.append(
            Finding(
                severity=Severity.LOW,
                host=host,
                title="Invalid x-content-type-options header",
                evidence=f"X-Content-Type-Options: {str(xcto).strip() or '(empty)'}",
                why=(
                    "Browsers only honour the value 'nosniff' and ignore any other "
                    "value, so responses may still be MIME-sniffed as if the header "
                    "were missing."
                ),
                next_step="Set the header to exactly 'X-Content-Type-Options: nosniff'.",
            )
        )
    # An HSTS header without a valid max-age directive is ignored by browsers.
    hsts = present.get("strict-transport-security")
    if hsts is not None and hsts_max_age(str(hsts)) is None:
        findings.append(
            Finding(
                severity=Severity.MED,
                host=host,
                title="Invalid strict-transport-security header",
                evidence=f"Strict-Transport-Security: {str(hsts).strip() or '(empty)'}",
                why=(
                    "HSTS requires a max-age directive, and browsers ignore a "
                    "Strict-Transport-Security header without a valid one, so the "
                    "site gets no downgrade protection as if the header were missing."
                ),
                next_step=(
                    "Set the header to 'Strict-Transport-Security: max-age=31536000; "
                    "includeSubDomains'."
                ),
            )
        )
    # A CSP that is present can still allow inline scripts.
    csp = present.get("content-security-policy")
    if csp is not None and str(csp).strip():
        if csp_allows_inline_script(str(csp)):
            findings.append(
                Finding(
                    severity=Severity.LOW,
                    host=host,
                    title="Content-Security-Policy allows unsafe-inline scripts",
                    evidence=f"Content-Security-Policy: {str(csp).strip()}",
                    why=(
                        "'unsafe-inline' lets inline <script> blocks and event "
                        "handlers run, so the CSP does little to stop injected "
                        "scripts from executing."
                    ),
                    next_step=(
                        "Check whether injected inline scripts execute; prefer "
                        "nonces or hashes over 'unsafe-inline'."
                    ),
                )
            )
        elif csp_has_no_script_restriction(str(csp)):
            findings.append(
                Finding(
                    severity=Severity.LOW,
                    host=host,
                    title="Content-Security-Policy does not restrict scripts",
                    evidence=f"Content-Security-Policy: {str(csp).strip()}",
                    why=(
                        "Without script-src or default-src, the policy sets no "
                        "rule for scripts, so inline and external scripts are "
                        "allowed as if there were no CSP."
                    ),
                    next_step=(
                        "Check whether injected scripts execute, and add a "
                        "script-src or default-src directive."
                    ),
                )
            )
    # frame-ancestors overrides X-Frame-Options, so a wildcard source list
    # leaves the page frameable even when X-Frame-Options is DENY.
    if csp is not None and csp_frame_ancestors_allow_any(str(csp)):
        findings.append(
            Finding(
                severity=Severity.LOW,
                host=host,
                title="Content-Security-Policy frame-ancestors allows any site to frame the page",
                evidence=f"Content-Security-Policy: {str(csp).strip()}",
                why=(
                    "frame-ancestors replaces X-Frame-Options, and a source list "
                    "such as '*' or 'https:' matches every ancestor, so the page "
                    "can be framed by any site and may be open to clickjacking."
                ),
                next_step=(
                    "Test whether sensitive actions (login, payments, settings) "
                    "can be framed; prefer frame-ancestors 'none' or 'self'."
                ),
            )
        )
    return findings


def run(target: str) -> list[Finding]:
    """Fetch the target (HTTPS, falling back to HTTP) and check headers."""
    try:
        response = get_for_host(
            target,
            timeout=TIMEOUT,
            allow_redirects=True,
        )
    except requests.RequestException as exc:
        return [
            Finding(
                severity=Severity.INFO,
                host=target,
                title="Could not fetch site",
                evidence=str(exc),
                why="The headers check could not run.",
                next_step="Check the hostname and whether the site is reachable.",
            )
        ]
    return annotate_findings(check_headers(target, response.headers), response)
