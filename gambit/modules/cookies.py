"""Baseline: check the flags on cookies the site sets.

Only cookie *names* and their attributes are inspected; cookie values are
never copied into findings.
"""

from collections.abc import Mapping

import requests

from gambit.http import TIMEOUT, USER_AGENT, annotate_findings, get_for_host
from gambit.models import Finding, Severity

__all__ = [
    "USER_AGENT",
    "TIMEOUT",
    "parse_set_cookie",
    "set_cookie_lines",
    "check_cookies",
    "run",
]

# The __Host- and __Secure- prefixes require the Secure attribute.
# __Host- additionally requires Path=/ and forbids Domain.
_PREFIXES = ("__host-", "__secure-")


def parse_set_cookie(line: str) -> tuple[str, dict]:
    """Split one Set-Cookie value into its cookie name and lowercase attributes.

    Attributes without a value (Secure, HttpOnly) map to an empty string.
    """
    parts = [part.strip() for part in str(line).split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    attrs: dict = {}
    for part in parts[1:]:
        if not part:
            continue
        key, _, value = part.partition("=")
        attrs[key.strip().lower()] = value.strip()
    return name, attrs


def set_cookie_lines(response) -> list[str]:
    """Return each Set-Cookie header separately.

    requests joins repeated Set-Cookie headers with ", ", which cannot be
    split reliably because Expires dates contain commas, so the raw urllib3
    headers are preferred when present.
    """
    raw = getattr(getattr(response, "raw", None), "headers", None)
    getlist = getattr(raw, "getlist", None)
    if callable(getlist):
        lines = [str(v) for v in getlist("Set-Cookie") or []]
        if lines:
            return lines
    headers = getattr(response, "headers", None) or {}
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if str(key).lower() == "set-cookie" and value:
                return [str(value)]
    return []


def check_cookies(host: str, lines, *, https: bool = True) -> list[Finding]:
    """Flag cookies missing Secure, HttpOnly or SameSite. No network access."""
    findings: list[Finding] = []
    seen: set[str] = set()
    for line in lines or []:
        name, attrs = parse_set_cookie(line)
        if not name or name in seen:
            continue
        seen.add(name)
        secure = "secure" in attrs
        missing = []
        if https and not secure:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        samesite = attrs.get("samesite", "").lower()
        if not samesite:
            missing.append("SameSite")
        if missing:
            joined = ", ".join(missing)
            findings.append(
                Finding(
                    severity=Severity.LOW if "HttpOnly" in missing else Severity.INFO,
                    host=host,
                    title=f"Cookie '{name}' missing {joined}",
                    evidence=f"Set-Cookie for '{name}' has no {joined} attribute",
                    why=(
                        "Without HttpOnly, scripts can read the cookie if an XSS bug "
                        "exists; without Secure it can travel over plain HTTP; without "
                        "SameSite the browser may attach it to cross-site requests."
                    ),
                    next_step=(
                        "Check whether this cookie carries a session or login state, "
                        "and set the missing attributes if it does."
                    ),
                )
            )
        if samesite == "none" and not secure:
            findings.append(
                Finding(
                    severity=Severity.LOW,
                    host=host,
                    title=f"Cookie '{name}' uses SameSite=None without Secure",
                    evidence=f"Set-Cookie for '{name}' has SameSite=None but no Secure",
                    why="Browsers reject SameSite=None cookies that are not marked Secure.",
                    next_step="Add the Secure attribute to this cookie.",
                )
            )
        lowered = name.lower()
        if lowered.startswith("__host-"):
            # RFC 6265bis: a __Host- cookie is only accepted with Secure,
            # Path=/, and no Domain attribute. Otherwise the browser drops it,
            # so a login or session cookie with this name silently disappears.
            problems = []
            if not secure:
                problems.append("no Secure attribute")
            if attrs.get("path") != "/":
                problems.append("no Path=/ attribute")
            if "domain" in attrs:
                problems.append("a Domain attribute")
            if problems:
                findings.append(
                    Finding(
                        severity=Severity.LOW,
                        host=host,
                        title=f"Cookie '{name}' breaks its name prefix rules",
                        evidence=f"Set-Cookie for '{name}' has " + ", ".join(problems),
                        why=(
                            "__Host- cookies must be set with Secure, Path=/ and no "
                            "Domain attribute; browsers reject them otherwise."
                        ),
                        next_step=(
                            "Set the cookie with Secure and Path=/, and remove the "
                            "Domain attribute."
                        ),
                    )
                )
        elif lowered.startswith(_PREFIXES) and not secure:
            findings.append(
                Finding(
                    severity=Severity.LOW,
                    host=host,
                    title=f"Cookie '{name}' breaks its name prefix rules",
                    evidence=f"Set-Cookie for '{name}' has no Secure attribute",
                    why=(
                        "__Host- and __Secure- cookies must be set with Secure; "
                        "browsers reject them otherwise."
                    ),
                    next_step="Set the cookie with the Secure attribute.",
                )
            )
    return findings


def run(target: str) -> list[Finding]:
    """Fetch the target and check the flags on every cookie it sets."""
    try:
        response = get_for_host(target, timeout=TIMEOUT, allow_redirects=True)
    except requests.RequestException as exc:
        return [
            Finding(
                severity=Severity.INFO,
                host=target,
                title="Could not fetch site",
                evidence=str(exc),
                why="The cookie check could not run.",
                next_step="Check the hostname and whether the site is reachable.",
            )
        ]
    final = getattr(response, "url", "") or ""
    https = not final.lower().startswith("http://")
    return annotate_findings(
        check_cookies(target, set_cookie_lines(response), https=https), response
    )
