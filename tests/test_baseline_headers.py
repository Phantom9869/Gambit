from gambit.models import Severity
from gambit.modules.baseline_headers import check_headers


def titles(findings):
    return [f.title for f in findings]


def test_all_headers_missing_are_reported():
    findings = check_headers("example.com", {})
    assert "Missing strict-transport-security header" in titles(findings)
    assert len(findings) == 5


def test_present_header_is_not_reported():
    headers = {"Strict-Transport-Security": "max-age=63072000"}
    findings = check_headers("example.com", headers)
    assert "Missing strict-transport-security header" not in titles(findings)


def test_header_names_are_case_insensitive():
    headers = {"x-content-type-options": "nosniff"}
    findings = check_headers("example.com", headers)
    assert "Missing x-content-type-options header" not in titles(findings)


def test_frame_ancestors_covers_x_frame_options():
    headers = {"Content-Security-Policy": "frame-ancestors 'none'"}
    findings = check_headers("example.com", headers)
    assert "Missing x-frame-options header" not in titles(findings)


ALL = {
    "Strict-Transport-Security": "max-age=63072000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def xcto_findings(value):
    headers = dict(ALL)
    if value is not None:
        headers["X-Content-Type-Options"] = value
    return check_headers("example.com", headers)


def test_nosniff_is_accepted():
    assert xcto_findings("nosniff") == []


def test_nosniff_is_case_insensitive_and_trimmed():
    assert xcto_findings("NoSniff") == []
    assert xcto_findings("  nosniff ") == []


def test_missing_xcto_is_only_reported_as_missing():
    found = titles(xcto_findings(None))
    assert found == ["Missing x-content-type-options header"]


def test_wrong_xcto_value_is_flagged():
    findings = xcto_findings("sniff")
    assert titles(findings) == ["Invalid x-content-type-options header"]
    assert findings[0].evidence == "X-Content-Type-Options: sniff"
    assert findings[0].host == "example.com"


def test_empty_xcto_value_is_flagged():
    findings = xcto_findings("")
    assert titles(findings) == ["Invalid x-content-type-options header"]
    assert "(empty)" in findings[0].evidence


def test_xcto_with_extra_token_is_flagged():
    assert titles(xcto_findings("nosniff, nosniff")) == ["Invalid x-content-type-options header"]


def test_lowercase_header_name_with_bad_value_is_flagged():
    headers = dict(ALL)
    headers["x-content-type-options"] = "none"
    assert titles(check_headers("example.com", headers)) == ["Invalid x-content-type-options header"]


def test_invalid_xcto_is_low_severity():
    from gambit.models import Severity
    assert xcto_findings("foo")[0].severity == Severity.LOW


import pytest

from gambit.modules.baseline_headers import (
    csp_allows_inline_script,
    csp_has_no_script_restriction,
)

UNSAFE = "Content-Security-Policy allows unsafe-inline scripts"
UNRESTRICTED = "Content-Security-Policy does not restrict scripts"


def csp_titles(policy):
    headers = dict(ALL)
    headers["X-Content-Type-Options"] = "nosniff"
    headers["Content-Security-Policy"] = policy
    return titles(check_headers("example.com", headers))


@pytest.mark.parametrize("policy", [
    "default-src 'self' 'unsafe-inline'",
    "script-src 'self' 'unsafe-inline'; default-src 'none'",
    "SCRIPT-SRC 'unsafe-inline'",
    "script-src 'UNSAFE-INLINE' https://cdn.example",
    "default-src 'self'; script-src 'unsafe-inline' 'strict-dynamic'",
])
def test_unsafe_inline_scripts_are_flagged(policy):
    assert csp_titles(policy) == [UNSAFE]


@pytest.mark.parametrize("policy", [
    "default-src 'self'",
    "script-src 'self'; style-src 'unsafe-inline'",
    "default-src 'unsafe-inline'; script-src 'self'",
    "script-src 'unsafe-inline' 'nonce-abc123'",
    "script-src 'unsafe-inline' 'sha256-abc='",
    "script-src 'self'; script-src 'unsafe-inline'",
])
def test_restricted_scripts_are_not_flagged(policy):
    assert csp_titles(policy) == []


@pytest.mark.parametrize("policy", [
    "frame-ancestors 'none'",
    "upgrade-insecure-requests; frame-ancestors 'self'",
])
def test_csp_without_script_rules_is_flagged(policy):
    assert csp_titles(policy) == [UNRESTRICTED]


def test_missing_csp_is_only_reported_as_missing():
    headers = dict(ALL)
    headers["X-Content-Type-Options"] = "nosniff"
    del headers["Content-Security-Policy"]
    assert titles(check_headers("example.com", headers)) == [
        "Missing content-security-policy header"
    ]


def test_unsafe_inline_finding_is_low_severity():
    from gambit.models import Severity
    headers = {"Content-Security-Policy": "script-src 'unsafe-inline'"}
    found = [f for f in check_headers("example.com", headers) if f.title == UNSAFE]
    assert len(found) == 1
    assert found[0].severity == Severity.LOW
    assert "unsafe-inline" in found[0].evidence


def test_csp_helpers_parse_directives():
    assert csp_allows_inline_script("default-src 'unsafe-inline'")
    assert not csp_allows_inline_script("")
    assert csp_has_no_script_restriction("img-src 'self';;")
    assert not csp_has_no_script_restriction("default-src 'self'")


INVALID_HSTS = "Invalid strict-transport-security header"


def hsts_findings(value):
    headers = dict(ALL)
    headers["X-Content-Type-Options"] = "nosniff"
    headers["Strict-Transport-Security"] = value
    return check_headers("example.com", headers)


def test_hsts_with_max_age_is_accepted():
    assert hsts_findings("max-age=63072000") == []
    assert hsts_findings("max-age=31536000; includeSubDomains; preload") == []


def test_hsts_max_age_may_be_quoted_or_spaced_and_is_case_insensitive():
    assert hsts_findings('Max-Age="31536000"') == []
    assert hsts_findings("includeSubDomains; MAX-AGE = 31536000") == []


def test_hsts_max_age_zero_is_not_reported_as_invalid():
    assert INVALID_HSTS not in titles(hsts_findings("max-age=0"))


def test_hsts_without_max_age_is_flagged():
    found = titles(hsts_findings("includeSubDomains"))
    assert found == [INVALID_HSTS]
    assert titles(hsts_findings("")) == [INVALID_HSTS]


def test_hsts_with_malformed_max_age_is_flagged():
    assert titles(hsts_findings("max-age=soon")) == [INVALID_HSTS]
    assert titles(hsts_findings("max-age=-5")) == [INVALID_HSTS]
    assert titles(hsts_findings("max-age=")) == [INVALID_HSTS]


def test_missing_hsts_is_only_reported_as_missing():
    headers = dict(ALL)
    headers["X-Content-Type-Options"] = "nosniff"
    del headers["Strict-Transport-Security"]
    assert titles(check_headers("example.com", headers)) == [
        "Missing strict-transport-security header"
    ]


def test_invalid_hsts_finding_is_medium_and_shows_the_value():
    from gambit.models import Severity

    found = [f for f in hsts_findings("includeSubDomains") if f.title == INVALID_HSTS]
    assert len(found) == 1
    assert found[0].severity == Severity.MED
    assert "includeSubDomains" in found[0].evidence


def test_hsts_max_age_parser():
    from gambit.modules.baseline_headers import hsts_max_age

    assert hsts_max_age("max-age=42") == 42
    assert hsts_max_age("max-age=0") == 0
    assert hsts_max_age("includeSubDomains") is None
    assert hsts_max_age("x-max-age=5") is None


FRAMEABLE = "Content-Security-Policy frame-ancestors allows any site to frame the page"


def frame_findings(policy, xfo="DENY"):
    headers = dict(ALL)
    headers["X-Content-Type-Options"] = "nosniff"
    headers["Content-Security-Policy"] = policy
    if xfo is None:
        del headers["X-Frame-Options"]
    else:
        headers["X-Frame-Options"] = xfo
    return [f for f in check_headers("example.com", headers) if f.title == FRAMEABLE]


@pytest.mark.parametrize("policy", [
    "default-src 'self'; frame-ancestors *",
    "frame-ancestors * https://partner.example",
    "frame-ancestors https:",
    "FRAME-ANCESTORS HTTP:",
    "frame-ancestors https://*",
    "frame-ancestors *:*",
    "default-src 'self'; frame-ancestors 'self' *",
    "frame-ancestors *; frame-ancestors 'none'",
])
def test_wildcard_frame_ancestors_is_flagged(policy):
    assert len(frame_findings(policy)) == 1


@pytest.mark.parametrize("policy", [
    "default-src 'self'",
    "frame-ancestors 'none'",
    "frame-ancestors 'self'",
    "frame-ancestors https://partner.example",
    "frame-ancestors https://*.example.com",
    "frame-ancestors",
    "default-src 'self'; frame-ancestors 'none'; frame-ancestors *",
    "frame-ancestors *, frame-ancestors 'self'",
])
def test_restrictive_or_absent_frame_ancestors_is_not_flagged(policy):
    assert frame_findings(policy) == []


def test_wildcard_frame_ancestors_is_flagged_even_with_x_frame_options_deny():
    found = frame_findings("default-src 'self'; frame-ancestors *", xfo="DENY")
    assert len(found) == 1
    assert found[0].severity == Severity.LOW
    assert "frame-ancestors *" in found[0].evidence


def test_wildcard_frame_ancestors_without_x_frame_options_is_flagged():
    headers = dict(ALL)
    headers["X-Content-Type-Options"] = "nosniff"
    del headers["X-Frame-Options"]
    headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors *"
    found = titles(check_headers("example.com", headers))
    assert FRAMEABLE in found
    assert "Missing x-frame-options header" not in found


def test_missing_csp_does_not_raise_frame_ancestors_finding():
    headers = dict(ALL)
    headers["X-Content-Type-Options"] = "nosniff"
    del headers["Content-Security-Policy"]
    assert FRAMEABLE not in titles(check_headers("example.com", headers))
