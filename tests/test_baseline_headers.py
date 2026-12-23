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
