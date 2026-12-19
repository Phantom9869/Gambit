from types import SimpleNamespace

import requests

from gambit.models import Severity
from gambit.modules import cookies
from gambit.modules.cookies import check_cookies, parse_set_cookie, set_cookie_lines


def titles(findings):
    return [f.title for f in findings]


def test_parse_set_cookie_reads_name_and_attributes():
    name, attrs = parse_set_cookie(
        "sid=abc; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; HttpOnly; SameSite=Lax"
    )
    assert name == "sid"
    assert "secure" in attrs and "httponly" in attrs
    assert attrs["samesite"] == "Lax"


def test_fully_flagged_cookie_is_clean():
    assert check_cookies("example.com", ["sid=abc; Secure; HttpOnly; SameSite=Strict"]) == []


def test_cookie_without_flags_is_reported():
    findings = check_cookies("example.com", ["sid=abc; Path=/"])
    assert titles(findings) == ["Cookie 'sid' missing Secure, HttpOnly, SameSite"]
    assert findings[0].severity == Severity.LOW


def test_only_missing_samesite_is_info():
    findings = check_cookies("example.com", ["sid=abc; Secure; HttpOnly"])
    assert titles(findings) == ["Cookie 'sid' missing SameSite"]
    assert findings[0].severity == Severity.INFO


def test_plain_http_does_not_ask_for_secure():
    findings = check_cookies("example.com", ["sid=abc; HttpOnly; SameSite=Lax"], https=False)
    assert findings == []


def test_samesite_none_without_secure():
    findings = check_cookies("example.com", ["tracker=1; HttpOnly; SameSite=None"])
    assert "Cookie 'tracker' uses SameSite=None without Secure" in titles(findings)


def test_host_prefix_requires_secure():
    findings = check_cookies(
        "example.com", ["__Host-id=1; HttpOnly; SameSite=Lax"], https=False
    )
    assert "Cookie '__Host-id' breaks its name prefix rules" in titles(findings)


def test_cookie_values_are_not_copied_into_evidence():
    findings = check_cookies("example.com", ["sid=SECRETVALUE; Path=/"])
    assert findings
    for f in findings:
        assert "SECRETVALUE" not in f.evidence
        assert "SECRETVALUE" not in f.title


def test_duplicate_cookie_names_reported_once():
    findings = check_cookies("example.com", ["sid=a", "sid=b"])
    assert len(findings) == 1


def test_set_cookie_lines_prefers_raw_headers():
    class Headers:
        def getlist(self, name):
            assert name == "Set-Cookie"
            return ["a=1; HttpOnly", "b=2; Expires=Wed, 21 Oct 2026 07:28:00 GMT"]

    response = SimpleNamespace(raw=SimpleNamespace(headers=Headers()), headers={"Set-Cookie": "joined, wrongly"})
    assert set_cookie_lines(response) == [
        "a=1; HttpOnly",
        "b=2; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
    ]


def test_set_cookie_lines_falls_back_to_headers():
    response = SimpleNamespace(headers={"set-cookie": "a=1; Secure"})
    assert set_cookie_lines(response) == ["a=1; Secure"]
    assert set_cookie_lines(SimpleNamespace(headers={})) == []


def test_run_checks_response_cookies(monkeypatch):
    response = SimpleNamespace(
        headers={"Set-Cookie": "sid=abc"}, url="https://example.com/", gambit_redirects=0
    )
    monkeypatch.setattr(cookies, "get_for_host", lambda *a, **k: response)
    assert "Cookie 'sid' missing Secure, HttpOnly, SameSite" in titles(cookies.run("example.com"))


def test_run_reports_fetch_failure(monkeypatch):
    def boom(*a, **k):
        raise requests.ConnectionError("no route")

    monkeypatch.setattr(cookies, "get_for_host", boom)
    assert titles(cookies.run("example.com")) == ["Could not fetch site"]


def test_cookies_module_is_registered():
    from gambit import __main__ as cli

    assert cookies in cli.PER_HOST_MODULES
    assert cookies in cli.WEB_MODULES


def host_prefix_findings(line, **kwargs):
    return [
        f for f in check_cookies("example.com", [line], **kwargs)
        if "name prefix rules" in f.title
    ]


def test_host_prefix_with_secure_path_and_no_domain_is_clean():
    assert host_prefix_findings("__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/") == []


def test_host_prefix_without_path_is_flagged():
    findings = host_prefix_findings("__Host-id=1; Secure; HttpOnly; SameSite=Lax")
    assert len(findings) == 1
    assert "no Path=/ attribute" in findings[0].evidence
    assert findings[0].severity == Severity.LOW


def test_host_prefix_with_other_path_is_flagged():
    findings = host_prefix_findings("__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/app")
    assert len(findings) == 1
    assert "no Path=/ attribute" in findings[0].evidence


def test_host_prefix_with_domain_is_flagged():
    findings = host_prefix_findings(
        "__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=example.com"
    )
    assert len(findings) == 1
    assert "a Domain attribute" in findings[0].evidence


def test_host_prefix_lists_every_broken_rule_once():
    findings = host_prefix_findings("__HOST-id=1; HttpOnly; SameSite=Lax; Domain=example.com")
    assert len(findings) == 1
    assert findings[0].evidence == (
        "Set-Cookie for '__HOST-id' has no Secure attribute, "
        "no Path=/ attribute, a Domain attribute"
    )


def test_host_prefix_is_checked_over_plain_http_too():
    findings = host_prefix_findings(
        "__Host-id=1; Secure; HttpOnly; SameSite=Lax", https=False
    )
    assert len(findings) == 1


def test_secure_prefix_may_set_domain_and_other_paths():
    assert host_prefix_findings(
        "__Secure-id=1; Secure; HttpOnly; SameSite=Lax; Path=/app; Domain=example.com"
    ) == []


def test_plain_cookie_is_not_held_to_prefix_rules():
    assert host_prefix_findings("sid=1; Secure; HttpOnly; SameSite=Lax; Domain=example.com") == []
