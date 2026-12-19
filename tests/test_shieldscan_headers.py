"""Offline tests. No network, no fixtures on disk, no real domains judged."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import shieldscan_headers as sh


def report():
    return sh.Report(domain="example.com", url="https://example.com/", checked_at="2026-01-01T00:00:00+00:00")


def by_id(rep, check_id):
    return next(c for c in rep.checks if c.id == check_id)


def fake_dns(records):
    def query(name, rtype, timeout=6):
        return records.get((name, rtype), [])
    return query


# --- input ------------------------------------------------------------

def test_domain_normalisation():
    assert sh.normalise_domain("https://WWW.Example.com/path?q=1") == "www.example.com"
    assert sh.normalise_domain("example.com:8443/") == "example.com"
    assert sh.apex("www.example.com") == "example.com"


def test_bad_domain_is_refused():
    for bad in ("localhost", "not a domain", ""):
        try:
            sh.normalise_domain(bad)
        except ValueError:
            continue
        raise AssertionError(f"{bad!r} should not be accepted")


# --- headers ----------------------------------------------------------

def test_strict_headers_pass():
    rep = report()
    sh.check_headers(rep, {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=()",
        "server": "nginx",
    })
    assert rep.counts[sh.FAIL] == 0
    assert rep.counts[sh.WARN] == 0


def test_csp_that_allows_inline_script_is_a_failure():
    rep = report()
    sh.check_headers(rep, {"content-security-policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval'"})
    csp = by_id(rep, "csp")
    assert csp.status == sh.FAIL
    assert "inline" in csp.detail and "eval" in csp.detail


def test_missing_and_short_hsts_differ():
    rep = report()
    sh.check_headers(rep, {})
    assert by_id(rep, "hsts").status == sh.FAIL
    rep = report()
    sh.check_headers(rep, {"strict-transport-security": "max-age=86400"})
    assert by_id(rep, "hsts").status == sh.WARN


def test_version_banner_is_flagged():
    rep = report()
    sh.check_headers(rep, {"server": "Apache/2.4.58", "x-powered-by": "PHP/8.2.1"})
    assert by_id(rep, "version-leak").status == sh.WARN


# --- cookies ----------------------------------------------------------

def test_cookie_flags():
    rep = report()
    sh.check_cookies(rep, {"_set-cookie": [
        "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax",
        "legacy=1; Path=/",
    ]})
    assert by_id(rep, "cookie-session").status == sh.PASS
    assert by_id(rep, "cookie-legacy").status == sh.FAIL


def test_no_cookies_is_skipped_not_passed():
    rep = report()
    sh.check_cookies(rep, {"_set-cookie": []})
    assert rep.checks[0].status == sh.SKIP


# --- mail -------------------------------------------------------------

BASE = {
    ("example.com", "MX"): ["10 mail.example.com."],
    ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
}


def mail_report(spf=None, dmarc=None, extra=None):
    records = dict(BASE)
    records[("example.com", "TXT")] = spf if spf is not None else ["v=spf1 include:_spf.provider.example -all"]
    if dmarc is not None:
        records[("_dmarc.example.com", "TXT")] = dmarc
    records.update(extra or {})
    rep = report()
    sh.check_mail(rep, "example.com", 1, query=fake_dns(records))
    return rep


def test_good_mail_setup_passes():
    rep = mail_report()
    assert rep.counts[sh.FAIL] == 0 and rep.counts[sh.WARN] == 0


def test_spf_plus_all_is_a_failure():
    rep = mail_report(spf=["v=spf1 include:_spf.provider.example +all"])
    assert by_id(rep, "spf").status == sh.FAIL


def test_two_spf_records_are_a_failure():
    rep = mail_report(spf=["v=spf1 -all", "v=spf1 include:x.example -all"])
    assert by_id(rep, "spf").status == sh.FAIL


def test_spf_lookup_limit():
    includes = " ".join(f"include:s{i}.example" for i in range(11))
    rep = mail_report(spf=[f"v=spf1 {includes} -all"])
    assert by_id(rep, "spf").status == sh.FAIL
    assert sh.parse_spf("v=spf1 a mx include:x.example ip4:192.0.2.1 -all")["lookups"] == 3


def test_dmarc_none_warns_and_missing_rua_warns():
    rep = mail_report(dmarc=["v=DMARC1; p=none;"])
    assert by_id(rep, "dmarc").status == sh.WARN
    assert by_id(rep, "dmarc-rua").status == sh.WARN


def test_missing_dmarc_fails():
    rep = mail_report(dmarc=[])
    assert by_id(rep, "dmarc").status == sh.FAIL


def test_dns_failure_skips_rather_than_judges():
    rep = report()
    sh.check_mail(rep, "example.com", 1, query=lambda *a, **k: None)
    assert all(c.status == sh.SKIP for c in rep.checks)
    assert rep.score is None


# --- report shape -----------------------------------------------------

def test_score_ignores_skipped_checks():
    rep = report()
    rep.add("a", "X", sh.PASS, "fine")
    rep.add("b", "X", sh.SKIP, "unknown")
    assert rep.score == 100
    rep.add("c", "X", sh.FAIL, "bad")
    assert rep.score == 50


def test_json_is_serialisable_and_complete():
    data = json.loads(json.dumps(mail_report().to_dict()))
    assert data["tool"] == "shieldscan-headers"
    assert data["counts"]["pass"] >= 3
    assert all({"id", "category", "status", "title", "detail", "fix"} <= set(c) for c in data["checks"])


def test_render_names_skipped_checks():
    rep = report()
    rep.add("x", "HTTPS", sh.SKIP, "Could not be checked")
    assert "skipped" in sh.render(rep, colour=False)


# --- priorities, snippets, badge, HTML --------------------------------

def test_grade_bands():
    rep = report()
    rep.add("a", "X", sh.PASS, "fine")
    assert rep.grade == "A"
    for i in range(3):
        rep.add(f"f{i}", "X", sh.FAIL, "bad")
    assert rep.score == 25 and rep.grade == "F"


def test_priorities_put_failures_first():
    rep = report()
    rep.add("w", "X", sh.WARN, "warning first in scan order")
    rep.add("f", "X", sh.FAIL, "failure second")
    rep.add("p", "X", sh.PASS, "fine")
    assert [c.id for c in sh.priorities(rep)] == ["f", "w"]


def test_snippets_only_cover_what_is_missing():
    rep = report()
    sh.check_headers(rep, {"x-content-type-options": "nosniff"})
    snips = sh.snippets(rep)
    assert "Strict-Transport-Security" in snips["apache"]
    assert "X-Content-Type-Options" not in snips["apache"]
    assert "Content-Security-Policy-Report-Only" in snips["nginx"]


def test_dns_snippet_uses_the_real_domain():
    rep = mail_report(dmarc=[])
    assert "_dmarc.example.com." in sh.snippets(rep)["dns"]


def test_badge_and_html_carry_the_real_score():
    rep = mail_report()
    badge = sh.badge_svg(rep)
    assert badge.startswith("<svg") and f"{rep.score}/100" in badge
    page = sh.html_report(rep)
    assert page.startswith("<!doctype html>")
    assert "example.com" in page and "Grade A" in page
    assert "<script" not in page


def test_html_escapes_site_controlled_text():
    rep = report()
    rep.add("x", "Headers", sh.WARN, "<script>alert(1)</script>", detail="<b>no</b>")
    page = sh.html_report(rep)
    assert "<script>alert" not in page and "&lt;script&gt;" in page
