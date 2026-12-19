"""ShieldScan Headers: security headers and mail authentication, read properly.

Most checkers tell you a header or a DNS record exists. Existence protects
nobody on its own: SPF ending in ``+all`` lets the whole internet send as
your domain, DMARC at ``p=none`` only watches, and a Content Security
Policy that still allows inline script and ``eval`` blocks very little.

This tool reads what the records and headers actually say, explains each
problem in plain words, and gives you the fix. It only reads public DNS
and your homepage. It writes nothing, needs no account and no API key,
and uses nothing outside the Python standard library.

A check that could not run is reported as skipped. It never becomes a
pass, and it never becomes a finding.
"""

from __future__ import annotations

import argparse
import html as html_lib
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

__version__ = "0.1.0"
USER_AGENT = f"shieldscan-headers/{__version__} (+https://shieldscan.arscodes.store)"
DOH = "https://dns.google/resolve"

PASS, WARN, FAIL, SKIP = "pass", "warning", "fail", "skipped"
WEIGHT = {FAIL: 10, WARN: 4, PASS: 0, SKIP: 0}


@dataclass
class Check:
    id: str
    category: str
    status: str
    title: str
    detail: str = ""
    fix: str = ""


@dataclass
class Report:
    domain: str
    url: str
    checked_at: str
    checks: list[Check] = field(default_factory=list)

    def add(self, *args, **kwargs) -> None:
        self.checks.append(Check(*args, **kwargs))

    @property
    def counts(self) -> dict[str, int]:
        out = {PASS: 0, WARN: 0, FAIL: 0, SKIP: 0}
        for c in self.checks:
            out[c.status] += 1
        return out

    @property
    def score(self) -> int | None:
        """100 minus weighted findings, over checks that actually ran.

        Skipped checks never move the score in either direction, and a
        report where nothing ran has no score at all.
        """
        ran = [c for c in self.checks if c.status != SKIP]
        if not ran:
            return None
        possible = sum(WEIGHT[FAIL] for _ in ran)
        lost = sum(WEIGHT[c.status] for c in ran)
        return max(0, round(100 * (possible - lost) / possible))

    @property
    def grade(self) -> str | None:
        score = self.score
        if score is None:
            return None
        return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"

    def to_dict(self) -> dict:
        return {
            "tool": "shieldscan-headers",
            "version": __version__,
            "domain": self.domain,
            "url": self.url,
            "checked_at": self.checked_at,
            "score": self.score,
            "grade": self.grade,
            "priorities": [asdict(c) for c in priorities(self)],
            "snippets": snippets(self),
            "counts": self.counts,
            "checks": [asdict(c) for c in self.checks],
        }


# ----------------------------------------------------------------------
# Input and transport
# ----------------------------------------------------------------------

def normalise_domain(raw: str) -> str:
    raw = raw.strip()
    if "://" in raw:
        raw = urllib.parse.urlparse(raw).netloc or raw
    raw = raw.split("/")[0].split("@")[-1]
    raw = re.sub(r":\d+$", "", raw).rstrip(".").lower()
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", raw):
        raise ValueError(f"That does not look like a domain: {raw!r}")
    return raw


def apex(domain: str) -> str:
    return domain[4:] if domain.startswith("www.") else domain


def _get(url: str, timeout: float, follow: bool = True):
    """Return (status, headers-as-email.message, final_url) or raise."""
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    handlers = [] if follow else [NoRedirect]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp.read(2048)
            return resp.status, resp.headers, resp.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, url


def dns_query(name: str, rtype: str, timeout: float = 6) -> list[str] | None:
    """Public DNS over HTTPS. None means the query itself failed."""
    url = f"{DOH}?name={urllib.parse.quote(name)}&type={rtype}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)
    except Exception:
        return None
    if data.get("Status") not in (0, 3):
        return None
    out = []
    for ans in data.get("Answer", []):
        value = str(ans.get("data", ""))
        if rtype == "TXT":
            value = value.replace('" "', "").strip('"')
        out.append(value)
    return out


# ----------------------------------------------------------------------
# HTTPS and certificate
# ----------------------------------------------------------------------

def check_https(rep: Report, domain: str, timeout: float) -> dict | None:
    # Plain HTTP should send people to HTTPS, not serve the site itself.
    try:
        status, headers, _ = _get(f"http://{domain}/", timeout, follow=False)
        location = headers.get("Location", "") if headers else ""
        if status in (301, 302, 307, 308) and location.startswith("https://"):
            rep.add("http-redirect", "HTTPS", PASS, "Plain HTTP redirects to HTTPS")
        elif status in (301, 302, 307, 308):
            rep.add("http-redirect", "HTTPS", WARN, "Plain HTTP redirects, but not straight to HTTPS",
                    f"HTTP answers {status} to {location or 'an unnamed address'}.",
                    "Redirect http:// directly to the https:// version in one hop.")
        else:
            rep.add("http-redirect", "HTTPS", FAIL, "Plain HTTP still serves the site",
                    f"http://{domain}/ answers {status} instead of redirecting.",
                    "Force HTTPS at the server or CDN so nobody can browse unencrypted.")
    except Exception as e:
        rep.add("http-redirect", "HTTPS", SKIP, "Plain HTTP could not be checked", str(e))

    # Certificate, read from the real TLS handshake.
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
                protocol = tls.version() or "unknown"
        expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (expires - datetime.now(timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "unknown issuer")
        if days < 0:
            rep.add("certificate", "HTTPS", FAIL, "Certificate has expired",
                    f"It expired {abs(days)} days ago.", "Renew the certificate now; browsers are warning every visitor.")
        elif days < 21:
            rep.add("certificate", "HTTPS", WARN, f"Certificate expires in {days} days",
                    f"Issued by {issuer}, {protocol}.", "Turn on automatic renewal so this never depends on memory.")
        else:
            rep.add("certificate", "HTTPS", PASS, f"Certificate is valid for {days} more days",
                    f"Issued by {issuer}, {protocol}.")
        if protocol in ("TLSv1", "TLSv1.1"):
            rep.add("tls-version", "HTTPS", FAIL, f"Server negotiated {protocol}",
                    "Old TLS versions have known weaknesses.", "Require TLS 1.2 or newer.")
    except Exception as e:
        rep.add("certificate", "HTTPS", SKIP, "Certificate could not be read", str(e))

    try:
        status, headers, final = _get(f"https://{domain}/", timeout)
    except Exception as e:
        rep.add("https-fetch", "HTTPS", SKIP, "HTTPS homepage could not be fetched", str(e))
        return None
    rep.url = final
    lowered = {}
    for key in headers.keys():
        lowered[key.lower()] = headers.get(key)
    lowered["_set-cookie"] = headers.get_all("Set-Cookie") or []
    lowered["_status"] = status
    return lowered


# ----------------------------------------------------------------------
# Security headers, judged on quality
# ----------------------------------------------------------------------

def check_headers(rep: Report, h: dict) -> None:
    c = "Headers"

    hsts = h.get("strict-transport-security", "")
    if not hsts:
        rep.add("hsts", c, FAIL, "No Strict-Transport-Security header",
                "A first visit can still be pushed down to plain HTTP.",
                "Strict-Transport-Security: max-age=31536000; includeSubDomains")
    else:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age < 15552000:
            rep.add("hsts", c, WARN, f"HSTS only lasts {age // 86400} days",
                    "Short policies expire between visits.", "Raise max-age to 31536000 (one year).")
        elif "includesubdomains" not in hsts.lower():
            rep.add("hsts", c, WARN, "HSTS does not cover subdomains",
                    "A forgotten subdomain can still be served over plain HTTP.",
                    "Add includeSubDomains once every subdomain has HTTPS.")
        else:
            rep.add("hsts", c, PASS, "HSTS is long-lived and covers subdomains")

    csp = h.get("content-security-policy", "")
    if not csp:
        rep.add("csp", c, FAIL, "No Content Security Policy",
                "If an attacker gets script onto a page, the browser will happily run it.",
                "Start with default-src 'self' and widen it only where the site really needs it.")
    else:
        problems = []
        low = csp.lower()
        if "'unsafe-inline'" in low and ("script-src" in low or "default-src" in low):
            problems.append("inline script is still allowed")
        if "'unsafe-eval'" in low:
            problems.append("eval is still allowed")
        if re.search(r"(script-src|default-src)[^;]*\s\*(;|\s|$)", low):
            problems.append("script may load from any host")
        if "object-src" not in low:
            problems.append("object-src is not set")
        if "base-uri" not in low:
            problems.append("base-uri is not set")
        if problems:
            status = FAIL if any("inline" in p or "any host" in p for p in problems) else WARN
            rep.add("csp", c, status, "Content Security Policy exists but leaves gaps",
                    "The policy is present, yet " + "; ".join(problems) + ".",
                    "Move inline script into files or nonces, drop 'unsafe-eval', and add object-src 'none'; base-uri 'self'.")
        else:
            rep.add("csp", c, PASS, "Content Security Policy looks strict")

    if h.get("x-content-type-options", "").lower() == "nosniff":
        rep.add("nosniff", c, PASS, "X-Content-Type-Options is nosniff")
    else:
        rep.add("nosniff", c, WARN, "No nosniff header",
                "Browsers may guess a file's type and treat an upload as script.",
                "X-Content-Type-Options: nosniff")

    frame = h.get("x-frame-options", "").upper()
    if frame in ("DENY", "SAMEORIGIN") or "frame-ancestors" in h.get("content-security-policy", "").lower():
        rep.add("framing", c, PASS, "Other sites cannot frame this one")
    else:
        rep.add("framing", c, WARN, "Nothing stops clickjacking framing",
                "Another site can embed these pages invisibly and steal clicks.",
                "Add frame-ancestors 'self' to the CSP, or X-Frame-Options: SAMEORIGIN.")

    referrer = h.get("referrer-policy", "").lower()
    if referrer in ("no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"):
        rep.add("referrer", c, PASS, f"Referrer-Policy is {referrer}")
    elif referrer:
        rep.add("referrer", c, WARN, f"Referrer-Policy '{referrer}' leaks more than it needs to",
                "Full URLs, sometimes with tokens in them, can reach other sites.",
                "Referrer-Policy: strict-origin-when-cross-origin")
    else:
        rep.add("referrer", c, WARN, "No Referrer-Policy",
                "The browser default decides how much of your URL other sites see.",
                "Referrer-Policy: strict-origin-when-cross-origin")

    if h.get("permissions-policy"):
        rep.add("permissions", c, PASS, "Permissions-Policy is set")
    else:
        rep.add("permissions", c, WARN, "No Permissions-Policy",
                "Embedded content keeps whatever access the browser allows by default.",
                "Permissions-Policy: camera=(), microphone=(), geolocation=() — then open what you use.")

    server = h.get("server", "")
    powered = h.get("x-powered-by", "")
    leaked = [v for v in (server, powered) if re.search(r"\d+\.\d+", v)]
    if leaked:
        rep.add("version-leak", c, WARN, "Server announces its software version",
                "; ".join(leaked) + " — a free shortcut to matching known bugs.",
                "Turn off version banners (ServerTokens Prod, expose_php = Off, or your CDN equivalent).")
    else:
        rep.add("version-leak", c, PASS, "Server does not announce version numbers")


def check_cookies(rep: Report, h: dict) -> None:
    cookies = h.get("_set-cookie") or []
    if not cookies:
        rep.add("cookies", "Cookies", SKIP, "The homepage set no cookies",
                "Nothing to judge here. Sign-in pages often set the ones that matter.")
        return
    for raw in cookies:
        name = raw.split("=", 1)[0].strip() or "cookie"
        low = raw.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in low]
        if missing:
            status = FAIL if "secure" in missing else WARN
            rep.add(f"cookie-{name}", "Cookies", status, f"Cookie '{name}' is missing {', '.join(missing)}",
                    "Session cookies without these flags can travel unencrypted, be read by script, or ride along on cross-site requests.",
                    f"Set {name} with Secure; HttpOnly; SameSite=Lax (or Strict where the flow allows).")
        else:
            rep.add(f"cookie-{name}", "Cookies", PASS, f"Cookie '{name}' has Secure, HttpOnly and SameSite")


# ----------------------------------------------------------------------
# Mail authentication, read rather than counted
# ----------------------------------------------------------------------

def parse_spf(record: str) -> dict:
    terms = record.split()
    lookups = 0
    for t in terms[1:]:
        bare = t.lstrip("+-~?")
        if bare.startswith(("include:", "exists:", "redirect=")) or bare in ("a", "mx", "ptr") or bare.startswith(("a:", "mx:", "ptr:")):
            lookups += 1
    all_term = next((t for t in terms if t.lstrip("+-~?") == "all"), "")
    return {"lookups": lookups, "all": all_term, "ptr": any(t.lstrip("+-~?").startswith("ptr") for t in terms)}


def check_mail(rep: Report, domain: str, timeout: float, query=dns_query) -> None:
    c = "Mail"
    root = apex(domain)
    txt = query(root, "TXT", timeout)
    mx = query(root, "MX", timeout)

    if txt is None:
        rep.add("spf", c, SKIP, "SPF could not be checked", "The DNS query failed.")
    else:
        records = [t for t in txt if t.lower().startswith("v=spf1")]
        if not records:
            rep.add("spf", c, FAIL, "No SPF record",
                    "Receiving servers have no list of who may send as this domain.",
                    'Publish one TXT record, for example "v=spf1 include:<your mail provider> -all".')
        elif len(records) > 1:
            rep.add("spf", c, FAIL, f"{len(records)} SPF records published",
                    "More than one SPF record is a permanent error, so receivers may ignore all of them.",
                    "Merge them into a single v=spf1 record.")
        else:
            spf = parse_spf(records[0])
            if spf["all"] in ("+all", "all"):
                rep.add("spf", c, FAIL, "SPF allows the whole internet to send as you",
                        "The record ends in +all, which authorises every server on earth.",
                        "End the record with -all once your real senders are listed.")
            elif spf["all"] == "?all" or not spf["all"]:
                rep.add("spf", c, WARN, "SPF takes no position on unknown senders",
                        "Without -all or ~all, receivers get no instruction about strangers.",
                        "Finish the record with ~all while testing, then -all.")
            elif spf["lookups"] > 10:
                rep.add("spf", c, FAIL, f"SPF needs {spf['lookups']} DNS lookups",
                        "The limit is 10. Past it, receivers treat the record as broken.",
                        "Remove senders you no longer use and flatten includes where it is safe.")
            elif spf["all"] == "~all":
                rep.add("spf", c, WARN, "SPF is on softfail (~all)",
                        f"{spf['lookups']} lookup{'s' if spf['lookups'] != 1 else ''}, inside the limit. Unknown senders are marked, not refused.",
                        "Move to -all once you are sure every real sender is listed.")
            else:
                rep.add("spf", c, PASS, "SPF is strict and inside the lookup limit",
                        f"{spf['lookups']} of 10 lookups used.")
            if spf["ptr"]:
                rep.add("spf-ptr", c, WARN, "SPF uses the deprecated ptr mechanism",
                        "It is slow, unreliable, and some receivers ignore it.", "Replace ptr with a, mx or ip4/ip6 terms.")

    dmarc_txt = query(f"_dmarc.{root}", "TXT", timeout)
    if dmarc_txt is None:
        rep.add("dmarc", c, SKIP, "DMARC could not be checked", "The DNS query failed.")
    else:
        records = [t for t in dmarc_txt if t.lower().startswith("v=dmarc1")]
        if not records:
            rep.add("dmarc", c, FAIL, "No DMARC record",
                    "Anyone can forge mail from this domain and receivers have no policy to apply.",
                    f'Publish _dmarc.{root} as "v=DMARC1; p=none; rua=mailto:you@{root}", watch the reports, then tighten.')
        else:
            tags = {}
            for part in records[0].split(";"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    tags[k.strip().lower()] = v.strip()
            policy = tags.get("p", "").lower()
            if policy == "none":
                rep.add("dmarc", c, WARN, "DMARC only watches (p=none)",
                        "Forged mail is reported, not stopped. This is the right first step and the wrong final one.",
                        "Once reports show every real sender passing, move to p=quarantine, then p=reject.")
            elif policy == "quarantine":
                rep.add("dmarc", c, PASS, "DMARC quarantines forged mail",
                        "The last step, when reports stay clean, is p=reject.")
            elif policy == "reject":
                rep.add("dmarc", c, PASS, "DMARC rejects forged mail")
            else:
                rep.add("dmarc", c, FAIL, "DMARC record has no usable policy",
                        f"The p tag reads {policy or 'nothing'}.", "Set p to none, quarantine or reject.")
            if "rua" not in tags:
                rep.add("dmarc-rua", c, WARN, "DMARC reports go nowhere",
                        "Without rua you never learn who is sending as your domain.",
                        f"Add rua=mailto:<a mailbox you read>@{root} to the record.")
            pct = tags.get("pct")
            if pct and pct.isdigit() and int(pct) < 100 and policy in ("quarantine", "reject"):
                rep.add("dmarc-pct", c, WARN, f"DMARC only applies to {pct}% of mail",
                        "A partial rollout is sensible for a while, not forever.", "Raise pct to 100 when reports stay clean.")

    if mx is None:
        rep.add("mx", c, SKIP, "MX records could not be checked")
    elif not mx:
        rep.add("mx", c, WARN, "No MX records",
                "If this domain never receives mail, say so explicitly; silence invites guessing.",
                'Either add your provider\'s MX records, or publish a null MX ("0 .") with SPF "v=spf1 -all".')
    else:
        rep.add("mx", c, PASS, f"Mail is routed ({len(mx)} MX record{'s' if len(mx) != 1 else ''})")

    caa = query(root, "CAA", timeout)
    if caa is None:
        rep.add("caa", "DNS", SKIP, "CAA could not be checked")
    elif not caa:
        rep.add("caa", "DNS", WARN, "No CAA record",
                "Any certificate authority may issue certificates for this domain.",
                "Add CAA records naming only the authorities you really use — check subdomains too, they may differ.")
    else:
        rep.add("caa", "DNS", PASS, "CAA limits who may issue certificates", "; ".join(caa)[:160])


# ----------------------------------------------------------------------
# Priorities, ready-to-paste fixes, HTML report and badge
# ----------------------------------------------------------------------

SEVERITY = {FAIL: 0, WARN: 1}


def priorities(rep: Report, limit: int = 3) -> list[Check]:
    """The findings worth doing first: failures before warnings, in scan order."""
    found = [c for c in rep.checks if c.status in SEVERITY]
    return sorted(found, key=lambda c: SEVERITY[c.status])[:limit]


HEADER_LINES = {
    "hsts": ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    "nosniff": ("X-Content-Type-Options", "nosniff"),
    "framing": ("X-Frame-Options", "SAMEORIGIN"),
    "referrer": ("Referrer-Policy", "strict-origin-when-cross-origin"),
    "permissions": ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
}


def snippets(rep: Report) -> dict[str, str]:
    """Fixes you can paste, built only from what this site is actually missing.

    The Content Security Policy ships as Report-Only on purpose. A strict
    policy pasted blind will break a real site, and a tool that breaks your
    site has not helped you.
    """
    out: dict[str, str] = {}
    wanted = [HEADER_LINES[c.id] for c in rep.checks
              if c.id in HEADER_LINES and c.status in (FAIL, WARN)]
    csp_bad = any(c.id == "csp" and c.status in (FAIL, WARN) for c in rep.checks)
    if wanted or csp_bad:
        apache, nginx = [], []
        for name, value in wanted:
            apache.append(f'Header always set {name} "{value}"')
            nginx.append(f'add_header {name} "{value}" always;')
        if csp_bad:
            policy = ("default-src 'self'; img-src 'self' data: https:; "
                      "style-src 'self' 'unsafe-inline'; object-src 'none'; "
                      "base-uri 'self'; frame-ancestors 'self'")
            note = "# Start in Report-Only, read the browser console for a week, then enforce it."
            apache += [note, f'Header always set Content-Security-Policy-Report-Only "{policy}"']
            nginx += [note, f'add_header Content-Security-Policy-Report-Only "{policy}" always;']
        out["apache"] = "\n".join(apache)
        out["nginx"] = "\n".join(nginx)
    root = apex(rep.domain)
    dns = []
    for check in rep.checks:
        if check.id == "dmarc" and check.status == FAIL:
            dns.append(f'_dmarc.{root}.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@{root}"')
            dns.append("# Watch the reports, then move p=none to p=quarantine, then p=reject.")
        if check.id == "dmarc-rua":
            dns.append(f"# Add rua=mailto:dmarc@{root} to your existing DMARC record.")
        if check.id == "spf" and check.status == FAIL:
            dns.append(f'{root}.  TXT  "v=spf1 include:<your-mail-provider> -all"')
            dns.append("# Replace the provider with whoever really sends your mail. Never guess this one.")
        if check.id == "caa" and check.status == WARN:
            dns.append(f'{root}.  CAA  0 issue "letsencrypt.org"')
            dns.append("# Check every subdomain first — they may use a different authority.")
    if dns:
        out["dns"] = "\n".join(dns)
    return out


def score_colour(score: int | None) -> str:
    if score is None:
        return "#6b7280"
    if score >= 90:
        return "#12805c"
    if score >= 75:
        return "#5a9e2f"
    if score >= 60:
        return "#d99000"
    return "#de6a1a" if score >= 40 else "#d64545"


def badge_svg(rep: Report) -> str:
    """A small score badge for a README. No service call, no tracking."""
    label = "ShieldScan headers"
    value = "not checked" if rep.score is None else f"{rep.score}/100 - {rep.grade}"
    left, right = 122, 14 + len(value) * 7
    colour = score_colour(rep.score)
    total = left + right
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" '
        f'role="img" aria-label="{label}: {value}">\n'
        f'  <title>{label}: {value}</title>\n'
        '  <linearGradient id="s" x2="0" y2="100%">'
        '<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        '<stop offset="1" stop-opacity=".1"/></linearGradient>\n'
        f'  <clipPath id="r"><rect width="{total}" height="20" rx="3" fill="#fff"/></clipPath>\n'
        '  <g clip-path="url(#r)">\n'
        f'    <rect width="{left}" height="20" fill="#0b1f3a"/>\n'
        f'    <rect x="{left}" width="{right}" height="20" fill="{colour}"/>\n'
        f'    <rect width="{total}" height="20" fill="url(#s)"/>\n  </g>\n'
        '  <g fill="#fff" text-anchor="middle" '
        'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">\n'
        f'    <text x="{left / 2}" y="14">{label}</text>\n'
        f'    <text x="{left + right / 2}" y="14">{value}</text>\n  </g>\n</svg>\n'
    )


def html_report(rep: Report) -> str:
    """One self-contained file you can send to a client or attach to a ticket."""
    esc = html_lib.escape
    colour = score_colour(rep.score)
    rows, current = [], None
    for check in rep.checks:
        if check.category != current:
            current = check.category
            rows.append(f"<h2>{esc(current)}</h2>")
        rows.append(
            f'<article class="check {check.status}"><h3><span class="pill">{check.status}</span> '
            f"{esc(check.title)}</h3>"
            + (f"<p>{esc(check.detail)}</p>" if check.detail else "")
            + (f'<p><strong>Fix:</strong> {esc(check.fix)}</p>' if check.fix else "")
            + "</article>")
    top = priorities(rep)
    top_html = ""
    if top:
        items = "".join(
            f"<li><strong>{esc(c.title)}</strong>"
            + (f"<br>{esc(c.fix)}" if c.fix else "") + "</li>" for c in top)
        top_html = f"<section class='card'><h2>Do these first</h2><ol>{items}</ol></section>"
    snip_html = "".join(
        f"<h3>{esc(name.title())}</h3><pre>{esc(code)}</pre>"
        for name, code in snippets(rep).items())
    if snip_html:
        snip_html = f"<section class='card'><h2>Ready to paste</h2>{snip_html}</section>"
    score = "—" if rep.score is None else rep.score
    pct = 0 if rep.score is None else rep.score
    css = (
        "body{margin:0;background:#f6f8fb;color:#0b1f3a;"
        "font:16px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}"
        "main{max-width:880px;margin:0 auto;padding:32px 20px 56px}"
        ".card{background:#fff;border:1px solid #dce5ef;border-radius:14px;padding:22px 24px;margin:18px 0}"
        ".head{display:flex;gap:24px;align-items:center;flex-wrap:wrap}"
        f".ring{{width:118px;height:118px;border-radius:50%;display:grid;place-items:center;"
        f"background:conic-gradient({colour} {pct}%,#e6edf5 0)}}"
        ".ring div{background:#fff;width:92px;height:92px;border-radius:50%;display:grid;place-content:center;text-align:center}"
        ".ring strong{font-size:30px;line-height:1}.ring small{color:#5a6b80}"
        "h1{margin:0 0 6px;font-size:28px}h2{margin:26px 0 10px;font-size:19px}h3{margin:0 0 6px;font-size:16px}"
        ".check{background:#fff;border:1px solid #dce5ef;border-left:4px solid #cbd6e4;border-radius:10px;padding:14px 16px;margin:10px 0}"
        ".check.pass{border-left-color:#12805c}.check.warning{border-left-color:#d99000}.check.fail{border-left-color:#d64545}"
        ".pill{font-size:11px;text-transform:uppercase;letter-spacing:.06em;background:#eef3f9;border-radius:999px;padding:2px 8px}"
        "p{margin:6px 0;color:#33465e}pre{background:#0b1f3a;color:#e6edf5;padding:14px;border-radius:10px;overflow:auto;font-size:13px}"
        "a{color:#1668c0}footer{color:#5a6b80;font-size:14px;margin-top:28px}"
    )
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>ShieldScan Headers — {esc(rep.domain)}</title>\n"
        f"<style>{css}</style></head><body><main>\n"
        f'<section class="card head"><div class="ring"><div><strong>{score}</strong>'
        "<small>of 100</small></div></div>\n"
        f"<div><h1>{esc(rep.domain)}</h1>\n"
        f"<p><strong>Grade {esc(rep.grade or '—')}</strong> · {rep.counts[PASS]} passed · "
        f"{rep.counts[WARN]} warnings · {rep.counts[FAIL]} failures · {rep.counts[SKIP]} skipped</p>\n"
        f"<p>Security headers and mail authentication, checked {esc(rep.checked_at)}.</p></div></section>\n"
        + top_html + "\n" + "".join(rows) + "\n" + snip_html
        + '\n<footer>This free tool reads headers and mail records. The full scan at '
        '<a href="https://shieldscan.arscodes.store">shieldscan.arscodes.store</a> '
        "checks the rest of the site as well.</footer>\n</main></body></html>\n"
    )


# ----------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------

ICON = {PASS: "✓", WARN: "!", FAIL: "✗", SKIP: "–"}
COLOUR = {PASS: "\033[32m", WARN: "\033[33m", FAIL: "\033[31m", SKIP: "\033[90m"}


def render(rep: Report, colour: bool = True, verbose: bool = True) -> str:
    def paint(status: str, text: str) -> str:
        return f"{COLOUR[status]}{text}\033[0m" if colour else text

    lines = [f"ShieldScan Headers — {rep.domain}"]
    score = rep.score
    lines.append("Score: " + ("not available (nothing could be checked)" if score is None else f"{score}/100 (grade {rep.grade})")
                 + f"   {rep.counts[PASS]} passed, {rep.counts[WARN]} warning{'s' if rep.counts[WARN] != 1 else ''}, "
                 + f"{rep.counts[FAIL]} failure{'s' if rep.counts[FAIL] != 1 else ''}, {rep.counts[SKIP]} skipped")
    current = None
    for check in rep.checks:
        if check.category != current:
            current = check.category
            lines += ["", current]
        lines.append(f"  {paint(check.status, ICON[check.status])} {check.title}")
        if verbose and check.detail:
            lines.append(f"      {check.detail}")
        if verbose and check.fix:
            lines.append(f"      Fix: {check.fix}")
    top = priorities(rep)
    if verbose and top:
        lines += ["", "Do these first"]
        for i, check in enumerate(top, 1):
            lines.append(f"  {i}. {check.title}")
            if check.fix:
                lines.append(f"     {check.fix}")
        for name, code in snippets(rep).items():
            lines += ["", f"Ready to paste — {name}"]
            lines += ["  " + line for line in code.splitlines()]
    lines += ["", "This free tool reads headers and mail records. The full ShieldScan scan",
              "checks the rest of the site as well: https://shieldscan.arscodes.store"]
    return "\n".join(lines)


def run(domain: str, timeout: float = 8) -> Report:
    rep = Report(domain=domain, url=f"https://{domain}/",
                 checked_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    headers = check_https(rep, domain, timeout)
    if headers is not None:
        check_headers(rep, headers)
        check_cookies(rep, headers)
    check_mail(rep, domain, timeout)
    return rep


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="shieldscan-headers",
                                description="Check a site's security headers and mail authentication properly.")
    p.add_argument("domain", help="domain or URL, for example example.com")
    p.add_argument("--json", action="store_true", help="machine-readable output for CI")
    p.add_argument("--quiet", action="store_true", help="titles only, no detail or fixes")
    p.add_argument("--no-colour", "--no-color", action="store_true", help="plain text")
    p.add_argument("--timeout", type=float, default=8, help="seconds per request (default 8)")
    p.add_argument("--fail-on", choices=("fail", "warning", "never"), default="fail",
                   help="what makes the exit code non-zero (default: fail)")
    p.add_argument("--html", metavar="FILE", help="also write a shareable HTML report")
    p.add_argument("--badge", metavar="FILE", help="also write an SVG score badge for a README")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)
    try:
        domain = normalise_domain(args.domain)
    except ValueError as e:
        p.error(str(e))
    rep = run(domain, args.timeout)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(html_report(rep))
    if args.badge:
        with open(args.badge, "w", encoding="utf-8") as fh:
            fh.write(badge_svg(rep))
    if args.json:
        print(json.dumps(rep.to_dict(), indent=2))
    else:
        print(render(rep, colour=sys.stdout.isatty() and not args.no_colour, verbose=not args.quiet))
    if args.fail_on == "never":
        return 0
    if rep.counts[FAIL] or (args.fail_on == "warning" and rep.counts[WARN]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
