# ShieldScan Headers

![ShieldScan Headers](assets/banner.svg)

**Your SPF record exists. It also lets the whole internet send mail as you.**

Most checkers stop at existence. This one reads what your security headers and mail records actually say, tells you the problem in plain words, and gives you the fix next to it. One command, no account, no API key, nothing outside the Python standard library.

```text
ShieldScan Headers — arscodes.store
Score: 86/100 (grade B)   10 passed, 2 warnings, 1 failure, 1 skipped

HTTPS
  ✓ Plain HTTP redirects to HTTPS
  ✓ Certificate is valid for 82 more days
      Issued by Let's Encrypt, TLSv1.3.

Headers
  ✓ HSTS is long-lived and covers subdomains
  ✗ Content Security Policy exists but leaves gaps
      The policy is present, yet inline script is still allowed; eval is still allowed.
      Fix: Move inline script into files or nonces, drop 'unsafe-eval', and add object-src 'none'; base-uri 'self'.
  ✓ X-Content-Type-Options is nosniff
  ✓ Other sites cannot frame this one
  ✓ Referrer-Policy is strict-origin-when-cross-origin
  ✓ Permissions-Policy is set
  ✓ Server does not announce version numbers

Mail
  ! SPF is on softfail (~all)
      1 lookup, inside the limit. Unknown senders are marked, not refused.
      Fix: Move to -all once you are sure every real sender is listed.
  ! DMARC only watches (p=none)
      Forged mail is reported, not stopped. This is the right first step and the wrong final one.
      Fix: Once reports show every real sender passing, move to p=quarantine, then p=reject.
  ✓ Mail is routed (3 MX records)

DNS
  ✓ CAA limits who may issue certificates

Do these first
  1. Content Security Policy exists but leaves gaps
  2. SPF is on softfail (~all)
  3. DMARC only watches (p=none)

Ready to paste — nginx
  # Start in Report-Only, read the browser console for a week, then enforce it.
  add_header Content-Security-Policy-Report-Only "default-src 'self'; ..." always;
```

That's a real run against our own site, findings included. We'd rather show you that than a polished screenshot of somebody else's perfect score.

## Install

```bash
pipx install git+https://github.com/Logotester/shieldscan-headers
```

No pipx? The tool is one file with no dependencies, so this works too:

```bash
git clone https://github.com/Logotester/shieldscan-headers && cd shieldscan-headers
python3 shieldscan_headers.py example.com
```

Python 3.10 or newer.

## Use

```bash
shieldscan-headers example.com
shieldscan-headers https://example.com/any/page   # URLs are fine, the domain is what matters
shieldscan-headers example.com --json              # for CI and scripts
shieldscan-headers example.com --quiet             # titles only
shieldscan-headers example.com --fail-on warning   # stricter exit code
shieldscan-headers example.com --html report.html  # shareable report for a client
shieldscan-headers example.com --badge badge.svg   # score badge for your README
```

Every run ends with the three things worth doing first, in order, and with fixes you can paste: an Apache block, an Nginx block, and DNS records built from your real domain. Only what's actually missing appears, and the Content Security Policy ships as Report-Only on purpose — a strict policy pasted blind breaks real sites.

### In GitHub Actions

```yaml
- uses: Logotester/shieldscan-headers@main
  with:
    domain: example.com
    fail-on: warning
```

That checks your headers and mail records on every push and writes `shieldscan-report.html` you can upload as an artifact. The badge is a plain SVG file with no service call behind it, so it won't track your readers:

```markdown
![ShieldScan headers](badge.svg)
```

The exit code is `1` when something at your chosen level failed and `0` otherwise, so a deploy pipeline can refuse to ship a regression:

```yaml
- name: Security headers and mail records
  run: |
    pipx install git+https://github.com/Logotester/shieldscan-headers
    shieldscan-headers example.com --fail-on warning
```

## What it actually reads

| Area | The question it answers |
|---|---|
| HTTPS | Does plain HTTP redirect in one hop? How long does the certificate have left, and which TLS did the server negotiate? |
| HSTS | Is the policy long-lived, and does it cover subdomains? |
| Content Security Policy | Does it still allow inline script, `eval`, or script from any host? Are `object-src` and `base-uri` set? |
| Other headers | `nosniff`, framing protection, referrer policy, permissions policy, and whether the server announces its version numbers |
| Cookies | Does every cookie the homepage sets carry `Secure`, `HttpOnly` and `SameSite`? |
| SPF | One record or several? `+all`, `?all`, `~all` or `-all`? How many of the 10 DNS lookups are used, and is the deprecated `ptr` in there? |
| DMARC | Which policy, do reports go anywhere, and is a partial `pct` rollout stuck below 100? |
| DNS | MX routing, and whether CAA limits who may issue certificates for the domain |

Two rules keep the results honest. A check that couldn't run is reported as skipped — it never becomes a pass, and it never becomes a finding. And the score only counts checks that ran, so a network hiccup can't flatter or punish you.

## What it doesn't do

It reads public DNS and your homepage. That's deliberately all. It doesn't probe paths, test forms, look for exposed files, or touch anything behind a sign-in, because a tool you point at a domain from the command line shouldn't do those things quietly.

### Free tool or full ShieldScan?

This tool isn't a teaser with pieces missing. Headers and mail authentication are a real, finishable job, and it finishes it. The full product exists because a website is bigger than its headers.

| | This tool | [ShieldScan](https://shieldscan.arscodes.store) |
|---|---|---|
| Security headers, cookies, certificate | Yes, judged on quality | Yes |
| SPF, DMARC, CAA, MX | Yes, read properly | Yes, with DKIM and mail hardening |
| Score, grade, priority fixes, paste-ready snippets | Yes | Yes |
| HTML report, badge, JSON, CI action | Yes | Reports in the dashboard |
| Exposed files, debug pages and database panels | No | Yes, with content proof |
| Injection indicators, CSRF, CORS, WordPress, malware signatures | No | Yes |
| Staging and admin subdomains, exposed services, script supply chain | No | Yes |
| Scan history, so you can see whether things got better | No | Yes |
| Fixes applied for you, with a backup taken first | No — you paste them | Yes, for what can be fixed safely |
| Account needed | No | Basic scan is free |

No numbers here that we can't show you, and no guarantee that any scanner makes a site safe. What both of them do is find the real, fixable problems and say exactly what to change.

## Contributing

Issues and pull requests are welcome, especially checks that read a record properly instead of counting it. See [CONTRIBUTING.md](CONTRIBUTING.md). Tests are offline and fast:

```bash
python3 -m pytest -q
```

## License

MIT. Use it in your pipeline, your agency's onboarding checklist, or your own product.
