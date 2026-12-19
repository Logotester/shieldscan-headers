# Contributing

Thanks for looking. This tool stays useful by staying small, honest and
dependency-free, so a few ground rules help reviews go quickly.

## The rules that matter

1. **A check that could not run is skipped.** It never becomes a pass and it
   never becomes a finding. If your check can fail to reach the network, it
   needs a skipped path.
2. **Read the record, don't count it.** "SPF exists" is not a finding worth
   shipping. What the record permits is.
3. **Every finding carries a fix** someone can act on without opening a
   search engine.
4. **Read-only, public data only.** Public DNS and the homepage. No path
   probing, no form submission, nothing behind a sign-in.
5. **Standard library only.** If a check needs a dependency, open an issue
   first so we can weigh it.

## Working on it

```bash
git clone https://github.com/Logotester/shieldscan-headers
cd shieldscan-headers
python3 -m pytest -q
python3 shieldscan_headers.py example.com
```

Tests are offline. Please keep them that way: fake the DNS answers the way
`tests/test_shieldscan_headers.py` does, and don't judge real domains in a
test, because real domains change.

## Reporting a wrong result

That's the most valuable issue there is. Include the domain (if you may),
the check id from `--json`, what the tool said, and what the record or header
actually contains.
