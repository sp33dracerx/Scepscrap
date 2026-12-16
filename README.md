# Offline certificate-link inventory

Original Python 3.10+ standard-library CLI/API for extracting candidate PEM links from local HTML. No install step or third-party package is required. This replaces the README-only example with runnable code and synthetic behavior checks. It is not a SCEP client: it does not enroll, fetch, parse, trust or validate certificates, or operate equipment.

```sh
printf '<a href="ca.pem">Example</a>' > sample.html
python3 cert_links.py sample.html --base-url https://example.test/certs/index.html
python3 -m unittest discover -s tests -v
```

The JSON `urls` list contains `https://example.test/certs/ca.pem`. `network_requests` is always 0 and `certificate_contents_verified` is false. The API is `cert_links.inventory(html_text, base_url)`; it returns an object with sorted unique candidate URLs, anchor and rejected-anchor counts. API input errors raise ValueError. CLI success exits 0, including an empty inventory; invalid files, UTF-8 or limits exit 2 with stderr diagnostics and no JSON output.

## Explicit URL and parser contract

The supplied base must be an absolute HTTP or HTTPS URL with an ASCII DNS/IPv4-style hostname, valid optional port, no credentials, query or fragment. IPv6, raw Unicode/IDN hostnames, trailing-dot hosts, whitespace, controls, backslashes and malformed percent escapes are unsupported. No DNS lookup occurs.

Only literal anchor elements with exactly one nonempty href are considered. Relative links resolve against the supplied base; HTML base elements are ignored. After resolution, the scheme, lowercased hostname and effective port must equal the base origin. Default ports are normalized; cross-origin links, credential-bearing URLs and other schemes are rejected. The path must literally end in .pem, case-insensitively. Query strings are retained, fragments removed, and serialized URLs deduplicated/sorted. Percent escapes are not decoded or normalized; equivalent encodings can remain distinct. Duplicate accepted anchors count as seen but are not rejected. Rejected anchors include non-PEM, missing/ambiguous hrefs and disallowed URLs.

HTML is limited to 1 MiB of UTF-8 and 10000 anchors; resolved URLs are limited to 2048 characters. The parser accepts imperfect HTML and is not a browser DOM or HTML conformance validator. Truncated/malformed markup can produce an incomplete inventory; no completeness claim is made. Script/style contents are not executed. There is no CSV output, live crawling, redirect policy, certificate-content inspection or SCEP protocol support. A .pem suffix does not establish that a file is a certificate; PEM may contain other data. This output is not a safe-fetch authorization policy. Keep private HTML and sensitive query parameters out of public examples and inventories.

## Verification, sources and rights

Thirteen synthetic test methods cover resolution, origin/default ports, credentials/schemes, fragments/entities/deduplication, ignored HTML base/scripts, invalid hrefs/base URLs, limits and actual CLI behavior. Read-only CI runs the tests using a pinned checkout action. The separate hourly shared runtime also executes this product suite using a checked pinned harness revision. Empty suites fail instead of passing from a test-looking filename. Actual deployed behavior evidence is recorded in .agent/engineering-status.json. A successful workflow is not certificate-validation evidence.

Primary Python 3.12 documentation read 2026-12-15:

- https://docs.python.org/3.12/library/urllib.parse.html : relative URL joining can select an absolute external origin, and parsing alone is not validation. This implementation adds explicit origin and syntax rules.
- https://docs.python.org/3.12/library/html.parser.html : anchor attributes and character references are parsed through HTMLParser callbacks. Its permissive parsing is distinct from browser rendering.

Original implementation, tests and documentation are MIT licensed; see LICENSE. No third-party code, source text, datasets or certificate material copied. Documentation is referenced rather than redistributed; public availability alone is not redistribution permission. No API credentials, rate limits, source measurement/publication timestamps or live-service validation apply because this tool is offline. See AGENTS.md and .agent/engineering-status.json for engineering instructions and the exact next task.

## Changelog

0.1.0, 2026-12-15: add bounded offline JSON CLI/API, original MIT license, seven behavior tests and pinned read-only CI. Live crawling and certificate/SCEP validation remain unimplemented.

## URL authority validation correction

The command and JSON schema above remain unchanged. Explicit URL ports must contain digits and be in1..65535; a trailing colon is not treated as an omitted/default port. Bases must omit the literal query/fragment delimiters entirely, including empty ? or # suffixes. Percent-encoded %3F and %23 in base paths remain encoded path data.

An href with a scheme must be a complete supported HTTP(S) URL with a hostname, no credentials and a supported port before joining. A reference starting with // must likewise carry a valid authority when combined with the base scheme. Empty authorities and triple-or-more leading slashes reject. This avoids treating forms such as https:a.pem, https:/a.pem or https:///a.pem as ordinary relative paths. Ordinary a.pem, ../a.pem, /a.pem and //example.test/a.pem references still resolve under the documented same-origin rules. Explicit default ports continue to normalize. Disallowed anchors count as rejected; invalid caller-supplied bases raise ValueError and cause CLI exit2 without JSON. No URL is fetched.

All HTML base elements remain ignored, even multiple, cross-origin or malformed ones. This is an explicit offline policy, not browser DOM base-selection behavior. Query strings in accepted candidate links remain literal parsed strings; fragments are discarded for deduplication. Credentials, cross-origin links, malformed numeric ports and brackets remain rejected. These changes narrow previously accepted ambiguous URL spellings; callers relying on them must supply complete authorities or ordinary path references.

Six new synthetic methods produced eight failed assertions against the prior implementation. All13 methods, including actual CLI success/invalid-base exits0/2 and immutable input bytes, pass after the correction. Existing7 methods remain passing. No dependency/license/workflow/shared-harness changes, live integration or certificate verification. This remains candidate inventory, not safe-fetch authorization or complete HTML/URL standards conformance. Percent escapes, parser incompleteness, content/trust and resource-sandbox gaps remain.

Primary references re-read2026-12-16: https://docs.python.org/3.12/library/urllib.parse.html (joining/parsing normalization versus validation, authority and port fields) and https://docs.python.org/3.12/library/html.parser.html (permissive callbacks, attributes and character references). These moving Python3.12 documentation pages describe APIs; the stricter URL policy is original. No upstream code/prose or certificate materials copied. Existing project MIT license and Python standard-library runtime only; no API credentials, rate limits, measurements or upstream dataset refresh.

Changelog, URL validation correction: validate explicit authorities before joining, reject empty ports and empty base query/fragment delimiters; expand base/credential/port/fragment fixtures and real CLI checks to13 methods.
