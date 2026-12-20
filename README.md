# Offline certificate-link inventory

## 0.3.0: offline PEM envelope inventory

New independent CLI `python pem_envelopes.py sample.pem`; API `pem_envelopes.inventory(raw_bytes)`. Python3.10+ stdlib, no install/dependencies or network. Original code covered by existing project MIT license. Existing cert_links.py API/CLI unchanged.

Create sample.pem containing this synthetic payload, which is deliberately NOT an X.509 certificate:

```text
-----BEGIN CERTIFICATE-----
YWJj
-----END CERTIFICATE-----
```

Output blocks contains index1, begin_line1, end_line3 and decoded_bytes3. Indices and line numbers are1-based. The inspector returns envelope_only=true, x509_verified=false, trust_verified=false, network_requests=0. Decoded content and input path are not emitted. Matching the CERTIFICATE label is not proof of certificate content. Duplicate envelopes remain separate ordered blocks, not an inferred chain.

Strict supported policy: bytes-only API; at most1MiB ASCII input,1..100 blocks,1..65536 decoded bytes per block. Exact uppercase boundaries, standard canonical padded base64 (including zero pad bits),64-character body lines except final1..64. Base64 lengths/padding must decode and re-encode identically. LF and CRLF (including mixed lines) supported; bare CR rejected. Final file newline optional. Only empty lines allowed outside blocks, no blanks inside. Reject BOM/non-ASCII, explanatory text, unsupported labels, headers, tabs/spaces, blank body lines, empty/nested/truncated/mismatched blocks, wrong wrapping and invalid alphabet/padding. Some legitimate files accepted by broader PEM parsers will reject: this is a deliberately narrow policy, not RFC7468 parser conformance.

CLI success exits0 and emits JSON only after the whole file passes. Failure exits2 with fixed diagnostic, no partial JSON or echoed contents/path. Source bytes remain unchanged. Bounds limit accepted/read input but do not establish a hostile-resource sandbox. No ASN.1/BER/DER/X.509 parsing, certificate/signature/chain/date/purpose validation, trust-store access, URL fetch, SCEP enrollment or equipment access. To verify: `python -m unittest discover -s tests -v`. Seven new synthetic/actual CLI methods bring product suite to34. Five independent OpenSSL base64 decode comparisons match synthetic inputs at1,2,3,100 and65536 bytes; not certificate-validation evidence.

Primary ledger read2026-12-18UTC: [RFC7468](https://www.rfc-editor.org/rfc/rfc7468.html), April2015 sections2/3/5.1, boundaries/wrapping and more flexible parser conventions; [RFC4648](https://www.rfc-editor.org/rfc/rfc4648.html), October2006 sections3.2/3.5/4, base64 padding/canonical form; [Python3.12 base64](https://docs.python.org/3.12/library/base64.html#base64.b64decode), validate=True rejects nonalphabet input. Strict subset/limits are original policy. No RFC grammar/code/prose/examples/certificate material copied; upstream rights retained, public access not redistribution permission. No credentials/API rate limits/live-source data/measurement freshness applies.

Changelog0.3.0: add original bounded envelope CLI/API, strict canonical checks, fixed private errors and seven behavior methods; retain candidate-link inventory and licensing.


## Optional query rejection

Default inventory behavior and result structure are unchanged. To reject candidate hrefs containing a query delimiter, including an explicit empty query, use:

```sh
python3 cert_links.py input.html --base-url https://example.test/certs/index.html --reject-query
python3 -m unittest discover -s tests
```

API: `inventory(html, base_url, reject_query=True)`; the keyword-only argument must be a literal boolean and defaults to False. With True, rejection_reasons adds query_disallowed, including a zero count when no query is rejected. False omits that counter as before. CLI0 means inventory completed, even if every anchor was rejected; inspect counts and URLs. Invalid CLI usage returns2. No source-file mutation.

Policy operates on HTML-decoded href text: a literal ? before the first # is a query delimiter. a.pem? and a.pem?x=1 reject, including relative/absolute/network-path forms; a.pem#?note=1 stays eligible because the question mark is in a fragment. a%3Fb.pem is an encoded path delimiter and is not treated as a query. HTML entity &#63; becomes a delimiter after decoding. Query detection precedes lossy URL reconstruction so an empty query cannot disappear before the policy sees it. Existing malformed/missing/duplicate href rejection takes priority, then URL validity and origin, then query policy, then PEM suffix. Thus an outside-origin query is counted outside_origin and a same-origin non-PEM query is query_disallowed. Sorted deduplication and fragment omission are unchanged.

Synthetic smoke input `<a href="a.pem?"><a href="b.pem#?note=1">` with base https://example.test/ produces only https://example.test/b.pem and query_disallowed=1. Source remains offline; candidates are not fetched or validated as certificates. This filter does not sanitize all sensitive information: path, host, input HTML and base URL may still contain identifying data; no URL-secrecy, safe-fetch, browser-DOM conformance, trust or SCEP enrollment guarantee.

Changelog: add original optional query policy, strict boolean API and five synthetic/actual CLI regression methods;27 inventory tests pass. MIT/std lib, existing dependencies/license/actions/shared pin unchanged.

Primary reference read2026-12-17: [Python3.12 urllib.parse documentation](https://docs.python.org/3.12/library/urllib.parse.html), urlsplit component boundaries, urljoin and urlunsplit empty-query reconstruction. This repository supports its existing Python versions and uses no newer keep_empty/missing_as_none APIs. Rejection is original policy, not a standard security guarantee. Technical facts only; no upstream code/prose/private HTML copied or redistributed. Original synthetic fixtures/code under existing MIT. No live data refresh, credentials or API rate requirements.

## 0.1.3: original-reference percent-escape validation

Malformed percent escapes are rejected in the HTMLParser-decoded href BEFORE URL resolution, including path segments that joining would discard. Previously bad%zz/../a.pem could resolve to an accepted a.pem despite the documented lexical restriction. It now contributes one invalid_url rejection. Percent signs must be followed by two ASCII hexadecimal digits anywhere in the reference. Cardinality still precedes URL validation, so duplicate href remains duplicate_href. Valid escapes are not decoded or normalized; ordinary path joining, origin checks, query retention, fragment removal, sorting and deduplication remain unchanged. This narrows previously accepted malformed references; no JSON fields or dependencies change.

Runnable synthetic check, Python3.10+ from the repository, existing MIT/std lib:

```sh
printf '<a href="bad%%zz/../a.pem"><a href="good%%20/../a.pem">' > escapes.html
python3 cert_links.py escapes.html --base-url https://example.test/certs/index.html
python3 -m unittest discover -s tests -v
```

The shell printf %% emits a literal percent. Result: anchors_seen2, rejected_anchors1, invalid_url1 and sole candidate https://example.test/certs/a.pem. CLI0 can contain rejected anchors; CLI2 still indicates invalid input/base and emits no partial JSON. Source bytes are unchanged. Four new synthetic/actual CLI0/2 methods produced nine failing baseline assertions; all22 inventory tests pass after the correction, including existing18 tests. No live fetching, certificate content/trust, enrollment, browser-DOM/RFC conformance or safe-fetch authorization claim. Counts concern parsed anchors only.

Primary Python3.12 urllib.parse documentation re-read2026-12-17UTC: https://docs.python.org/3.12/library/urllib.parse.html#urllib.parse.urljoin and its URL parsing security section. Parsing/joining is distinct from application validation; the original prejoin percent policy is this tool's contract. No upstream prose/code/figures/private HTML copied; technical references only, source rights retained. Existing original MIT license, stdlib, pinned CI/harness unchanged. No credentials, API rate limits, measurements or upstream-data freshness apply.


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

Eighteen synthetic test methods cover resolution, origin/default ports, credentials/schemes, fragments/entities/deduplication, ignored HTML base/scripts, invalid hrefs/base URLs, limits and actual CLI behavior. Read-only CI runs the tests using a pinned checkout action. The separate hourly shared runtime also executes this product suite using a checked pinned harness revision. Empty suites fail instead of passing from a test-looking filename. Actual deployed behavior evidence is recorded in .agent/engineering-status.json. A successful workflow is not certificate-validation evidence.

Primary Python 3.12 documentation read 2026-12-15:

- https://docs.python.org/3.12/library/urllib.parse.html : relative URL joining can select an absolute external origin, and parsing alone is not validation. This implementation adds explicit origin and syntax rules.
- https://docs.python.org/3.12/library/html.parser.html : anchor attributes and character references are parsed through HTMLParser callbacks. Its permissive parsing is distinct from browser rendering.

Original implementation, tests and documentation are MIT licensed; see LICENSE. No third-party code, source text, datasets or certificate material copied. Documentation is referenced rather than redistributed; public availability alone is not redistribution permission. No API credentials, rate limits, source measurement/publication timestamps or live-service validation apply because this tool is offline. See AGENTS.md and .agent/engineering-status.json for engineering instructions and the exact next task.

## Changelog

0.1.0, 2026-12-15: add bounded offline JSON CLI/API, original MIT license, seven behavior tests and pinned read-only CI. Live crawling and certificate/SCEP validation remain unimplemented.

## URL authority validation correction

The command and existing JSON fields retain their behavior; the additive rejection_reasons field is documented below. Explicit URL ports must contain digits and be in1..65535; a trailing colon is not treated as an omitted/default port. Bases must omit the literal query/fragment delimiters entirely, including empty ? or # suffixes. Percent-encoded %3F and %23 in base paths remain encoded path data.

An href with a scheme must be a complete supported HTTP(S) URL with a hostname, no credentials and a supported port before joining. A reference starting with // must likewise carry a valid authority when combined with the base scheme. Empty authorities and triple-or-more leading slashes reject. This avoids treating forms such as https:a.pem, https:/a.pem or https:///a.pem as ordinary relative paths. Ordinary a.pem, ../a.pem, /a.pem and //example.test/a.pem references still resolve under the documented same-origin rules. Explicit default ports continue to normalize. Disallowed anchors count as rejected; invalid caller-supplied bases raise ValueError and cause CLI exit2 without JSON. No URL is fetched.

All HTML base elements remain ignored, even multiple, cross-origin or malformed ones. This is an explicit offline policy, not browser DOM base-selection behavior. Query strings in accepted candidate links remain literal parsed strings; fragments are discarded for deduplication. Credentials, cross-origin links, malformed numeric ports and brackets remain rejected. These changes narrow previously accepted ambiguous URL spellings; callers relying on them must supply complete authorities or ordinary path references.

Six new synthetic methods produced eight failed assertions against the prior implementation. All13 methods, including actual CLI success/invalid-base exits0/2 and immutable input bytes, pass after the correction. Existing7 methods remain passing. No dependency/license/workflow/shared-harness changes, live integration or certificate verification. This remains candidate inventory, not safe-fetch authorization or complete HTML/URL standards conformance. Percent escapes, parser incompleteness, content/trust and resource-sandbox gaps remain.

Primary references re-read2026-12-16: https://docs.python.org/3.12/library/urllib.parse.html (joining/parsing normalization versus validation, authority and port fields) and https://docs.python.org/3.12/library/html.parser.html (permissive callbacks, attributes and character references). These moving Python3.12 documentation pages describe APIs; the stricter URL policy is original. No upstream code/prose or certificate materials copied. Existing project MIT license and Python standard-library runtime only; no API credentials, rate limits, measurements or upstream dataset refresh.

Changelog, URL validation correction: validate explicit authorities before joining, reject empty ports and empty base query/fragment delimiters; expand base/credential/port/fragment fixtures and real CLI checks to13 methods.

## Rejection reason counts

The API and CLI add a `rejection_reasons` object with five fixed integer keys, including zero counts. Each rejected anchor receives exactly one reason, in the following precedence order. The values always sum to `rejected_anchors`. Counts describe this parser and URL policy, not certificate validity or a complete HTML inventory.

| Key | Condition |
| --- | --- |
| `missing_href` | No href attribute in the parsed anchor |
| `duplicate_href` | More than one parsed href attribute, regardless of their values |
| `invalid_url` | A single href fails the existing text, authority, scheme, port, escape or resolved-URL checks; a bare or empty href also belongs here |
| `outside_origin` | A valid resolved HTTP(S) URL has a different scheme, hostname or effective port |
| `non_pem_suffix` | A valid same-origin URL path does not end in .pem, case-insensitively |

For an external .txt URL, outside_origin wins over non_pem_suffix. A malformed external port is invalid_url. Duplicate href wins before URL validation. These are mutually exclusive first-failure labels, not a list of every defect. Accepted duplicate URLs remain accepted anchors and do not increase rejection counts. Attribute names follow the existing HTMLParser behavior; HTML base elements remain ignored.

```sh
printf '<a><a href="//other.test/a.txt"><a href="good.pem">' > reasons.html
python3 cert_links.py reasons.html --base-url https://example.test/certs/index.html
```

This reports anchors_seen 3, rejected_anchors 2, missing_href 1, outside_origin 1, all other reasons 0, and the single candidate https://example.test/certs/good.pem. Invalid caller bases and input limits still fail with CLI exit2 and no partial JSON. Success0 may include rejected anchors or an empty inventory. Existing successful URL resolution, query retention, fragment removal, sorting and aggregate counts are preserved. Consumers enforcing exact object keys must allow the additive field.

Five new synthetic/actual CLI0/2 methods cover mixed partitions, compound-failure precedence, fixed zero keys, isolated calls, anchor permutations and immutable input bytes. All18 product methods pass. An additional500 seeded mixed-HTML comparisons against the prior source preserved every preexisting output field. This is bounded regression evidence, not proof for all malformed HTML. No network fetch, certificate inspection/trust, enrollment, dependency, license or workflow/shared-harness pin changes. Original MIT implementation and fixtures. This local counting change uses the existing parser contract and source ledger above; no new upstream source-data refresh is claimed.

Changelog0.2.0: add deterministic rejection_reasons with fixed precedence and aggregate-count preservation.


## Decoded-payload fingerprints (0.4.0)

~~~sh
python pem_envelopes.py example.pem --fingerprints
~~~

The optional --fingerprints flag adds a lowercase SHA-256 hex digest to each block and duplicate_groups containing digest-matching block indices. API: inventory(raw, fingerprints=True); the keyword must be a literal boolean. False preserves the prior output exactly, with neither new field. Groups include at least two blocks, in first-occurrence order; indices remain one-based input order. No blocks are removed. Hashes cover decoded bytes, not delimiters, base64 text, newline style or input file paths. LF and CRLF envelopes of equal payloads therefore match. Hash matching is a candidate duplicate signal, not proof against collisions. This does not parse ASN.1, validate X.509, authenticate identity or establish trust. Fingerprints can correlate otherwise private material; keep real input and reports local.

Existing ASCII, wrapping, input/block/decoded-size limits and fixed invalid-input CLI errors remain. No network requests or new dependencies. Five new synthetic test methods exercise known digest, defaults/strict assertions, mixed newline duplicate groups, limits/malformed input and actual CLI0/2 with source immutability. Three OpenSSL SHA-256 reference calculations matched synthetic decoded payloads. No real certificates were published.

Source ledger: Python3.12 hashlib documentation https://docs.python.org/3.12/library/hashlib.html read2026-12-18UTC for SHA-256 bytes input and hex output. Original grouping policy; no upstream code, examples or prose copied. Existing MIT project license and upstream rights retained; no new dependencies, API credentials, quotas or upstream measurement freshness. Existing framing references continue to apply. Changelog0.4.0: add opt-in decoded-byte SHA-256 and deterministic digest-match groups while preserving default schema and parser limits.

## HTML resource-bound audit and correction

The HTML API now rejects text whose character count exceeds MAX_BYTES before allocating its UTF-8 representation. The original 1MiB UTF-8 byte check still follows for shorter multibyte text. Ordinary accepted inputs, URL resolution, counts, JSON schema and CLI remain unchanged. This avoids encoding an already oversized string; it does not claim a memory/CPU sandbox or safe execution of arbitrary Python objects.

Audit found existing finite output bounds: no more than10000 parsed anchors and at most2048 characters per resolved URL. Unique candidates cannot exceed parsed anchors. Long base paths may amplify output size relative to input; output is not promised to stay below1MiB. No new output quota or silent truncation was added.

Four new synthetic methods cover early rejection without calling encode (one failed before the fix), exact ASCII/multibyte UTF-8 byte limits, invalid surrogates,10000 unique sorted candidates, one-over anchor refusal and actual CLI0/2 with immutable source/no partial JSON. All43 product tests and17 shared harness tests passed locally. Run `python -m unittest discover -s tests -p test_resource_bounds.py`; existing Python3.10+ installation and example CLI apply. No dependencies/options/license/workflow/shared-pin changes.

Changelog: reject oversized API text before encoding and add boundary audit evidence. Original MIT local validation-order correction and synthetic fixtures. Existing technical source ledger is retained; this uses the current local contract and makes no new external API/protocol claim. No upstream source/data refresh, network fetch, certificate validation, trust or SCEP enrollment.

## Fixed CLI runtime input diagnostics

cert_links.py now reports handled file-read, UTF-8, base-URL and inventory-limit failures as exactly `error: invalid or unreadable HTML input` followed by one newline on stderr, with exit2 and no JSON. It no longer prints raw OS/decoder/URL exception strings, supplied file paths or port fragments for those failures. Previously missing-file errors echoed the supplied filename and malformed ports echoed their text. The Python API and its exceptions remain unchanged. Successful default/--reject-query JSON and source immutability are preserved.

Normal argparse usage errors and --help retain existing help/usage behavior; this is not a promise to redact malformed command-line arguments, shell history, successful reports or unexpected programming errors. Candidate reports still contain their declared base and URLs. No generalized anonymity or safe-fetch guarantee is made.

Use the existing Python3.10+ installation and CLI. Run `python -m unittest discover -s tests -p test_cli_privacy.py`. Four synthetic actual-CLI methods cover invalid UTF-8, oversize/anchor limits, missing file/directory read failure, malformed port, fixed diagnostics/no partial JSON, input immutability, both success modes, API rejection and argparse usage/help. Two methods failed before the correction; all47 product and17 harness tests pass afterward.

Changelog: replace raw runtime exception diagnostics with a fixed private message, preserving validation and exit contracts. Original MIT standard-library local error-format correction; no dependencies/options/workflow/shared-pin changes. Existing primary source ledger retained. No new external API/protocol claim or upstream source/data refresh; no live fetching, certificate/trust validation, enrollment or equipment access.
