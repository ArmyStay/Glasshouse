# Sequence-rule prototype

Glasshouse now has two intentionally cautious correlation rules. Findings are investigative leads, not incident conclusions.

State is kept **per process, protocol and session** (CDP `sessionId` or Playwright GUID). When unambiguous lifecycle records are recovered, Playwright GUIDs can be grouped by browser context. A context may contain multiple tabs, so this is not proof that actions occurred in the same tab. Lifecycle records may be missing or stale. Origins are compared by **site** (the vendored Public Suffix List, including private suffixes), so `www.shop.example -> api.shop.example` is not treated as a new destination. **Subframe navigations** (iframes, ads) do not update the state and never complete the sequence. Each sensitive read produces **at most one grouped finding**, so output is bounded by the number of sensitive reads and the pass is linear in the number of recovered records.

## 1. `new_origin_after_sensitive` — timestamp-supported ordering

When recovered records have wall-clock timestamps, this rule looks within one process and session for:

1. A top-frame navigation to an HTTP(S) origin.
2. A later timestamped cookie/storage read, or script evaluation marked for cookie, storage, or credential access.
3. A later timestamped navigation or HTTP(S) request to a different site.

CDP commands normally have no timestamp. Glasshouse only assigns a CDP `timestamp_ms` when the record contains `wallTime` in a plausible epoch-seconds range; Playwright records can supply `metadata.wallTime`. Records without wall-clock time are not used to claim this order. The rule still does **not** prove that the request carried data from the sensitive read.

## 2. `possible_sensitive_cross_origin_activity` — offset co-occurrence fallback

When timestamps are absent, the fallback looks for a navigation, sensitive access, and cross-site request in the same process and session within a bounded memory-address span (default 16 MiB; adjust with `--rule-span-mb`). Its flag is `co_located_not_temporal`. Memory offsets identify where records were found; they are not timestamps and do not establish action order. Every recovered offset of a duplicated action is kept as evidence; the default aggregation of display rows never feeds the rules.

## Evidence, confidence, and limits

Every finding includes the process ID, triggering record offsets, a confidence label, and a plain-language caveat. Confidence is scored on **corroboration**, not on "the method name is known": evidence spanning several distinct VAD regions is stronger than one block from a single region (a hostile page can plant protocol-shaped JSON in content an agent ingested), and file-backed provenance weakens the score further. Each hit records the VAD region and protection it was recovered from; `file_backed_evidence` and `rwx_region` flags mark weaker provenance and malfind-style executable-writable memory. Rule confidence values are heuristic labels, not calibrated probabilities. The cross-origin rule requires a recovered HTTP request record and does not treat `netscan` socket observations as requests.

Findings may be missed if records are overwritten, fragmented, or lack timestamps; pages that could not be read (unmapped, paged-out without swap, compressed) are reported as **unreadable**, never as absent — they may still hold evidence. Glasshouse has no Windows memory-compression support in the Volatility 3 (volatility3 2.28.2) stack; `--single-swap-locations` can make pagefile-resident pages readable. Unrelated nearby records can still produce a co-occurrence finding, and the site comparison can miss abuse within a registrable domain.

Synthetic tests cover positive and negative cases, timestamped ordering, missing times, site comparisons, per-session scoping, same-process grouping, offset limits, and finding-count bounds. The attached `VALIDATION_REAL_MEMORY.md` contains a user-provided report of Linux process-memory experiments and findings; those experiments are not Windows memory-image validation and have not been independently rerun in this checkout. The Volatility VAD walk and `netscan` integration still require an actual Windows image.

## Worked example — kernel socket pairing (client ↔ listener)

The netscan correlation pairs TCP *structures*, not just names. An
established endpoint whose `RemotePort` equals a browser-owned listener's
`Port` (addresses compared, loopback-aware) produces a row that names both
owners:

```text
PID   Process      Method              Detail
6104  chrome.exe   TCP.debug_listener  listener matches a declared browser debugging port
4412  python.exe   TCP.debug_client    PID 4412 is the client of PID 6104's debug port 9222 (loopback, ESTABLISHED)
```

This is the difference between "a debug port existed" and "PID A was talking
to PID B's debug port". The pair is flagged `debug_client_pairing`; an
accepted connection on the browser side names its client PID the same way.
When the listener carries no debugging flag (Chrome 136+ default profile,
in-process CDP enablement), the pair still reports — "listener carries no
debugging flag (possible in-process CDP enablement)" — but stays at the weak
0.45 tier with `no_debug_port_flag`: evidence of a live debug channel, not of
how it was enabled.
