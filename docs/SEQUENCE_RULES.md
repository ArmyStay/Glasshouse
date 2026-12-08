# Sequence-rule prototype

Glasshouse now has two intentionally cautious correlation rules. Findings are investigative leads, not incident conclusions.

## 1. `new_origin_after_sensitive` — timestamp-supported ordering

When recovered records have wall-clock timestamps, this rule looks within one process for:

1. A navigation to an HTTP(S) origin.
2. A later timestamped cookie/storage read, or script evaluation marked for cookie, storage, or credential access.
3. A later timestamped navigation or HTTP(S) request to a different origin.

CDP commands normally have no timestamp. Glasshouse only assigns a CDP `timestamp_ms` when the record contains `wallTime` in a plausible epoch-seconds range; Playwright records can supply `metadata.wallTime`. Records without wall-clock time are not used to claim this order. The rule still does **not** prove that the request carried data from the sensitive read.

## 2. `possible_sensitive_cross_origin_activity` — offset co-occurrence fallback

When timestamps are absent, the fallback looks for a navigation, sensitive access, and cross-origin request in the same process within a bounded memory-address span (default 16 MiB; adjust with `--rule-span-mb`). Its flag is `co_located_not_temporal`. Memory offsets identify where records were found; they are not timestamps and do not establish action order.

## Evidence and limits

Every finding includes the process ID, triggering record offsets, a confidence label, and a plain-language caveat. Rule confidence values are heuristic labels, not calibrated probabilities. The cross-origin rule requires a recovered HTTP request record and does not treat `netscan` socket observations as requests. Findings may be missed if records are overwritten, fragmented, or lack timestamps; unrelated nearby records can also produce a co-occurrence finding.

Synthetic tests cover positive and negative cases, timestamped ordering, missing times, origin comparisons, same-process grouping, and offset limits. The attached `VALIDATION_REAL_MEMORY.md` contains a user-provided report of Linux process-memory experiments and findings; those experiments are not Windows memory-image validation and have not been independently rerun in this checkout. The Volatility VAD walk and `netscan` integration still require an actual Windows image.
