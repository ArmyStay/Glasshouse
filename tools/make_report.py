#!/usr/bin/env python3
"""Create a conservative, deterministic summary of Glasshouse JSONL output.

Only fixed labels and bounded numeric fields are rendered. The source JSONL
remains the authoritative evidence; the report never copies free-form content.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Iterable

# Narrow, exact matches. Do not guess that all records from an automation
# framework represent a particular user action or a successful request.
NOTABLE = {
    ("cdp", "Input.insertText"): "Typed-input request (`Input.insertText`)",
    ("cdp", "Storage.getCookies"): "Cookie-read request (`Storage.getCookies`)",
    ("cdp", "Page.navigate"): "Navigation request (`Page.navigate`)",
    ("cdp", "Page.captureScreenshot"): "Screenshot request (`Page.captureScreenshot`)",
}
MAX_REFERENCES = 20


def _integer(value, maximum=2**64 - 1):
    """Return a nonnegative integer only; never interpolate arbitrary text."""
    return value if type(value) is int and 0 <= value <= maximum else None


def _reference(row: dict) -> str:
    pid = _integer(row.get("pid"), 2**32 - 1)
    offset = _integer(row.get("offset"))
    return "PID %s, offset %s" % (
        str(pid) if pid is not None else "not recorded",
        hex(offset) if offset is not None else "not recorded",
    )


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open("r", encoding="utf-8-sig") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except (json.JSONDecodeError, RecursionError) as exc:
                raise ValueError(f"Invalid JSON at line {line_no}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"Expected a JSON object at line {line_no}")
            rows.append(row)
    return rows


def render_report(rows: Iterable[dict]) -> str:
    """Render a Markdown report without copying untrusted free-form fields."""
    rows = list(rows)
    if not all(isinstance(row, dict) for row in rows):
        raise ValueError("Every record must be a JSON object")

    findings = {key: [] for key in NOTABLE}
    risks = Counter()
    handle_count = network_count = sequence_count = no_candidates = 0
    coverage = []
    for row in rows:
        framework, method = row.get("framework"), row.get("method")
        # Input may be malformed, so avoid hashing untrusted list/dict values.
        if isinstance(framework, str) and isinstance(method, str):
            key = (framework, method)
            if key in findings:
                findings[key].append(row)
        risk = row.get("risk")
        if isinstance(risk, str) and risk in ("info", "low", "medium", "high", "critical"):
            risks[risk] += 1
        source = row.get("source")
        if source == "handles":
            handle_count += 1
        elif source == "netscan":
            network_count += 1
        elif source == "sequence-rules":
            sequence_count += 1
        elif source == "scan-coverage" and isinstance(row.get("coverage"), dict):
            coverage.append(row["coverage"])
        if source == "candidate-selection" and row.get("action") == "no_candidates":
            no_candidates += 1

    lines = [
        "# Glasshouse evidence summary", "",
        "## Overview", "",
        f"- **Input:** {len(rows)} JSONL records. Counts are records, not unique actions.",
        f"- **Risk labels:** {risks['high']} high and {risks['critical']} critical records.",
        f"- **Sequence findings:** {sequence_count} records.",
    ]
    if no_candidates:
        lines.append("- **Selection:** The input contains an empty-candidate diagnostic; inspect the original row and logs.")
    if not rows:
        lines.append("- **No records supplied:** An empty file does not establish that the scan ran or that no activity occurred.")

    lines.extend(["", "## Notable evidence", ""])
    found = False
    for key, label in NOTABLE.items():
        matches = findings[key]
        if not matches:
            continue
        found = True
        lines.append(f"### {label}")
        lines.append(f"{len(matches)} matching JSONL record(s); repeated memory records may describe the same action.")
        for row in matches[:MAX_REFERENCES]:
            lines.append(f"- {_reference(row)}")
        if len(matches) > MAX_REFERENCES:
            lines.append(f"- {len(matches) - MAX_REFERENCES} additional record(s); see the source JSONL.")
        lines.append("")
    if not found:
        lines.extend(["No records matched the report's four highlighted CDP methods. Other evidence may still be present in the source JSONL.", ""])
    lines.extend([
        f"**Handle evidence:** {handle_count} record(s). Shared handles may have explanations other than browser debugging; inspect the original rows.", "",
        f"**Network evidence:** {network_count} record(s) from netscan. A lack of rows does not indicate whether netscan ran or whether sockets existed; check the logs.", "",
        "## Scan coverage", "",
    ])
    if not coverage:
        lines.append("No structured coverage record was found. Coverage and scan completion cannot be determined from this file.")
    else:
        for index, item in enumerate(coverage, 1):
            scanned = _integer(item.get("scanned_bytes"))
            unreadable = _integer(item.get("unreadable_bytes"))
            lines.append(f"- Coverage record {index}: "
                         f"{str(scanned) + ' bytes scanned' if scanned is not None else 'scanned bytes not recorded'}; "
                         f"{str(unreadable) + ' bytes classified unreadable' if unreadable is not None else 'unreadable bytes not recorded'}.")
            truncated = _integer(item.get("truncated_regions"))
            exhausted = item.get("anchor_budget_exhausted")
            if truncated is not None and truncated > 0:
                lines.append(f"  - {truncated} region(s) reported as truncated.")
            if exhausted is True:
                lines.append("  - The anchor budget was reported exhausted.")
        lines.append("These figures describe the reported scan, not the whole physical image. Consult the original coverage rows and logs for skipped regions and warnings.")
    lines.extend([
        "", "## Interpretation and privacy", "",
        "- A recovered protocol-shaped record is a lead, not proof that an action completed or who performed it.",
        "- Missing records do not prove an action did not occur. Scan completion, warnings, and skipped layers require review of the original output and logs.",
        "- Offsets identify memory locations, not event order. Multiple records or occurrences do not necessarily represent distinct actions.",
        "- This summary intentionally omits free-form process names, URLs, details, values, and paths. The original JSONL and memory image may contain sensitive data; handle them securely.",
        "- This report does not assess the validity of the input, acquisition, risk labels, or authenticity of the records.",
        "",
    ])
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Glasshouse JSONL input")
    parser.add_argument("--output", "-o", type=Path, help="New Markdown output file; default: standard output")
    args = parser.parse_args(argv)
    try:
        if args.output is not None and args.input.resolve() == args.output.resolve():
            raise ValueError("Output must not overwrite the input")
        text = render_report(read_jsonl(args.input))
        if args.output is None:
            print(text, end="")
        else:
            # Exclusive creation prevents accidental loss of existing evidence.
            with args.output.open("x", encoding="utf-8", newline="\n") as output:
                output.write(text)
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"Report not created: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
