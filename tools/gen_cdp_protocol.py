#!/usr/bin/env python3
"""Generate ``glasshouse/parsers/cdp_protocol.py`` from the official CDP definition.

The method table used to validate recovered messages must come from the
official Chrome DevTools Protocol definition, not a hand-maintained list:
hand lists drift (they name commands that never existed and miss real ones).

Inputs are the two protocol JSON files from the ChromeDevTools/devtools-protocol
repository (BSD-3-Clause):

    curl -sL -o /tmp/dtp.tar.gz \
        https://codeload.github.com/ChromeDevTools/devtools-protocol/tar.gz/refs/heads/master
    tar xzf /tmp/dtp.tar.gz --strip-components=2 -C tools/vendor \
        devtools-protocol-master/json/browser_protocol.json \
        devtools-protocol-master/json/js_protocol.json

Then:

    python tools/gen_cdp_protocol.py tools/vendor/browser_protocol.json \
        tools/vendor/js_protocol.json

Only command/event names, parameter names and deprecation flags are copied
into the generated module; descriptions and type definitions stay upstream.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HEADER = '''"""Chrome DevTools Protocol method coverage, generated from the official definition.

DO NOT EDIT BY HAND.  Source: https://github.com/ChromeDevTools/devtools-protocol
(``json/browser_protocol.json`` + ``json/js_protocol.json``, protocol version {version}).
Regenerate with ``python tools/gen_cdp_protocol.py <browser_protocol.json> <js_protocol.json>``.

This module is the validity oracle for recovered CDP messages and the fallback
classification source: a method absent from here is not a CDP message, and an
official method absent from the hand-tuned risk table is classified heuristically
(see ``cdp.parse``) instead of being silently dropped.
"""

from __future__ import annotations

from typing import Dict, FrozenSet, Tuple

#: Official protocol version these tables were generated from.
PROTOCOL_VERSION = {version!r}

#: Command name -> parameter names.
COMMANDS: Dict[str, Tuple[str, ...]] = {commands}

#: Event name -> parameter names.
EVENTS: Dict[str, Tuple[str, ...]] = {events}

#: Every method name a real endpoint can put on the wire.
KNOWN_METHODS: FrozenSet[str] = frozenset(COMMANDS) | frozenset(EVENTS)

#: Names the protocol marks deprecated / experimental (triage hints only).
DEPRECATED: FrozenSet[str] = {deprecated}
EXPERIMENTAL: FrozenSet[str] = {experimental}
'''


def build(sources):
    commands, events = {}, {}
    deprecated, experimental = set(), set()
    version = "unknown"
    for path in sources:
        spec = json.loads(Path(path).read_text(encoding="utf-8"))
        version = "{major}.{minor}".format(**spec.get("version", {})) or version
        for domain in spec.get("domains", []):
            prefix = domain["domain"] + "."
            for kind, sink in (("commands", commands), ("events", events)):
                for entry in domain.get(kind, []):
                    name = prefix + entry["name"]
                    params = tuple(sorted(p["name"] for p in entry.get("parameters", ())))
                    sink[name] = params
                    if entry.get("deprecated"):
                        deprecated.add(name)
                    if entry.get("experimental"):
                        experimental.add(name)
    return version, dict(sorted(commands.items())), dict(sorted(events.items())), \
        frozenset(deprecated), frozenset(experimental)


def main(argv) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    version, commands, events, deprecated, experimental = build(argv[1:-1])
    out = Path(argv[-1])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        HEADER.format(
            version=version,
            commands=repr(commands),
            events=repr(events),
            deprecated=repr(deprecated),
            experimental=repr(experimental),
        ),
        encoding="utf-8",
    )
    print(f"wrote {out}: {len(commands)} commands, {len(events)} events (protocol {version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
