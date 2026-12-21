# Red-Team Test Mode — Plan Only (not implemented)

> This is a forward-looking design, not a claim about capabilities validated in the submission; see [validation notes](VALIDATION_REAL_MEMORY.md).

> **Status: PLAN.** Nothing in this document is implemented. It exists so the
> idea is designed before it is built, and so nothing here gets built before
> the Windows validation run and the contest submission are done (feature
> freeze). Implementation order is at the bottom.

## 1. Goal

Turn Glasshouse into the referee of the red/purple feedback loop for
browser-automation abuse. A red team emulates an automation attack; Glasshouse
reports evidence the memory image may retain about it; the purple team compares that
against what their defensive stack actually alerted on. The headline metric is
the **evasion delta**: scenarios where Glasshouse recovers the activity but the
defensive stack under test stayed quiet (e.g. flag-only detectors versus
Chrome 136+ on a default profile).

Glasshouse's intended role is to surface forensic evidence, not to act as the attack framework or an oracle. Scenarios
are small scripted lab exercises inside the isolated VM only.

## 2. What this does NOT need

- **No new parsers, rules, or artifact classes.** Every scenario maps to
  findings the plugin already emits (or to the Juggler/Marionette session
  identification added for Gecko). The in-process CDP scenario reuses the
  existing `CDP-Enable-BOF` anchor.
- **No changes to the contest run path.** `spike.ps1`, `verdict.json`, and the
  canary stay exactly as they are; the red-team mode is a sibling harness that
  writes its own report.
- **No confidence-value changes.** Scenario manifests pin expected findings,
  flags, and confidence *bounds* — never exact scores.

## 3. Scenario tiers

Each scenario = a driver script + an expected-findings manifest (JSON).

| ID | Scenario | What it emulates | Expected Glasshouse result |
|----|----------|------------------|----------------------------|
| RT-0 | Baseline | Chromium + `--remote-debugging-port` + Playwright (the current canary) | Positive control: port evidence, CDP commands, controller records |
| RT-1 | Evasive flags | Chrome 136+ on a default profile, automation via in-process CDP (extension-driven `CDP-Enable-BOF`) | CDP messages present **without** `remote_debugging_argument` evidence — the flag-only detector's blind spot, made measurable |
| RT-2 | Pipe transport | Playwright over `--remote-debugging-pipe` (no port, no listener) | Handle evidence (`shared_debug_transport_handle` / `shared_pipe_handle`) as the primary signal |
| RT-3 | Non-Chromium | Playwright Firefox build (`-juggler-pipe`) | Transport-level session identification + controller-side Playwright records; protocol messages not carved (by design) |
| RT-4 | Post-session residue | Automation session closed, image taken after N minutes | Same findings as RT-0 with decay measured (feeds the known memory-lifetime limitation) |
| RT-5 | Negative control | Normal browsing only | Zero hits — the run is invalid without this |

## 4. Harness shape (when built)

- `lab/redteam.ps1` — sibling of `spike.ps1`: `-Scenario RT-1` etc., hosts the
  scenario driver, captures the image, runs the plugin, diffs the output
  against the scenario manifest, writes the report. Same lab and mitigation
  posture as the existing capture path (opt-in ports only, cookie simulation,
  no canary path leak).
- `lab/scenarios/RT-<id>/` — one driver (`driver.ps1`) + one manifest
  (`expected.json`): expected finding `method`s, required/forbidden `flags`,
  confidence bounds. Forbidden-evidence entries are the interesting ones
  (RT-1 asserts the *absence* of `remote_debugging_argument`).
- `tools/score_coverage.py` (optional, later) — inputs: Glasshouse JSONL + a
  detections export from the stack under test (EDR alert log, ETW session,
  whatever the team runs; a loose CSV/JSONL mapping config per stack). Output:
  the coverage matrix (scenario × detector: alerted / missed) and the
  Glasshouse-vs-detector diff. Keep the import adapter dumb; every stack
  differs.

## 5. Report and metrics

`results/redteam-<ts>/report.md` (plus `coverage.json`):

- Per-scenario verdict: **recovered / partial / missed** against the manifest,
  with the honest caveats carried along (hard timestamps, evasions, "a
  negative result does not prove absence").
- Coverage matrix: scenario × detector. The row that matters is the evasion
  delta — Glasshouse recovered, detector missed.
- Memory-lifetime curve from RT-4 (findings per minutes-after-session).

## 6. Optimization items (data-driven, in order)

1. **Measure before touching anything.** The per-plugin parse times already
   go to stderr and `--stats`; run the scenarios first and read where time
   actually goes.
2. **The in-process CDP carve is the known slow path** (the whole-VAD work,
   ~50x in earlier measurements). Candidate optimizations, only if the run
   confirms: prefilter VAD ranges with a regex-presence scan before JSON
   attempts; early-exit once anchor density saturates; avoid re-attempting
   ranges that failed alignment checks.
3. **Per-run fixed costs** (protocol table load, symbol-table setup) are
   already amortized per run; if scenario batches become routine, cache them
   across runs in the harness rather than in the plugin.
4. **Report ergonomics**: one compact side-by-side summary table so the
   coverage matrix is readable without opening the JSONL.

## 7. Sequencing

1. Windows validation run + contest submission (unchanged priority).
2. RT-0 and RT-5 — these are the existing canary and negative run, repackaged;
   near-zero new work.
3. RT-1 + `score_coverage.py` — the flagship evasive-configuration demo.
4. RT-2 / RT-3 — transport variants; the Gecko identification layer already
   lays the groundwork for RT-3.
5. Optimization, driven by the measured timings from step 2-4, if the calendar
   allows.

## 8. Open questions

- **RT-1 emulation fidelity:** a real extension-driven in-process CDP session
  is the truest emulation of the evasion; a pre-136 Chromium with the flag on
  a default profile is a historical baseline, not an evasion, and should be
  labelled as such if used.
- **Detections-import format** for the coverage matrix: per-stack adapters, or
  one canonical field mapping (scenario id, alert time, rule name) that teams
  fill in? Leaning canonical + a mapping config.
- **Should RT-4 vary the exit path?** The existing option B variant (exit the
  agent only) already exists; whether the red-team mode needs more depends on
  what the first Windows runs show about residue decay.
