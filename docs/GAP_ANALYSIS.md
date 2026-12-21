# Volatility Plugin Contest 2026 — gap analysis and entry plan

> Historical planning document from 8 December 2026. For current results and submission priorities, use [validation notes](VALIDATION_REAL_MEMORY.md) and the [submission checklist](SUBMISSION_CHECKLIST.md).

Prepared 8 Dec 2026. Deadline is 31 Dec 2026, so this is a 23-day build.

## 1. Contest facts (verified against the official page)

- 14th annual contest, run by the Volatility Foundation. Deadline **31 Dec 2026**.
- Prizes: 1st $3,000 (or a training seat), 2nd $2,000, 3rd $1,000.
- Submit by email to **contest@volatilityfoundation.org**. No platform, no registration.
- A submission must contain: source code, **a memory sample that demonstrates the capability**,
  usage instructions, a write-up (motivation + why it should win), and a **signed Individual
  Contributor License Agreement** — the rules say to request a copy *before* submitting.
- It does not have to be a `vol.py` plugin. A tool that imports Volatility as a library qualifies.
- Judging criteria: creativity, usefulness, effort, completeness, submission date, clarity of docs.
- "In the case of similar submissions, preference will be shown to early submissions." So submit early.
- No student restriction and no India exclusion in the published rules. Prize is paid by bank
  transfer against photo ID + bank details within 30 days of notification. Confirm international
  payment with the organiser when you request the ICLA.
- Last year: 8 submissions, 7 countries, 20 plugins. Small field, but not empty.
  One author (DesignMaster-Solutions) already has several 2026 Linux-kernel entries published
  (kTLS, io_uring, cBPF, keyring, fsnotify, SysV IPC, nftables). Deep kernel work tends to win 1st.

## 2. What is already taken — do not build these

| Idea | Status |
|---|---|
| MCP server that lets Claude drive Volatility | 4+ public repos (bornpresident, raviesheth2608, Kirandawadi, NoCoolUserName, winmem-vol3-mcp) |
| LLM chat / Streamlit UI over a memory image | 2nd place in 2025 (MemoryInvestigator) |
| Carve MCP JSON-RPC traffic from RAM | Published research: **MCPRecon**, DFRWS USA 2026 / FSI:DI (June 2026) |
| Generic "carve AI prompts, tool calls, API keys" plugin | **RAMnesia** — a Volatility 3 plugin (`windows.ai_artifacts`), published 4 Dec 2026 |
| Browser history from memory | Several public Volatility 3 plugins |
| Disk forensics of AI browsers | c0c0n 2026 "AI Browser Blind Spot" (KAPE targets, Velociraptor artifact) |

## 3. The gap

**The browser control plane in RAM: who controlled the browser, what it did, and what it saw.**

Why it is open:

- The AI-browser disk-forensics work states the limitation itself: process and network telemetry
  show an agent was *present*, not *which click was the agent's*.
- A Sept 2026 FSI:DI survey of conversational AI and agent browsers says separating
  user-initiated from agent-initiated actions in an agent browser is unexamined.
- MCPRecon covers MCP traffic. RAMnesia covers generic prompt/secret strings. Neither touches
  the browser automation layer.
- The same layer is now abused by attackers: SpecterOps **CDP-Enable-BOF** (13 Aug 2026) turns on
  the Chrome DevTools Protocol inside a running chrome.exe/msedge.exe to steal live cookies past
  App-Bound Encryption and DBSC; **XCSSET v40** (Aug 2026) is in-the-wild macOS malware that runs a
  fileless reverse shell over CDP. Detection guidance says not to rely on command lines alone —
  correlate handles, memory operations and loopback listeners owned by the browser.
- Agent incidents (Zenity "PleaseFix" / intent collision, Black Hat Aug 2026, across Claude in
  Chrome, Gemini in Chrome, Comet, Atlas, Copilot in Edge) make "what did the agent actually do?"
  the first question an investigator asks.

## 4. Recommended entry — working name "Glasshouse"

Browser control-plane forensics for Volatility 3 (Windows images).

**Plugin A — `windows.glasshouse.ControlPlane` (the core, must ship)**
- Finds Chromium-family browsers (Chrome, Edge, Brave, Comet, Atlas, Opera, Electron) and the
  processes that drive them.
- Recovers automation-protocol messages in their native framings:
  raw CDP (`{"id":N,"method":"Input.insertText","params":{"text":"..."}}`), Playwright protocol
  (`metadata.apiName`, `metadata.wallTime`, `metadata.location` = script file and line),
  computer-use style tool calls.
- Normalises everything into one action timeline: navigate, click (coordinates/selector), type,
  evaluate JS, read cookies/localStorage, screenshot, read DOM/accessibility tree, download.
- Attributes the controller: remote-debugging port listener + the process holding the client
  socket, `--remote-debugging-*` command lines, extensions holding the `debugger` permission.
- Flags high-risk sequences: cookie store reads, text typed into password fields, JS reading
  `document.cookie`, navigation to a new external origin right after sensitive data was read.
- Exports JSON/JSONL so the timeline can go into a SIEM or be read by another tool.

**Plugin B — `windows.glasshouse.AgentContext` (stretch, only if time allows)**
- **CUT (decision, 9 Dec 2026):** no second plugin. Process-list variants and second plugins add breadth, not depth; effort goes into depth in Plugin A (kernel handle-walk transport resolution, response pairing, provenance).
- Recovers the agent's own context around those actions: task prompt, tool-call JSON,
  accessibility-tree/DOM snapshots the agent consumed.
- Flags instruction-shaped text sitting in untrusted page content shortly before a sensitive
  action — an "intent collision" indicator for human review.

**Demo scenario for the sample:** a Windows VM where (1) a Playwright-driven agent logs into a
canary portal and reads a session cookie, and (2) a separate raw CDP client attaches to the same
browser and dumps cookies. One memory image, two reconstructions, one timeline.

## 5. Feasibility spike — done, results

I ran headless Chromium 153 on Linux, drove it two ways, dumped process memory, and carved it.
The source scripts were supplied during development but are not included in this Windows-focused repository. The reported results and caveats are summarized in `VALIDATION_REAL_MEMORY.md`.

| Source | Recovered |
|---|---|
| Raw CDP client process (the "attacker") | **8 of 8 CDP commands with full params**: URL navigated, JS evaluated, click at (120, 80), typed text `Hunter2!`, screenshot, `Storage.getCookies`, `Accessibility.getFullAXTree` |
| Playwright Node driver (the "agent") | **13 protocol calls with millisecond timestamps, API names, params and the script file:line that issued each one** (`Page.goto`, `Page.fill` ×2 incl. the password, `Page.click`, `Page.evaluate`, `BrowserContext.cookies`, `CDPSession.send` …), plus CDP events carrying URLs |
| Browser process | Effects only (cookie values, some page text). **No CDP command JSON.** |
| Renderer process | Effects only. |

Two design consequences:

1. **The evidence lives on the controller side.** The plugin must scan the driving process
   (agent runtime, extension host, attacker's script, injected thread) as well as the browser.
2. **CDP method names are false-positive magnets.** Every Chrome binary contains all of them as
   static NUL-separated strings in its string tables. A scan must require JSON framing and
   validated message shape, and should exclude image-backed read-only regions.

Caveat: this was Linux headless Chromium. Controller-side recovery should carry over to Windows
Chrome/Edge, but re-run this exact test on Windows in the first two days before committing.

## 6. Lab plan — Windows only for the user, no Linux needed

- Analysis host: `pip install volatility3` on Windows gives you `vol.exe`. Kernel symbols download
  automatically from Microsoft.
- Target: VirtualBox (free) with a Windows 10/11 VM, 4–8 GB RAM. Install Chrome/Edge, Node, Python,
  Playwright.
- Acquisition: `VBoxManage debugvm "<vm>" dumpvmcore --filename=mem.elf`. Volatility 3's
  `Elf64Layer` explicitly supports VirtualBox ELF core dumps. Alternatives: VMware `.vmem` (raw),
  QEMU, or WinPmem on a live system.
- Smoke test: `vol.exe -f mem.elf windows.info`, then `windows.pslist`.

## 7. Schedule (23 days)

| Days | Milestone |
|---|---|
| 0 (today) | Email contest@volatilityfoundation.org: request the ICLA, ask about international payment. Create the repo. |
| 1–2 | VM lab up. Repeat the spike on Windows. **Go/no-go: can you recover a Playwright session from a Windows dump?** |
| 3–7 | Plugin A MVP: process discovery, CDP + Playwright message recovery, normalised timeline, JSONL export. |
| 8–12 | Attribution (sockets, command lines, extensions), session correlation, de-duplication, confidence levels, secret redaction option. |
| 13–17 | Demo scenario + Plugin B if on schedule. Generate the sample image(s). |
| 18–20 | README, write-up, unit tests for parsers, usage examples, limitations section. |
| 21–22 | Buffer. **Submit by ~22–27 Dec**, not on the 31st. |

## 8. Risks and honest odds

- **Real AI browsers may not use CDP.** Claude in Chrome, Gemini in Chrome and Copilot in Edge act
  through extension/internal APIs; Comet's agent extension holds `debugger` permission. If their
  traces do not carve, position the entry around browser agents built on Playwright/Puppeteer/CDP
  (browser-use, Stagehand, Skyvern, enterprise RPA agents) plus attacker CDP abuse. Still novel,
  still useful. Test this on day 1–2 rather than assuming.
- **23 days is tight** for someone new to Volatility. If you have under ~3 hours a day, cut Plugin B
  and the HTML report, and ship one excellent plugin.
- **A competing entry could appear.** The literature is moving this way. Submit early.
- **Odds.** The field is small, and a complete, well-documented, novel entry with a real sample has
  a genuine shot at the podium. First place usually goes to deep kernel work, and one author is
  already submitting several of those. Aim to be the best non-kernel entry.

## 9. Sources

- Contest rules and FAQ: https://volatilityfoundation.org/volatility-plugin-contest/
- 2025 results: https://volatilityfoundation.org/the-2025-volatility-plugin-contest-results-are-in/
- MCPRecon (FSI:DI, June 2026): https://www.sciencedirect.com/science/article/pii/S2666281726000879
- RAMnesia plugin: https://github.com/0xM44k/ramnesia
- AI browser disk forensics: https://github.com/sakshamtushar/AI-browser-blind-spot
- Conversational AI + agent browser artifact survey (FSI:DI, Sept 2026): https://www.sciencedirect.com/science/article/abs/pii/S2666281726001356
- SpecterOps, CDP-Enable-BOF: https://specterops.io/blog/2026/08/13/chrome-devtools-protocol-cookie-theft/
- XCSSET v40 CDP abuse: https://cybersecuritynews.com/xcsset-v40-abuses-chrome-devtools/
- PleaseFix / intent collision (Black Hat Aug 2026): https://www.osmondvanhemert.nl/posts/260810-ai-browser-agents-attack-surface/
- Existing 2026 entry (Linux kTLS): https://github.com/DesignMaster-Solutions/vol3-ktls
