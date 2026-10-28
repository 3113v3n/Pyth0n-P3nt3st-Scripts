# Changelog

All notable project changes should be recorded in this file.

## 2026-10-28 (live progress during a harness run)

### Fixed
- **The agent view froze for the whole run — step 1/20, "no model calls yet", static transcript — while the work actually happened.** The harness is driven as one long child (`hermes chat --format stream-json`, up to `timeout_seconds` = 30 min by default), and three links in the chain only reported after it exited:
  - `HermesBridge.run_agent_session()` accepted an `on_event` callback but fired it from the *parsed output of a finished run* — `_run_command` is `Commands.execute_command`, which captures the child to completion. The parameter changed nothing about timing. It now streams: a new `_run_command_streaming()` publishes each record through `Commands.stream_command` as the line arrives, and the post-hoc replay is gone (it could only ever fire after the run).
  - `HermesBackend` never passed a listener, so nothing was published even when someone was watching. `_run_session` now passes `on_event=self._on_harness_event`, which renders each record into the shared transcript (`[harness] → terminal: nmap -sV …`, `[harness] ✓ terminal 22/tcp open ssh`) and forwards it to a registered sink via the new `set_progress_sink()`.
  - `PentestAgent` had no sink, so its snapshot — what the view polls — could not move. `_attach_backend_progress_sink()` registers one at run start, and `_on_backend_progress_event()` maps records to `current_tool` / status. `get_progress_snapshot()` also now reports `elapsed_seconds` and appends it to the status, so a step doing one long silent tool call still ticks instead of looking hung.
- `Commands.stream_command` gained `on_line` (per-line callback, invoked as the line arrives), `quiet` (keep a machine-readable stream out of the terminal and transcript), and `timeout` (kill and report 124, matching `execute_command_safe`); it now also reports 127 when the executable is missing. A callback that raises can no longer abort the child.

### Verified
- End-to-end with the real harness on `nmap -sV -Pn --top-ports 20 127.0.0.1`: 22.0s run, **25 view changes before it ended** — tool flipped `planning → terminal` at t+7s with the transcript growing, the result landed at t+18.8s, the final text streamed to 54 lines at t+21s, and the elapsed counter ticked every second throughout. The same probe previously held one frame for the whole run.
- 17 tests in `tests/test_harness_live_progress.py`: per-line delivery, `quiet`, timeout→124, missing binary→127, a raising callback, single-fire (no double publish), the captured path staying default without a listener, transcript rendering, sink forwarding, and the agent's tool tracking plus elapsed ticking.

## 2026-10-28 (default AI backend → hermes)

### Changed
- **The default AI backend is the local Hermes runtime, not Anthropic.** A framework whose first run fails on "insufficient credits" is one nobody gets to evaluate, and the local harness needs neither an API key nor an account balance (`auth_status()` now resolves to `not_required` for the default). Set `PENTEST_AI_BACKEND` or `backend:` in `config/agent.yaml` to select another provider; the env var still wins.
- The default model is now resolved **per backend** (`_DEFAULT_MODELS`) instead of one global `claude-opus-4-6` handed to whichever backend was selected — a mis-typed or absent `models:` entry no longer asks a non-Anthropic provider for a Claude model.
- `DEFAULT_BACKEND` in `utils/shared/agent_config.py` is the single source for the default: the dataclass, the YAML loader's fallbacks, `load_backend()`, `AIAssistant`'s failure path and the agent CLI's `_probe_config()` all read it rather than repeating a provider name.
- `config/agent.yaml` documents `hermes` as the default and lists it first in the supported-values comment.

### Fixed
- The agent CLI's unusable-config fallback reported `anthropic` / `MISSING`, which pinned the operator to a provider they never selected and marked a keyless backend as unauthenticated. It now reports the default backend with `not_required`.
- 8 tests in `tests/test_agent_backend_default.py` guard the default, the keyless-credential contract, the per-backend model map, the factory's empty-backend fallback, the CLI probe's fallback, and the shipped YAML.

## 2026-10-28 (module screens going blank)

### Fixed
- **Modules could finish on a blank screen with a blinking cursor.** Module output is withheld from the terminal while a run is in flight so the TUI can own the screen, which makes the shared transcript the only copy of what the module did. Three defects conspired to discard it:
  - `_run_interactive_module` and `run_program_interactively` flushed the transcript *after* the `try` block, so the `return` taken when `check_packages` fails (a failed tool/package install — the "running something in the background" case) skipped the flush entirely and the run's output was thrown away. The flush now runs in the `finally` on every normal exit, with raised errors still left to the caller's own visible error report.
  - `_show_module_output_transcript` silently returned when `opentui_menu_enabled()` was false, and `_set_interactive_output_capture` suppressed the terminal regardless — so in `cli_args` mode on a machine without OpenTUI *every* module message was captured with nothing that would ever render it. Capture is now only enabled when a render surface exists (`_can_render_interactive_tui()`), and a transcript that was withheld is printed via `DisplayHandler.flush_captured_output()` when no viewer can show it.
  - The agent error paths in `handlers/framework_assessment_mixin.py` and `agent/__main__.py` showed only the exception, dropping the output the run had produced before it failed; they now fold it in via `DisplayHandler.with_captured_output()`.
- A shadow transcript no longer gets replayed: when output was never suppressed it already reached the terminal, so `_show_module_output_transcript` skips it (the `_module_output_captured` record is deliberately *not* cleared when capture is disabled, so the flush can still tell the two cases apart).

### Added
- `DisplayHandler.flush_captured_output()` — prints withheld output that no viewer will render, bypassing the suppression check by design.
- `DisplayHandler.with_captured_output()` — appends the transcript to a message that is about to be displayed, but only when the text was actually withheld.
- 13 tests in `tests/test_framework_runtime_opentui.py`, including a regression that fails against the previous flush placement (`test_package_failure_still_surfaces_captured_module_output`).

## 2026-10-28 (internal module)

### Added
- **Multi-method host discovery, because ICMP alone under-reports a filtered estate.** The internal module discovered hosts by ICMP only (`start_async_ping`, falling back to `ping -c 1`), so a subnet that filters ICMP read as a quiet subnet and every downstream number inherited the undercount. New `utils/internal/host_discovery.py` layers ARP (cache-first, then `arping`), TCP ping, UDP ping and reverse DNS on top, and records **which method found each host**. `plan_discovery()` is the pure decision function: ICMP first, ARP only for on-link candidates (ARP cannot cross a router), TCP/UDP only for hosts still unresolved, PTR for everyone. A TCP *refusal* counts as liveness — a RST is a reply, and treating only accepts as liveness loses every firewall-protected host with no listening service. The fallback sweep is capped (`DISCOVERY_FALLBACK_TARGET_CAP`) because on a /16 the ICMP-missed set is the whole address space; truncation is reported, never hidden. `summarise_discovery()` publishes enumerated / live / icmp-only-live / recovered-by-fallback as separate numbers.
- **Port and service inventory, replacing a `pass` stub.** `NetworkHandler.port_discovery()` was a stub called from nowhere, so the module had no service inventory and the attack-path analyzer could only run on nmap output the operator supplied. New `utils/internal/port_discovery.py` drives nmap in **chunks** (`PORT_SCAN_CHUNK_HOSTS`) so partial results survive a failed chunk, parses `-oX` with `iterparse` so large results stream, keeps the XML/gnmap/normal artifacts per chunk, reports `partial` when a chunk fails, and produces an **exposure diff** against an agreed baseline (`find_exposure_drift`) rather than a bare port list.
- **The four missing credential-free checks** in `utils/internal/unauth_enum.py`: name-resolution poisoning exposure (LLMNR/NBT-NS/mDNS queries for a name that should not resolve — a response proves the resolver is poisonable), SNMP default-community readability (sysDescr as proof), DNS zone transfer (AXFR via dnspython), and Kerberos principal enumeration by KDC error code via nmap's `krb5-enum-users` NSE (no authentication attempt, so no lockout risk). Packet builders and parsers are pure; every failure shape (timeout, `No Such Object`, `Authentication failure`) reads as "not readable", never as a value.
- **`utils/internal/coverage_manifest.py`** turns an internal run into the `assessment_manifest.json` the assessment integrity gate consumes: claims carrying their own artifact, scanner runs with a substantiating log, the internal-relevant coverage block, and a **per-host coverage table** where every in-scope host has a status and — when it was not scanned — a stated reason. A stage that ran but retained no artifact is downgraded from `done` to `skipped` rather than passing on the operator's word.
- The integrity gate's coverage contract is now **module-aware** (`RequiredCheck.applies_to`), so an internal network run is not asked to account for an APK's network security config, and three internal checks were added: `host_discovery_multi_method`, `service_inventory_built`, `host_coverage_accounted`, `unauth_enum_performed`.

### Changed
- **Action vocabulary unified across all three surfaces.** The CLI offered `scan | resume | attack-paths`, the agent tool offered `scan | attack-paths | techniques`, and the skills registry declared a fourth mode (`test-credentials`) that neither could reach. All three now agree on `scan | resume | ports | enum | techniques | credentials | attack-paths`, with the new arguments wired through `handlers/interaction.py`, `agent/pentest_agent.py` (`_build_tool_subprocess_command`), `handlers/framework_assessment_mixin.py` and the tool schema.
- Credential replay is reachable from the internal module and its protocol is selectable (`CredentialsUtil.set_protocol`, `internal.test_replayed_credentials`). It was hardcoded to `smb` while the capability text advertised SMB/WinRM/LDAP/RDP/SSH, and was only ever invoked from the password module.
- `InternalAssessment.netexec_module()` is implemented rather than a `pass` scaffold: it runs the technique table with the credential-free techniques as the default, keeps each run's raw output as the artifact behind its finding, and leaves `ntds_dump`/`laps_read` behind `allow_secret_dumping`.
- The `internal.network_assessment` capability text no longer claims port scanning the code did not do.
- Repeated work is avoided by design: the second-pass discovery receives the ICMP sweep's result (`icmp_already_done`) instead of re-pinging it, each method skips hosts an earlier one already proved live, and `ports`/`enum`/`techniques`/`credentials` reuse the most recent live-host CSV instead of re-sweeping.
- `utils/internal/network_interfaces.get_interface_prefixlen()` added so ARP can be gated to the local broadcast domain.

## 2026-10-28

### Added
- **Assessment integrity gate, so a forgotten check cannot become a clean report.** A delivered assessment was reviewed against its own raw artifacts and failed on defects that no unit test could see: the APK assessed statically was versionCode 47/1.5.4 while the device that produced the dynamic evidence ran 52/1.5.6 (undisclosed, so every dynamic finding was challengeable), the network security config was never decoded (a binary `res/xml/*.xml` makes a text grep find nothing, so "no issue" was concluded from an absence the scan created), no interception attempt was made despite a rooted device carrying both a CA-promotion module and Frida tooling, a scanner was credited with "0 findings across 123 live hosts" behind a zero-byte log, the retest carried no remediation delta against the prior artifact, the workbook had no scope or next-actions surface, and its evidence column pointed into a scratch cache that gets pruned. New `utils/shared/assessment_integrity.py` turns each of those into a named violation — version reconciliation across artifact/device/bundled-asset version spaces, a proof gate requiring an existing non-empty artifact per claim, scanner claims that must have a usable log, a `REQUIRED_CHECKS` coverage contract where an unaddressed check is reported as `unknown` rather than assumed green, and a workbook contract (headers, cover and next-actions surfaces, at least one embedded screen, no transient evidence paths). `scripts/verify_assessment_integrity.py` drives it against `assessment_manifest.json` beside the artifacts (`--write-template` emits the contract), writes `assessment_integrity.json` and exits non-zero while anything is unproven; a disclosed version mismatch is downgraded from blocking to a notice rather than hidden.
- `tests/test_assessment_integrity.py` — 38 tests covering each violation, the workbook contract against a real openpyxl workbook, the CLI, and two guards on the harness-skill wiring (a typo in `hermes.skills` makes the runtime drop *every* preloaded skill after one `unknown_skill` refusal, so the configured names are asserted to resolve to installed skills that actually reference the gate).
- Preloaded the assessment methodology skills into the Hermes harness by default (`hermes.skills` in `config/agent.yaml`): `apk-external-assessment-delivery` and the new `assessment-evidence-integrity` skill. The delivery skill already carried the workflow; the new one carries the publish-time reasoning (no artifact no finding, coverage silence is not a pass, rating calibration against the demonstrated impact, evidence must survive delivery) and directs the agent to run the gate before publishing.

## 2026-10-15

### Added
- **Langfuse telemetry export, replacing the previous bespoke telemetry layer.** Runtime telemetry previously only landed in `.ai_telemetry/*.json` plus a static OpenWebUI dashboard, so runs, AI calls and tool invocations could not be queried or compared. New `utils/shared/langfuse_telemetry.py` exports the run to a locally hosted Langfuse instance: one trace per run, a generation per AI call (model + per-call token usage), a span per module phase and per agent tool call, and events for notable points. `utils/shared/ai_runtime_monitor.py` owns the run lifecycle and opens/closes the trace, `utils/shared/ai_assistant.py` and `agent/pentest_agent.py` record generations, and `handlers/screen.py` records phase spans. The export is optional (no `LANGFUSE_PUBLIC_KEY`/`LANGFUSE_SECRET_KEY` means no-ops, so CI and offline runs need no server), never fatal (every call is guarded and errors are recorded rather than raised), thread-safe (observations attach to the run trace via explicit `trace_context`, because module work runs in worker threads where OTel's thread-local context would fragment each trace), and content-aware (prompt/output text passes through the existing egress redaction; `EN3L_LANGFUSE_CAPTURE_CONTENT=0` omits content entirely). See `requirements.txt` for the new `langfuse` dependency and its OpenTelemetry pins.
- `scripts/verify_module_progress_isolation.py` drives every module's real progress provider against inputs from `test-data/` and fails if any module renders outside its own layout.
- `tests/conftest.py` disables Langfuse for the whole test suite, so a developer `.env` holding real credentials can never cause a test run to ship traces to a live server.

### Removed
- **The redundant local telemetry sinks.** With Langfuse as the single telemetry sink, `AIRuntimeMonitor` no longer writes `.ai_telemetry/<module>_<run>.json`, `.ai_telemetry/latest_run.json` or the `.openwebui/ai_runtime_dashboard.html` dashboard, and no longer carries the ~110-line embedded dashboard template. The run payload it returns is unchanged in substance (run id, module, mode, status, duration, token usage, runtime summary, artifacts, runtime exports, generated outputs), minus `dashboard_path`, plus a `telemetry` block carrying `enabled`/`base_url`/`capture_content`/`trace_id`. `scripts/openwebui_telemetry_server.py` (which served the removed dashboard) is deleted, and the run-summary hint now prints the Langfuse trace URL instead of the dashboard path.

### Security
- Confined the agent `inspect_output` tool to the run workspace and added a sensitive-filename deny-list (`.env`, credentials, private keys, keystores), closing an arbitrary-file-read path that fed contents into third-party model context.
- Added an SSRF guard to `http_fetch` and `tls_inspect`: loopback, private, link-local, reserved, multicast and cloud-metadata targets are refused, redirects are followed manually so every hop is re-validated, and `EN3L_AGENT_ALLOW_PRIVATE_FETCH=1` provides an explicit operator override for internal assessments.
- Fenced all tool output in model history as explicitly untrusted data so injected text inside scanned artifacts cannot steer tool selection.
- Flipped `auto_dispatch` to opt-in (`false`) so unattended follow-up scans must be explicitly enabled.
- Added `utils/shared/redaction.py` and routed every AI egress through it: credential-shaped values are masked, host addresses are truncated to their network prefix for role inference, and password analysis now transmits shape descriptors plus aggregate statistics instead of plaintext credentials. `EN3L_AI_EGRESS_ALLOW_RAW=1` is the documented opt-out for local backends.
- Child assessment subprocesses now receive a minimal allow-listed environment plus only the active backend's API key, instead of a full copy of `os.environ`.
- The Hermes runtime overlay is created with `mkdtemp` (mode 0700) rather than a predictable `/tmp` path holding `config.yaml`, `.env` and `auth.json`.

### Fixed
- `password_module.generate_password_list_from_hashes` now raises `MissingRequiredFileError` when either input is absent, instead of calling `open(None)`.
- `reset_class_states` on the internal, mobile and vulnerability domains was a `@classmethod` writing class attributes, so calling it on a live instance was a no-op. Replaced with instance-level `reset_state()` plus a delegating deprecated shim.
- AI backend token accounting carried the cumulative total on every `BackendResponse`, so per-call consumers double-counted; responses now carry the per-call delta while `get_token_usage()` stays cumulative. Gemini now reports usage from `usage_metadata` (previously always zero).
- Credential testing resets `tested_accounts` per run, so a second run no longer skips every previously-tested account.
- `normalize_domain` only strips a leading URL scheme; the previous global `str.replace()` corrupted domains such as `httpbin.org`.
- The Hermes CLI fallback builds an argv list instead of a shell string split with POSIX quoting, which had mangled prompts containing quotes or newlines.
- Corrected twelve annotations that used the builtin `callable` function as a type.
- **Module progress viewers rendered the wrong module's UI.** `handlers/opentui_menu.py` derived the progress layout from `snapshot.get("view_mode", "scan")`, but only the agent loop ever published that key — so every other module fell through to the default `"scan"`, which is the internal *network* layout. Running the mobile module therefore displayed "Responsive Hosts", "Unresponsive Hosts", "Subnet", "Interface" and "Last scanned IP" panels; `utils/mobile/mobile_commands.py` was even stuffing the APK name into the `subnet` field to make it fit. New `utils/shared/view_modes.py` defines an explicit contract (`network_scan` / `agent` / `task`), the renderer branches on the single pure helper `progress_layout_for()`, the network layout is now an explicit opt-in, and a missing `view_mode` defaults to the generic task layout rather than to the network layout. Each module now publishes its own mode and its own semantics: internal → `network_scan`, agent → `agent`, mobile/VA/credential-testing/external → `task`. A generic task panel (status, progress meter, item counter, recent activity, token usage) replaces the borrowed host grid, and the non-network snapshots no longer carry any of the network layout's private fields.
- Mobile reports no longer print raw Java/Smali escape sequences. baksmali escapes every non-printable byte inside a string literal, so evidence captured from obfuscated (PairIP-style, runtime-decrypted) APKs read as `\u00cd\u001bnb\u00c3\\g...`. New `utils/mobile/text_escape_helpers.py` decodes those escapes and, when the decoded bytes are a binary blob rather than text, replaces them with a readable descriptor — `<obfuscated/encrypted data: 48 bytes sampled, 62% printable> hex=30 30 63 64 ...`. Text that decodes cleanly is still shown as text, and non-ASCII scripts are not mistaken for blobs. Applied at the report render boundary (integrity inline lines, findings `EVIDENCE`, obfuscated string-map `VALUE`, base64 `DECODED`, taxonomy JSON) so `finding.evidence` itself stays raw and the suggested `rg` PoC commands still match the original smali.

### Changed
- Added `pyproject.toml` project metadata with direct runtime dependencies, `dev`/`openai`/`gemini` optional extras, and coverage configuration.
- Configured mypy and brought the codebase to zero type errors across 121 source files, with the duck-typed mixin `attr-defined` baseline documented in `pyproject.toml`.
- CI now runs ruff, mypy, and the test suite with coverage, and uploads the coverage report.
- Resolved all ruff findings (55 import-order issues).

### Validation
- Full suite: `351 passed` (up from 303), via `.venv` with `PYTHONPATH=.`.
- `ruff check agent domains handlers utils scripts tests main.py` — clean.
- `python -m mypy` — `Success: no issues found in 121 source files`.
- Added `tests/test_redaction.py` and `tests/test_regression_fixes.py` covering the redaction rules, SSRF refusal, workspace containment, child-process environment, token-accounting deltas, domain normalization and the Hermes argv fix.

## 2026-06-19

### Added
- Added OpenTUI-powered selectors, viewers, and prompt flows across the interactive framework so workflow selection, helper views, text entry, and multiselect screens stay inside a richer terminal UI.
- Added an OpenTUI internal network progress display that shows responsive hosts, unresponsive hosts, progress, scan metadata, and graceful-stop guidance for both scan and resume modes.
- Added interactive output transcript capture so final module summaries can be surfaced back to the operator in TUI viewers instead of leaking as native terminal output.
- Added focused regression coverage for OpenTUI runtime flows, progress handling, message suppression, and internal network display behavior.

### Changed
- Reworked interactive input rendering so the prompt marker is a true prefix and typed content appears after it with an inline cursor indicator.
- Updated internal scan/resume execution to remove the legacy curses/tqdm host display path from interactive mode and route progress through OpenTUI instead.
- Updated interactive runtime/message handling to suppress pre-TUI stdout leaks such as dependency checks and AI startup warnings while still capturing those messages for final TUI presentation.
- Improved runtime output handling so space-recovery guidance and module summaries use TUI viewers when OpenTUI is available, while CLI argument mode remains compatible with plain terminal output.
- Split shared handlers and helper logic into smaller modules to support the new TUI-driven workflow structure, package/runtime helpers, and expanded validation paths.

### Validation
- Verified targeted OpenTUI/runtime regression coverage with focused pytest runs for menu rendering, runtime flow, progress handling, and message suppression.
- Verified repository test coverage with the full suite (`140 passed`).
- Verified bundled test-data execution paths for vulnerability analysis (Nessus and Rapid7), password list generation, and mobile APK analysis, confirming output artifacts were produced successfully.

## 2026-06-15

### Added
- Added a VA commit runbook covering pre-commit review, focused staging, changelog updates, verification, and push steps.
- Added a Nessus executive summary sheet with plugin-level rollups for affected IP counts, grouped plugin IDs, and finding rows.
- Added Nessus `CVSS Vector` output normalization so reports include a stable vector column even when source exports use CVSS variant headers.
- Added Rapid7 support for both full exports and slimmer report exports through required core columns plus optional export fields.
- Added Rapid7 VA categories for remote code execution, RDP misconfiguration, information disclosure, and reboot findings.
- Added CLI and interactive VA credentialed/uncredentialed selection, defaulting to credentialed checks.

### Changed
- Improved VA scan ingestion by reading only required and scanner-specific optional columns for CSV and Excel inputs.
- Improved VA filtering performance by caching repeated regex masks during category resolution.
- Updated Rapid7 formatting to filter actionable findings by severity or CVSS score when available and sort by severity.
- Made VA reporting scanner-aware so shared summary and executive rollups work across Nessus and Rapid7.
- Fixed CLI VA scanner propagation so the selected scanner is passed into the analysis handler.
- Updated vulnerable dependency pins flagged by dependency audit:
  - `idna` from `3.11` to `3.15`.
  - `pyarrow` from `19.0.1` to `23.0.1`.
  - `urllib3` from `2.6.3` to `2.7.0`.

### Validation
- Verified module compilation with `python -m py_compile` across touched VA and handler modules.
- Verified Nessus and Rapid7 smoke paths, including credentialed and uncredentialed Nessus execution.
- Verified Rapid7 report writing with the bundled CSV sample.

## 2026-05-26

### Added
- Global interactive navigation commands:
  - `back`/`b` to return to previous menu step.
  - `main`/`m` (`menu`, `home`) to return directly to Main Menu.
- Shared menu navigation module at `handlers/navigation.py`.
- Navigation hint display for interactive module wizards.

### Changed
- Converted interactive module flows (`mobile`, `internal`, `external`, `va`, `password`) into step-based wizards that preserve selected values when going back, unless the user explicitly returns to Main Menu.
- Updated runtime loop to handle Main Menu navigation without exiting the program.
- Updated numeric/file selection menus to accept navigation commands alongside numeric input.
- Mobile nuclei report rendering now uses aligned inline columns with condensed project-relative extraction paths and hanging-wrap continuation for long file paths.
- Mobile integrity findings/controls now render as inline, column-aligned records (instead of section blocks) for easier scanning and grep-friendly output.
- Base64 finding output now omits legacy START/END wrappers and keeps long decoded tokens (for example JWT-like strings) wrapped consistently for readability.
- API-key checklist output now omits legacy star-banner header/footer wrappers.
- Mobile extraction now reuses cached decompilation folders in `.tmp/mobile-extraction` when available, skipping redundant decompile work on repeated scans.
- Duplicate extraction folders for the same app are now pruned automatically, keeping a single active cache directory per app fingerprint.

### Refactor Improvements
- Navigation guidance is now shown above interactive prompts with concise shortcut help:
  - `back` for previous step, `main` for Menu 1, `Up/Down` for input history, `Ctrl+C` for graceful exit.
- Interactive prompt handling now sanitizes terminal escape sequences to avoid noisy input artifacts such as `^[[A` appearing as invalid input.
- Navigation hint rendering is now viewport-aware:
  - the hint is shown once while still visible on-screen,
  - it is re-shown only after enough output likely pushed it off-screen or after an explicit terminal clear.
- Base64 analysis now applies stricter relevance checks:
  - skips common media/data-URI payloads (for example SVG/image/font embedded blobs),
  - retains decoded payloads that are likely security-relevant (tokens, secrets, auth material, suspicious URLs/keys).
- Reporting output wrappers were enhanced for readability:
  - consistent section headers,
  - wrapped long lines,
  - indented key/value blocks,
  - structured finding sections for easier review of large outputs.
- Base64 report ingestion for AI/mobile findings parsing now supports both legacy START/END blocks and the newer section-header-only format.
- Added a mandatory secure-coding gate:
  - new `SECURITY.md` policy/checklist,
  - tracked `.githooks/pre-commit` gate for local commits,
  - `scripts/security_gate.py` validator for staged/PR diffs,
  - CI workflow `.github/workflows/security-gate.yml` enforcing the same checks on push/PR.
