# Changelog

All notable project changes should be recorded in this file.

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
