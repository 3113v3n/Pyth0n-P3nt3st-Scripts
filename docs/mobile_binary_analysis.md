# Mobile binary analysis (REA) and device DAST (ADB)

This document covers the two stages that run on top of the existing static scan
of an APK/IPA:

1. **Binary analysis** — the shipped artifact is inspected directly (REA over MCP).
2. **Device DAST** — the installed app is exercised on a real Android device over
   ADB.

Both stages are additive: the existing static scan, manifest/plist checks, nuclei
templates and MASVS/MASTG mapping are unchanged, and every new artifact sits next
to the existing ones with the same `<package>_<platform>_*` naming.

---

## 1. Binary analysis

Entry point in code: `utils/mobile/rea_binary_analysis.py`
(`MobileReaBinaryAnalysisMixin.run_rea_binary_analysis`).
The MCP client lives in `utils/mobile/rea_bridge.py`; the Frida generator in
`utils/mobile/frida_script_builder.py`.

### What it does

| stage | REA tool(s) | what it yields |
| --- | --- | --- |
| Package inventory | `open_binary` + `inspect_artifact` + `inspect_analysis_view` (inventory pages) | every member with declared/compressed size, kind, format, executable flag, hash status |
| Android package facts | `inspect_android_package`, `inspect_dart_aot` | package name, SDK, permissions, class/resource counts, Flutter AOT presence |
| iOS bundle facts | `inspect_macho`, `inspect_signature`, `inspect_plist` | slices, load commands, code-signing identity/entitlements, ATS settings |
| Native libraries | `inspect_binary_layout` (+ views: sections, symbols, mitigations, linkage) | sections, exported/JNI symbols, needed libraries, PIE/NX/canary/RELRO |
| Native fallback | `inspect_with_objdump` (`file_headers`, `symbols`, `section_headers`) | arm64/arm32/x86 libraries that REA's x86-64-only layout profile rejects |
| Secrets | byte scan of credential carriers + native libraries | masked value, file, length, SHA-256 prefix, context |
| Integrity controls | fusion of static-scan categories, symbol names, paths and strings | control ids with per-control evidence and source (`static_scan` / `rea_binary`) |

### Bounded work (and why the report says so)

* Inventory paging stops after `REA_MAX_INVENTORY_PAGES` (15 × 400 rows). A longer
  member list produces a "member inventory is partial" limitation instead of a
  silently truncated view.
* At most `REA_NATIVE_LIBRARY_LIMIT` (8) libraries are analysed, largest first; the
  rest are listed with the reason.
* Secrets are scanned up to `BINARY_SECRET_SCAN_MAX_BYTES` (8 MiB) per carrier.
  Larger carriers are reported as inventory entries only.
* Every REA call runs under `REA_BUDGET_SECONDS` (240s); a timeout is recorded as a
  limitation, never as "not found".

### Secrets are masked

`value_masked` (`first4...last4`), `value_length` and a SHA-256 prefix identify a
secret without shipping it into a report or ticket. The raw value stays in the
package; when a raw value is needed for verification, re-run the extraction
locally with `--no-ai` and read the source file. Test fixtures build key-shaped
strings at runtime for the same reason.

### Engine coverage and gaps

| capability | requirement | when missing |
| --- | --- | --- |
| REA MCP server | Node.js/npx on PATH | stage returns `status: unavailable` with the reason; the rest of the scan continues |
| Android class/manifest decoding | `REA_JADX_MCP_JAR` (jadx-headless-mcp) | recorded as an engine gap; the module's own apktool/aapt data still applies |
| ELF layout/mitigations | pwntools interpreter in `REA_PWNTOOLS_PYTHON` | recorded as an engine gap |
| arm64/arm32 symbols | GNU objdump | automatic fallback; mitigations unavailable and labelled |
| Native decompilation | Ghidra/IDA/Kuna | not used by this stage (layout only) |

### Frida script

Generated from the detected controls, not from a fixed template:

* evidence-matched hooks are always included (e.g. RootBeer native methods when
  `Java_com_scottyab_rootbeer_*` symbols are present);
* universal families (generic managed/native pinning, hooking detection, secret
  observability) are included by default and switchable with `--frida-evidence-only`;
* each hook is isolated in its own `install(...)` guard, logs its outcome, and
  `rpc.exports.status()` reports per-hook results at runtime;
* the header records the target, the detected controls, the evidence that
  motivated them and the exact commands to run it.

The script is written to disk and **never executed** by the analysis stage. The
DAST stage can run it, but only with `--dast-execute-frida`.

---

## 2. Device DAST (ADB)

Entry point: `utils/mobile/dast_adb.py` (`MobileAdbDastMixin.run_adb_dast`).
Runs when `--validation-mode dynamic|both` and `adb devices -l` shows a device in
the `device` state.

### Checks

| check | adb surface | finding |
| --- | --- | --- |
| `device` | `getprop`, `id -u`, `getenforce` | model/API/SELinux/shell uid, emulator markers |
| `device_posture` | `ls` on su/magisk paths, `which su`, `pm list packages` | rooted device (info), frida-server present |
| `package` | `pm list packages`, `dumpsys package`, optional `install -r -g` | installed/version/targetSdk/debuggable/allowBackup |
| `runtime_launch` | `am force-stop`, `monkey`, `pidof`, `logcat -d` | running pid, crash/ANR, root or instrumentation reactions |
| `logcat_analysis` | captured log lines | TLS trust failures, root/instrumentation detections, crashes, secrets written to the log (masked) |
| `storage_review` | `run-as … ls -lR`, `cat shared_prefs/*.xml` | world-readable files, plaintext credentials in prefs |
| `intent_probes` | `am start -n … -d file://|content://|javascript:` | exported activity accepting injected intent payloads |
| `tls_pinning_behaviour` | `settings put global http_proxy`, logcat | app accepted the proxy certificate (no effective pinning) vs rejected it |
| `frida_instrumentation` | `frida-ps`, `frida -f -l <script>` | readiness, and (opt-in) installed/failed hook groups |

Each check records `performed`, `skipped` (with a reason) or `unavailable`.
Findings use the same entry shape as the existing dynamic validation
(`category`, `title`, `severity`, `count`, `detail`, `validation_state`,
`evidence_samples`, `source_files`) so they merge into the same report sections.

### Safety

* Read-only by default: device posture, package state, logcat, `run-as` reads and
  intent probes.
* `--dast-install-package` installs the APK under test (changes the device).
* `--dast-execute-frida` pushes the generated script and attaches Frida (executes
  the target). Both are off by default and recorded in the report as performed.
* A non-debuggable package without root means `run-as` is unavailable; the storage
  check says so instead of reporting "no plaintext secrets".

---

## 3. Configuration

`config/agent.yaml`:

```yaml
mobile:
  rea_binary_analysis: true     # read-only REA stage
  adb_dast: true                # runs only with dynamic validation + a device
  dast_install_package: false   # changes the device
  dast_execute_frida: false     # executes the target
  frida_evidence_only: false    # skip universal hook families
```

CLI equivalents: `--rea-binary-analysis/--no-rea-binary-analysis`,
`--adb-dast/--no-adb-dast`, `--dast-install-package`, `--dast-execute-frida`,
`--frida-evidence-only`.

The agent tool `run_mobile_assessment` exposes the same switches, and
`utils/shared/skills.py` publishes them as the skills `mobile.binary_analysis` and
`mobile.adb_dast` so the planner can chain static → binary → DAST → external.
