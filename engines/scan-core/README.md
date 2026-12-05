# scan-core — CYBERFORT detection engine (Phase 3a)

Portable Rust engine used by the Windows service (C ABI, `cyberfort_scan_core.dll`) and, in Phase 4, the Android app (JNI).

## What it does (implemented and tested)

| Capability | Module | Notes |
|---|---|---|
| Streaming SHA-256, entropy | `hash` | constant memory |
| Signed content packages | `signed` | Ed25519 over `DOMAIN ‖ payload`, verified **before** parsing; key revocation; anti-rollback (version floor); expiry blocks *installs* but already-installed content keeps working offline |
| Hash signatures | `sigdb` | loaded only from a verified `signatures` package |
| YARA rules | `yara` (YARA-X) | per-scan timeout; rule metadata `threat_name`/`family`/`severity`/`description` |
| PE heuristics | `heuristics` | packer sections, W+X sections, high-entropy code, entry-point anomalies, tiny import tables, injection / keylogger / credential-dumping import patterns |
| Script heuristics | `heuristics` | encoded PowerShell, download cradles, LOLBins (certutil/mshta/regsvr32), obfuscation, shadow-copy deletion |
| Scanner | `scanner` | file/dir walk (no symlink following), size limits reported as errors, exclusions, result cache invalidated by file change or content version |
| Quarantine vault | `quarantine` | AES-256-GCM, id as AAD, atomic writes, original removed only after durable copy, restore verifies SHA-256, refuses overwrite, rejects path-traversal ids |
| Ransomware behaviour | `ransomware` | per-process sliding window: high-entropy overwrites of *existing* files, extension-changing renames, ransom-note fan-out, canary files |
| C API | `ffi` | `cf_engine_new`, `cf_engine_load_package`, `cf_engine_scan_path`, `cf_last_error`, `cf_string_free`, `cf_engine_free` (no panics cross the boundary) |
| CLI | `src/bin/cfscan.rs` | `keygen`, `sign`, `verify`, `scan [--backend-json]`, `quarantine`, `restore`, `list` |

Heuristic and behavioural findings are reported with a confidence and an explanation; heuristics below 0.95 confidence are "suspicious", never "malicious", so they are not auto-quarantined as certain malware.

## Build and test

```bash
cargo test              # 28 tests: EICAR via signature and YARA, clean-file checks, cache, downgrade/tamper refusal,
                        # quarantine round trip and tamper detection, ransomware simulations, C API
cargo build --release   # target/release/cfscan, libcyberfort_scan_core.{so,dll,a}
```

Windows: `cargo build --release --target x86_64-pc-windows-msvc` produces `cyberfort_scan_core.dll` for the service.

## Try it

```bash
B=target/release/cfscan
PUB=$($B keygen --out dev.key)                          # dev key only; production keys live in an HSM/KMS
$B sign --key dev.key --key-id dev --component signatures --version 1 --input content/signatures/test-set.json --out sigs.pkg
$B sign --key dev.key --key-id dev --component yara --version 1 --input content/yara/base.yar --out yara.pkg
$B scan --trust dev=$PUB --signatures sigs.pkg --yara yara.pkg /path/to/scan
```

## Verification done

* 28 automated tests pass.
* False-positive sweep: 84,468 files under `/usr` on a Linux build host plus 62 real Windows PE files found on that host (Python launchers etc.): **0 findings**.

## Limitations (honest)

* The shipped signature set contains only the EICAR test hash. Real malware hash feeds (e.g. abuse.ch MalwareBazaar, with licence review) are wired in by the Phase 5 intelligence pipeline, which will publish signed `signatures` packages.
* Heuristic weights are initial values; they must be calibrated against a large labelled corpus (Phase 6) before being trusted for auto-remediation.
* No archive (zip/7z) or installer unpacking yet; no ELF/Mach-O heuristics (not needed for Windows/Android targets; DEX/APK analysis arrives in Phase 4).

## ML (Phase 6)

`src/ml/` holds the versioned static PE feature extractor (v1, 2,354 features) and an evaluator for
gradient-boosted tree ensembles exported by [`ml/`](../../ml/). A model is loaded only from a signed
`ml_model` package (`Engine::load_ml_model`, `cfscan scan --ml-model`, or `cf_engine_load_package`
with component `ml_model`). An ML finding is always `suspicious`, never `malicious`. No model ships
with the engine.

- `cfscan features [--list FILE] PATHS...` prints the feature vectors as JSONL. The training
  pipeline uses it.
- `cfscan feature-names` prints the name of each feature index.
- `cfscan ml-eval --model model.json PATHS...` scores files with an unsigned model. It is for
  development and parity tests only.
