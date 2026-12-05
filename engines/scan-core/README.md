# scan-core (planned — Phase 3)

Not started. Portable Rust detection engine shared by the Windows service (C ABI) and the Android app (JNI): streaming SHA-256 with hash cache, signed signature-set loader, YARA-X scanning with timeouts, PE/APK/script static parsers and explainable heuristics. See [module breakdown](../../docs/architecture/02-module-breakdown.md#22-shared-detection-engine-enginesscan-core-rust).

Acceptance gate: detects EICAR and the signed test corpus, zero false positives on the clean corpus, fuzzed parsers (cargo-fuzz) with no crashes.
