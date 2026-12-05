use std::ffi::{CStr, CString};
use std::fs;

use chrono::{Duration, Utc};
use cyberfort_scan_core::ffi::*;
use cyberfort_scan_core::quarantine::Vault;
use cyberfort_scan_core::signed::{self, Manifest, TrustStore};
use cyberfort_scan_core::{DetectionMethod, EICAR, Engine, EngineConfig, Verdict};

const BASE_YARA: &str = include_str!("../content/yara/base.yar");
const TEST_SIGS: &str = include_str!("../content/signatures/test-set.json");

fn manifest(component: &str, version: u64) -> Manifest {
    let now = Utc::now();
    Manifest {
        component: component.into(),
        channel: "stable".into(),
        version,
        created_at: now,
        expires_at: now + Duration::days(7),
        content_sha256: String::new(),
    }
}

struct Fixture {
    sk: ed25519_dalek::SigningKey,
    trust: TrustStore,
    pub_hex: String,
}

fn fixture() -> Fixture {
    let sk = signed::generate_signing_key().unwrap();
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let mut trust = TrustStore::new();
    trust.add_key_hex("test", &pub_hex).unwrap();
    Fixture { sk, trust, pub_hex }
}

fn engine(fx: &Fixture, sigs: bool, yara: bool) -> Engine {
    let mut e = Engine::new(EngineConfig::default(), fx.trust.clone());
    if sigs {
        e.load_signatures(&signed::sign(
            &fx.sk,
            "test",
            manifest("signatures", 1),
            TEST_SIGS,
        ))
        .unwrap();
    }
    if yara {
        e.load_yara(&signed::sign(
            &fx.sk,
            "test",
            manifest("yara", 1),
            BASE_YARA,
        ))
        .unwrap();
    }
    e
}

#[test]
fn eicar_detected_by_signature() {
    let fx = fixture();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("eicar.com");
    fs::write(&p, EICAR).unwrap();
    let r = engine(&fx, true, false).scan_file(&p);
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(r.findings[0].method, DetectionMethod::Signature);
    assert_eq!(r.findings[0].threat_name, "EICAR-Test-File");
    assert_eq!(
        r.sha256.as_deref(),
        Some("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
    );
}

#[test]
fn eicar_detected_by_yara_when_hash_differs() {
    // EICAR allows trailing whitespace; the hash changes but the YARA rule still matches.
    let fx = fixture();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("eicar_padded.txt");
    let mut data = EICAR.to_vec();
    data.extend_from_slice(b"   \r\n");
    fs::write(&p, &data).unwrap();
    let r = engine(&fx, true, true).scan_file(&p);
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(r.findings[0].method, DetectionMethod::Yara);
}

#[test]
fn clean_files_produce_no_findings() {
    let fx = fixture();
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("notes.txt"),
        "Meeting notes: discuss the quarterly budget.\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("script.ps1"),
        "Get-Date\nWrite-Host 'hello'\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("data.bin"),
        (0..100_000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
    )
    .unwrap();
    // A file that merely *mentions* EICAR is not the test file.
    fs::write(
        dir.path().join("readme.md"),
        "This product detects the EICAR-STANDARD-ANTIVIRUS-TEST-FILE string.",
    )
    .unwrap();
    let report = engine(&fx, true, true).scan_path(dir.path());
    assert_eq!(report.objects_scanned, 4);
    assert!(report.results.is_empty(), "{:#?}", report.results);
}

#[test]
fn directory_scan_reports_only_detections_and_backend_json_shape() {
    let fx = fixture();
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("sub/eicar.com"), EICAR).unwrap();
    fs::write(dir.path().join("ok.txt"), "fine").unwrap();
    fs::write(
        dir.path().join("note.txt"),
        "All your files are encrypted! Send 0.1 bitcoin to decrypt them. Contact us at abc.onion",
    )
    .unwrap();
    let report = engine(&fx, true, true).scan_path(dir.path());
    assert_eq!(report.objects_scanned, 3);
    assert_eq!(report.results.len(), 2);
    let body = report.to_backend_json("scan-123", "custom");
    assert_eq!(body["client_scan_id"], "scan-123");
    assert_eq!(body["signature_version"], "1");
    let results = body["results"].as_array().unwrap();
    assert!(
        results
            .iter()
            .all(|r| r["verdict"] == "malicious"
                && r["threat"]["confidence"].as_f64().unwrap() > 0.9)
    );
    assert!(
        results
            .iter()
            .any(|r| r["threat_name"] == "Ransom.Note.Generic")
    );
}

#[test]
fn hash_cache_reuses_results_until_content_changes() {
    let fx = fixture();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("a.txt");
    fs::write(&p, "hello").unwrap();
    let mut eng = engine(&fx, true, false);
    assert!(!eng.scan_file(&p).cached);
    assert!(eng.scan_file(&p).cached);
    // new signature version invalidates the cache
    eng.load_signatures(&signed::sign(
        &fx.sk,
        "test",
        manifest("signatures", 2),
        TEST_SIGS,
    ))
    .unwrap();
    assert!(!eng.scan_file(&p).cached);
    // file change invalidates the cache
    fs::write(&p, EICAR).unwrap();
    let r = eng.scan_file(&p);
    assert!(!r.cached);
    assert_eq!(r.verdict, Verdict::Malicious);
}

#[test]
fn signature_downgrade_and_unsigned_content_refused() {
    let fx = fixture();
    let mut eng = engine(&fx, false, false);
    eng.load_signatures(&signed::sign(
        &fx.sk,
        "test",
        manifest("signatures", 5),
        TEST_SIGS,
    ))
    .unwrap();
    assert!(
        eng.load_signatures(&signed::sign(
            &fx.sk,
            "test",
            manifest("signatures", 4),
            TEST_SIGS
        ))
        .is_err()
    );
    let attacker = signed::generate_signing_key().unwrap();
    assert!(
        eng.load_yara(&signed::sign(
            &attacker,
            "test",
            manifest("yara", 9),
            BASE_YARA
        ))
        .is_err()
    );
    assert_eq!(eng.signature_version(), Some(5));
    assert_eq!(eng.yara_version(), None);
}

#[test]
fn oversized_and_unreadable_files_are_reported_not_ignored() {
    let fx = fixture();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("big.bin");
    fs::write(&p, vec![0u8; 2048]).unwrap();
    let cfg = EngineConfig {
        max_file_size: 1024,
        ..EngineConfig::default()
    };
    let eng = Engine::new(cfg, fx.trust.clone());
    let r = eng.scan_file(&p);
    assert_eq!(r.verdict, Verdict::Error);
    assert!(r.error.unwrap().contains("larger than"));
    let missing = eng.scan_file(&dir.path().join("nope"));
    assert_eq!(missing.verdict, Verdict::Error);
}

#[test]
fn exclusions_are_honoured() {
    let fx = fixture();
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("excluded")).unwrap();
    fs::write(dir.path().join("excluded/eicar.com"), EICAR).unwrap();
    let cfg = EngineConfig {
        exclusions: vec![dir.path().join("excluded").display().to_string()],
        ..EngineConfig::default()
    };
    let mut eng = Engine::new(cfg, fx.trust.clone());
    eng.load_signatures(&signed::sign(
        &fx.sk,
        "test",
        manifest("signatures", 1),
        TEST_SIGS,
    ))
    .unwrap();
    let report = eng.scan_path(dir.path());
    assert_eq!(report.objects_scanned, 0);
}

#[test]
fn quarantine_restore_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("docs/eicar.com");
    fs::create_dir_all(victim.parent().unwrap()).unwrap();
    fs::write(&victim, EICAR).unwrap();
    let vault = Vault::open(&dir.path().join("vault"), &[7u8; 32]).unwrap();
    let rec = vault.quarantine(&victim, "EICAR-Test-File").unwrap();
    assert!(!victim.exists());
    // vault content is encrypted: the EICAR string is not present on disk
    let blob = fs::read(dir.path().join(format!("vault/{}.bin", rec.id))).unwrap();
    assert!(!blob.windows(EICAR.len()).any(|w| w == EICAR));
    assert_eq!(vault.list().unwrap().len(), 1);
    // wrong key cannot restore
    let other = Vault::open(&dir.path().join("vault"), &[8u8; 32]).unwrap();
    assert!(other.restore(&rec.id, false).is_err());
    let restored = vault.restore(&rec.id, false).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), EICAR);
    assert!(vault.list().unwrap().is_empty());
}

#[test]
fn quarantine_refuses_overwrite_tamper_and_path_traversal() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("x.bin");
    fs::write(&victim, b"payload").unwrap();
    let vault = Vault::open(&dir.path().join("vault"), &[1u8; 32]).unwrap();
    let rec = vault.quarantine(&victim, "T").unwrap();
    fs::write(&victim, b"new file in its place").unwrap();
    assert!(vault.restore(&rec.id, false).is_err());
    let bin = dir.path().join(format!("vault/{}.bin", rec.id));
    let mut blob = fs::read(&bin).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0xff;
    fs::write(&bin, blob).unwrap();
    assert!(vault.restore(&rec.id, true).is_err());
    assert!(vault.delete("../../etc/passwd").is_err());
    vault.delete(&rec.id).unwrap();
}

#[test]
fn c_api_round_trip() {
    let fx = fixture();
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("eicar.com"), EICAR).unwrap();
    let cfg = CString::new(format!(r#"{{"trusted_keys":{{"test":"{}"}}}}"#, fx.pub_hex)).unwrap();
    unsafe {
        let eng = cf_engine_new(cfg.as_ptr());
        assert!(!eng.is_null());
        let pkg = signed::sign(&fx.sk, "test", manifest("signatures", 3), TEST_SIGS);
        let comp = CString::new("signatures").unwrap();
        assert_eq!(
            cf_engine_load_package(eng, comp.as_ptr(), pkg.as_ptr(), pkg.len()),
            3
        );
        // tampered package → -1 and an error message
        let mut bad = pkg.clone();
        let n = bad.len() / 2;
        bad[n] = b'#';
        assert_eq!(
            cf_engine_load_package(eng, comp.as_ptr(), bad.as_ptr(), bad.len()),
            -1
        );
        let err = cf_last_error();
        assert!(!err.is_null());
        cf_string_free(err);
        let path = CString::new(dir.path().display().to_string()).unwrap();
        let out = cf_engine_scan_path(eng, path.as_ptr());
        let json: serde_json::Value =
            serde_json::from_str(CStr::from_ptr(out).to_str().unwrap()).unwrap();
        cf_string_free(out);
        assert_eq!(json["results"][0]["verdict"], "malicious");
        cf_engine_free(eng);
        assert!(cf_engine_new(std::ptr::null()).is_null());
        let e = cf_last_error();
        cf_string_free(e);
    }
}
