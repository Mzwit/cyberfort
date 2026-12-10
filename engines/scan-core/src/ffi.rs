//! C ABI for the Windows service (P/Invoke). All strings are UTF-8, NUL-terminated.
//! Returned strings must be released with `cf_string_free`. Panics never cross the boundary.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use serde::Deserialize;

use crate::scanner::{Engine, EngineConfig};
use crate::signed::TrustStore;

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn set_error(msg: String) {
    LAST_ERROR.with(|e| *e.borrow_mut() = Some(msg));
}

fn to_c(s: String) -> *mut c_char {
    CString::new(s.replace('\0', ""))
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

unsafe fn from_c<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

#[derive(Deserialize)]
struct FfiConfig {
    #[serde(default)]
    engine: EngineConfig,
    /// key_id -> 32-byte Ed25519 public key (hex)
    trusted_keys: HashMap<String, String>,
}

/// Creates an engine from a JSON config.
///
/// # Safety
/// `config_json` must be NULL or a valid NUL-terminated string.
/// Returns NULL on error (see `cf_last_error`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_engine_new(config_json: *const c_char) -> *mut Engine {
    let r = catch_unwind(|| {
        let raw = unsafe { from_c(config_json) }.ok_or("config is NULL or not UTF-8")?;
        let cfg: FfiConfig = serde_json::from_str(raw).map_err(|e| format!("config: {e}"))?;
        let mut trust = TrustStore::new();
        for (kid, hex) in &cfg.trusted_keys {
            trust.add_key_hex(kid, hex).map_err(|e| e.to_string())?;
        }
        if trust.is_empty() {
            return Err("at least one trusted key is required".to_string());
        }
        Ok::<_, String>(Box::into_raw(Box::new(Engine::new(cfg.engine, trust))))
    });
    match r {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => {
            set_error(e.to_string());
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error("panic in cf_engine_new".into());
            std::ptr::null_mut()
        }
    }
}

/// Loads a signed content package.
///
/// # Safety
/// `engine` must come from `cf_engine_new`; `data` must point to `len` readable bytes.
/// `component` is "signatures", "yara", "ml_model" or "reputation".
/// Returns the installed version (>0) or -1 on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_engine_load_package(
    engine: *mut Engine,
    component: *const c_char,
    data: *const u8,
    len: usize,
) -> i64 {
    if engine.is_null() || data.is_null() {
        set_error("NULL argument".into());
        return -1;
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let eng = unsafe { &mut *engine };
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        match unsafe { from_c(component) } {
            Some("signatures") => eng.load_signatures(bytes).map_err(|e| e.to_string()),
            Some("yara") => eng.load_yara(bytes).map_err(|e| e.to_string()),
            Some("ml_model") => eng.load_ml_model(bytes).map_err(|e| e.to_string()),
            Some("reputation") => eng.load_reputation(bytes).map_err(|e| e.to_string()),
            _ => Err("unknown component".to_string()),
        }
    }));
    match r {
        Ok(Ok(v)) => v as i64,
        Ok(Err(e)) => {
            set_error(e);
            -1
        }
        Err(_) => {
            set_error("panic while loading package".into());
            -1
        }
    }
}

/// # Safety
/// `engine` must come from `cf_engine_new`.
///
/// Returns the verified web-protection domains, one per line (free with `cf_string_free`), or NULL
/// when no `reputation` package is loaded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_engine_blocked_domains(engine: *const Engine) -> *mut c_char {
    if engine.is_null() {
        set_error("NULL argument".into());
        return std::ptr::null_mut();
    }
    let eng = unsafe { &*engine };
    match eng.reputation() {
        Some(r) => to_c(r.domains().join("\n")),
        None => std::ptr::null_mut(),
    }
}

/// # Safety
/// `engine` must come from `cf_engine_new`.
///
/// Returns the verified anti-tracker domains, one per line (free with `cf_string_free`): empty when
/// the loaded package has no tracker list, NULL when no `reputation` package is loaded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_engine_tracker_domains(engine: *const Engine) -> *mut c_char {
    if engine.is_null() {
        set_error("NULL argument".into());
        return std::ptr::null_mut();
    }
    let eng = unsafe { &*engine };
    match eng.reputation() {
        Some(r) => to_c(r.trackers().join("\n")),
        None => std::ptr::null_mut(),
    }
}

/// # Safety
/// `engine` must come from `cf_engine_new`; `path` must be a valid NUL-terminated string.
///
/// Scans a file or directory; returns a JSON `ScanReport`, or NULL on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_engine_scan_path(
    engine: *const Engine,
    path: *const c_char,
) -> *mut c_char {
    if engine.is_null() {
        set_error("NULL engine".into());
        return std::ptr::null_mut();
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        let eng = unsafe { &*engine };
        let p = unsafe { from_c(path) }.ok_or("path is NULL or not UTF-8")?;
        serde_json::to_string(&eng.scan_path(Path::new(p))).map_err(|e| e.to_string())
    }));
    match r {
        Ok(Ok(s)) => to_c(s),
        Ok(Err(e)) => {
            set_error(e.to_string());
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error("panic during scan".into());
            std::ptr::null_mut()
        }
    }
}

/// Last error on this thread, or NULL. Free with `cf_string_free`.
#[unsafe(no_mangle)]
pub extern "C" fn cf_last_error() -> *mut c_char {
    LAST_ERROR
        .with(|e| e.borrow_mut().take())
        .map(to_c)
        .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `s` must be NULL or a string returned by this library, freed at most once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}

/// # Safety
/// `engine` must be NULL or come from `cf_engine_new`, freed at most once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_engine_free(engine: *mut Engine) {
    if !engine.is_null() {
        drop(unsafe { Box::from_raw(engine) });
    }
}

unsafe fn vault_from(
    dir: *const c_char,
    key: *const u8,
) -> Result<crate::quarantine::Vault, String> {
    let d = unsafe { from_c(dir) }.ok_or("vault dir is NULL or not UTF-8")?;
    if key.is_null() {
        return Err("key is NULL".into());
    }
    let k: [u8; 32] = unsafe { std::slice::from_raw_parts(key, 32) }
        .try_into()
        .expect("32 bytes");
    crate::quarantine::Vault::open(Path::new(d), &k).map_err(|e| e.to_string())
}

fn json_result(r: std::thread::Result<Result<String, String>>) -> *mut c_char {
    match r {
        Ok(Ok(s)) => to_c(s),
        Ok(Err(e)) => {
            set_error(e);
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error("panic in vault operation".into());
            std::ptr::null_mut()
        }
    }
}

/// Quarantines `path` into the vault at `dir` with the 32-byte `key`. Returns the record as JSON or NULL.
///
/// # Safety
/// String arguments must be valid NUL-terminated strings; `key` must point to 32 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_vault_quarantine(
    dir: *const c_char,
    key: *const u8,
    path: *const c_char,
    threat: *const c_char,
) -> *mut c_char {
    json_result(catch_unwind(AssertUnwindSafe(|| {
        let v = unsafe { vault_from(dir, key) }?;
        let p = unsafe { from_c(path) }.ok_or("path is NULL")?;
        let t = unsafe { from_c(threat) }.unwrap_or("unknown");
        let rec = v.quarantine(Path::new(p), t).map_err(|e| e.to_string())?;
        Ok(serde_json::to_string(&rec).expect("serialisable"))
    })))
}

/// Restores item `id`. Returns the restored path as a JSON string or NULL.
///
/// # Safety
/// As for `cf_vault_quarantine`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_vault_restore(
    dir: *const c_char,
    key: *const u8,
    id: *const c_char,
    overwrite: bool,
) -> *mut c_char {
    json_result(catch_unwind(AssertUnwindSafe(|| {
        let v = unsafe { vault_from(dir, key) }?;
        let id = unsafe { from_c(id) }.ok_or("id is NULL")?;
        let p = v.restore(id, overwrite).map_err(|e| e.to_string())?;
        Ok(serde_json::to_string(&p.display().to_string()).expect("serialisable"))
    })))
}

/// Lists vault items as a JSON array, or NULL on error.
///
/// # Safety
/// As for `cf_vault_quarantine`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_vault_list(dir: *const c_char, key: *const u8) -> *mut c_char {
    json_result(catch_unwind(AssertUnwindSafe(|| {
        let v = unsafe { vault_from(dir, key) }?;
        Ok(serde_json::to_string(&v.list().map_err(|e| e.to_string())?).expect("serialisable"))
    })))
}

/// Permanently deletes vault item `id`. Returns 0 on success, -1 on error.
///
/// # Safety
/// As for `cf_vault_quarantine`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_vault_delete(
    dir: *const c_char,
    key: *const u8,
    id: *const c_char,
) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| {
        let v = unsafe { vault_from(dir, key) }?;
        let id = unsafe { from_c(id) }.ok_or("id is NULL")?;
        v.delete(id).map_err(|e| e.to_string())
    }));
    match r {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_error(e);
            -1
        }
        Err(_) => {
            set_error("panic in vault delete".into());
            -1
        }
    }
}

/// Engine version string (static, do not free).
#[unsafe(no_mangle)]
pub extern "C" fn cf_engine_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

// ---------- behavioural ransomware detector (fed by the Windows service) ----------

/// Creates a ransomware detector with the default thresholds. Free with `cf_ransom_free`.
#[unsafe(no_mangle)]
pub extern "C" fn cf_ransom_new() -> *mut crate::ransomware::Detector {
    Box::into_raw(Box::new(crate::ransomware::Detector::new(
        crate::ransomware::Config::default(),
    )))
}

/// # Safety
/// `det` must come from `cf_ransom_new`; `event_json` must be a NUL-terminated JSON `FsEvent`.
///
/// Returns an `Alert` as JSON (free with `cf_string_free`) the first time the activity crosses the
/// threshold, NULL otherwise (or on a malformed event; see `cf_last_error`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_ransom_observe(
    det: *mut crate::ransomware::Detector,
    event_json: *const c_char,
) -> *mut c_char {
    if det.is_null() {
        set_error("NULL argument".into());
        return std::ptr::null_mut();
    }
    let Some(text) = (unsafe { from_c(event_json) }) else {
        set_error("event is not UTF-8".into());
        return std::ptr::null_mut();
    };
    let ev: crate::ransomware::FsEvent = match serde_json::from_str(text) {
        Ok(e) => e,
        Err(e) => {
            set_error(format!("event: {e}"));
            return std::ptr::null_mut();
        }
    };
    let d = unsafe { &mut *det };
    match d.observe(ev) {
        Some(a) => to_c(serde_json::to_string(&a).unwrap_or_default()),
        None => std::ptr::null_mut(),
    }
}

/// # Safety
/// `det` must come from `cf_ransom_new`. Forgets a process's window so it can alert again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_ransom_reset(det: *mut crate::ransomware::Detector, pid: u32) {
    if !det.is_null() {
        unsafe { &mut *det }.reset(pid);
    }
}

/// # Safety
/// `det` must come from `cf_ransom_new` and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cf_ransom_free(det: *mut crate::ransomware::Detector) {
    if !det.is_null() {
        drop(unsafe { Box::from_raw(det) });
    }
}

#[cfg(test)]
mod ransom_ffi_tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn observe_reports_mass_encryption_once() {
        let d = cf_ransom_new();
        let mut alert = None;
        for i in 0..25u64 {
            let path = format!("C:\\Users\\a\\Documents\\f{i}.docx");
            let write = serde_json::json!({"ts_ms": 1_000 + i * 100, "pid": 0, "process": "unknown",
                "path": path, "op": {"Write": {"entropy": 7.97, "existed": true}}});
            let rename = serde_json::json!({"ts_ms": 1_050 + i * 100, "pid": 0, "process": "unknown",
                "path": path, "op": {"Rename": {"to": format!("{path}.locked")}}});
            for ev in [write, rename] {
                let c = CString::new(ev.to_string()).unwrap();
                let r = unsafe { cf_ransom_observe(d, c.as_ptr()) };
                if !r.is_null() {
                    assert!(alert.is_none(), "alerts only once");
                    alert = Some(unsafe { CString::from_raw(r) }.into_string().unwrap());
                }
            }
        }
        let a: serde_json::Value = serde_json::from_str(alert.as_deref().unwrap()).unwrap();
        assert!(a["files_affected"].as_u64().unwrap() >= 20);
        let bad = CString::new("{not json").unwrap();
        assert!(unsafe { cf_ransom_observe(d, bad.as_ptr()) }.is_null());
        unsafe { cf_ransom_reset(d, 0) };
        unsafe { cf_ransom_free(d) };
    }
}
