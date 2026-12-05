//! Static PE feature vector, version 1.
//!
//! The layout is fixed for a given `FEATURE_VERSION`: models declare the version they were
//! trained on and the engine refuses a model whose version or dimension does not match. Any change
//! to the layout, the hashing or a transform must bump `FEATURE_VERSION`.
//!
//! The design follows the published EMBER feature families (byte histogram, byte/entropy
//! histogram, strings, general, header, sections, imports, exports, data directories) but it is
//! *not* EMBER-compatible: the parser (goblin), hashing (FNV-1a 64) and bucket sizes differ, so
//! EMBER-trained models cannot be used with it.
//!
//! Every value is a finite `f64`. Hashed buckets record which tokens of *this* file landed in them
//! so an explanation can name real imports or sections instead of bucket numbers.

use std::collections::BTreeMap;

pub const FEATURE_VERSION: u32 = 1;

const BYTE_HIST: usize = 256;
const ENTROPY_HIST: usize = 256;
const ENTROPY_WINDOW: usize = 2048;
const ENTROPY_STEP: usize = 1024;
const MIN_STRING: usize = 5;
const MACHINE_BUCKETS: usize = 8;
const SUBSYSTEM_BUCKETS: usize = 8;
const SECTION_BUCKETS: usize = 50;
const LIB_BUCKETS: usize = 256;
const FUNC_BUCKETS: usize = 1024;
const EXPORT_BUCKETS: usize = 128;

const SCN_CNT_CODE: u32 = 0x0000_0020;
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_READ: u32 = 0x4000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// One block of the vector, in order.
struct Block {
    name: &'static str,
    len: usize,
}

const BLOCKS: &[Block] = &[
    Block {
        name: "byte_hist",
        len: BYTE_HIST,
    },
    Block {
        name: "byte_entropy_hist",
        len: ENTROPY_HIST,
    },
    Block {
        name: "strings",
        len: STRING_SCALARS.len() + 96,
    },
    Block {
        name: "general",
        len: GENERAL.len(),
    },
    Block {
        name: "header",
        len: HEADER_SCALARS.len() + MACHINE_BUCKETS + 16 + SUBSYSTEM_BUCKETS + 16,
    },
    Block {
        name: "sections",
        len: SECTION_SCALARS.len() + 4 * SECTION_BUCKETS,
    },
    Block {
        name: "import_libs",
        len: LIB_BUCKETS,
    },
    Block {
        name: "import_funcs",
        len: FUNC_BUCKETS,
    },
    Block {
        name: "exports",
        len: EXPORT_BUCKETS,
    },
    Block {
        name: "data_dirs",
        len: 32,
    },
];

const STRING_SCALARS: &[&str] = &[
    "count",
    "avg_length",
    "printable_chars",
    "char_entropy",
    "paths",
    "urls",
    "registry",
    "mz",
];
const GENERAL: &[&str] = &[
    "is_pe",
    "file_size",
    "image_size",
    "has_debug",
    "exports",
    "imports",
    "has_relocations",
    "has_resources",
    "has_signature",
    "has_tls",
    "coff_symbols",
    "is_dll",
    "is_64bit",
    "is_dotnet",
    "has_rich_header",
];
const HEADER_SCALARS: &[&str] = &[
    "timestamp",
    "magic",
    "major_linker",
    "minor_linker",
    "major_image",
    "minor_image",
    "major_os",
    "minor_os",
    "major_subsystem",
    "minor_subsystem",
    "size_of_code",
    "size_of_init_data",
    "size_of_headers",
    "size_of_heap_commit",
    "size_of_stack_reserve",
    "checksum",
    "entry_rva",
    "section_alignment",
    "file_alignment",
];
const SECTION_SCALARS: &[&str] = &[
    "count",
    "zero_raw_size",
    "empty_name",
    "exec",
    "write",
    "write_exec",
    "entropy_max",
    "entropy_min",
    "entropy_mean",
    "entry_entropy",
    "entry_exec",
    "entry_write",
    "entry_read",
    "entry_code",
    "entry_outside",
    "overlay_size",
];

/// Total number of features in version 1.
pub fn dimension() -> usize {
    BLOCKS.iter().map(|b| b.len).sum()
}

fn offset(block: &str) -> usize {
    let mut o = 0;
    for b in BLOCKS {
        if b.name == block {
            return o;
        }
        o += b.len;
    }
    unreachable!("unknown block {block}")
}

/// Stable 64-bit FNV-1a; independent of Rust's randomised std hasher and easy to reproduce.
pub fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn bucket(token: &str, n: usize) -> usize {
    (fnv1a(token) % n as u64) as usize
}

/// Human-readable name of every feature index (hashed buckets are named by block and bucket).
pub fn feature_names() -> Vec<String> {
    let mut v = Vec::with_capacity(dimension());
    for i in 0..BYTE_HIST {
        v.push(format!("byte_hist[0x{i:02x}]"));
    }
    for h in 0..16 {
        for b in 0..16 {
            v.push(format!(
                "byte_entropy_hist[entropy_bin={h},high_nibble={b:x}]"
            ));
        }
    }
    v.extend(STRING_SCALARS.iter().map(|s| format!("strings.{s}")));
    for c in 0..96u8 {
        v.push(format!("strings.printable_dist[{:?}]", (c + 0x20) as char));
    }
    v.extend(GENERAL.iter().map(|s| format!("general.{s}")));
    v.extend(HEADER_SCALARS.iter().map(|s| format!("header.{s}")));
    v.extend((0..MACHINE_BUCKETS).map(|i| format!("header.machine#{i}")));
    v.extend((0..16).map(|i| format!("header.characteristics.bit{i}")));
    v.extend((0..SUBSYSTEM_BUCKETS).map(|i| format!("header.subsystem#{i}")));
    v.extend((0..16).map(|i| format!("header.dll_characteristics.bit{i}")));
    v.extend(SECTION_SCALARS.iter().map(|s| format!("sections.{s}")));
    for kind in ["raw_size", "entropy", "virtual_size", "entry_name"] {
        v.extend((0..SECTION_BUCKETS).map(|i| format!("sections.{kind}#{i}")));
    }
    v.extend((0..LIB_BUCKETS).map(|i| format!("imports.library#{i}")));
    v.extend((0..FUNC_BUCKETS).map(|i| format!("imports.function#{i}")));
    v.extend((0..EXPORT_BUCKETS).map(|i| format!("exports#{i}")));
    for i in 0..16 {
        v.push(format!("data_dir[{i}].size"));
        v.push(format!("data_dir[{i}].rva"));
    }
    debug_assert_eq!(v.len(), dimension());
    v
}

#[derive(Debug, Clone)]
pub struct Features {
    pub values: Vec<f64>,
    /// Hashed-bucket index -> tokens from this file that landed there (for explanations).
    pub tokens: BTreeMap<usize, Vec<String>>,
    pub is_pe: bool,
}

impl Features {
    fn new() -> Self {
        Self {
            values: vec![0.0; dimension()],
            tokens: BTreeMap::new(),
            is_pe: false,
        }
    }

    fn hashed(
        &mut self,
        block: &str,
        base: usize,
        n: usize,
        token: &str,
        label: String,
        value: f64,
    ) {
        let idx = offset(block) + base + bucket(token, n);
        self.values[idx] += value;
        let t = self.tokens.entry(idx).or_default();
        if !t.contains(&label) && t.len() < 8 {
            t.push(label);
        }
    }

    /// A name for feature `idx` that mentions this file's tokens when the feature is hashed.
    pub fn describe(&self, idx: usize, names: &[String]) -> String {
        match self.tokens.get(&idx) {
            Some(t) if !t.is_empty() => format!("{} ({})", names[idx], t.join(", ")),
            _ => names[idx].clone(),
        }
    }
}

/// Shannon entropy in bits per symbol of a histogram.
fn entropy_of(counts: &[u64], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let t = total as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / t;
            -p * p.log2()
        })
        .sum()
}

pub fn byte_entropy(data: &[u8]) -> f64 {
    let mut c = [0u64; 256];
    for &b in data {
        c[b as usize] += 1;
    }
    entropy_of(&c, data.len() as u64)
}

fn byte_hist(data: &[u8], out: &mut [f64]) {
    let mut c = [0u64; 256];
    for &b in data {
        c[b as usize] += 1;
    }
    if !data.is_empty() {
        let n = data.len() as f64;
        for i in 0..256 {
            out[i] = c[i] as f64 / n;
        }
    }
}

/// EMBER-style 2D histogram: for each 2 KiB window (1 KiB step), the entropy of its high nibbles
/// selects a row and the window's high-nibble counts are added to it. Normalised to sum to 1.
fn byte_entropy_hist(data: &[u8], out: &mut [f64]) {
    let mut acc = [[0u64; 16]; 16];
    let mut add = |w: &[u8]| {
        let mut c = [0u64; 16];
        for &b in w {
            c[(b >> 4) as usize] += 1;
        }
        // Entropy of 16 symbols is at most 4 bits; *2 spreads it over 8 of the 16 rows like EMBER.
        let h = entropy_of(&c, w.len() as u64) * 2.0;
        let row = (h as usize).min(15);
        for i in 0..16 {
            acc[row][i] += c[i];
        }
    };
    if data.is_empty() {
        return;
    }
    if data.len() < ENTROPY_WINDOW {
        add(data);
    } else {
        let mut start = 0;
        while start + ENTROPY_WINDOW <= data.len() {
            add(&data[start..start + ENTROPY_WINDOW]);
            start += ENTROPY_STEP;
        }
    }
    let total: u64 = acc.iter().flatten().sum();
    for r in 0..16 {
        for c in 0..16 {
            out[r * 16 + c] = acc[r][c] as f64 / total as f64;
        }
    }
}

fn strings(data: &[u8], out: &mut [f64]) {
    let mut count = 0u64;
    let mut total_len = 0u64;
    let mut dist = [0u64; 96];
    let (mut paths, mut urls, mut reg, mut mz) = (0u64, 0u64, 0u64, 0u64);
    let mut i = 0;
    while i < data.len() {
        let start = i;
        while i < data.len() && (0x20..0x7f).contains(&data[i]) {
            i += 1;
        }
        let run = &data[start..i];
        if run.len() >= MIN_STRING {
            count += 1;
            total_len += run.len() as u64;
            for &b in run {
                dist[(b - 0x20) as usize] += 1;
            }
            let lower = String::from_utf8_lossy(run).to_ascii_lowercase();
            paths += lower.matches("c:\\").count() as u64;
            urls += (lower.matches("http://").count() + lower.matches("https://").count()) as u64;
            reg += lower.matches("hkey_").count() as u64;
            mz += run.windows(2).filter(|w| w == b"MZ").count() as u64;
        }
        i += 1;
    }
    out[0] = count as f64;
    out[1] = if count > 0 {
        total_len as f64 / count as f64
    } else {
        0.0
    };
    out[2] = total_len as f64;
    out[3] = entropy_of(&dist, total_len);
    out[4] = paths as f64;
    out[5] = urls as f64;
    out[6] = reg as f64;
    out[7] = mz as f64;
    if total_len > 0 {
        for k in 0..96 {
            out[8 + k] = dist[k] as f64 / total_len as f64;
        }
    }
}

fn bits(v: u32, n: usize, out: &mut [f64]) {
    for (i, o) in out.iter_mut().take(n).enumerate() {
        *o = ((v >> i) & 1) as f64;
    }
}

/// Extracts the v1 vector. Non-PE input yields the format-independent blocks only (`is_pe=false`);
/// the engine only scores PE files.
pub fn extract(data: &[u8]) -> Features {
    let mut f = Features::new();
    byte_hist(data, &mut f.values[offset("byte_hist")..][..BYTE_HIST]);
    byte_entropy_hist(
        data,
        &mut f.values[offset("byte_entropy_hist")..][..ENTROPY_HIST],
    );
    strings(
        data,
        &mut f.values[offset("strings")..][..STRING_SCALARS.len() + 96],
    );

    let g = offset("general");
    f.values[g + 1] = data.len() as f64;
    let Ok(pe) = goblin::pe::PE::parse(data) else {
        return f;
    };
    f.is_pe = true;
    let coff = pe.header.coff_header;
    let opt = pe.header.optional_header;
    let dd = opt
        .map(|o| o.data_directories.data_directories)
        .unwrap_or([None; 16]);
    let dir_size = |i: usize| dd[i].map(|(_, d)| d.size).unwrap_or(0);

    let gv = &mut f.values[g..g + GENERAL.len()];
    gv[0] = 1.0;
    gv[2] = opt
        .map(|o| o.windows_fields.size_of_image as f64)
        .unwrap_or(0.0);
    gv[3] = pe.debug_data.is_some() as u8 as f64;
    gv[4] = pe.exports.len() as f64;
    gv[5] = pe.imports.len() as f64;
    gv[6] = (dir_size(5) > 0) as u8 as f64;
    gv[7] = (dir_size(2) > 0) as u8 as f64;
    gv[8] = (dir_size(4) > 0) as u8 as f64;
    gv[9] = (dir_size(9) > 0) as u8 as f64;
    gv[10] = coff.number_of_symbol_table as f64;
    gv[11] = pe.is_lib as u8 as f64;
    gv[12] = pe.is_64 as u8 as f64;
    gv[13] = (dir_size(14) > 0) as u8 as f64;
    gv[14] = pe.header.rich_header.is_some() as u8 as f64;

    let h = offset("header");
    let hv = &mut f.values[h..h + HEADER_SCALARS.len()];
    hv[0] = coff.time_date_stamp as f64;
    if let Some(o) = opt {
        let s = o.standard_fields;
        let w = o.windows_fields;
        hv[1] = s.magic as f64;
        hv[2] = s.major_linker_version as f64;
        hv[3] = s.minor_linker_version as f64;
        hv[4] = w.major_image_version as f64;
        hv[5] = w.minor_image_version as f64;
        hv[6] = w.major_operating_system_version as f64;
        hv[7] = w.minor_operating_system_version as f64;
        hv[8] = w.major_subsystem_version as f64;
        hv[9] = w.minor_subsystem_version as f64;
        hv[10] = s.size_of_code as f64;
        hv[11] = s.size_of_initialized_data as f64;
        hv[12] = w.size_of_headers as f64;
        hv[13] = w.size_of_heap_commit as f64;
        hv[14] = w.size_of_stack_reserve as f64;
        hv[15] = w.check_sum as f64;
        hv[16] = s.address_of_entry_point as f64;
        hv[17] = w.section_alignment as f64;
        hv[18] = w.file_alignment as f64;
    }
    let mut p = h + HEADER_SCALARS.len();
    f.hashed(
        "header",
        HEADER_SCALARS.len(),
        MACHINE_BUCKETS,
        &format!("machine:{:04x}", coff.machine),
        format!("machine 0x{:04x}", coff.machine),
        1.0,
    );
    p += MACHINE_BUCKETS;
    bits(coff.characteristics as u32, 16, &mut f.values[p..p + 16]);
    p += 16;
    if let Some(o) = opt {
        let sub = o.windows_fields.subsystem;
        f.hashed(
            "header",
            HEADER_SCALARS.len() + MACHINE_BUCKETS + 16,
            SUBSYSTEM_BUCKETS,
            &format!("subsystem:{sub}"),
            format!("subsystem {sub}"),
            1.0,
        );
        p += SUBSYSTEM_BUCKETS;
        bits(
            o.windows_fields.dll_characteristics as u32,
            16,
            &mut f.values[p..p + 16],
        );
    }

    // Sections
    let s0 = offset("sections");
    let entry = pe.entry as u64;
    let mut ent = Vec::new();
    let mut entry_found = false;
    let mut last_raw_end = 0u64;
    let names: Vec<(String, f64, f64, f64)> = pe
        .sections
        .iter()
        .map(|s| {
            let name = s.name().unwrap_or("").trim_end_matches('\0').to_string();
            let start = s.pointer_to_raw_data as usize;
            let end = start
                .saturating_add(s.size_of_raw_data as usize)
                .min(data.len());
            let raw = if start < end {
                &data[start..end]
            } else {
                &[][..]
            };
            let e = byte_entropy(raw);
            last_raw_end =
                last_raw_end.max(s.pointer_to_raw_data as u64 + s.size_of_raw_data as u64);
            (name, s.size_of_raw_data as f64, e, s.virtual_size as f64)
        })
        .collect();
    {
        let sv = &mut f.values[s0..s0 + SECTION_SCALARS.len()];
        sv[0] = pe.sections.len() as f64;
        sv[6] = 0.0;
        sv[7] = 0.0;
        for (s, (name, _, e, _)) in pe.sections.iter().zip(&names) {
            let ch = s.characteristics;
            let x = ch & SCN_MEM_EXECUTE != 0;
            let w = ch & SCN_MEM_WRITE != 0;
            sv[1] += (s.size_of_raw_data == 0) as u8 as f64;
            sv[2] += name.is_empty() as u8 as f64;
            sv[3] += x as u8 as f64;
            sv[4] += w as u8 as f64;
            sv[5] += (x && w) as u8 as f64;
            ent.push(*e);
            let va = s.virtual_address as u64;
            let vs = s.virtual_size.max(s.size_of_raw_data) as u64;
            if !entry_found && entry >= va && entry < va + vs {
                entry_found = true;
                sv[9] = *e;
                sv[10] = x as u8 as f64;
                sv[11] = w as u8 as f64;
                sv[12] = (ch & SCN_MEM_READ != 0) as u8 as f64;
                sv[13] = (ch & SCN_CNT_CODE != 0) as u8 as f64;
            }
        }
        if !ent.is_empty() {
            sv[6] = ent.iter().cloned().fold(f64::MIN, f64::max);
            sv[7] = ent.iter().cloned().fold(f64::MAX, f64::min);
            sv[8] = ent.iter().sum::<f64>() / ent.len() as f64;
        }
        sv[14] = (!entry_found && pe.entry != 0 && !pe.sections.is_empty()) as u8 as f64;
        // Bytes after the last section's raw data (overlay: installers, appended payloads, signatures).
        sv[15] = (data.len() as u64).saturating_sub(last_raw_end) as f64;
    }
    let base = SECTION_SCALARS.len();
    for (name, raw, e, vsz) in &names {
        let tok = format!("section:{name}");
        let label = format!("section '{name}'");
        f.hashed("sections", base, SECTION_BUCKETS, &tok, label.clone(), *raw);
        f.hashed(
            "sections",
            base + SECTION_BUCKETS,
            SECTION_BUCKETS,
            &tok,
            label.clone(),
            *e,
        );
        f.hashed(
            "sections",
            base + 2 * SECTION_BUCKETS,
            SECTION_BUCKETS,
            &tok,
            label,
            *vsz,
        );
    }
    if entry_found {
        let s = pe.sections.iter().position(|s| {
            let va = s.virtual_address as u64;
            entry >= va && entry < va + s.virtual_size.max(s.size_of_raw_data) as u64
        });
        if let Some(i) = s {
            let name = &names[i].0;
            f.hashed(
                "sections",
                base + 3 * SECTION_BUCKETS,
                SECTION_BUCKETS,
                &format!("section:{name}"),
                format!("entry in section '{name}'"),
                1.0,
            );
        }
    }

    // Imports and exports
    for lib in &pe.libraries {
        let l = lib.to_ascii_lowercase();
        f.hashed("import_libs", 0, LIB_BUCKETS, &l, l.clone(), 1.0);
    }
    for imp in &pe.imports {
        let l = imp.dll.to_ascii_lowercase();
        let func = if imp.name.starts_with("ORDINAL ") || imp.name.is_empty() {
            format!("ord{}", imp.ordinal)
        } else {
            imp.name.to_string()
        };
        let tok = format!("{l}:{func}");
        f.hashed("import_funcs", 0, FUNC_BUCKETS, &tok, tok.clone(), 1.0);
    }
    for e in &pe.exports {
        if let Some(n) = e.name {
            f.hashed("exports", 0, EXPORT_BUCKETS, n, format!("export {n}"), 1.0);
        }
    }
    let d0 = offset("data_dirs");
    for (i, entry) in dd.iter().enumerate() {
        if let Some((_, d)) = entry {
            f.values[d0 + 2 * i] = d.size as f64;
            f.values[d0 + 2 * i + 1] = d.virtual_address as f64;
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::heuristics::testpe;

    #[test]
    fn dimension_and_names_are_stable() {
        // Changing this number means the layout changed: bump FEATURE_VERSION.
        assert_eq!(dimension(), 2354);
        let names = feature_names();
        assert_eq!(names.len(), dimension());
        assert_eq!(names[0], "byte_hist[0x00]");
        assert_eq!(fnv1a("kernel32.dll"), fnv1a("kernel32.dll"));
        assert_eq!(fnv1a(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a("a"), 0xaf63_dc4c_8601_ec8c);
    }

    #[test]
    fn non_pe_has_only_generic_blocks() {
        let f = extract(b"hello world, this is not a PE file at all");
        assert!(!f.is_pe);
        assert!(f.values.iter().all(|v| v.is_finite()));
        let s: f64 = f.values[..256].iter().sum();
        assert!((s - 1.0).abs() < 1e-9);
        assert_eq!(f.values[offset("general")], 0.0);
        assert_eq!(f.values[offset("strings")], 1.0);
    }

    #[test]
    fn pe_features_reflect_structure() {
        let code = testpe::pseudo_random(4096, 7);
        let pe = testpe::build(
            &[
                (".text", 0x6000_0020, vec![0x90; 2048]),
                ("UPX1", 0xE000_0020, code),
            ],
            0x2000,
        );
        let f = extract(&pe);
        assert!(f.is_pe);
        let s0 = offset("sections");
        assert_eq!(f.values[s0], 2.0);
        assert_eq!(f.values[s0 + 5], 1.0, "one writable+executable section");
        assert!(f.values[s0 + 9] > 7.0, "entry section is high-entropy");
        assert_eq!(f.values[s0 + 11], 1.0, "entry section writable");
        let g = offset("general");
        assert_eq!(f.values[g], 1.0);
        assert_eq!(f.values[g + 12], 1.0, "PE32+");
        let names = feature_names();
        let described: Vec<String> = f.tokens.keys().map(|&i| f.describe(i, &names)).collect();
        assert!(
            described.iter().any(|d| d.contains("section 'UPX1'")),
            "{described:?}"
        );
        // Deterministic
        assert_eq!(extract(&pe).values, f.values);
    }
}
