//! A small trained model that judges Windows programs no signature knows yet (what Norton/Kaspersky do with
//! machine learning). Features are hashed tokens (imports, section traits, strings, size buckets); the model is a
//! logistic regression trained offline on MalwareBazaar samples (features only, read in memory) and clean programs
//! from Windows, Program Files and developer tools. Weights: pe_model.txt.

use crate::engine::{Section, entropy, pe_anomalies, pe_dir, pe_imports, pe_sections};

pub const DIM: u32 = 1 << 16;

// FNV-1a: stable across builds, so trained weights keep matching
fn fnv(h: u32, bytes: impl Iterator<Item = u8>) -> u32 {
    bytes.fold(h, |h, b| (h ^ b as u32).wrapping_mul(0x0100_0193))
}

fn bucket(token: &str) -> u32 {
    fnv(0x811c_9dc5, token.bytes()) % DIM
}

fn log2_bin(n: usize) -> u32 {
    usize::BITS - n.leading_zeros()
}

/// Active feature indices of a Windows program (sorted, no repeats); empty for anything else.
pub fn features(data: &[u8]) -> Vec<u32> {
    let sections = pe_sections(data);
    if sections.is_empty() {
        return vec![];
    }
    features_of(data, &sections)
}

pub(crate) fn features_of(data: &[u8], sections: &[Section]) -> Vec<u32> {
    let mut t: Vec<String> = vec![];
    let u16at = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0);
    let pe = data.get(0x3C..0x40).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    let (machine, chars, opt) = (u16at(pe + 4), u16at(pe + 22), pe + 24);
    t.push(format!("machine:{machine:x}"));
    t.push(format!("dll:{}", chars & 0x2000 != 0));
    t.push(format!("subsystem:{}", u16at(opt + 68)));
    t.push(format!("dllchars:{:x}", u16at(opt + 70) & 0x4140)); // ASLR, NX, CFG
    t.push(format!("linker:{}", data.get(opt + 2).copied().unwrap_or(0)));
    t.push(format!("size:{}", log2_bin(data.len())));
    t.push(format!("nsections:{}", sections.len().min(12)));
    for i in [0, 2, 3, 5, 6, 9, 10, 14] {
        t.push(format!("dir{i}:{}", pe_dir(data, i).is_some()));
    }
    for s in sections {
        let e = if s.2.is_empty() { 0 } else { (entropy(s.2) * 2.0) as u32 };
        let flags = s.3 >> 29; // execute, read, write
        t.push(format!("sec:{}", s.0.to_lowercase()));
        t.push(format!("secflags:{}:{flags}", s.0.to_lowercase()));
        t.push(format!("secent:{flags}:{e}"));
        t.push(format!("secsize:{flags}:{}:{}", log2_bin(s.1 as usize), log2_bin(s.5 as usize)));
    }
    for (_, a) in pe_anomalies(data, sections) {
        t.push(format!("anomaly:{a}"));
    }
    let imports = pe_imports(data, sections);
    t.push(format!("nimports:{}", log2_bin(imports.len())));
    for i in &imports {
        t.push(format!("dllname:{}", i.split('!').next().unwrap_or("")));
        t.push(format!("import:{i}"));
    }
    // printable strings: commands, paths, registry keys, URLs and API names resolved at run time
    // not the signature block: certificate names would teach "signed = clean", and signed files are exempt anyway
    let end = pe_dir(data, 4).map_or(data.len(), |(o, _)| (o as usize).min(data.len())).min(8 << 20);
    let mut strs = vec![];
    for run in data[..end].split(|b| !(0x20..0x7f).contains(b)).filter(|r| r.len() >= 6) {
        for w in run.split(|b| !b.is_ascii_alphanumeric() && !b".\\_-".contains(b)).filter(|w| (4..=40).contains(&w.len())) {
            strs.push(fnv(fnv(0x811c_9dc5, b"str:".iter().copied()), w.iter().map(u8::to_ascii_lowercase)) % DIM); // = bucket("str:<w>"), no allocation
        }
        if strs.len() > 50_000 {
            break;
        }
    }
    let mut out: Vec<u32> = t.iter().map(|x| bucket(x)).chain(strs).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Weights in pe_model.txt: first line the bias and the reporting threshold, then "index weight" lines.
struct Model {
    bias: f32,
    threshold: f32,
    w: std::collections::HashMap<u32, f32>,
}

fn model() -> Option<&'static Model> {
    static M: std::sync::OnceLock<Option<Model>> = std::sync::OnceLock::new();
    M.get_or_init(|| {
        let mut lines = include_str!("pe_model.txt").lines();
        let mut head = lines.next()?.split_whitespace().map(|x| x.parse::<f32>());
        let (bias, threshold) = (head.next()?.ok()?, head.next()?.ok()?);
        let w = lines.filter_map(|l| {
            let (i, v) = l.split_once(' ')?;
            Some((i.parse().ok()?, v.parse().ok()?))
        }).collect();
        Some(Model { bias, threshold, w })
    }).as_ref()
}

/// Probability (0..1) that a program is malware, by the trained model; None without a model or for non-programs.
pub fn score(data: &[u8], sections: &[Section]) -> Option<f32> {
    let m = model()?;
    if sections.is_empty() || m.w.is_empty() {
        return None;
    }
    let z = m.bias + features_of(data, sections).iter().filter_map(|i| m.w.get(i)).sum::<f32>();
    Some(1.0 / (1.0 + (-z).exp()))
}

pub const VERDICT: &str = "Suspicious program: looks like malware to the trained model";

/// "Looks like malware to the trained model" when the score passes the calibrated threshold.
pub fn verdict(data: &[u8], sections: &[Section]) -> Option<String> {
    // the UPX stub looks the same in every packed program: clean ones (upx.exe itself) score 86-98%, packed malware 100%
    let upx = sections.iter().any(|s| s.0.starts_with("UPX"));
    let s = score(data, sections).filter(|&s| s >= model().map_or(2.0, |m| if upx { m.threshold.max(0.995) } else { m.threshold }))?;
    // an installer's front end is the same for every product made with it (malware uses NSIS a lot, so the model
    // learnt the stub); what it installs is unpacked and judged on its own
    let rsrc = pe_dir(data, 2).and_then(|(r, _)| sections.iter().find(|s| r >= s.4 && r < s.4 + s.5.max(s.1))).map_or(&[][..], |s| s.2);
    const NSIS: &[u8] = b"nsis.sf.net/NSIS_Error"; // in every NSIS stub's error text
    let wide: Vec<u8> = NSIS.iter().flat_map(|&b| [b, 0]).collect();
    if crate::bundles::installer(data, rsrc).is_some() || data.windows(NSIS.len()).any(|w| w == NSIS) || data.windows(wide.len()).any(|w| w == wide) {
        return None;
    }
    Some(format!("{VERDICT} ({:.0}%)", s * 100.0))
}

#[test]
fn model_loads_and_passes_an_unsigned_clean_program() {
    // this test binary: unsigned, built here, so never seen in training
    let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let s = score(&data, &pe_sections(&data)).expect("model loads");
    assert!(s < model().unwrap().threshold, "score {s}");
    assert!(score(b"not a program", &[]).is_none());
}

#[test]
fn string_tokens_hash_like_the_trained_ones() {
    let fast = fnv(fnv(0x811c_9dc5, b"str:".iter().copied()), b"VirtualAlloc".iter().map(u8::to_ascii_lowercase)) % DIM;
    assert_eq!(fast, bucket("str:virtualalloc"));
}
