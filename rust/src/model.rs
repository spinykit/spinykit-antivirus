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

pub const SCRIPT_DIM: u32 = 1 << 18;

/// Active feature indices of a script (sorted, no repeats): its words and how often they repeat, the pattern of its
/// punctuation, and its shape. The name and the type of the file are left out on purpose.
pub fn script_features(data: &[u8]) -> Vec<u32> {
    let text: Vec<u8> = data.iter().filter(|&&b| b != 0).map(u8::to_ascii_lowercase).collect(); // no zeros: UTF-16 reads as text
    let mut t: Vec<String> = vec![];
    let share = |f: &dyn Fn(&u8) -> bool| text.iter().filter(|b| f(b)).count() * 20 / text.len().max(1);
    let longest = text.split(|&b| b == b'\n').map(<[u8]>::len).max().unwrap_or(0);
    t.push(format!("size:{}", log2_bin(text.len())));
    t.push(format!("lines:{}", log2_bin(text.iter().filter(|&&b| b == b'\n').count())));
    t.push(format!("longest:{}", log2_bin(longest)));
    t.push(format!("longshare:{}", longest * 10 / text.len().max(1)));
    t.push(format!("digits:{}", share(&u8::is_ascii_digit)));
    t.push(format!("space:{}", share(&u8::is_ascii_whitespace)));
    t.push(format!("punct:{}", share(&u8::is_ascii_punctuation)));
    t.push(format!("high:{}", share(&|b| *b >= 0x80)));
    t.push(format!("entropy:{}", (entropy(&text) * 4.0) as u32));
    // a padded script hides its code at one of the ends
    let ends = if text.len() > 640 << 10 { [&text[..512 << 10], &text[text.len() - (128 << 10)..]] } else { [&text[..], &[]] };
    let mut words = std::collections::HashMap::<String, usize>::new();
    let mut grams = std::collections::HashSet::<[u8; 4]>::new();
    for part in ends {
        for w in part.split(|b| !b.is_ascii_alphanumeric() && *b != b'_' && *b != b'$').filter(|w| w.len() >= 2) {
            let mut word = String::new();
            for &b in w.iter().take(25) {
                let c = if b.is_ascii_digit() { '0' } else { b as char };
                if c != '0' || !word.ends_with('0') { word.push(c); }
            }
            if word.starts_with("_0x") { word.truncate(3); }
            if w.len() > 24 { word = format!("long{}", log2_bin(w.len())); }
            *words.entry(word).or_default() += 1;
        }
        // letters, digits, spaces and other alphabets each count as one sign, however many stand together
        let mut signs: Vec<u8> = part.iter().map(|&b| match b {
            b'a'..=b'z' | b'_' | b'$' => b'a', b'0'..=b'9' => b'0', b'\n' => b'\n', 0..=32 => b' ', 128.. => b'~', _ => b,
        }).collect();
        signs.dedup_by(|a, b| a == b && matches!(*a, b'a' | b'0' | b' ' | b'~'));
        grams.extend(signs.windows(4).map(|w| [w[0], w[1], w[2], w[3]]));
    }
    t.extend(words.iter().flat_map(|(w, n)| [format!("word:{w}"), format!("count:{w}:{}", log2_bin(*n))]));
    let grams = grams.iter().map(|g| fnv(fnv(0x811c_9dc5, b"signs:".iter().copied()), g.iter().copied()) % SCRIPT_DIM);
    let mut out: Vec<u32> = t.iter().map(|x| fnv(0x811c_9dc5, x.bytes()) % SCRIPT_DIM).chain(grams).collect();
    out.sort_unstable();
    out.dedup();
    out
}

pub const SCRIPT_VERDICT: &str = "Suspicious script: looks like malware to the trained model";

/// The trained model's word on a JavaScript or PowerShell file; other script types had too few clean examples to learn
/// from. script_model.bin (made by tools/model/train_script.py) holds one model for each of the two: bias and scale as f32,
/// then one signed byte per feature.
pub fn script_verdict(data: &[u8], ext: &str) -> Option<String> {
    const BOTH: &[u8] = include_bytes!("script_model.bin");
    if !matches!(ext, ".js" | ".jse" | ".ps1") || !(200..4 << 20).contains(&data.len()) {
        return None;
    }
    let (js, ps1) = BOTH.split_at(BOTH.len() / 2);
    let m = if ext == ".ps1" { ps1 } else { js };
    let num = |o: usize| f32::from_le_bytes(m[o..o + 4].try_into().unwrap());
    let found = script_features(data);
    let sum: i32 = found.iter().map(|&i| m[8 + i as usize] as i8 as i32).sum();
    (num(0) + num(4) * sum as f32 / (found.len() as f32).sqrt() > 0.0).then(|| SCRIPT_VERDICT.to_string())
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
fn the_script_model_tells_a_loader_from_a_library() {
    assert_eq!(include_bytes!("script_model.bin").len(), 2 * (8 + SCRIPT_DIM as usize));
    let page = include_bytes!("../../ui.html");
    assert_eq!(script_verdict(page, ".js"), None);
    let hidden = "var _0xab12 = _0xcd34(0x1f, 'k9Zp');".repeat(300);
    assert_eq!(script_verdict(hidden.as_bytes(), ".js").as_deref(), Some(SCRIPT_VERDICT));
    assert_eq!(script_verdict(hidden.as_bytes(), ".vbs"), None);
    assert_eq!(script_verdict(b"eval(x)", ".js"), None); // too short to judge
    let wide: Vec<u8> = page.iter().flat_map(|&b| [b, 0]).collect();
    assert_eq!(script_features(&wide), script_features(page)); // UTF-16 reads the same
}

#[test]
fn string_tokens_hash_like_the_trained_ones() {
    let fast = fnv(fnv(0x811c_9dc5, b"str:".iter().copied()), b"VirtualAlloc".iter().map(u8::to_ascii_lowercase)) % DIM;
    assert_eq!(fast, bucket("str:virtualalloc"));
}
