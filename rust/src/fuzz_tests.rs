//! Every file the app opens may be made by an attacker. Harmless files of each kind are cut short and get bytes
//! changed, and a few are built to blow up; each must finish within a time and memory limit without a panic.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::engine::{self, Known, Sigs};
use crate::{bundles, docs, mail, store, sys, unpack};

/// Counts what each thread holds; above the thread's limit an allocation fails, so a memory bomb ends the test
/// run instead of taking the PC's memory.
struct Counting;
#[global_allocator]
static ALLOC: Counting = Counting;
thread_local! {
    static HELD: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
    static LIMIT: Cell<isize> = const { Cell::new(isize::MAX) };
}

fn count(n: isize) -> bool {
    HELD.try_with(|h| {
        let v = h.get() + n;
        if v > LIMIT.get() { return false }
        h.set(v);
        PEAK.set(PEAK.get().max(v));
        true
    }).unwrap_or(true)
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if count(l.size() as isize) { unsafe { System.alloc(l) } } else { std::ptr::null_mut() }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        count(-(l.size() as isize));
        unsafe { System.dealloc(p, l) }
    }
}

/// Runs `f` on a thread of its own: at most `mb` of memory and `secs` seconds.
pub fn guarded(what: &str, mb: isize, secs: u64, f: impl FnOnce() + Send + 'static) {
    let (tx, rx) = std::sync::mpsc::channel();
    let start = Instant::now();
    std::thread::spawn(move || {
        LIMIT.set(HELD.get() + 1500 * (1 << 20)); // hard stop
        f();
        let _ = tx.send(PEAK.get() >> 20);
    });
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(peak) => {
            println!("{what}: {:.1} s, {peak} MB", start.elapsed().as_secs_f32());
            assert!(peak <= mb, "{what}: {peak} MB, more than {mb}");
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("{what}: not done after {secs} s"),
        Err(_) => panic!("{what}: panicked"),
    }
}

pub fn no_sigs() -> Sigs {
    Sigs { known: Known::default(), rules: None, deep: vec![], norm: Some(yara_x::compile("rule n { condition: false }").unwrap()),
           member: None, clam: None, ver: "v1".into(), changed: vec![] }
}

/// Everything a scan does with a file's bytes.
pub fn check(data: &[u8], name: &str, sigs: &Sigs, scanner: &mut engine::Scanners) {
    engine::check_bytes(data, name, sigs, scanner);
    // also under the limits a scan does not reach for this file
    let _ = (mail::parts(data), docs::embedded(data), bundles::members(data), crate::script::injected(data));
}

fn damage(good: &[u8], cut: bool, rnd: &mut impl FnMut(usize) -> usize) -> Vec<u8> {
    let mut bad = good.to_vec();
    if cut {
        bad.truncate(rnd(good.len()));
        return bad;
    }
    for _ in 0..1 + rnd(4) {
        // sizes, offsets and counts live near the start or the end of most formats
        let at = match rnd(3) { 0 => rnd(good.len().min(600)), 1 => good.len() - 1 - rnd(good.len().min(600)), _ => rnd(good.len()) };
        match rnd(3) {
            0 => bad[at] = [0, 0xff, 0x7f, 0x80][rnd(4)],
            1 => bad[at] ^= 1 << rnd(8),
            _ => { let end = (at + 4).min(bad.len()); bad[at..end].fill([0, 0xff][rnd(2)]) }
        }
    }
    bad
}

/// The same with this PC's own files (folders in SPINY_SCAN, separated by ';'), in memory only: 25 of each kind,
/// 60 damaged copies each. Prints a file before it is tried, so the last line names one that ends the process.
#[test]
#[ignore]
fn damaged_real_files() {
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    let mut files = vec![];
    for dir in std::env::var("SPINY_SCAN").expect("SPINY_SCAN").split(';') {
        for e in walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.file_type().is_file()) {
            if !e.metadata().is_ok_and(|m| (64..400_000).contains(&m.len())) { continue }
            let n = kinds.entry(engine::ext_of(&e.path().to_string_lossy())).or_default();
            *n += 1;
            // every 7th, or the 25 would be neighbours that are all alike
            if *n % 7 == 1 && *n <= 25 * 7 { files.push(e.into_path()) }
        }
    }
    println!("{} files of {} kinds", files.len(), kinds.len());
    let mut failed = vec![];
    for (k, path) in files.into_iter().enumerate() {
        let Ok(good) = std::fs::read(&path) else { continue };
        let name = path.to_string_lossy().into_owned();
        println!("try {name}");
        let ok = std::panic::catch_unwind(|| guarded(&name.clone(), 400, 120, move || {
            let sigs = no_sigs();
            let mut scanner = engine::Scanners::new(&sigs);
            let mut x = 0x9e37_79b9u32 ^ (k as u32 + 1);
            let mut rnd = |n: usize| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as usize % n.max(1) };
            for i in 0..60 { check(&damage(&good, i % 5 == 0, &mut rnd), &name, &sigs, &mut scanner); }
        }));
        if ok.is_err() { failed.push(path) }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Scripts that nest as deep as their size allows, or repeat what a rule looks for.
#[test]
fn deep_and_repeated_scripts_are_bounded() {
    for (name, open, mid, close) in [("a.js", "(", "1", ")"), ("a.js", "[", "", "]"), ("a.js", "eval(", "1", ")"), ("a.js", "`${", "1", "}`"),
        ("a.ps1", "$(", "1", ")"), ("a.ps1", "-join('a','b')", "", ""), ("a.ps1", "[char]65+", "1", ""), ("a.vbs", "Chr(65)&", "1", ""),
        ("a.vbs", "Execute(", "1", ")"), ("a.bat", "%a:~0,1%", "", ""), ("a.bat", "^", "x", ""), ("a.bat", "set a=%a%%a%\r\n", "%a%", ""),
        ("a.html", "<div>", "", "</div>"), ("a.html", "<script>", "", "</script>"), ("a.rtf", "{\\rtf1{\\object", "", "}}")] {
        guarded(&format!("{name} {open}"), 600, 30, move || {
            let n = 1_000_000 / open.len();
            let data = [open.repeat(n), mid.into(), close.repeat(n)].concat();
            let sigs = no_sigs();
            check(data.as_bytes(), name, &sigs, &mut engine::Scanners::new(&sigs));
        });
    }
}

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    for (name, body) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(body).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn le(v: usize) -> [u8; 4] {
    (v as u32).to_le_bytes()
}

/// A cabinet: (type, data offset, blocks) of each folder, (size, offset, folder) of each file, then `data`, whose
/// offsets count from its own start.
pub(crate) fn cabinet(folders: &[(u16, usize, u16)], files: &[(usize, usize, u16)], data: &[u8]) -> Vec<u8> {
    let files_at = 36 + 8 * folders.len();
    let data_at = files_at + 18 * files.len();
    let mut c = b"MSCF\0\0\0\0".to_vec();
    c.extend([le(data_at + data.len()), le(0), le(files_at), le(0)].concat());
    c.extend([3, 1]);
    c.extend((folders.len() as u16).to_le_bytes());
    c.extend((files.len() as u16).to_le_bytes());
    c.extend([0; 6]);
    for (kind, at, blocks) in folders {
        c.extend(le(data_at + at));
        c.extend(blocks.to_le_bytes());
        c.extend(kind.to_le_bytes());
    }
    for (size, at, folder) in files {
        c.extend([le(*size), le(*at)].concat());
        c.extend(folder.to_le_bytes());
        c.extend([0; 6]);
        c.extend(b"x\0");
    }
    c.extend(data);
    c
}

/// One cabinet data block.
pub(crate) fn block(raw: &[u8], out: u16) -> Vec<u8> {
    [&[0; 4][..], &(raw.len() as u16).to_le_bytes(), &out.to_le_bytes(), raw].concat()
}

/// A UPX-packed 32-bit program that unpacks to `inner`.
fn upx_exe(inner: &[u8]) -> Vec<u8> {
    let packed = unpack::nrv2b_pack(inner, &[]);
    let mut pe = vec![0u8; 0x400];
    let mut put = |o: usize, v: &[u8]| pe[o..o + v.len()].copy_from_slice(v);
    put(0, b"MZ");
    put(0x3c, &le(0x40));
    put(0x40, b"PE\0\0\x4c\x01\x02\0");
    put(0x54, &[224, 0]);
    put(0x58, &[0x0b, 1]);
    put(0x58 + 28, &le(0x40_0000));
    for (i, (name, size)) in [("UPX0", 0), ("UPX1", packed.len())].iter().enumerate() {
        let s = 0x58 + 224 + 40 * i;
        put(s, name.as_bytes());
        put(s + 8, &[le(0x1000), le(0x1000 * (i + 1)), le(*size), le(0x400)].concat());
        put(s + 36, &le(0xE000_0060));
    }
    put(0x300, b"UPX!\x0d\x09\x02\x08");
    put(0x310, &[le(inner.len()), le(packed.len())].concat());
    [pe, packed].concat()
}

/// A harmless file of every kind the app takes apart.
fn samples() -> Vec<(&'static str, Vec<u8>)> {
    let script = b"@echo off\r\nset a=ec\r\n%a%ho hello %a:~0,1%\r\npowershell -enc ZQBjAGgAbwAgAGgAZQBsAGwAbwAgAHcAbwByAGwAZAA=\r\n";
    let text = b"hello world, this is a harmless file. ".repeat(20);
    let mail = [&b"From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n--XX\r\nContent-Type: text/html\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\r\n<html><!-- c -->a &#65; =3D b</html>\r\n--XX\r\nContent-Type: application/zip\r\nContent-Disposition: \
attachment; filename*=utf-8''a%20b.zip\r\nContent-Transfer-Encoding: base64\r\n\r\nUEsDBAoAAAAAAAAAAAA=\r\n--XX\r\nContent-Type: message/rfc822\r\n\r\n\
Subject: =?utf-8?B?aGk=?=\r\n\r\ninner\r\n--XX--\r\n"[..]].concat();
    let vbs = b"Dim TempTarget4049, B\r\nx = x & \"a\"\r\nSet o = CreateObject(decode(\"zz\"))\r\nMsgBox Chr(72+1) & StrReverse(\"olleh\")\r\n";
    let deflated = { let d = bundles::tests::deflate(&text); [&b"CK"[..], &d].concat() };
    let mut disks = crate::disk::tests::images("run.bat", script);
    let mut all = vec![
        ("a.zip", zip(&[("readme.txt", &text), ("in.zip", &zip(&[("a.bat", script)]))])),
        ("a.docm", zip(&[("word/document.xml", b"<w/>"), ("word/_rels/document.xml.rels", b"<Relationship Type=\"x/oleObject\" Target=\"http://x.example/a\" TargetMode=\"External\"/>"),
                         ("word/vbaProject.bin", &docs::tests::cfb(&[("Module1", b"Attribute VB_Name")])), ("word/embeddings/a.bin", &text), ("word/a.xml", b"{\\rtf1 hello}")])),
        ("a.doc", docs::tests::cfb(&[("WordDocument", &text), ("Big", &b"0123456789abcdef".repeat(400)), ("Workbook", b"\x09\x08\x04\0\0\0\0\0\x85\0\x06\0\0\0\0\0\0\x01")])),
        ("a.msi", docs::tests::cfb(&[("!_StringPool", &[0, 0, 0, 0, 3, 0, 1, 0, 3, 0, 1, 0]), ("!_StringData", b"actsrc"),
                                         ("!CustomAction", &[1, 0, 6, 0x80, 2, 0, 0, 0]), ("Binary.src", b"MsgBox 1")])),
        ("a.rtf", docs::tests::rtf_object("Package", &docs::tests::package("readme.txt", &text), " ")),
        ("a.html", docs::tests::smuggling_page(&b"PK\x03\x04 not really a zip ".repeat(40))),
        // named .bin: .iso and .cab go to Windows' tar.exe, a process for each variant
        ("iso.bin", docs::tests::udf(&[("readme.txt", &text)], &[("inner.txt", b"text")])),
        ("a.pdf", [&b"%PDF-1.4\n"[..], &docs::tests::flate_obj(3, "/Type/EmbeddedFile", &text), &docs::tests::flate_obj(4, "", b"/Page 1 /Font"),
                   b"6 0 obj<</Type/Page/A<</URI(http://www.example.com/a?x)>>>>endobj\n",
                   b"5 0 obj<</Type/Filespec/F(a.txt)/EF<</F 3 0 R>>>>endobj\n%%EOF"].concat()),
        ("a.lnk", docs::tests::lnk_file(r"C:\Windows\notepad.exe", "readme.txt")),
        ("a.eml", mail),
        ("a.bat", script.to_vec()),
        ("a.vbs", vbs.to_vec()),
        ("a.js", b"var a = String.fromCharCode(72, 0x65); new ActiveXObject('x'); x = x + \"a\";".to_vec()),
        ("a.cmd", b"@EcHo oFf\r\nsEt a=%b:~1,2%\r\nif exist a (echo (12-5),(-7+9))\r\n".to_vec()),
        ("py.exe", bundles::tests::pyinstaller_exe(b"print('hello')", &[("mod.util", b"code"), ("app", b"more code")])),
        ("a.asar", bundles::tests::asar_file(&[("main.js", b"console.log(1)"), ("lib/a.js", b"let x = 2")])),
        ("net.exe", bundles::tests::dotnet_exe(&[("App.dll", b"MZ app"), ("App.deps.json", b"{}")])),
        ("nsis.exe", bundles::tests::nsis_exe(&[b"script", b"MZ payload", b"text"])), ("lzma.exe", bundles::tests::nsis_lzma()), ("inno.exe", hex::decode(bundles::tests::INNO_67).unwrap()),
        ("cab.bin", cabinet(&[(1, 0, 1), (0, 8 + deflated.len(), 1), (0x1503, 0, 2)], &[(300, 0, 0), (100, 5, 1), (10, 0, 2)],
                          &[block(&deflated, text.len() as u16), block(&text, text.len() as u16)].concat())),
        ("upx.exe", upx_exe(&b"MZ program text \xe8\x01\x02\x03\x04 and more ".repeat(20))),
    ];
    all.append(&mut disks);
    all
}

#[test]
fn damaged_files_never_crash_or_hang() {
    for (k, (name, good)) in samples().into_iter().enumerate() {
        let parts = match name { // the samples are real enough to be taken apart, or this would test nothing
            "py.exe" | "a.asar" | "net.exe" | "nsis.exe" | "lzma.exe" | "inno.exe" | "cab.bin" => bundles::members(&good).map_or(0, |m| m.1.len()),
            "a.eml" => mail::parts(&good).len(),
            "a.doc" | "a.msi" => docs::ole_streams(&good).len(),
            "a.rtf" | "a.html" | "iso.bin" | "ntfs.vhdx" | "fat.vhd" | "exfat.vhd" | "bare.vhd" => docs::embedded(&good).1.len(),
            "upx.exe" => unpack::upx(&good, &engine::pe_sections(&good).iter().map(|s| (s.0.as_str(), s.2, s.4)).collect::<Vec<_>>()).map_or(0, |_| 1),
            _ => 1,
        };
        assert!(parts > 0, "{name} is not recognized");
        // the time limit covers all ~2000 variants of a kind; the memory limit holds for each, since the peak is kept
        guarded(name, 300, 120, move || {
            let sigs = no_sigs();
            let mut scanner = engine::Scanners::new(&sigs);
            check(&good, name, &sigs, &mut scanner);
            let mut x = 0x9e37_79b9u32 + k as u32; // the same variants on every run
            let mut rnd = |n: usize| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as usize % n.max(1) };
            for i in 0..2000 {
                check(&damage(&good, i % 5 == 0, &mut rnd), name, &sigs, &mut scanner);
            }
        });
    }
}

/// Small files whose parts all point at the same data, so each byte would count thousands of times.
#[test]
fn overlapping_parts_are_bounded() {
    let zeros = bundles::tests::zlib(&vec![0; 64 << 20]); // 64 KB
    // 3000 entries of a PyInstaller table, all the same archive with one 64 MB module
    guarded("pyinstaller", 400, 30, {
        let mut pyz = b"PYZ\0\0\0\0\0".to_vec();
        pyz.extend(((12 + zeros.len()) as u32).to_be_bytes());
        pyz.extend(&zeros);
        let entry = [&22u32.to_be_bytes()[..], &0u32.to_be_bytes(), &(pyz.len() as u32).to_be_bytes(), &(pyz.len() as u32).to_be_bytes(), &[0, b'z'], b"a\0\0\0"].concat();
        let toc = entry.repeat(3000);
        let mut cookie = b"MEI\x0c\x0b\x0a\x0b\x0e".to_vec();
        cookie.extend(((pyz.len() + toc.len() + 88) as u32).to_be_bytes());
        cookie.extend((pyz.len() as u32).to_be_bytes());
        cookie.extend((toc.len() as u32).to_be_bytes());
        cookie.resize(88, 0);
        let exe = [&b"MZ"[..], &pyz, &toc, &cookie].concat();
        move || { bundles::members(&exe); }
    });
    // 5000 files of a cabinet, all the same 32 MB
    guarded("cabinet files", 400, 30, {
        let c = cabinet(&[(0, 0, 600)], &vec![(32 << 20, 0, 0); 5000], &block(&vec![7; 60000], 60000).repeat(600));
        move || { bundles::members(&c); }
    });
    // 5000 LZX folders that announce 64 MB each and hold nothing
    guarded("cabinet lzx folders", 400, 30, {
        let c = cabinet(&vec![(0x1503, 0, 2000); 5000], &[(1, 0, 0)], &block(&[], 65535).repeat(2000));
        move || { bundles::members(&c); }
    });
    // MSZIP folders over the same blocks, one byte out of each
    guarded("cabinet mszip blocks", 400, 30, {
        let one = block(&[&b"CK"[..], &bundles::tests::deflate(b"x")].concat(), 1);
        let c = cabinet(&vec![(1, 0, 60000); 5000], &[(1, 0, 0)], &one.repeat(60000));
        move || { bundles::members(&c); }
    });
    // a program full of cabinets that each unpack to 32 MB and then list no usable file
    guarded("cabinets in a program", 400, 10, {
        let full = block(&[&b"CK"[..], &bundles::tests::deflate(&[0; 32768])].concat(), 32768);
        let c = cabinet(&[(1, 0, 1000)], &[(1, 99 << 20, 0)], &full.repeat(1000));
        let exe = [&b"MZ"[..], &c.repeat(300)].concat();
        move || { bundles::members(&exe); }
    });
    // a .NET bundle: 5000 files over one stream of empty deflate blocks (input to read, nothing out)
    guarded("dotnet bundle", 400, 30, {
        let mut exe = bundles::tests::dotnet_exe(&vec![("a", &b"x"[..]); 5000]);
        let header = u64::from_le_bytes(exe[1024..1032].try_into().unwrap()) as usize;
        let at = exe.len();
        exe.extend([0, 0, 0, 0xff, 0xff].repeat(2 << 20));
        let size = exe.len() - at;
        let mut p = header + 12 + 5 + 40;
        for _ in 0..5000 {
            exe[p..p + 8].copy_from_slice(&(at as u64).to_le_bytes());
            exe[p + 8..p + 16].copy_from_slice(&(1u64 << 20).to_le_bytes());
            exe[p + 16..p + 24].copy_from_slice(&(size as u64).to_le_bytes());
            p += 24 + 1 + 1 + 1;
        }
        move || { bundles::members(&exe); }
    });
    // an asar header with 30 million values
    guarded("asar header", 1000, 30, {
        let json = [&b"{\"files\":{},\"x\":["[..], &b"0,".repeat(30 << 20), b"0]}"].concat();
        let a = [&le(4)[..], &le(json.len() + 8), &le(json.len() + 4), &le(json.len()), &json].concat();
        move || { bundles::members(&a); }
    });
}

#[test]
fn mail_and_upx_worst_cases_are_bounded() {
    guarded("mail header lines", 500, 20, || { mail::parts(&b"a:\n".repeat(20 << 20)); });
    // a megabyte-long boundary that almost matches everywhere
    guarded("mail boundary", 500, 20, || {
        let m = [&b"Content-Type: multipart/mixed; boundary=\""[..], &vec![b'-'; 1 << 20], b"x\"\n\n", &vec![b'-'; 32 << 20]].concat();
        mail::parts(&m);
    });
    // attached messages in attached messages, 40 MB
    guarded("nested mail", 200, 20, || {
        let m = [b"Content-Type: message/rfc822\n\n".repeat(20), vec![b'a'; 40 << 20]].concat();
        mail::parts(&m);
    });
    // the unpacked end reads as 87,000 overlapping relocation lists
    guarded("upx relocations", 300, 10, || {
        let inner = [&[0; 16][..], &[0xf0, 4, 0].repeat(87_000), &[0]].concat();
        let exe = upx_exe(&inner);
        let s = engine::pe_sections(&exe);
        assert!(unpack::upx(&exe, &s.iter().map(|s| (s.0.as_str(), s.2, s.4)).collect::<Vec<_>>()).is_some());
    });
}

// --- quarantine, restore and Windows calls: nothing of the user's is lost, nothing of Windows is moved ---

struct Folder(PathBuf);
impl Drop for Folder {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

fn folder(name: &str) -> Folder {
    let d = std::env::temp_dir().join(format!("spiny-fuzz-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    Folder(d)
}

#[test]
fn quarantine_takes_nothing_out_of_windows() {
    let d = folder("windows");
    let windows = std::env::var("SystemRoot").unwrap();
    let link = d.0.join("Invoices");
    assert!(std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&windows)
        .stdout(std::process::Stdio::null()).status().unwrap().success());
    let q = d.0.join("q");
    for p in [link.join("win.ini"), Path::new(&windows).join("win.ini")] {
        let e = store::quarantine(&p.to_string_lossy(), "Test", &q).unwrap_err().to_string();
        assert!(e.contains("Windows folder"), "{e}");
        assert!(p.exists() && store::list_quarantine(&q).is_empty());
    }
    std::fs::remove_dir(&link).unwrap(); // the junction only
}

#[test]
fn quarantine_never_loses_a_file() {
    use std::os::windows::fs::OpenOptionsExt;
    let d = folder("lose");
    let (f, q) = (d.0.join("a.bin"), d.0.join("q"));
    std::fs::write(&f, b"body").unwrap();
    let shown = f.to_string_lossy().into_owned();
    // held open by another program: it stays, and no half item is left in quarantine
    let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(&f).unwrap();
    let e = store::quarantine(&shown, "Test", &q).unwrap_err().to_string();
    assert!(e.starts_with("Could not move a.bin"), "{e}");
    drop(held);
    assert!(f.exists() && std::fs::read_dir(&q).is_ok_and(|mut r| r.next().is_none()) | !q.exists());
    // our copy can't be written (here: a file where the folder should be): it stays
    std::fs::write(d.0.join("full"), b"").unwrap();
    assert!(store::quarantine(&shown, "Test", &d.0.join("full")).is_err() && f.exists());
    // once the file is gone the record is there, so a crash at any moment leaves one or the other
    let seen = std::thread::spawn({
        let (f, q) = (f.clone(), q.clone());
        move || { while f.exists() {} store::list_quarantine(&q).len() }
    });
    store::quarantine(&shown, "Test", &q).unwrap();
    assert_eq!(seen.join().unwrap(), 1);
}

#[test]
fn restore_never_overwrites() {
    let d = folder("restore");
    let (f, q) = (d.0.join("a.exe"), d.0.join("q"));
    let mut put = vec![];
    for body in ["one", "two", "three"] {
        std::fs::write(&f, body).unwrap();
        put.push(store::quarantine(&f.to_string_lossy(), "Test", &q).unwrap());
    }
    std::fs::write(&f, "mine").unwrap();
    for id in &put {
        store::restore(id, &q, &d.0.join("ignore.json")).unwrap();
    }
    let read = |n: &str| std::fs::read_to_string(d.0.join(n)).unwrap();
    assert_eq!([read("a.exe"), read("a (restored).exe"), read("a (restored 2).exe"), read("a (restored 3).exe")], ["mine", "one", "two", "three"]);
}

/// Windows allows names that are no valid Unicode; findings show them with U+FFFD.
#[test]
fn quarantine_finds_a_name_that_is_no_text() {
    use std::os::windows::ffi::OsStringExt;
    let d = folder("name");
    let f = d.0.join(std::ffi::OsString::from_wide(&[97, 0xd800, 46, 101, 120, 101]));
    std::fs::write(&f, b"body").unwrap();
    store::quarantine(&f.to_string_lossy(), "Test", &d.0.join("q")).unwrap();
    assert!(!f.exists());
}

#[test]
fn huge_download_mark_is_not_loaded() {
    let d = folder("motw");
    let f = d.0.join("a.exe");
    std::fs::write(&f, b"MZ").unwrap();
    let mark = [&b"[ZoneTransfer]\r\nZoneId=3\r\n"[..], &vec![b' '; 64 << 20]].concat();
    std::fs::write(format!("{}:Zone.Identifier", f.display()), mark).unwrap();
    guarded("download mark", 10, 20, move || assert!(sys::motw(&f).0));
}

#[test]
fn padded_command_line_and_deep_path_are_seen() {
    use std::os::windows::process::CommandExt;
    let d = folder("deep");
    let ping = std::env::var("SystemRoot").unwrap() + r"\System32\ping.exe";
    // the longest command line Windows takes; frozen from the start, so ping never reads it
    let mut child = std::process::Command::new(&ping).raw_arg("x".repeat(32_766 - ping.len() - 3)).creation_flags(4).spawn().unwrap();
    let line = sys::command_line(child.id());
    let _ = (child.kill(), child.wait());
    assert!(line.is_some_and(|l| l.len() > 32_700));

    let mut deep = std::fs::canonicalize(&d.0).unwrap();
    (0..12).for_each(|_| deep.push("d".repeat(100)));
    std::fs::create_dir_all(&deep).unwrap();
    deep.push("a.exe");
    std::fs::copy(&ping, &deep).unwrap();
    if let Ok(mut child) = std::process::Command::new(&deep).creation_flags(4).spawn() {
        let image = sys::image(child.id());
        let _ = (child.kill(), child.wait());
        assert!(image.is_some_and(|p| p.ends_with("a.exe")));
    } else {
        println!("Windows starts no program from a path this deep");
    }
}

#[test]
fn autostart_with_a_variable_comes_back_working() {
    use windows_sys::Win32::System::Registry::*;
    let key = format!(r"Software\SpinykitTest-expand-{}", std::process::id());
    sys::add_autostart("HKCU", &key, "x", r"%SystemRoot%\a.exe");
    let got = sys::reg_string(false, &key, "x"); // expands as Windows does: only if the type says so
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, sys::wide(&key).as_ptr()) };
    assert_eq!(got.unwrap(), std::env::var("SystemRoot").unwrap() + r"\a.exe");
}

#[test]
fn watcher_misses_nothing() {
    let (d, other) = (folder("watch"), folder("moved"));
    let (tx, rx) = crossbeam_channel::bounded(1); // nobody reads while the files are made, so the events pile up in Windows
    sys::watch(d.0.clone(), true, tx);
    let start = d.0.join("start");
    let end = Instant::now() + Duration::from_secs(20);
    while { std::fs::write(&start, b"x").unwrap(); rx.recv_timeout(Duration::from_millis(250)).is_err() } {
        assert!(Instant::now() < end, "the watcher did not start");
    }
    // a folder moved in is one event for Windows
    std::fs::create_dir_all(other.0.join("in/deep")).unwrap();
    std::fs::write(other.0.join("in/deep/a.exe"), b"MZ").unwrap();
    std::fs::rename(other.0.join("in"), d.0.join("in")).unwrap();
    let mut got = std::collections::HashSet::new();
    while let Ok(p) = rx.recv_timeout(Duration::from_secs(2)) {
        got.insert(p);
    }
    assert!(got.contains(&d.0.join(r"in\deep\a.exe")), "a folder moved in goes unseen");
    // more changes than the 64 KB event buffer holds
    let mut want: std::collections::HashSet<PathBuf> = std::thread::scope(|s| {
        let jobs: Vec<_> = (0..4).map(|t| { let d = &d.0; s.spawn(move || (0..1500).map(|i| {
            let p = d.join(format!("{}-{t}-{i}.exe", "n".repeat(180)));
            std::fs::write(&p, b"MZ").unwrap();
            p
        }).collect::<Vec<_>>()) }).collect();
        jobs.into_iter().flat_map(|j| j.join().unwrap()).collect()
    });
    while let Ok(p) = rx.recv_timeout(Duration::from_secs(5)) {
        want.remove(&p);
    }
    assert!(want.is_empty(), "{} files not reported, such as {}", want.len(), want.iter().next().unwrap().display());
}
