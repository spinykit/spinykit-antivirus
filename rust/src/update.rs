//! Downloads and loads signatures; the optional cloud check. HTTP goes through Windows' own curl.exe,
//! so the app needs no TLS library of its own.
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::engine::{Clam, Known, Sigs, build_clam_index};
use crate::store::{now, read_json, write_json};

const HASH_URLS: [&str; 2] = [
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt",
];
const YARA_RELEASE: &str = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest";
/// Known-bad browser extensions (malware, hijacked store extensions) collected from researchers' reports.
const EXTENSIONS_URL: &str = "https://raw.githubusercontent.com/mthcht/awesome-lists/main/Lists/Browser%20Extensions/browser_extensions_list.csv";
const CLOUD_URL: &str = "https://hashlookup.circl.lu/bulk/sha1";
pub const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
/// Built daily by .github/workflows/signatures.yml: hashes, compiled YARA rules, extension and URLhaus lists.
const BUNDLE_URL: &str = "https://github.com/spinykit/spinykit-antivirus/releases/download/signatures/signatures.zip.signed";
// MalwareBazaar's newest samples, refreshed hourly by the fresh.yml workflow: hours-old malware is caught by hash
// well before the next daily bundle
const FRESH_URL: &str = "https://github.com/spinykit/spinykit-antivirus/releases/download/signatures/fresh.txt.signed";
/// ClamAV's signatures are GPL-2.0, so they come as files of their own: clamav-<CLAM_FORMAT>.zip and .txt (its version).
const RELEASE_URL: &str = "https://github.com/spinykit/spinykit-antivirus/releases/download/signatures";
/// What compiled ClamAV rules depend on: "c13" is the converter's version, bump it when clamyara converts more or the
/// index changes; "y" is yara-x's. It is in the download's name, so an app never gets rules made for another version.
const CLAM_FORMAT: &str = "c13-y1.25.0";
const CLAM_INDEX: [&str; 5] = ["sha256.bin", "md5.bin", "sect.bin", "names.txt", "fp.txt"];
const BUNDLE_FILES: [&str; 5] = ["hashes.txt", "rules.yrx", "extended.yrx", "extensions.txt", "urlhaus.txt"];

/// Public half of the key the workflows sign with (tools/signing-key.sh makes the pair).
const SIGNING_KEY: &str = include_str!("bundle.pub.pem");

const BUNDLED_HASHES: &str = include_str!("../../hashes.txt");

pub fn fetch(url: &str, body: Option<&[u8]>) -> io::Result<Vec<u8>> {
    // a busy server's 5xx, twice more. Not curl's --retry: into a pipe it appends to what a broken try already sent
    let mut waits = [2, 5].iter();
    loop {
        match (fetch_within(url, body, &["--max-time", "300"]), waits.next()) {
            (Err(e), Some(s)) if e.to_string().contains("returned error: 5") => std::thread::sleep(std::time::Duration::from_secs(*s)),
            (r, _) => return r,
        }
    }
}

#[test]
fn a_busy_server_is_asked_again() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    let server = std::thread::spawn(move || for reply in ["503 Busy", "200 OK", "404 Gone"] {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.read(&mut [0; 4096]);
        write!(s, "HTTP/1.1 {reply}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi").unwrap();
    });
    assert_eq!(fetch(&url, None).unwrap(), b"hi");
    assert!(fetch(&url, None).is_err()); // a missing file is not asked for again
    server.join().unwrap();
}

fn fetch_within(url: &str, body: Option<&[u8]>, limits: &[&str]) -> io::Result<Vec<u8>> {
    use std::os::windows::process::CommandExt;
    let curl = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\curl.exe");
    let mut cmd = Command::new(curl);
    cmd.args(["-sSfL", "-A", "spinykit-antivirus"]).args(limits).arg(url).creation_flags(0x0800_0000)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    if body.is_some() {
        cmd.args(["-H", "Content-Type: application/json", "--data-binary", "@-"]).stdin(Stdio::piped());
    }
    let mut child = cmd.spawn()?;
    if let (Some(b), Some(mut stdin)) = (body, child.stdin.take()) {
        stdin.write_all(b)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("{url}: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(out.stdout)
}

/// Downloads a signed file: one line of hex (ECDSA P-256 over SHA-256, DER), then the content. Compiled rules hold
/// native code, so nothing from it is used before the signature checks out.
fn fetch_signed(url: &str) -> Result<Vec<u8>, String> {
    verified(fetch(url, None).map_err(|x| x.to_string())?, SIGNING_KEY)
}

fn verified(mut file: Vec<u8>, key: &str) -> Result<Vec<u8>, String> {
    use p256::{ecdsa::{Signature, VerifyingKey, signature::Verifier}, pkcs8::DecodePublicKey};
    let key = VerifyingKey::from_public_key_pem(key.trim()).map_err(|_| "this build has no signing key")?;
    let nl = file.iter().take(200).position(|b| *b == b'\n').ok_or("download is not signed")?;
    let sig = hex::decode(file[..nl].trim_ascii()).ok().and_then(|s| Signature::from_der(&s).ok()).ok_or("download is not signed")?;
    file.drain(..=nl);
    key.verify(&file, &sig).map_err(|_| "download has a wrong signature, not used")?;
    Ok(file)
}

/// Compiles YARA Forge one rule at a time, so the few rules YARA-X doesn't accept are skipped instead of
/// failing the whole set. Returns the rules and how many were skipped.
pub fn compile_rules(src: &str) -> (yara_x::Rules, usize) {
    let imports: Vec<&str> = src.lines().filter(|l| l.trim_start().starts_with("import ")).collect();
    let imports = imports.join("\n");
    let (mut chunks, mut cur) = (vec![], String::new());
    for line in src.lines().filter(|l| !l.trim_start().starts_with("import ")) {
        let t = line.trim_start();
        let starts = ["rule ", "private rule ", "global rule ", "global private rule "].iter().any(|k| t.starts_with(k));
        if starts && !cur.trim().is_empty() {
            chunks.push(std::mem::take(&mut cur));
        }
        cur.push_str(line);
        cur.push('\n');
    }
    chunks.push(cur);
    let mut compiler = yara_x::Compiler::new();
    compiler.relaxed_re_syntax(true);
    let chunks: Vec<String> = chunks.into_iter().filter(|c| c.contains("rule ")).collect();
    // batches of 500 are fast; a batch with a bad rule is retried one rule at a time
    // (rules of the batch that already went in fail again as duplicates, which is harmless)
    for batch in chunks.chunks(500) {
        if compiler.add_source(format!("{imports}\n{}", batch.concat()).as_str()).is_err() {
            for c in batch {
                let _ = compiler.add_source(format!("{imports}\n{c}").as_str());
            }
        }
    }
    let rules = compiler.build();
    let skipped = chunks.len().saturating_sub(rules.iter().len());
    (rules, skipped)
}

fn cvd_version(path: &Path) -> io::Result<String> {
    let mut head = [0u8; 100];
    std::fs::File::open(path)?.read_exact(&mut head)?;
    String::from_utf8_lossy(&head).split(':').nth(2).map(String::from).ok_or_else(|| io::Error::other("bad CVD header"))
}

/// Refreshes the ClamAV main/daily databases in <data>/clamav with Cisco's official `cvd` tool (cvdupdate) when
/// it is installed; other PCs get the ready ClamAV bundle (install_clam).
fn download_clam(dir: &Path) {
    let cvd = dir.join("clamav");
    let config = cvd.join("config.json");
    if !config.exists() {
        let mut set = Command::new("cvd");
        set.args(["config", "set", "-c"]).arg(&config).arg("-d").arg(&cvd).arg("-l").arg(cvd.join("logs"));
        crate::engine::run(&mut set, 30);
    }
    // only downloads what changed; ClamAV's servers allow their own tool
    crate::engine::run(Command::new("cvd").args(["update", "-c"]).arg(&config), 900);
}

/// Indexes the ClamAV main/daily databases in <data>/clamav into a new folder (the old one may still be mapped
/// by a running scan).
pub fn update_clam(dir: &Path) -> io::Result<(String, String, usize)> {
    let cvd = dir.join("clamav");
    let version = format!("{}-{}", cvd_version(&cvd.join("main.cvd"))?, cvd_version(&cvd.join("daily.cvd"))?);
    let folder = dir.join(format!("clam-{version}"));
    let count = if folder.join("names.txt").exists() {
        Clam::open(&folder)?.len()
    } else {
        let tmp = dir.join(format!("clam-{version}.tmp"));
        let _ = std::fs::remove_dir_all(&tmp);
        let n = build_clam_index(&cvd, &tmp)?;
        std::fs::rename(&tmp, &folder)?;
        n
    };
    Ok((folder.file_name().unwrap().to_string_lossy().into(), version, count))
}

/// Downloads the hash list, YARA Forge core/extended rules and ClamAV, validates them, then swaps them in atomically.
/// Every SHA-256 (64 hex digits) in a hash list or CSV, lowercase.
/// "<id>\t<name>" lines for the Chromium extensions the list calls malicious, compromised, phishing or deceptive.
/// Its "sensitive" rows (wallets, password managers) are real products it only watches, so they are left out.
pub fn bad_extensions(csv: &str) -> Vec<String> {
    let fields = |line: &str| -> Vec<String> {
        let (mut out, mut cur, mut quoted) = (vec![], String::new(), false);
        for c in line.chars() {
            match c {
                '"' => quoted = !quoted,
                ',' if !quoted => out.push(std::mem::take(&mut cur)),
                _ => cur.push(c),
            }
        }
        out.push(cur);
        out
    };
    let mut out: Vec<String> = csv.lines().skip(1).filter_map(|l| {
        let f = fields(l);
        let (name, id, kind) = (f.first()?, f.get(2)?, f.get(4)?);
        let chromium = id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b));
        let firefox = (id.contains('@') || (id.starts_with('{') && id.ends_with('}'))) && !id.contains([' ', '*', '\t']);
        ((chromium || firefox) && ["malicious", "compromised", "phishing", "deceptive"].contains(&kind.as_str()))
            .then(|| format!("{id}\t{}", name.replace(['\t', '\n'], " ")))
    }).collect();
    out.sort();
    out.dedup_by(|a, b| a.split('\t').next() == b.split('\t').next());
    out
}

fn sha256_tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_hexdigit()).filter(|h| h.len() == 64).map(str::to_lowercase).collect()
}

/// When the newest signatures were published ("Sat, 26 Dec 2026 12:58:38 GMT"): asks for the file's headers only, so
/// the app can say that there are new ones and leave the download to the user. None: offline.
pub fn published() -> Option<String> {
    last_modified(&String::from_utf8_lossy(&fetch_within(BUNDLE_URL, None, &["--head", "--max-time", "30"]).ok()?))
}

/// The date in the last answer's headers (the first ones are redirects).
fn last_modified(headers: &str) -> Option<String> {
    headers.lines().rev().filter_map(|l| l.split_once(':')).find(|(k, _)| k.eq_ignore_ascii_case("last-modified")).map(|(_, v)| v.trim().to_string())
}

#[test]
fn publishing_date_is_read_from_the_last_answer() {
    let h = "HTTP/1.1 302 Found\r\nLast-Modified: Mon, 01 Jan 2024 00:00:00 GMT\r\n\r\nHTTP/1.1 200 OK\r\nlast-modified: Sat, 26 Dec 2026 12:58:38 GMT\r\nETag: x\r\n\r\n";
    assert_eq!(last_modified(h).unwrap(), "Sat, 26 Dec 2026 12:58:38 GMT");
    assert!(last_modified("HTTP/1.1 200 OK\r\n\r\n").is_none());
}

/// Whether the ClamAV rules here were made for another version of the app, which can't use them.
pub fn other_format(meta: &Value) -> bool {
    meta["clam_body_ver"].as_str().is_some_and(|v| !v.ends_with(CLAM_FORMAT))
}

/// Downloads the hourly list of the newest malware hashes into fresh.txt. Ok(false): it hadn't changed.
pub fn update_fresh(dir: &Path) -> Result<bool, String> {
    let text = String::from_utf8_lossy(&fetch_signed(FRESH_URL)?).into_owned();
    let list = fresh_list(&text).ok_or("fresh hash list looks broken")?;
    if std::fs::read_to_string(dir.join("fresh.txt")).is_ok_and(|old| old == list) {
        return Ok(false);
    }
    let tmp = dir.join("fresh.txt.tmp");
    std::fs::write(&tmp, &list).map_err(|x| x.to_string())?;
    std::fs::rename(&tmp, dir.join("fresh.txt")).map_err(|x| x.to_string())?;
    let mut meta = read_json(&dir.join("version.json"));
    if meta.is_object() { // record it, so load_sigs notices if something else changes it
        meta["files"] = Value::Object(sig_file_hashes(dir));
        write_json(&dir.join("version.json"), &meta).map_err(|x| x.to_string())?;
    }
    Ok(true)
}

/// Only the SHA-256 hashes of a downloaded list; None for an error page or a truncated download.
fn fresh_list(text: &str) -> Option<String> {
    let hashes = sha256_tokens(text);
    (hashes.len() >= 300).then(|| hashes.join("\n") + "\n")
}

/// Tag of a newer app release on GitHub, if there is one.
pub fn newer_app() -> Option<String> {
    let r: Value = serde_json::from_slice(&fetch("https://api.github.com/repos/spinykit/spinykit-antivirus/releases/latest", None).ok()?).ok()?;
    let tag = r["tag_name"].as_str()?.to_string();
    newer(&tag, env!("CARGO_PKG_VERSION")).then_some(tag)
}

/// "v0.6.0" vs "0.5.0", compared number by number.
pub fn newer(tag: &str, current: &str) -> bool {
    let nums = |s: &str| s.trim_start_matches('v').split('.').map(|n| n.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>();
    nums(tag) > nums(current)
}

pub fn update_signatures(dir: &Path) -> Result<Value, String> {
    let e = |x: io::Error| x.to_string();
    std::fs::create_dir_all(dir).map_err(e)?;
    // a PC without ClamAV's cvdupdate takes the ready bundle (seconds, no 2 GB compile); building it here is the
    // fallback, and what the GitHub workflow does (SPINYKIT_BUILD)
    // a user's own abuse.ch key means: fetch everything here, straight from the sources, with that key
    let own_key = read_json(&dir.join("settings.json"))["abuse_key"].as_str().is_some_and(|k| !k.is_empty());
    let building = std::env::var_os("SPINYKIT_BUILD").is_some();
    let own_clam = building || Command::new("cvd").arg("--version").output().is_ok();
    if !own_clam && !own_key && install_bundle(dir).is_ok() {
        return Ok(add_clam(dir));
    }
    let mut hashes = std::collections::BTreeSet::from([EICAR.to_string()]);
    for url in HASH_URLS {
        hashes.extend(sha256_tokens(&String::from_utf8_lossy(&fetch(url, None).map_err(e)?)));
    }
    if hashes.len() < 10_000 {
        return Err(format!("Hash list looks broken ({} entries), kept the old one", hashes.len()));
    }
    // MalwareBazaar's export of the newest samples, when the owner saved a free abuse.ch Auth-Key; best effort
    if let Some(key) = read_json(&dir.join("settings.json"))["abuse_key"].as_str().filter(|k| !k.is_empty()) {
        if let Ok(csv) = fetch(&format!("https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"), None) {
            hashes.extend(sha256_tokens(&String::from_utf8_lossy(&csv)));
        } // an error message would carry the URL, so the key: not passed on
        // URLhaus: addresses that served malware in the last 30 days, to flag downloads by where they came from
        if let Ok(csv) = fetch(&format!("https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"), None) {
            let urls: std::collections::BTreeSet<String> = String::from_utf8_lossy(&csv).lines().filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split("\",\"").nth(2)).map(crate::engine::normal_url).collect();
            if urls.len() > 1000 {
                let _ = std::fs::write(dir.join("urlhaus.txt"), urls.into_iter().collect::<Vec<_>>().join("\n") + "\n");
            }
        }
    }
    // the source drops older entries over time; malware stays malware, so keep what we had (capped for RAM)
    let old = std::fs::read_to_string(dir.join("hashes.txt")).unwrap_or_default();
    let room = 400_000usize.saturating_sub(hashes.len());
    hashes.extend(sha256_tokens(&old).into_iter().take(room));

    let release: Value = serde_json::from_slice(&fetch(YARA_RELEASE, None).map_err(e)?).map_err(|x| x.to_string())?;
    let forge = |package: &str| -> Result<(yara_x::Rules, usize), String> {
        let zip_name = format!("yara-forge-rules-{package}.zip");
        let asset = release["assets"].as_array().into_iter().flatten()
            .find(|a| a["name"] == zip_name.as_str()).and_then(|a| a["browser_download_url"].as_str())
            .ok_or(format!("YARA Forge release has no {package} rules"))?;
        let mut z = zip::ZipArchive::new(io::Cursor::new(fetch(asset, None).map_err(e)?)).map_err(|x| x.to_string())?;
        let name = z.file_names().flatten().find(|n| n.ends_with(".yar")).ok_or("no .yar in YARA Forge zip")?.to_string();
        let mut src = String::new();
        z.by_name(&name).map_err(|x| x.to_string())?.read_to_string(&mut src).map_err(e)?;
        Ok(compile_rules(&src))
    };
    let (rules, skipped) = forge("core")?;
    if rules.iter().len() < 1000 {
        return Err(format!("Only {} YARA rules compiled, kept the old ones", rules.iter().len()));
    }
    // extended = core + ~2x more rules; manual scans use it instead of core (1 hit on 64k system files in testing)
    let extended = forge("extended").ok().filter(|(r, _)| r.iter().len() > rules.iter().len());
    // ClamAV body/logical signatures: a separate set, loaded only for manual scans (it needs ~800 MB of RAM)
    if own_clam { download_clam(dir) }

    let save = |name: &str, bytes: &[u8]| -> Result<(), String> {
        let tmp = dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, bytes).map_err(e)?;
        std::fs::rename(&tmp, dir.join(name)).map_err(e)
    };
    save("hashes.txt", (hashes.iter().cloned().collect::<Vec<_>>().join("\n") + "\n").as_bytes())?;
    save("rules.yrx", &seal(&rules)?)?;
    if let Ok(csv) = fetch(EXTENSIONS_URL, None) { // best effort: a failure keeps the previous list
        let list = bad_extensions(&String::from_utf8_lossy(&csv));
        if list.len() > 500 {
            save("extensions.txt", (list.join("\n") + "\n").as_bytes())?;
        }
    }
    if let Some((ext, _)) = &extended {
        save("extended.yrx", &seal(ext)?)?;
    }
    let clam_ver = cvd_version(&dir.join(r"clamav\main.cvd")).and_then(|m| Ok(format!("{m}-{}|{CLAM_FORMAT}", cvd_version(&dir.join(r"clamav\daily.cvd"))?)));
    let old_meta = read_json(&dir.join("version.json"));
    let clam = if !own_clam {
        Err(io::Error::other("no cvdupdate"))
    } else if clam_ver.as_ref().ok().is_some_and(|v| old_meta["clam_body_ver"] == v.as_str()) && body_parts(dir).0 > 0 {
        Err(io::Error::other("unchanged")) // same ClamAV databases as last time: keep the compiled parts
    } else {
        crate::clamyara::convert(&dir.join("clamav")).and_then(|(src, ok, total)| {
            save_body_rules(dir, &src).map_err(io::Error::other)?;
            Ok((ok, total))
        })
    };

    let mut meta = read_json(&dir.join("version.json"));
    if !meta.is_object() {
        meta = json!({});
    }
    meta["updated"] = json!(now());
    meta["files"] = Value::Object(sig_file_hashes(dir)); // load_sigs compares, so a changed rule file is noticed
    meta["rules"] = release["tag_name"].clone();
    meta["hashes"] = json!(hashes.len());
    meta["rules_skipped"] = json!(skipped);
    if let Some((ext, _)) = &extended {
        meta["rules_extended"] = json!(ext.iter().len());
    }
    if let (Ok((ok, total)), Ok(v)) = (clam, &clam_ver) {
        meta["clam_body"] = json!(ok);
        meta["clam_body_total"] = json!(total);
        meta["clam_body_ver"] = json!(v);
    }
    if own_clam { match update_clam(dir) {
        Ok((folder, version, count)) => {
            meta["clam_dir"] = json!(folder);
            meta["clam"] = json!(version);
            meta["clam_count"] = json!(count);
        }
        Err(x) => meta["clam_error"] = json!(x.to_string()), // keep the previous ClamAV index
    } }
    write_json(&dir.join("version.json"), &meta).map_err(e)?;
    if building && meta["clam_dir"].is_string() && meta["clam_body_ver"].is_string() {
        pack_clam(dir, &meta)?;
    }
    Ok(if own_clam { meta } else { add_clam(dir) })
}

/// Downloads the daily bundle and swaps its files in, only after the rules in it load.
fn install_bundle(dir: &Path) -> Result<Value, String> {
    let zip = fetch_signed(BUNDLE_URL)?;
    let mut z = zip::ZipArchive::new(io::Cursor::new(zip)).map_err(|x| x.to_string())?;
    let mut files = vec![];
    for name in BUNDLE_FILES {
        let Ok(mut f) = z.by_name(name) else { continue };
        let mut b = vec![];
        f.read_to_end(&mut b).map_err(|x| x.to_string())?;
        files.push((name, b));
    }
    let rules = files.iter().find(|(n, _)| *n == "rules.yrx").ok_or("bundle has no rules")?;
    yara_x::Rules::deserialize(unseal(rules.1.clone())).map_err(|x| format!("bundle rules don't load: {x}"))?;
    let mut info = String::new();
    z.by_name("version.json").map_err(|x| x.to_string())?.read_to_string(&mut info).map_err(|x| x.to_string())?;
    let info: Value = serde_json::from_str(&info).map_err(|x| x.to_string())?;
    for (name, b) in files {
        let tmp = dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, b).map_err(|x| x.to_string())?;
        std::fs::rename(&tmp, dir.join(name)).map_err(|x| x.to_string())?;
    }
    let mut meta = read_json(&dir.join("version.json"));
    if !meta.is_object() {
        meta = json!({});
    }
    for k in ["rules", "hashes", "rules_skipped", "rules_extended"] {
        meta[k] = info[k].clone();
    }
    meta["updated"] = json!(now());
    meta["files"] = Value::Object(sig_file_hashes(dir));
    write_json(&dir.join("version.json"), &meta).map_err(|x| x.to_string())?;
    Ok(meta)
}

/// Writes the ClamAV download, clamav-<CLAM_FORMAT>.zip and .txt, from what an update built (the GitHub workflow only).
fn pack_clam(dir: &Path, meta: &Value) -> Result<(), String> {
    let e = |x: io::Error| x.to_string();
    let ver = meta["clam_body_ver"].as_str().ok_or("no ClamAV rules")?;
    let index = dir.join(meta["clam_dir"].as_str().ok_or("no ClamAV index")?);
    let parts = body_parts(dir).0;
    let mut z = zip::ZipWriter::new(std::fs::File::create(dir.join(format!("clamav-{CLAM_FORMAT}.zip"))).map_err(e)?);
    let mut add = |name: &str, b: &[u8]| -> Result<(), String> {
        z.start_file(name, zip::write::SimpleFileOptions::default()).map_err(|x| x.to_string())?;
        z.write_all(b).map_err(e)
    };
    let mut cvd = std::fs::File::open(dir.join(r"clamav\main.cvd")).map_err(e)?;
    io::Seek::seek(&mut cvd, io::SeekFrom::Start(512)).map_err(e)?;
    let mut licence = vec![];
    tar::Archive::new(flate2::read::GzDecoder::new(cvd)).entries().map_err(e)?.flatten()
        .find(|f| f.path().is_ok_and(|p| p.ends_with("COPYING"))).ok_or("main.cvd has no licence")?.read_to_end(&mut licence).map_err(e)?;
    add("COPYING", &licence)?;
    add("SOURCE.txt", format!("ClamAV signatures {}, (C) Cisco Systems, Inc. and contributors, GNU GPL version 2 (see COPYING).\n\
        Changed by Spinykit: main.cvd and daily.cvd were converted to sorted hash tables and compiled YARA-X rules.\n\
        Source: the unchanged main.cvd and daily.cvd are next to this file at\n\
        https://github.com/spinykit/spinykit-antivirus/releases/tag/signatures (original: https://www.clamav.net),\n\
        the converter is rust/src/clamyara.rs and rust/src/engine.rs in https://github.com/spinykit/spinykit-antivirus\n",
        meta["clam"].as_str().unwrap_or("")).as_bytes())?;
    let mut info = json!({"parts": parts});
    for k in CLAM_META { info[k] = meta[k].clone() }
    add("version.json", info.to_string().as_bytes())?;
    for n in CLAM_INDEX {
        add(n, &std::fs::read(index.join(n)).map_err(e)?)?;
    }
    for n in clam_rule_files(parts) { // unsealed: scrambled bytes don't compress
        add(&n, &unseal(std::fs::read(dir.join(&n)).map_err(e)?))?;
    }
    z.finish().map_err(|x| x.to_string())?;
    std::fs::write(dir.join(format!("clamav-{CLAM_FORMAT}.txt")), ver).map_err(e)
}

const CLAM_META: [&str; 5] = ["clam", "clam_count", "clam_body", "clam_body_total", "clam_body_ver"];

fn clam_rule_files(parts: usize) -> Vec<String> {
    (0..parts).map(|i| format!("body-{i}.yrx")).chain(["text.yrx".into(), "member.yrx".into()]).collect()
}

/// install_clam, best effort: without the download, or offline, the PC keeps the ClamAV signatures it has.
fn add_clam(dir: &Path) -> Value {
    let got = install_clam(dir, RELEASE_URL, SIGNING_KEY);
    let _ = std::fs::remove_dir_all(dir.join("clamav-new"));
    let mut meta = read_json(&dir.join("version.json"));
    match got {
        Ok(_) => { meta.as_object_mut().map(|m| m.remove("clam_error")); }
        Err(x) => meta["clam_error"] = json!(x),
    }
    let _ = write_json(&dir.join("version.json"), &meta);
    meta
}

/// Downloads the ClamAV bundle when its version is new or our files are damaged. Everything is unpacked and loaded in
/// clamav-new first, then swapped in. Ok(false): nothing new.
fn install_clam(dir: &Path, base: &str, key: &str) -> Result<bool, String> {
    let e = |x: io::Error| x.to_string();
    // in memory only: other antivirus programs would take the unscrambled rules for malware on disk
    let get = |ext: &str| fetch_within(&format!("{base}/clamav-{CLAM_FORMAT}.{ext}.signed"), None,
        &["--max-time", "900", "--speed-time", "60", "--speed-limit", "1000", "--max-filesize", "400000000"]).map_err(e).and_then(|b| verified(b, key));
    let latest = String::from_utf8_lossy(&get("txt")?).trim().to_string();
    let mut meta = read_json(&dir.join("version.json"));
    if !meta.is_object() {
        meta = json!({});
    }
    let clam_files = || Value::Object(sig_file_hashes(dir).into_iter().filter(|(n, _)| n.starts_with("body-") || n == "text.yrx" || n == "member.yrx").collect());
    if meta["clam_body_ver"] == latest.as_str() && meta["clam_files"] == clam_files()
        && Clam::open(&dir.join(meta["clam_dir"].as_str().unwrap_or("-"))).is_ok_and(|c| meta["clam_count"] == c.len()) {
        return Ok(false);
    }
    let mut z = zip::ZipArchive::new(io::Cursor::new(get("zip")?)).map_err(|x| x.to_string())?;
    let mut read = |name: &str| -> Result<Vec<u8>, String> {
        const MAX: u64 = 500_000_000;
        let mut b = vec![];
        z.by_name(name).map_err(|x| format!("{name}: {x}"))?.take(MAX).read_to_end(&mut b).map_err(e)?;
        if b.len() as u64 == MAX { Err(format!("{name} is too big")) } else { Ok(b) }
    };
    let info: Value = serde_json::from_slice(&read("version.json")?).map_err(|x| x.to_string())?;
    let parts = info["parts"].as_u64().filter(|n| *n > 0).ok_or("ClamAV bundle has no rules")? as usize;
    let (stage, index) = (dir.join("clamav-new"), dir.join(r"clamav-new\index"));
    std::fs::create_dir_all(&index).map_err(e)?;
    for n in CLAM_INDEX {
        std::fs::write(index.join(n), read(n)?).map_err(e)?;
    }
    if info["clam_count"] != Clam::open(&index).map_err(e)?.len() {
        return Err("ClamAV index is damaged".into());
    }
    let names = clam_rule_files(parts);
    for n in &names {
        // written back from the loaded rules: if this processor can't run the bundle's native code, yara-x has just
        // compiled its own, which every scan would otherwise do again
        let rules = yara_x::Rules::deserialize(read(n)?).map_err(|x| format!("{n} doesn't load: {x}"))?;
        std::fs::write(stage.join(n), seal(&rules)?).map_err(e)?;
    }
    let folder = format!("clam-{}", (now() * 1000.0) as u64); // a new name each time: a running scan may have the old one mapped
    std::fs::rename(&index, dir.join(&folder)).map_err(e)?;
    let swapped = names.iter().try_for_each(|n| std::fs::rename(stage.join(n), dir.join(n)));
    if swapped.is_ok() {
        for i in parts.. { // fewer parts than last time: drop the rest
            if std::fs::remove_file(dir.join(format!("body-{i}.yrx"))).is_err() { break }
        }
        for k in CLAM_META { meta[k] = info[k].clone() }
        meta["clam_dir"] = json!(folder);
        meta["clam_files"] = clam_files();
    }
    meta["files"] = Value::Object(sig_file_hashes(dir)); // also after half a swap, or load_sigs would report malware
    write_json(&dir.join("version.json"), &meta).map_err(e)?;
    swapped.map(|_| true).map_err(e)
}

/// Whether the compiled ClamAV body rules (body-0.yrx, body-1.yrx, ...) are there.
pub fn has_body_rules(dir: &Path) -> bool {
    body_parts(dir).1 > 0
}

/// ClamAV body-rule parts on disk, and how many of them scans load: the user's RAM choice in Settings, else all.
pub fn body_parts(dir: &Path) -> (usize, usize) {
    let all = (0..).take_while(|i| dir.join(format!("body-{i}.yrx")).exists()).count();
    let chosen = read_json(&dir.join("settings.json"))["rule_parts"].as_u64();
    (all, chosen.map_or(all, |c| all.min(c as usize)))
}

/// About how much RAM (MB) a scan with `parts` body-rule parts takes, without its threads. Measured on 0.5.0.
pub fn scan_ram_mb(dir: &Path, parts: usize) -> u64 {
    let size = |n: String| std::fs::metadata(dir.join(n)).map_or(0, |m| m.len());
    let deep = if parts == 0 { 0 } else { size("extended.yrx".into()) + size("text.yrx".into()) + size("member.yrx".into()) };
    110 + (((deep + (0..parts).map(|i| size(format!("body-{i}.yrx"))).sum::<u64>()) * 5 / 2) >> 20)
}

/// Compiles converted ClamAV rules in parts of 70k, one after the other: one big compile needed ~6 GB of RAM, a
/// part needs a fraction. All parts are written first, then swapped in, so a failure keeps the old set.
pub fn save_body_rules(dir: &Path, src: &str) -> Result<(), String> {
    let imports = "import \"pe\"\n";
    // small sets of their own: HTML/mail/text rules scan only normalized text, Container rules only archive members
    let (lines, mut small): (Vec<&str>, Vec<&str>) = src.lines().filter(|l| l.starts_with("rule ")).partition(|l| l.starts_with("rule clam_"));
    for (prefix, file) in [("rule norm_", "text.yrx"), ("rule member_", "member.yrx")] {
        let (set, rest): (Vec<&str>, Vec<&str>) = small.into_iter().partition(|l| l.starts_with(prefix));
        small = rest;
        let (rules, _) = compile_rules(&format!("{imports}{}", set.iter().map(|l| format!("{l}\n")).collect::<String>()));
        std::fs::write(dir.join(file), seal(&rules)?).map_err(|x| x.to_string())?;
    }
    // rules that only match Windows programs go to parts of their own (nearly 9 of 10); the tag on a part's first rule
    // tells engine::programs_only to skip it for everything else. The others come first: a low RAM choice keeps them
    let (programs, rest): (Vec<&str>, Vec<&str>) = lines.into_iter()
        .partition(|l| l.rsplit_once(" condition: ").is_some_and(|(_, c)| c.starts_with("uint16(0) == 0x5A4D and ")));
    let chunks: Vec<(&[&str], &str)> = rest.chunks(70_000).map(|c| (c, " {")).chain(programs.chunks(70_000).map(|c| (c, " : mz {"))).collect();
    let parts = chunks.len();
    for (i, (part, open)) in chunks.into_iter().enumerate() {
        let text: String = part.iter().enumerate().map(|(k, l)| if k == 0 { l.replacen(" {", open, 1) } else { l.to_string() } + "\n").collect();
        let (rules, _) = compile_rules(&format!("{imports}{text}"));
        std::fs::write(dir.join(format!("body-{i}.yrx.tmp")), seal(&rules)?).map_err(|x| x.to_string())?;
    }
    for i in 0..parts {
        std::fs::rename(dir.join(format!("body-{i}.yrx.tmp")), dir.join(format!("body-{i}.yrx"))).map_err(|x| x.to_string())?;
    }
    for i in parts.. { // fewer parts than last time: drop the rest
        if std::fs::remove_file(dir.join(format!("body-{i}.yrx"))).is_err() { break }
    }
    let _ = std::fs::remove_file(dir.join("clam.yrx")); // the old single-file set
    Ok(())
}

const SEALED: &[u8] = b"SPKR2";

// XOR with a position-dependent key stream, 8 bytes per step (300 MB in well under a second); seals and unseals
pub fn scramble(b: &mut [u8]) {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for chunk in b.chunks_mut(8) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        for (c, k) in chunk.iter_mut().zip(x.to_le_bytes()) { *c ^= k }
    }
}

/// Compiled rules as written to disk: scrambled, because they hold malware strings verbatim and other antivirus
/// programs (Windows Defender) quarantine them otherwise. Not secrecy, only so no byte pattern matches.
pub(crate) fn seal(rules: &yara_x::Rules) -> Result<Vec<u8>, String> {
    let mut b = rules.serialize().map_err(|x| x.to_string())?;
    scramble(&mut b);
    Ok([SEALED, &b].concat())
}

fn unseal(mut b: Vec<u8>) -> Vec<u8> {
    if b.starts_with(SEALED) {
        b.drain(..SEALED.len());
        scramble(&mut b);
    }
    b // older, unsealed files load as they are
}

/// `deep` also loads the ClamAV body/logical rules (manual scans only).
/// SHA-256 of every signature file we wrote: hashes.txt and the compiled rules.
pub fn sig_file_hashes(dir: &Path) -> serde_json::Map<String, Value> {
    use sha2::Digest;
    let mut out = serde_json::Map::new();
    for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let n = f.file_name().to_string_lossy().to_string();
        if (n == "hashes.txt" || n == "fresh.txt" || n == "extensions.txt" || n.ends_with(".yrx")) && let Ok(b) = std::fs::read(f.path()) {
            out.insert(n, json!(hex::encode(sha2::Sha256::digest(&b))));
        }
    }
    out
}

pub fn load_sigs(dir: &Path, deep: bool) -> Sigs {
    use sha2::Digest;
    let (all, parts) = body_parts(dir);
    // ClamAV's body rules need ~800 MB; on a PC short of memory scan with the rest instead of pushing it into swap
    let deep = deep && (all == 0 || parts > 0) && crate::sys::free_ram_mb() >= scan_ram_mb(dir, parts) + 400;
    let meta = read_json(&dir.join("version.json"));
    // files the last update recorded: missing or different ones mean something changed them (malware blinding us)
    let want = meta["files"].as_object().cloned().unwrap_or_default();
    let changed = std::cell::RefCell::new(want.keys().filter(|n| !dir.join(n.as_str()).exists()).cloned().collect::<Vec<_>>());
    let check = |name: &str, b: &[u8]| {
        if want.get(name).and_then(Value::as_str).is_some_and(|h| h != hex::encode(sha2::Sha256::digest(b))) {
            changed.borrow_mut().push(name.to_string());
        }
    };
    let hashes = std::fs::read(dir.join("hashes.txt")).ok();
    if let Some(b) = &hashes { check("hashes.txt", b) }
    if let Ok(b) = std::fs::read(dir.join("extensions.txt")) { check("extensions.txt", &b) } // read by the quick scan
    let fresh = std::fs::read(dir.join("fresh.txt")).unwrap_or_default();
    if !fresh.is_empty() { check("fresh.txt", &fresh) }
    let known = Known::parse(&(hashes.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_else(|| BUNDLED_HASHES.into())
        + "\n" + &String::from_utf8_lossy(&fresh)));
    let load = |name: &str| match std::fs::read(dir.join(name)).inspect(|b| check(name, b)).map(|b| yara_x::Rules::deserialize(&unseal(b))) {
        Ok(Ok(r)) => Some(r),
        Ok(Err(e)) => { eprintln!("{name}: {e}"); None }
        Err(e) => { eprintln!("{name}: {e}"); None }
    };
    // manual scans: YARA Forge extended (a superset of core) when it was downloaded
    let rules = if deep && dir.join("extended.yrx").exists() { load("extended.yrx") } else { load("rules.yrx") };
    let deep: Vec<yara_x::Rules> = if deep { (0..parts).filter_map(|i| load(&format!("body-{i}.yrx"))).collect() } else { vec![] };
    let folder = dir.join(meta["clam_dir"].as_str().unwrap_or("-"));
    for old in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let n = old.file_name().to_string_lossy().to_string();
        // a fresh one may be the index an update running now has not recorded yet
        let done = old.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|a| a.as_secs() > 3600));
        if n.starts_with("clam-") && old.path() != folder && done {
            let _ = std::fs::remove_dir_all(old.path()); // leftovers from earlier updates; may fail while mapped
        }
    }
    let clam = Clam::open(&folder).ok();
    let ver = format!("{}|{}", meta["rules"].as_str().unwrap_or(""), if clam.is_some() { meta["clam"].as_str().unwrap_or("") } else { "" });
    let ver = if deep.is_empty() { ver } else if parts < all { format!("{ver}|deep{parts}") } else { ver + "|deep" } + "|b15"; // b6: behaviour.yar, script rules, normalized-text rules and program model version, bump on change // cached hits from a lighter scan don't count
    let (norm, member) = if deep.is_empty() { (None, None) } else { (load("text.yrx"), load("member.yrx")) };
    let changed = changed.into_inner();
    Sigs { known, rules, deep, norm, member, clam, ver, changed }
}

#[test]
fn fresh_list_keeps_only_hashes_and_refuses_short_lists() {
    let csv: String = (0..300).map(|i| format!("\"2026-12-08\", \"{i:064x}\", \"md5\"\n")).collect();
    let list = fresh_list(&csv).unwrap();
    assert_eq!(list.lines().count(), 300);
    assert!(list.starts_with(&format!("{:064x}\n", 0)));
    assert!(fresh_list("<html>rate limited</html>").is_none());
    assert!(fresh_list(&csv[..csv.len() / 2]).is_none());
}

#[test]
fn program_rules_run_on_programs_only() {
    let d = std::env::temp_dir().join(format!("spinykit-split-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    save_body_rules(&d, "rule clam_1 { meta: clam = \"Any\" strings: $s0 = \"needle\" condition: true and ($s0) }\n\
        rule clam_2 { meta: clam = \"Exe\" strings: $s0 = \"needle\" condition: uint16(0) == 0x5A4D and ($s0) }\n").unwrap();
    let sigs = load_sigs(&d, true);
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(sigs.deep.len(), 2);
    assert_eq!(sigs.deep[0].iter().next().unwrap().tags().len(), 0, "rules for every file come first");
    let mut s = crate::engine::Scanners::new(&sigs);
    let mut names = |data: &[u8]| { let mut v: Vec<_> = crate::engine::engine_hits(data, ".exe", &sigs, &mut s).into_iter().filter(|h| h.starts_with("ClamAV")).collect(); v.sort(); v };
    assert_eq!(names(b"MZ a needle"), ["ClamAV: Any", "ClamAV: Exe"]);
    assert_eq!(names(b"no needle"), ["ClamAV: Any"]);
}

#[test]
fn ram_choice_limits_the_body_rules() {
    let d = std::env::temp_dir().join(format!("spinykit-parts-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    for i in 0..3 { std::fs::write(d.join(format!("body-{i}.yrx")), vec![0; 4 << 20]).unwrap() }
    let set = |v: &str| { std::fs::write(d.join("settings.json"), v).unwrap(); body_parts(&d) };
    let got = [set("{}"), set(r#"{"rule_parts":2}"#), set(r#"{"rule_parts":0}"#), set(r#"{"rule_parts":9}"#)];
    let ram: Vec<u64> = (0..=3).map(|n| scan_ram_mb(&d, n)).collect();
    std::fs::remove_dir_all(&d).unwrap();
    assert_eq!(got, [(3, 3), (3, 2), (3, 0), (3, 3)]);
    assert!(ram.is_sorted_by(|a, b| a < b));
}

#[test]
fn only_correctly_signed_downloads_are_used() {
    // made with the commands the workflows run (openssl dgst -sha256 -sign | xxd -p), throwaway key
    const KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvlGhF/gf3lU6xLl19rRxkg0pykJM\nh3XaVmJaLcsf3IfHEd3dkHR98bIWMadN48GlsAf6h8MhPD3FZdreSsIJ9g==\n-----END PUBLIC KEY-----";
    let signed = b"304502206084bd2e86bed4451767099d5f48fe6b610d6fc4443da347327bfa7742f44a4d022100a9922226528f5849bccc2d2d8a0001543f8ddf2169389160dc4bb98fde934c96\nhello rules".to_vec();
    assert_eq!(verified(signed.clone(), KEY).unwrap(), b"hello rules");
    let mut changed = signed.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(verified(changed, KEY).unwrap_err().contains("wrong signature"));
    assert!(verified(b"PK\x03\x04 plain zip\n...".to_vec(), KEY).unwrap_err().contains("not signed"));
    assert!(verified(vec![], KEY).is_err());
    assert!(verified(signed, "").is_err()); // no key in the build: nothing passes
}

#[test]
#[ignore] // network: downloads the real hourly list into a throwaway folder
fn fresh_list_downloads_and_loads() {
    let dir = std::env::temp_dir().join("spinykit-fresh-test");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(update_fresh(&dir), Ok(true));
    assert_eq!(update_fresh(&dir), Ok(false));
    let first = std::fs::read_to_string(dir.join("fresh.txt")).unwrap().lines().next().unwrap().to_string();
    assert!(load_sigs(&dir, false).known.get(&first).is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Asks CIRCL hashlookup about SHA-1 hashes (only hashes are sent). Returns {sha1: source that flags it}.
pub fn cloud_lookup(sha1s: &[String]) -> io::Result<HashMap<String, String>> {
    let mut bad = HashMap::new();
    for chunk in sha1s.chunks(500) {
        let body = json!({"hashes": chunk}).to_string();
        let reply: Value = serde_json::from_slice(&fetch(CLOUD_URL, Some(body.as_bytes()))?).map_err(io::Error::other)?;
        for entry in reply.as_array().into_iter().flatten() {
            if let (Some(src), Some(sha1)) = (entry.get("KnownMalicious"), entry["SHA-1"].as_str()) {
                if !src.is_null() && src != false {
                    bad.insert(sha1.to_lowercase(), src.as_str().map_or_else(|| src.to_string(), String::from));
                }
            }
        }
    }
    Ok(bad)
}

#[cfg(test)]
mod seal_tests {
    #[test]
    fn rule_files_hide_their_strings_and_load_back() {
        let rules = yara_x::compile(r#"rule t { strings: $a = "EVIL_MARKER_STRING" condition: $a }"#).unwrap();
        let sealed = super::seal(&rules).unwrap();
        assert!(!sealed.windows(18).any(|w| w == b"EVIL_MARKER_STRING"));
        let back = yara_x::Rules::deserialize(super::unseal(sealed)).unwrap();
        assert_eq!(yara_x::Scanner::new(&back).scan(b"xx EVIL_MARKER_STRING").unwrap().matching_rules().count(), 1);
        // files written before sealing still load
        assert!(yara_x::Rules::deserialize(super::unseal(rules.serialize().unwrap())).is_ok());
    }
}

#[cfg(test)]
mod hash_list_tests {
    #[test]
    fn sha256_from_lists_and_csv() {
        let a = "a".repeat(64);
        let csv = format!("# header\n\"2026-11-28 10:00:00\",\"{}\",\"{}\",\"{}\"\n", "B".repeat(64), "c".repeat(32), "d".repeat(40));
        assert_eq!(super::sha256_tokens(&format!("{a}\n{a}f\n")), [a.clone()]); // 65 digits: not a SHA-256
        assert_eq!(super::sha256_tokens(&csv), ["b".repeat(64)]);
    }
}

#[cfg(test)]
mod clam_bundle_tests {
    use super::*;
    use p256::{ecdsa::{Signature, SigningKey, signature::Signer}, pkcs8::{EncodePublicKey, LineEnding}};

    fn key(seed: u8) -> SigningKey { SigningKey::from_slice(&[seed; 32]).unwrap() }

    /// What tools/sign.sh writes.
    fn sign(from: &Path, to: &Path, k: &SigningKey) {
        let b = std::fs::read(from).unwrap();
        let sig: Signature = k.sign(&b);
        std::fs::write(to, [hex::encode(sig.to_der()).as_bytes(), b"\n", &b].concat()).unwrap();
    }

    /// A build folder like the workflow's, packed: one hash and one body rule, both called `name`.
    fn build(root: &Path, version: &str, name: &str) -> PathBuf {
        let d = root.join(format!("build-{version}"));
        std::fs::create_dir_all(d.join("clamav")).unwrap();
        for cvd in ["main.cvd", "daily.cvd"] {
            let mut tb = tar::Builder::new(flate2::write::GzEncoder::new(vec![], flate2::Compression::fast()));
            for (n, text) in [("COPYING", "GPL 2".to_string()), ("main.hdb", format!("{}:4:{name}\n", "ab".repeat(16)))] {
                let mut h = tar::Header::new_gnu();
                h.set_size(text.len() as u64);
                tb.append_data(&mut h, n, text.as_bytes()).unwrap();
            }
            let mut raw = format!("ClamAV-VDB:x:{version}:").into_bytes();
            raw.resize(512, b' ');
            raw.extend(tb.into_inner().unwrap().finish().unwrap());
            std::fs::write(d.join("clamav").join(cvd), raw).unwrap();
        }
        save_body_rules(&d, &format!("rule clam_1 {{ meta: clam = \"{name}\" strings: $s0 = \"needle\" condition: $s0 }}\n")).unwrap();
        let (folder, clam, count) = update_clam(&d).unwrap();
        pack_clam(&d, &json!({"clam_dir": folder, "clam": clam, "clam_count": count, "clam_body": 1, "clam_body_total": 1,
            "clam_body_ver": format!("{clam}|{CLAM_FORMAT}")})).unwrap();
        d
    }

    fn asset(ext: &str) -> String { format!("clamav-{CLAM_FORMAT}.{ext}") }

    struct Release { root: PathBuf, user: PathBuf, url: String, pem: String }

    impl Release {
        fn new(test: &str) -> Release {
            let root = std::env::temp_dir().join(format!("spinykit-clam-{test}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            for d in ["user", "release"] { std::fs::create_dir_all(root.join(d)).unwrap() }
            Release { user: root.join("user"), url: format!("file:///{}", root.join("release").display().to_string().replace('\\', "/")),
                pem: key(7).verifying_key().to_public_key_pem(LineEnding::LF).unwrap(), root }
        }
        fn file(&self, ext: &str) -> PathBuf { self.root.join("release").join(asset(ext) + ".signed") }
        fn publish(&self, version: &str, name: &str, k: &SigningKey) {
            let d = build(&self.root, version, name);
            for ext in ["txt", "zip"] { sign(&d.join(asset(ext)), &self.file(ext), k) }
        }
        fn install(&self) -> Result<bool, String> { install_clam(&self.user, &self.url, &self.pem) }
        /// Names found by body rule and by hash index, and that nothing counts as tampered with.
        fn finds(&self) -> Vec<String> {
            let s = load_sigs(&self.user, true);
            assert!(s.changed.is_empty());
            let mut hits = crate::engine::engine_hits(b"MZ a needle", ".exe", &s, &mut crate::engine::Scanners::new(&s));
            hits.retain(|h| h.starts_with("ClamAV"));
            hits.push(format!("{} hashes", s.clam.map_or(0, |c| c.len())));
            hits
        }
    }

    impl Drop for Release {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.root); }
    }

    #[test]
    fn signed_bundle_is_installed_once() {
        let r = Release::new("good");
        r.publish("62", "One", &key(7));
        for i in 0..3 { std::fs::write(r.user.join(format!("body-{i}.yrx")), "old").unwrap() }
        assert_eq!(r.install(), Ok(true));
        assert_eq!(r.finds(), ["ClamAV: One", "2 hashes"]);
        assert_eq!(body_parts(&r.user).0, 1, "leftover parts are gone");
        // same version: the zip isn't asked for (it is gone from the release)
        let zip = std::fs::read(r.file("zip")).unwrap();
        std::fs::remove_file(r.file("zip")).unwrap();
        assert_eq!(r.install(), Ok(false));
        // a damaged file is fetched again although the version is the same
        std::fs::write(r.file("zip"), zip).unwrap();
        std::fs::write(r.user.join("body-0.yrx"), "junk").unwrap();
        assert_eq!(r.install(), Ok(true));
        assert_eq!(r.finds(), ["ClamAV: One", "2 hashes"]);
        // a new version replaces it, also while a scan has the old index open
        let scan = load_sigs(&r.user, true);
        r.publish("63", "Two", &key(7));
        assert_eq!(r.install(), Ok(true));
        drop(scan);
        assert_eq!(r.finds(), ["ClamAV: Two", "2 hashes"]);
    }

    #[test]
    fn bad_downloads_keep_the_old_signatures() {
        let r = Release::new("bad");
        assert!(r.install().is_err(), "no such download");
        r.publish("62", "One", &key(7));
        assert_eq!(r.install(), Ok(true));
        let before = std::fs::read(r.user.join("version.json")).unwrap();
        let refused = |why: &str| {
            let got = r.install().unwrap_err();
            assert!(got.contains(why), "{got}");
            assert_eq!(std::fs::read(r.user.join("version.json")).unwrap(), before);
            assert_eq!(r.finds(), ["ClamAV: One", "2 hashes"]);
        };
        r.publish("63", "Evil", &key(8));
        refused("wrong signature");
        let new = build(&r.root, "63", "Two");
        sign(&new.join(asset("txt")), &r.file("txt"), &key(7)); // only the zip is wrong now
        refused("wrong signature");
        std::fs::copy(new.join(asset("zip")), r.file("zip")).unwrap();
        refused("not signed");
        sign(&new.join(asset("zip")), &r.file("zip"), &key(7));
        let whole = std::fs::read(r.file("zip")).unwrap();
        std::fs::write(r.file("zip"), &whole[..whole.len() / 2]).unwrap();
        refused("wrong signature");
        std::fs::remove_file(r.file("zip")).unwrap();
        refused("clamav-"); // curl's error names the address
        std::fs::write(r.file("zip"), whole).unwrap();
        assert_eq!(r.install(), Ok(true));
        assert_eq!(r.finds(), ["ClamAV: Two", "2 hashes"]);
    }

    #[test]
    fn a_connection_that_drops_is_an_error() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x", server.local_addr().unwrap());
        let t = std::thread::spawn(move || {
            let (mut c, _) = server.accept().unwrap();
            let _ = c.read(&mut [0; 4096]);
            c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nonly the start").unwrap();
        });
        assert!(fetch(&url, None).is_err());
        t.join().unwrap();
    }

    #[test]
    fn format_names_the_yara_x_version_in_use() {
        let lock = include_str!("../Cargo.lock").replace('\r', "");
        let ver = lock.split("name = \"yara-x\"\nversion = \"").nth(1).unwrap().split('"').next().unwrap();
        assert!(CLAM_FORMAT.ends_with(&format!("-y{ver}")), "yara-x is {ver} now: change CLAM_FORMAT");
    }
}
