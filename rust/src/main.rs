//! Spinykit Antivirus: the window (ui.html in the system WebView2) and the calls the page makes.
//! The page talks to us exactly as it did to the Python version: `pywebview.api.fn(...)` returns a promise,
//! and we push events with `ui.fn(...)`. A small shim below maps that onto wry's IPC.
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod clamyara;
mod bundles;
mod disk;
mod docs;
mod engine;
#[cfg(test)]
mod fuzz_tests;
mod mail;
mod model;
mod script;
mod store;
mod sys;
mod unpack;
mod update;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::WindowBuilder;
use wry::{WebContext, WebViewBuilder, WebViewBuilderExtWindows, http};

use engine::{Cache, Sigs};
use store::{data_dir, now, read_json, write_json};

enum UserEvent {
    Js(String),
    Attention, // flash the taskbar button; never restores or focuses the window
    Show,      // tray icon click or "Open"
    Quit,      // tray menu "Quit"
}

const SHIM: &str = r#"
window.__cb = {}; window.__n = 0;
window.__reply = (id, v) => { const f = window.__cb[id]; delete window.__cb[id]; f && f(v); };
window.pywebview = { api: new Proxy({}, { get: (_, fn) => (...args) => new Promise(res => {
  const id = ++window.__n; window.__cb[id] = res;
  window.ipc.postMessage(JSON.stringify({ id, fn, args }));
}) }) };
window.addEventListener('DOMContentLoaded', () => window.dispatchEvent(new Event('pywebviewready')));
"#;

fn asset(path: &str) -> Option<(&'static [u8], &'static str)> {
    Some(match path {
        "/" | "/ui.html" => (include_bytes!("../../ui.html"), "text/html; charset=utf-8"),
        "/assets/mark.svg" => (include_bytes!("../../assets/mark.svg"), "image/svg+xml"),
        "/assets/mascot.svg" => (include_bytes!("../../assets/mascot.svg"), "image/svg+xml"),
        "/assets/space-grotesk.woff2" => (include_bytes!("../../assets/space-grotesk.woff2"), "font/woff2"),
        "/assets/figtree.woff2" => (include_bytes!("../../assets/figtree.woff2"), "font/woff2"),
        "/assets/jetbrains-mono.woff2" => (include_bytes!("../../assets/jetbrains-mono.woff2"), "font/woff2"),
        _ => return None,
    })
}

struct App {
    sigs: Mutex<Option<Arc<Sigs>>>,
    loaded: Condvar,
    busy: Mutex<()>, // one scan at a time
    updating: Mutex<()>, // one signature update at a time; scans go on meanwhile
    stop: AtomicBool,
    paused: AtomicU64, // real-time protection is off until this time (epoch seconds); not saved, a restart ends it
    published: Mutex<Option<String>>, // when the newest signatures came out, as the last look said
    settings: Mutex<Value>,
    notes: Mutex<()>, // notifications.json is written from several threads
    proxy: Mutex<EventLoopProxy<UserEvent>>,
    open: Mutex<Option<String>>, // a path from Explorer's "Scan with Spinykit", until the page picks it up
}

impl App {
    fn sigs(&self) -> Arc<Sigs> {
        let guard = self.loaded.wait_while(self.sigs.lock().unwrap(), |s| s.is_none()).unwrap();
        guard.clone().unwrap()
    }

    /// The signatures on disk, never a mix of old and new: an update may be swapping the files right now. None if that
    /// goes on (a PC that compiles its own rules does so for minutes).
    fn load_whole(&self, deep: bool) -> Option<Sigs> {
        let quiet = || !matches!(self.updating.try_lock(), Err(std::sync::TryLockError::WouldBlock));
        for _ in 0..5 {
            let (idle, before) = (quiet(), read_json(&data_dir().join("version.json")));
            let sigs = update::load_sigs(&data_dir(), deep);
            if idle && quiet() || whole(&data_dir(), &sigs, &before) {
                return Some(sigs);
            }
            drop(sigs); // up to ~1 GB
            std::thread::sleep(Duration::from_secs(2));
        }
        None
    }

    fn send(&self, e: UserEvent) {
        let _ = self.proxy.lock().unwrap().send_event(e);
    }

    fn js(&self, f: &str, args: &[Value]) {
        let args: Vec<String> = args.iter().map(Value::to_string).collect();
        self.send(UserEvent::Js(format!("ui.{f}({})", args.join(","))));
    }

    fn setting(&self, name: &str) -> bool {
        self.settings.lock().unwrap()[name].as_bool().unwrap_or(false)
    }

    /// Real-time protection is on and not paused.
    fn watching(&self) -> bool {
        self.setting("realtime") && now() as u64 >= self.paused.load(Relaxed)
    }

    /// Scheduled scans wait: a game or film fills the screen, or the laptop runs on battery.
    fn hold(&self) -> bool {
        self.setting("game") && sys::full_screen() || self.setting("battery") && sys::on_battery()
    }

    /// The user's own folders for real-time protection.
    fn watch_dirs(&self) -> Vec<String> {
        serde_json::from_value(self.settings.lock().unwrap()["watch_dirs"].clone()).unwrap_or_default()
    }

    /// What checking files found, as the user wants it (Settings): suspicious files left out, malware quarantined.
    /// `gone`: files quarantined so far, so a second finding about one doesn't look like it still needs the user.
    fn handle(&self, found: Vec<engine::Finding>, gone: &mut HashSet<String>) -> Vec<Value> {
        let (suspicious, quarantine) = (self.setting("suspicious"), self.settings.lock().unwrap()["on_threat"] == "quarantine");
        found.into_iter().filter(|f| suspicious || f.kind != "suspicious").map(|f| {
            let file = f.path.split(" > ").next().unwrap_or(&f.path).to_string();
            let mut moved = gone.contains(&file);
            if !moved && quarantine && store::may_auto_quarantine(f.kind, &f.path) && store::quarantine(&f.path, &f.name, &Self::qdir()).is_ok() {
                self.js("quarantined", &[json!(store::list_quarantine(&Self::qdir()).len())]);
                moved = gone.insert(file);
            }
            json!([f.kind, format!("{}{}", f.name, if moved { " (file quarantined)" } else { "" }), f.path])
        }).collect()
    }

    fn save(&self) {
        let _ = write_json(&data_dir().join("settings.json"), &self.settings.lock().unwrap());
    }

    /// A Windows notification (Action Center) from "Spinykit Antivirus"; clicking it opens the window.
    fn notify(&self, title: &str, text: &str) {
        if !self.setting("toasts") || self.setting("game") && sys::full_screen() {
            return;
        }
        let icon = data_dir().join("icon.png");
        let p = self.proxy.lock().unwrap().clone();
        let _ = tauri_winrt_notification::Toast::new(sys::APP_ID).title(title).text1(text)
            .icon(&icon, tauri_winrt_notification::IconCrop::Square, "Spinykit")
            .on_activated(move |_| { let _ = p.send_event(UserEvent::Show); Ok(()) })
            .show();
    }

    /// Something the user should see while the window may be minimized: a toast in the page, an entry on the
    /// Notifications page, and a flashing taskbar button; a threat also makes a Windows notification. A background-scan summary also plays the system sound.
    fn alert(&self, items: Vec<Value>, summary: Option<String>) {
        if !items.is_empty() {
            self.js("realtime", &[json!(items)]);
            // one pop-up per 10 s: a program that drops dozens of bad files must not queue dozens; the page lists them all
            static LAST: Mutex<Option<Instant>> = Mutex::new(None);
            if let Some((title, text)) = threat_toast(&items) {
                let mut last = LAST.lock().unwrap();
                if last.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
                    *last = Some(Instant::now());
                    self.notify(&title, &text);
                }
            }
        }
        let mut all = items;
        if let Some(s) = &summary {
            all.push(json!(["info", s, ""]));
            if self.setting("sound") && !(self.setting("game") && sys::full_screen()) { unsafe { windows_sys::Win32::System::Diagnostics::Debug::MessageBeep(0x40) }; } // MB_ICONASTERISK
        }
        if all.is_empty() {
            return;
        }
        self.note(&all);
        self.send(UserEvent::Attention);
    }

    /// Files the scanner crashed or hung on: said openly, so they do not pass as clean.
    fn unchecked(&self, files: &[PathBuf]) {
        if !files.is_empty() {
            self.note(&files.iter().map(|p| json!(["info", "Not checked: the scanner could not finish this file", p.to_string_lossy()])).collect::<Vec<_>>());
        }
    }

    /// Entries on the Detections and Notifications pages.
    fn note(&self, items: &[Value]) {
        let _lock = self.notes.lock().unwrap();
        let _ = store::add_notes(&data_dir().join("notifications.json"), items, 500);
        self.js("notes", &[]);
    }

    fn qdir() -> PathBuf {
        data_dir().join("quarantine")
    }

    fn info(&self) -> Value {
        let sigs = self.sigs();
        let meta = read_json(&data_dir().join("version.json"));
        let s = self.settings.lock().unwrap().clone();
        let updated = meta["updated"].as_f64().unwrap_or(0.0);
        let (all, parts) = update::body_parts(&data_dir());
        json!({
            // Settings, "Scan speed and memory": what this PC has, what scans may take
            "cpu_threads": engine::cpu_threads(), "scan_threads": engine::workers(), "rule_parts": parts, "ram_total": sys::ram_mb().0,
            "ram_steps": (0..=all).map(|n| update::scan_ram_mb(&data_dir(), n)).collect::<Vec<_>>(), // MB with 0, 1, 2... rule parts
            "version": env!("CARGO_PKG_VERSION"),
            "hashes": sigs.known.len(), "rules": sigs.rules.as_ref().map_or(0, |r| r.iter().len()),
            "clam": sigs.clam.as_ref().map_or(0, |c| c.len()),
            "deep": if update::has_body_rules(&data_dir()) { meta["clam_body"].as_u64().unwrap_or(0) } else { 0 },
            "release": meta["rules"], "updated": updated, "published": self.published.lock().unwrap().clone(),
            // no rules at all (a new installation, or something deleted them): the only time they are downloaded unasked
            "missing": sigs.rules.is_none() && std::env::var_os("SPINY_NO_UPDATE").is_none(), // env: UI tests
            "damaged": !sigs.changed.is_empty() || update::other_format(&meta),
            "abuse_key": s["abuse_key"].as_str().is_some_and(|k| !k.is_empty()), // only whether one is set
            "cloud": s["cloud"], "realtime": s["realtime"], "daily": s["daily"], "usb": s["usb"], "weekly": s["weekly"], "autostart": sys::get_autostart("Spinykit"),
            "windows": true, "welcomed": s["welcomed"].as_bool().unwrap_or(false),
            "last_quick": s["last_quick"], "last_full": s["last_full"], "scan_hour": s["scan_hour"], "weekly_day": s["weekly_day"], "hold": self.hold(),
            "suspicious": s["suspicious"], "game": s["game"], "battery": s["battery"], "toasts": s["toasts"], "sound": s["sound"],
            "on_threat": s["on_threat"], "keep_days": s["keep_days"], "paused": self.paused.load(Relaxed),
            "quarantined": store::list_quarantine(&Self::qdir()).len(),
        })
    }

    /// Every call from the page lands here, on its own thread.
    fn call(self: &Arc<Self>, f: &str, args: &[Value]) -> Value {
        let arg = |i: usize| args.get(i).and_then(Value::as_str).unwrap_or("").to_string();
        let result = |r: std::io::Result<Value>| r.unwrap_or_else(|e| match e.kind() {
            std::io::ErrorKind::NotFound => json!({"ok": false, "gone": true, "error": "The file is no longer there"}),
            std::io::ErrorKind::PermissionDenied => json!({"ok": false, "error": "Windows did not allow it: the file is protected or in use"}),
            _ => json!({"ok": false, "error": e.to_string()}),
        });
        match f {
            "info" => self.info(),
            "set_option" => {
                let on = args.get(1).and_then(Value::as_bool).unwrap_or(false);
                match arg(0).as_str() {
                    "autostart" => {
                        sys::set_autostart(on, "Spinykit");
                        self.settings.lock().unwrap()["autostart"] = json!(on); // what the user wants, so a removal is undone
                        self.save();
                    }
                    n @ ("cloud" | "realtime" | "daily" | "usb" | "weekly" | "welcomed" | "suspicious" | "game" | "battery" | "toasts" | "sound") => {
                        self.settings.lock().unwrap()[n] = json!(on);
                        self.save();
                    }
                    _ => {}
                }
                Value::Null
            }
            "set_value" => {
                let v = args.get(1).cloned().unwrap_or_default();
                let ok = match (arg(0).as_str(), v.as_u64()) {
                    ("on_threat", _) => v == "ask" || v == "quarantine",
                    ("keep_days", Some(n)) => matches!(n, 0 | 30 | 60 | 90),
                    ("scan_hour", n) => n.map_or(v.is_null(), |n| n < 24),
                    ("weekly_day", n) => n.map_or(v.is_null(), |n| n < 7), // 0: Sunday
                    _ => false,
                };
                if ok {
                    self.settings.lock().unwrap()[arg(0)] = v;
                    self.save();
                }
                json!(ok)
            }
            "pause" => {
                let minutes = args.first().and_then(Value::as_u64).unwrap_or(0).min(60); // 0: protection back on
                self.paused.store(if minutes > 0 { now() as u64 + minutes * 60 } else { 0 }, Relaxed);
                json!(self.paused.load(Relaxed))
            }
            "watched" => json!(self.watch_dirs()),
            "watch_add" | "watch_remove" => {
                let mut dirs = self.watch_dirs();
                if f == "watch_remove" {
                    dirs.retain(|d| *d != arg(0));
                } else if let Some(d) = rfd::FileDialog::new().pick_folder().map(|d| d.to_string_lossy().into_owned()) && !dirs.contains(&d) {
                    dirs.push(d);
                }
                self.settings.lock().unwrap()["watch_dirs"] = json!(dirs);
                self.save();
                json!({"ok": true})
            }
            "set_limits" => {
                for (i, n) in ["scan_threads", "rule_parts"].into_iter().enumerate() {
                    self.settings.lock().unwrap()[n] = json!(args.get(i).and_then(Value::as_u64)); // null: the default
                }
                self.save();
                Value::Null
            }
            "set_abuse_key" => {
                // stored only in the local settings file, used by the update to fetch MalwareBazaar's hash export
                let key: String = arg(0).trim().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
                self.settings.lock().unwrap()["abuse_key"] = json!(key);
                self.save();
                Value::Null
            }
            "update" => {
                let app = self.clone();
                let retry = args.first().and_then(Value::as_bool).unwrap_or(false);
                std::thread::spawn(move || app.update(retry));
                Value::Null
            }
            // the first download brings the rules long before its last part: scans can start then
            "rules_ready" => {
                if self.sigs().rules.is_none() && data_dir().join("rules.yrx").exists() && let Some(s) = self.load_whole(false) && s.rules.is_some() {
                    *self.sigs.lock().unwrap() = Some(Arc::new(s));
                }
                json!(self.sigs().rules.is_some())
            }
            "quarantine" => result(store::quarantine(&arg(0), &arg(1), &Self::qdir())
                .map(|_| json!({"ok": true, "count": store::list_quarantine(&Self::qdir()).len()}))),
            "ignore" => result(std::fs::read(arg(0).split(" > ").next().unwrap_or(""))
                .and_then(|d| store::add_ignore(&hex::encode(<sha2::Sha256 as sha2::Digest>::digest(d)), &data_dir().join("ignore.json")))
                .map(|_| json!({"ok": true}))),
            // a finding that is no file (a setting, a registry entry, a command): muted by its name and place
            "ignore_finding" => result(store::add_ignore(&engine::finding_key(&arg(0), &arg(1)), &data_dir().join("ignore.json")).map(|_| json!({"ok": true}))),
            "quarantine_list" => json!(store::list_quarantine(&Self::qdir())),
            "restore" => result(store::restore(&arg(0), &Self::qdir(), &data_dir().join("ignore.json")).map(|p| json!({"ok": true, "path": p}))),
            "open_url" => {
                // links on the About page open in the default browser; only web addresses, nothing local
                let url = arg(0);
                if url.starts_with("https://") && !url.contains('"') {
                    let _ = std::process::Command::new("explorer.exe").arg(&url).spawn();
                }
                Value::Null
            }
            "reveal" => {
                use std::os::windows::process::CommandExt;
                // explorer wants the quotes around the path only, so pass the argument raw
                let _ = std::process::Command::new("explorer.exe").raw_arg(format!("/select,\"{}\"", arg(0))).spawn();
                Value::Null
            }
            "apps" => {
                let (total, free) = sys::ram_mb();
                json!({"total": total, "free": free, "apps": sys::apps().iter().map(|a| json!({"path": a.path, "name": a.name, "processes": a.processes,
                    "mb": a.mb, "cpu": a.cpu, "locked": a.locked})).collect::<Vec<_>>()})
            }
            "free_memory" => json!(sys::free_memory()),
            "processes" => json!(sys::processes(std::path::Path::new(&arg(0))).iter()
                .map(|p| json!({"pid": p.pid, "what": p.what, "mb": p.mb, "cpu": p.cpu})).collect::<Vec<_>>()),
            "end_processes" => {
                let pids: Vec<u32> = args.get(1).and_then(Value::as_array).into_iter().flatten().filter_map(|p| p.as_u64()?.try_into().ok()).collect();
                json!(sys::end_processes(std::path::Path::new(&arg(0)), &pids))
            }
            "app_icon" => json!(sys::icon(std::path::Path::new(&arg(0))).map(hex::encode)),
            "end_app" => json!(sys::end_app(std::path::Path::new(&arg(0)))),
            "forget" => {
                store::forget(&arg(0), &Self::qdir());
                json!({"ok": true})
            }
            "quick_scan" => self.start("quick".into(), arg(0) == "auto"),
            "full_scan" => self.start("full".into(), arg(0) == "auto"),
            "notes" => json!({"items": read_json(&data_dir().join("notifications.json")), "seen": self.settings.lock().unwrap()["notes_seen"]}),
            "notes_seen" => {
                self.settings.lock().unwrap()["notes_seen"] = json!(now());
                self.save();
                Value::Null
            }
            "notes_remove" => {
                let _lock = self.notes.lock().unwrap();
                let ids = args.first().and_then(Value::as_array).map(Vec::as_slice);
                result(store::remove_notes(&data_dir().join("notifications.json"), ids).map(|_| json!({"ok": true})))
            }
            "choose_folder" => json!(rfd::FileDialog::new().pick_folder()),
            "opened" => json!(self.open.lock().unwrap().take()),
            "scan_path" => self.start(arg(0), false),
            "excludes" => {
                let mut dirs: Vec<String> = store::load_ignore(&data_dir().join("ignore.json")).iter()
                    .filter_map(|i| i.strip_prefix("dir:")).map(String::from).collect();
                dirs.sort();
                json!(dirs)
            }
            "exclude_add" => match rfd::FileDialog::new().pick_folder() {
                Some(dir) => result(store::add_ignore(&store::dir_entry(&dir), &data_dir().join("ignore.json")).map(|_| json!({"ok": true}))),
                None => json!({"ok": true}),
            },
            "exclude_remove" => result(store::remove_ignore(&format!("dir:{}", arg(0)), &data_dir().join("ignore.json")).map(|_| json!({"ok": true}))),
            "stop" => {
                self.stop.store(true, Relaxed);
                Value::Null
            }
            _ => Value::Null,
        }
    }

    /// `retry`: the last try failed too, so another failure makes no pop-up.
    fn update(&self, retry: bool) {
        let _updating = self.updating.lock().unwrap();
        self.sigs(); // wait for the first load
        // in a child process: the update peaks near 2 GB, and that heap would otherwise stay with the background app
        let error = match child_update() {
            Some(out) => (!out.is_empty()).then_some(out),
            None => update::update_signatures(&data_dir()).err(),
        }.map(|e| if e.contains("curl:") { format!("Could not download the signatures. Check the internet connection, then click Signatures to try again. ({e})") } else { e });
        if error.is_none() {
            let _ = update::update_fresh(&data_dir()); // hours-old malware by hash; best effort
            *self.sigs.lock().unwrap() = Some(Arc::new(update::load_sigs(&data_dir(), false)));
        }
        self.js("updated", &[self.info(), json!(error)]);
        match &error {
            None => self.notify("Signatures updated", "Spinykit has the latest malware signatures."),
            Some(e) => if !retry { self.notify("Update failed", e) },
        }
    }

    /// `auto`: started by the daily/weekly schedule; its findings and a summary go to Notifications.
    fn start(self: &Arc<Self>, what: String, auto: bool) -> Value {
        self.stop.store(false, Relaxed);
        let app = self.clone();
        std::thread::spawn(move || {
            // an error inside Spinykit (logged by the hook in main) must not leave the window scanning forever
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| app.run(&what, auto))).is_err() {
                app.js("done", &[json!(0), json!("Something went wrong inside Spinykit. Please start the scan again.")]);
            }
        });
        json!(true)
    }

    fn run(&self, what: &str, auto: bool) {
        self.sigs(); // wait for the first load
        let _busy = self.busy.lock().unwrap_or_else(|e| e.into_inner()); // an earlier scan that failed doesn't block this one
        // manual scans add ClamAV's body/logical rules; they are dropped again when the scan ends
        let sigs = if update::has_body_rules(&data_dir()) {
            self.js("progress", &[json!(0), json!("Loading the detection rules…")]);
            self.load_whole(true).map(Arc::new).unwrap_or_else(|| {
                self.js("finding", &[json!("info"), json!("Signatures are being updated"), json!("this scan goes on without the deep rules")]);
                self.sigs()
            })
        } else {
            self.sigs()
        };
        let (mut n, mut last) = (0u64, Instant::now());
        let mut programs: HashMap<String, String> = HashMap::new(); // sha1 -> path
        let mut progs = Default::default();
        let mut autostart = vec![];
        let (mut persist, mut tasks) = (vec![], None);
        let paths: Box<dyn Iterator<Item = PathBuf> + Send> = match what {
            "quick" => {
                self.js("progress", &[json!(0), json!("Listing running programs…")]);
                progs = sys::running_programs();
                autostart = sys::autostart_files();
                tasks = Some(std::thread::spawn(sys::persistence_tasks)); // ~3 s of PowerShell, joined after the walk
                persist = sys::persistence_registry();
                // Kaspersky/Norton-style quick scan: memory, autostart, and where downloads and droppers land
                let dirs: Vec<PathBuf> = engine::quick_dirs().into_iter().chain([std::env::temp_dir()]).filter(|d| d.is_dir()).collect();
                // a folder inside another listed folder is walked once, not twice
                let dirs = dirs.iter().filter(|d| !dirs.iter().any(|o| o != *d && d.starts_with(o))).cloned().collect();
                let first: std::collections::BTreeSet<PathBuf> = progs.keys().cloned().chain(autostart.iter().cloned())
                    .chain(persist.iter().flat_map(|e| sys::files_in_command(&e.command))).collect();
                let extra: Vec<PathBuf> = engine::dropper_files(dropper_roots()).filter(|p| !first.contains(p)).collect(); // ~100 files
                Box::new(first.into_iter().chain(engine::walk(dirs)).chain(extra))
            }
            "full" => {
                self.js("progress", &[json!(0), json!("Listing every file on your disks…")]);
                Box::new(engine::walk(sys::fixed_drives()))
            }
            path if std::path::Path::new(path).exists() => Box::new(engine::walk(vec![path.into()])), // a folder or one file
            path => return self.js("done", &[json!(0), json!(format!("Not found: {path}"))]),
        };
        let ran = || if what == "quick" || what == "full" {
            self.settings.lock().unwrap()[format!("last_{what}")] = json!(now());
            self.save();
        };
        // Stop pressed while signatures loaded or programs were listed: end now, not after the walk starts
        if self.stop.load(Relaxed) {
            if auto { ran(); }
            return self.js("done", &[json!(0), json!("stopped")]);
        }
        let _ = std::fs::remove_file(data_dir().join("cache.redb")); // the JSON-era cache: over 1 GB after a full scan
        let mut cache = Cache::open(&data_dir().join("scan.redb"));
        let mut ignored = store::load_ignore(&data_dir().join("ignore.json"));
        // the user asked for exactly this file or folder: an exclusion around it must not make it look clean
        for e in store::excluded_by(std::path::Path::new(what), &ignored.clone()) {
            ignored.remove(&e);
        }
        // a scheduled scan pauses while a game or film fills the screen (checked every 2 s, not per file)
        let mut checked = Instant::now();
        let paths = paths.inspect(move |_| if auto && checked.elapsed() > Duration::from_secs(2) {
            while self.hold() && !self.stop.load(Relaxed) { std::thread::sleep(Duration::from_secs(2)); }
            checked = Instant::now();
        });
        let suspicious = self.setting("suspicious");
        let (mut flagged, moved) = (HashSet::new(), std::cell::RefCell::new(HashSet::new()));
        let got = std::cell::RefCell::new(vec![]); // findings, for Detections when `auto`
        let emit = |kind: &str, name: &str, path: &str| {
            if kind == "suspicious" && !suspicious {
                return;
            }
            self.js("finding", &[json!(kind), json!(name), json!(path)]);
            got.borrow_mut().push(json!([kind, name, path]));
        };
        let file_found = |f: engine::Finding| for v in self.handle(vec![f], &mut moved.borrow_mut()) {
            emit(v[0].as_str().unwrap(), v[1].as_str().unwrap(), v[2].as_str().unwrap());
        };
        engine::scan(paths, &sigs, cache.as_ref(), &ignored, &self.stop,
            |p, sha1| {
                n += 1;
                if let Some(h) = sha1 {
                    programs.insert(h.to_string(), p.to_string_lossy().into());
                }
                if last.elapsed() > Duration::from_millis(100) {
                    last = Instant::now();
                    self.js("progress", &[json!(n), json!(p.to_string_lossy())]);
                }
            },
            |f| {
                flagged.insert(f.path.clone());
                file_found(f);
            });
        if let Some(t) = tasks.and_then(|t| t.join().ok()) {
            let files: Vec<PathBuf> = t.iter().flat_map(|e| sys::files_in_command(&e.command)).collect();
            engine::scan(files.into_iter(), &sigs, cache.as_ref(), &ignored, &self.stop, |_, _| {}, |f| {
                flagged.insert(f.path.clone());
                file_found(f);
            });
            persist.extend(t);
        }
        // a finished full scan saw every file: forget the ones that are gone and shrink the cache file
        if what == "full" && !self.stop.load(Relaxed) && let Some(c) = &mut cache {
            self.js("progress", &[json!(n), json!("Tidying the scan cache…")]);
            c.tidy();
        }
        drop(cache);
        let hosts = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\drivers\etc\hosts");
        let mut tamper = if what == "quick" { engine::tamper_findings(&hosts, "", "Root") } else { vec![] };
        tamper.extend(sig_findings(&sigs));
        if what == "quick" {
            let hist = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_default().join(r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");
            if let Ok(b) = std::fs::read(&hist) {
                let tail = &b[b.len().saturating_sub(1 << 20)..]; // the last ~1 MB: recent commands
                let seen_file = data_dir().join("history_seen.json");
                let baseline = !seen_file.exists();
                let mut seen: HashSet<String> = serde_json::from_value(read_json(&seen_file)).unwrap_or_default();
                tamper.extend(engine::history_findings(&String::from_utf8_lossy(tail), &hist.to_string_lossy(), &mut seen, baseline));
                let _ = write_json(&seen_file, &json!(seen));
            }
        }
        let autostart_found = engine::autostart_findings(&autostart, &ignored).into_iter()
            .chain(engine::persistence_findings(&persist, &ignored)).chain(tamper);
        for f in autostart_found {
            if !flagged.contains(&f.path) && !ignored.contains(&engine::finding_key(&f.name, &f.path)) {
                emit(f.kind, &f.name, &f.path);
            }
        }
        if !progs.is_empty() && !self.stop.load(Relaxed) {
            self.js("progress", &[json!(n), json!("Scanning memory of running programs…")]);
            for f in engine::scan_memory(&progs, &sigs, &self.stop).into_iter().filter(|f| !ignored.contains(&engine::finding_key(&f.name, &f.path))) {
                emit(f.kind, &f.name, &f.path);
            }
        }
        if self.setting("cloud") && !programs.is_empty() && !self.stop.load(Relaxed) {
            self.js("progress", &[json!(n), json!(format!("Cloud check: {} program hashes", programs.len()))]);
            match update::cloud_lookup(&programs.keys().cloned().collect::<Vec<_>>()) {
                Ok(bad) => {
                    for (sha1, source) in bad {
                        if let Some(p) = programs.get(&sha1).filter(|p| !flagged.contains(*p)) {
                            file_found(engine::Finding { kind: "threat", name: format!("Cloud: flagged by {source}"), path: p.clone() });
                        }
                    }
                }
                // offline: the local scan result still stands
                Err(e) => self.js("finding", &[json!("info"), json!("Cloud check failed"), json!(e.to_string())]),
            }
        }
        // a scheduled scan the user stopped is not started again until the next one is due
        if auto || !self.stop.load(Relaxed) { ran(); }
        let stopped = self.stop.load(Relaxed).then_some("stopped");
        self.js("done", &[json!(n), json!(stopped)]);
        let items = got.into_inner();
        let [threats, suspicious, unchecked] = ["threat", "suspicious", "info"].map(|k| items.iter().filter(|i| i[0] == k).count());
        let missed = if unchecked > 0 { format!(", {} not checked", plural(unchecked as u64, "file")) } else { String::new() };
        let label = match (what, auto) {
            ("quick", true) => "Daily quick scan".to_string(),
            ("full", true) => "Weekly full scan".into(),
            ("quick", _) => "Quick scan".into(),
            ("full", _) => "Full scan".into(),
            _ => format!("Scan of {what}"),
        };
        let title = format!("{label} {}", if stopped.is_some() { "stopped" } else { "finished" });
        let text = format!("{} checked, {}{missed}", plural(n, "file"), found_text(threats, suspicious));
        self.notify(&title, &text);
        let summary = format!("{title}: {text}");
        if auto {
            // findings go to Detections without a second toast: the scan page already lists them
            self.note(&items);
            self.alert(vec![], Some(summary));
        } else {
            self.note(&[json!(["info", summary, ""])]);
        }
    }

    /// Real-time: Windows reports every change in the watched folders and a file is checked once it stops changing.
    /// Downloads, Desktop and Startup: every file. Temp and AppData: only programs, scripts and documents, so
    /// browsers and apps writing their caches cost nothing. Hidden decoy documents catch ransomware.
    fn watch(&self) {
        let full = engine::quick_dirs();
        let env = |v: &str| std::env::var_os(v).map(PathBuf::from);
        let extra: Vec<PathBuf> = [env("TEMP"), env("APPDATA"), env("LOCALAPPDATA")].into_iter().flatten().collect();
        let low = |p: &std::path::Path| PathBuf::from(p.to_string_lossy().to_lowercase());
        let under = |p: &std::path::Path, dirs: &[PathBuf]| dirs.iter().any(|d| low(p).starts_with(d));
        let own_dirs = self.watch_dirs();
        let own: Vec<PathBuf> = own_dirs.iter().map(PathBuf::from).collect();
        let roots: Vec<PathBuf> = full.iter().chain(&extra).chain(&own).filter(|d| d.is_dir()).cloned().collect();
        let lroots: Vec<PathBuf> = roots.iter().map(|d| low(d)).collect();
        let (tx, rx) = crossbeam_channel::unbounded();
        let mut watchers = sys::Watchers::new(tx.clone());
        for r in &roots {
            // each root gets its own watcher even inside another: a watch on %LOCALAPPDATA% misses changes in Temp.
            // The duplicate events this gives for Startup collapse in `pending`.
            watchers.add(r.clone(), true);
        }
        let bait = store::decoy_bytes();
        let decoy_dirs = decoy_dirs();
        let decoys = store::place_decoys(&decoy_dirs, &bait);
        for d in &decoy_dirs {
            if d.is_dir() && !lroots.contains(&low(d)) {
                watchers.add(d.clone(), false); // Documents: only its top level, where the decoy is
            }
        }
        let full: Vec<PathBuf> = full.iter().map(|d| low(d)).collect();
        let own: Vec<PathBuf> = own.iter().map(|d| low(d)).collect();
        let (downloads, startup) = (full[0].clone(), full[2].clone());
        let skip = [low(&data_dir())]; // our own cache, quarantine and WebView2 profile
        let (mut pending, mut alarmed, mut repair) = (store::Pending::new(), HashMap::<PathBuf, Instant>::new(), false);
        let mut next = Instant::now();
        let mut revive = Instant::now() + Duration::from_secs(30);
        loop {
            // a folder watcher whose thread ended (folder deleted and made again, handle gone bad) starts over
            if Instant::now() >= revive {
                if self.watch_dirs() != own_dirs {
                    return; // folders added or removed in Settings: our caller starts this again with the new list
                }
                for r in watchers.revive() {
                    log_event(&format!("folder watcher for {} stopped; restarted", r.display()));
                }
                revive = Instant::now() + Duration::from_secs(30);
            }
            let wake = if pending.is_empty() && !repair { revive } else { next.min(revive) };
            let got = rx.recv_deadline(wake).ok();
            if let Some(p) = got {
                let name = p.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
                if let Some(p) = decoys.iter().find(|d| low(d) == low(&p)).cloned() {
                    // a timer stops one ransomware run from raising a toast per write
                    let quiet = alarmed.get(&p).is_some_and(|t| t.elapsed() < Duration::from_secs(10));
                    if self.watching() && store::decoy_changed(&p, &bait) {
                        if !quiet {
                            alarmed.insert(p.clone(), Instant::now());
                            self.ransomware(&p);
                        }
                        repair = true;
                    }
                } else if !store::PARTIAL.iter().any(|x| name.ends_with(x)) && !under(&p, &skip)
                    && (under(&p, &full) || risky(&engine::ext_of(&name))) {
                    pending.insert(p, None);
                }
                if Instant::now() < next {
                    continue;
                }
            }
            next = Instant::now() + Duration::from_secs(1);
            if repair {
                store::place_decoys(&decoy_dirs, &bait);
                // still held open by the culprit: try again next second
                repair = decoys.iter().any(|d| d.parent().is_some_and(|p| p.is_dir()) && store::decoy_changed(d, &bait));
            }
            let ready = store::settle(&mut pending);
            if !self.watching() || ready.is_empty() {
                continue;
            }
            // a new program, script, archive or document in Downloads/Desktop/Startup gets ClamAV's body rules too,
            // in a short-lived child process: its ~1 GB is gone when it exits (freed in-process, Windows' heap kept it)
            let deep = ready.iter().any(|p| (under(p, &full) || under(p, &own)) && engine::wants_yara(&engine::ext_of(&p.to_string_lossy()), &[]));
            let ignored = store::load_ignore(&data_dir().join("ignore.json"));
            let files: Vec<(PathBuf, bool)> = ready.iter().map(|p| (p.clone(), low(p).starts_with(&downloads))).collect();
            let (results, skipped) = if deep && update::has_body_rules(&data_dir()) { deep_check(&files, || {}) } else { None }.unwrap_or_else(|| {
                let sigs = self.sigs();
                let mut scanner = engine::Scanners::new(&sigs);
                let rows = files.iter().filter_map(|(p, dl)| {
                    let (entry, found) = engine::check_file(p, &sigs, &mut scanner, None, *dl, &ignored, 0).ok()?;
                    Some((p.clone(), entry.sha256, found))
                }).collect();
                (rows, vec![])
            });
            self.unchecked(&skipped);
            for (p, sha256, mut found) in results {
                let lower = low(&p);
                if lower.starts_with(&startup) && found.is_empty() && !ignored.contains(&sha256) {
                    // classic persistence spot
                    found.push(engine::Finding { kind: "suspicious", name: "New program set to run at startup".into(), path: p.to_string_lossy().into() });
                }
                let list = self.handle(found, &mut HashSet::new());
                if !list.is_empty() {
                    self.alert(list, None);
                }
            }
        }
    }

    /// Process-start protection: once a second, programs that just started are checked like a new file, plus their
    /// command line; a threat is stopped and, if its program lives in the user's folders, quarantined.
    /// Listing PIDs costs ~0.1 ms, so idle cost is nil.
    fn procmon(self: &Arc<Self>) {
        let home = engine::dirs_home();
        let mut known: HashSet<u32> = sys::pids().into_iter().collect(); // already running: the quick scan's job
        let mut seen = HashMap::new();
        let mut deep_seen: HashSet<PathBuf> = HashSet::new();
        loop {
            std::thread::sleep(Duration::from_millis(200)); // listing PIDs is ~0.1 ms; a new program is caught early
            let now: HashSet<u32> = sys::pids().into_iter().collect();
            let new: Vec<(u32, PathBuf)> = now.difference(&known).filter_map(|&p| Some((p, sys::image(p)?))).collect();
            known = now;
            if new.is_empty() || !self.watching() {
                continue;
            }
            // light signatures only: checking must not wait ~2 s (and ~1 GB) for ClamAV's body rules while the program
            // already runs; files reaching the watched folders got those rules from the file watcher when they arrived
            let sigs = self.sigs();
            let mut scanner = engine::Scanners::new(&sigs);
            let ignored = store::load_ignore(&data_dir().join("ignore.json"));
            let mut late = vec![];
            let deep = update::has_body_rules(&data_dir());
            for (pid, exe) in new {
                // an unsigned program from the user's folders, run for the first time, waits frozen until it is checked
                // (not ourselves: the helper that lets them run on if we die must never be frozen)
                let first = exe.starts_with(&home) && !deep_seen.contains(&exe) && !std::env::current_exe().is_ok_and(|me| me == exe) && !sys::is_signed(&exe);
                if first { freeze(pid); }
                let (found, stopped) = engine::check_process(pid, &exe, &sigs, &mut scanner, &mut seen, &ignored);
                if found.is_empty() {
                    if first {
                        deep_seen.insert(exe.clone());
                        if deep { late.push((pid, exe)); continue; }
                    }
                    thaw(pid);
                    continue;
                }
                keep_frozen(pid); // a threat that could not be stopped
                let program_bad = found.iter().any(|f| !f.name.contains("(command line: "));
                let moved = stopped && program_bad && exe.starts_with(&home)
                    && store::quarantine(&exe.to_string_lossy(), &found[0].name, &Self::qdir()).is_ok();
                let note = if moved { " (process stopped, file quarantined)" } else if stopped { " (process stopped)" } else { "" };
                let list: Vec<Value> = found.iter().map(|f| json!([f.kind, format!("{}{note}", f.name), f.path])).collect();
                self.alert(list, None);
            }
            // an unsigned program from the user's folders also gets ClamAV's body rules: in a child process, in the
            // background (~3 s, while it already runs), then it is stopped and quarantined if they flag it
            if !late.is_empty() {
                let app = self.clone();
                std::thread::spawn(move || app.late_check(late));
            }
        }
    }

    fn late_check(&self, late: Vec<(u32, PathBuf)>) {
        let files: Vec<(PathBuf, bool)> = late.iter().map(|(_, p)| (p.clone(), false)).collect();
        // a program does not stay frozen for a check that broke
        let (results, skipped) = deep_check(&files, || late.iter().for_each(|(pid, _)| thaw(*pid))).unwrap_or_default();
        self.unchecked(&skipped);
        let bad: HashSet<&PathBuf> = results.iter().filter(|(_, _, f)| f.iter().any(|f| f.kind == "threat")).map(|(p, _, _)| p).collect();
        // clean (or the check failed): let the program run on
        for (pid, p) in &late {
            if bad.contains(p) { keep_frozen(*pid) } else { thaw(*pid) }
        }
        for (path, _, found) in results {
            let found: Vec<_> = found.into_iter().filter(|f| f.kind == "threat").collect();
            if found.is_empty() {
                continue;
            }
            let stopped = late.iter().filter(|(pid, p)| *p == path && sys::image(*pid).as_ref() == Some(p)).fold(false, |s, (pid, _)| sys::kill(*pid) | s);
            let moved = store::quarantine(&path.to_string_lossy(), &found[0].name, &Self::qdir()).is_ok();
            let note = match (stopped, moved) { (true, true) => " (process stopped, file quarantined)", (_, true) => " (file quarantined)", (true, _) => " (process stopped)", _ => "" };
            self.alert(found.iter().map(|f| json!([f.kind, format!("{}{note}", f.name), f.path])).collect(), None);
        }
    }

    /// A USB stick, SD card or external disk was plugged in: its programs, scripts, shortcuts and documents get the
    /// normal checks (with ClamAV's body rules when present) plus the USB-worm checks. Polls the drive letters
    /// every 3 s: one GetLogicalDrives call, nothing else while nothing changes.
    fn drives(&self) {
        let mut mask = 0;
        sys::new_drives(&mut mask); // drives present at start are covered by the full scan
        loop {
            std::thread::sleep(Duration::from_secs(3));
            for root in sys::new_drives(&mut mask) {
                if !self.setting("usb") {
                    continue;
                }
                let mut found = engine::drive_findings(&root);
                let files: Vec<PathBuf> = engine::drive_files(&root).collect();
                // with ClamAV's body rules in a child process, so their ~1 GB is gone once the drive is checked
                let deep = update::has_body_rules(&data_dir())
                    .then(|| deep_check(&files.iter().map(|p| (p.clone(), false)).collect::<Vec<_>>(), || {})).flatten();
                let mut missed = String::new();
                match deep {
                    Some((results, skipped)) => {
                        found.extend(results.into_iter().flat_map(|(_, _, f)| f));
                        if !skipped.is_empty() { missed = format!(", {} not checked", plural(skipped.len() as u64, "file")); }
                        self.unchecked(&skipped);
                    }
                    None => {
                        let ignored = store::load_ignore(&data_dir().join("ignore.json"));
                        engine::scan(files.into_iter(), &self.sigs(), None, &ignored, &AtomicBool::new(false), |_, _| {}, |f| found.push(f));
                    }
                }
                let list = self.handle(found, &mut HashSet::new());
                let [threats, suspicious] = ["threat", "suspicious"].map(|k| list.iter().filter(|f| f[0] == k).count());
                let summary = format!("USB drive {} checked: {}{missed}", root.display(), found_text(threats, suspicious));
                self.alert(list, Some(summary));
            }
        }
    }

    /// A decoy was changed, renamed or deleted: name the program that has it open, if it still does.
    fn ransomware(&self, decoy: &std::path::Path) {
        let me = std::process::id();
        let who: Vec<(u32, String)> = sys::lockers(decoy).into_iter().filter(|(pid, _)| *pid != me).collect();
        // an unsigned program writing our hidden decoy is stopped at once; signed ones (Explorer, OneDrive, the
        // search indexer) only get named, since they touch files for the user
        let stopped: Vec<u32> = who.iter().filter(|(_, exe)| !sys::is_signed(std::path::Path::new(exe)))
            .filter(|(pid, _)| sys::kill(*pid)).map(|(pid, _)| *pid).collect();
        let mut name = "Ransomware behaviour: protected decoy file was changed".to_string();
        let path = match who.first() {
            Some((_, exe)) => {
                let list: Vec<String> = who.iter().map(|(pid, exe)| format!("{} (pid {pid})", exe.rsplit('\\').next().unwrap_or(exe))).collect();
                name += &format!(" by {}", list.join(", "));
                if !stopped.is_empty() { name += " (process stopped)"; }
                exe.clone() // so Quarantine acts on the program, not on our decoy
            }
            None => decoy.to_string_lossy().into(),
        };
        self.alert(vec![json!(["threat", name, path])], None);
    }
}

fn plural(n: u64, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

/// How a scan ended, in a few words.
fn found_text(threats: usize, suspicious: usize) -> String {
    match (threats, suspicious) {
        (0, 0) => "nothing found".into(),
        (0, s) => format!("{s} suspicious"),
        (t, 0) => plural(t as u64, "threat"),
        (t, s) => format!("{}, {s} suspicious", plural(t as u64, "threat")),
    }
}

/// The app's own page: the only one the window may show and take commands from. The whole host must match, not a prefix.
fn own_page(url: &str) -> bool {
    url.parse::<http::Uri>().is_ok_and(|u| u.scheme_str() == Some("http") && u.authority().is_some_and(|a| a.as_str() == "spiny.localhost"))
}

#[test]
fn only_the_own_page_is_trusted() {
    for url in ["http://spiny.localhost/ui.html", "http://spiny.localhost/ui.html#about", "http://spiny.localhost/"] {
        assert!(own_page(url), "{url}");
    }
    for url in ["http://spiny.localhost.example.com/ui.html", "http://spiny.localhost:8080/", "http://spiny.localhost@example.com/", "http://x.spiny.localhost/",
                "https://example.com/?http://spiny.localhost/", "https://spiny.localhost/", "http://127.0.0.1/", "file:///C:/page.html", "about:blank", "data:text/html,x", ""] {
        assert!(!own_page(url), "{url}");
    }
}

/// Window size and place (logical pixels) on a screen of `sw` x `sh`: centered above the taskbar, and never larger
/// than the screen, as 1100 x 740 is on a Full HD laptop at 150% scaling.
fn window_fit(sw: f64, sh: f64) -> (f64, f64, f64, f64) {
    const BARS: f64 = 80.0; // taskbar and title bar
    let (w, h) = (1100f64.min(sw - 20.0), 740f64.min(sh - BARS - 10.0));
    (w, h, (sw - w) / 2.0, (sh - BARS - h) / 2.0)
}

#[test]
fn window_fits_small_and_scaled_screens() {
    for (w, h, scale) in [(1920.0, 1080.0, 1.0), (1920.0, 1080.0, 1.5), (1366.0, 768.0, 1.0), (2560.0, 1440.0, 1.5)] {
        let (sw, sh) = (w / scale, h / scale);
        let (ww, wh, x, y) = window_fit(sw, sh);
        assert!(x >= 0.0 && y >= 0.0 && x + ww <= sw && y + wh + 80.0 <= sh && ww >= 900.0 && wh >= 560.0, "{sw}x{sh}: {ww}x{wh} at {x},{y}");
    }
    assert_eq!(window_fit(1920.0, 1080.0).0, 1100.0);
}

#[test]
fn a_scan_with_findings_is_never_called_clear() {
    assert_eq!([found_text(0, 0), found_text(0, 2), found_text(1, 0), found_text(3, 1)], ["nothing found", "2 suspicious", "1 threat", "3 threats, 1 suspicious"]);
}

/// Temp/AppData files worth a check. Caches are full of extensionless, .dat, .bin and .tmp files that only matter
/// once renamed to something runnable, and the rename is reported too.
/// Signature files that differ from what the last update wrote: something changed or removed them. The path
/// names the file but isn't one, so Quarantine can't take our own rules away.
/// Quick scan's dropper locations; with SPINYKIT_HOME (UI tests) only the test's own APPDATA.
fn dropper_roots() -> Vec<PathBuf> {
    let vars: &[&str] = if std::env::var_os("SPINYKIT_HOME").is_some() { &["APPDATA"] } else { &["APPDATA", "LOCALAPPDATA", "ProgramData", "PUBLIC"] };
    vars.iter().filter_map(std::env::var_os).map(PathBuf::from).collect()
}

/// `sigs` were loaded from one finished set of files: each is as version.json (`before`: as it was before loading) says.
fn whole(dir: &std::path::Path, sigs: &Sigs, before: &Value) -> bool {
    let known = |n: String| !n.ends_with(".yrx") || before["files"].get(&n).is_some();
    sigs.changed.is_empty() && read_json(&dir.join("version.json")) == *before
        && std::fs::read_dir(dir).into_iter().flatten().flatten().all(|e| known(e.file_name().to_string_lossy().into_owned()))
}

#[test]
fn half_swapped_signatures_are_not_used() {
    let d = std::env::temp_dir().join(format!("spinykit-whole-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let meta = d.join("version.json");
    update::save_body_rules(&d, "rule clam_1 { meta: clam = \"A\" strings: $s0 = \"needle\" condition: true and ($s0) }\n").unwrap();
    write_json(&meta, &json!({"rules": "1", "files": update::sig_file_hashes(&d)})).unwrap();
    let before = read_json(&meta);
    let ok = || whole(&d, &update::load_sigs(&d, true), &before);
    let finished = ok();
    std::fs::write(d.join("body-1.yrx"), "new part").unwrap(); // the first ClamAV download, not recorded yet
    let added = ok();
    std::fs::remove_file(d.join("body-1.yrx")).unwrap();
    std::fs::write(d.join("text.yrx"), "new").unwrap(); // swapped, version.json still the old one
    let swapped = ok();
    write_json(&meta, &json!({"rules": "2", "files": update::sig_file_hashes(&d)})).unwrap(); // finished while loading
    let moved_on = ok();
    std::fs::remove_dir_all(&d).unwrap();
    assert_eq!([finished, added, swapped, moved_on], [true, false, false, false]);
}

fn sig_findings(sigs: &Sigs) -> Vec<engine::Finding> {
    sigs.changed.iter().map(|n| engine::Finding {
        kind: "suspicious", name: "Spinykit signature files were changed".into(),
        path: format!("{} (signature file)", data_dir().join(n).display()),
    }).collect()
}

/// One line in events.log in our data folder (kept under 1 MB): what self-protection did while nobody watched.
fn log_event(msg: &str) {
    let path = data_dir().join("events.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 1 << 20) {
        let _ = std::fs::remove_file(&path);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(f, "{:.0} {msg}", now());
    }
}

fn risky(ext: &str) -> bool {
    engine::wants_yara(ext, &[]) && !matches!(ext, "" | ".tmp" | ".dat" | ".bin")
}

/// The Windows notification for what background protection found; None without a threat (suspicious files only flash
/// the taskbar button).
fn threat_toast(items: &[Value]) -> Option<(String, String)> {
    let threats: Vec<_> = items.iter().filter(|i| i[0] == "threat").collect();
    let (name, path) = (threats.first()?[1].as_str()?, threats[0][2].as_str()?);
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    Some((if threats.len() == 1 { "Threat found".into() } else { format!("{} threats found", threats.len()) }, format!("{file}: {name}")))
}

#[test]
fn a_threat_makes_a_windows_notification() {
    let bad = json!(["threat", "Emotet (file quarantined)", "C:\\Users\\a\\bad.exe"]);
    let odd = json!(["suspicious", "Suspicious script", "C:\\a.js"]);
    assert_eq!(threat_toast(&[odd.clone(), bad.clone()]), Some(("Threat found".into(), "bad.exe: Emotet (file quarantined)".into())));
    assert_eq!(threat_toast(&[bad.clone(), bad]).unwrap().0, "2 threats found");
    assert_eq!(threat_toast(&[odd]), None);
}

/// Where the ransomware decoys live: Documents and Desktop (under SPINYKIT_HOME in UI tests).
fn decoy_dirs() -> Vec<PathBuf> {
    let docs = std::env::var_os("SPINYKIT_HOME").is_none()
        .then(|| sys::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Documents)).flatten()
        .unwrap_or_else(|| engine::dirs_home().join("Documents"));
    vec![docs, engine::quick_dirs()[1].clone()]
}

/// `spinykit.exe --check`, file paths on stdin ("1" or "0" for "in Downloads", then the path, one per line): checks
/// them with every signature set, ClamAV's body rules included. Prints a line with the file's number when it starts
/// on one and [number, sha256, [[kind, name, path]...]] when it is done ([number] if it could not be read).
fn check_mode() {
    let sigs = update::load_sigs(&data_dir(), true);
    let ignored = store::load_ignore(&data_dir().join("ignore.json"));
    let lines: Vec<String> = std::io::stdin().lines().map_while(Result::ok).filter(|l| l.len() > 1).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    // the scan's workers, one Scanners each; rows come back in any order
    std::thread::scope(|s| for _ in 0..engine::workers().min(lines.len()) {
        s.spawn(|| {
            let mut scanner = engine::Scanners::new(&sigs);
            loop {
                let i = next.fetch_add(1, Relaxed);
                let Some(l) = lines.get(i) else { break };
                println!("{i}");
                let (dl, p) = l.split_at(1);
                println!("{}", match engine::check_file(std::path::Path::new(p), &sigs, &mut scanner, None, dl == "1", &ignored, 0) {
                    Ok((entry, found)) => json!([i, entry.sha256, found.iter().map(|f| json!([f.kind, f.name, f.path])).collect::<Vec<_>>()]),
                    Err(_) => json!([i]),
                });
            }
        });
    });
}

/// `spinykit.exe --update` prints the update's error (nothing on success). None if the child couldn't run.
fn child_update() -> Option<String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new(std::env::current_exe().ok()?).arg("--update").creation_flags(0x0800_4000)
        // no window, below-normal priority; compiling rules would otherwise take every core
        .env("RAYON_NUM_THREADS", engine::workers().to_string())
        .stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() { Some(text) } else { Some(if text.is_empty() { format!("The update stopped before it finished ({}). The signatures you had stay in use. Click Signatures to try again.", out.status) } else { text }) }
}

/// Programs waiting frozen for their first check.
static FROZEN: Mutex<std::collections::BTreeMap<u32, sys::Frozen>> = Mutex::new(std::collections::BTreeMap::new());

fn freeze(pid: u32) {
    let mut frozen = FROZEN.lock().unwrap();
    if let Some(f) = sys::freeze(pid) { frozen.insert(pid, f); }
}

fn thaw(pid: u32) {
    FROZEN.lock().unwrap().remove(&pid); // dropped: it runs on
}

fn keep_frozen(pid: u32) {
    if let Some(f) = FROZEN.lock().unwrap().remove(&pid) { f.keep() }
}

/// On Quit: lets every waiting program run on, and keeps the lock so none is frozen any more.
fn thaw_all() {
    let mut frozen = FROZEN.lock().unwrap();
    frozen.clear();
    std::mem::forget(frozen);
}

/// What a child could check (path, sha256, findings), and the files it crashed or hung on.
type Checked = (Vec<(PathBuf, String, Vec<engine::Finding>)>, Vec<PathBuf>);

/// Runs check_mode in a child process; None if it couldn't start on any file (then the caller checks with the light
/// signatures). `broke` runs each time a child crashes or gives no result for two minutes.
fn deep_check(files: &[(PathBuf, bool)], broke: impl Fn()) -> Option<Checked> {
    let mut cmd = std::process::Command::new(std::env::current_exe().ok()?);
    cmd.arg("--check");
    check_in_child(cmd, files, Duration::from_secs(120), broke)
}

fn check_in_child(mut cmd: std::process::Command, files: &[(PathBuf, bool)], limit: Duration, broke: impl Fn()) -> Option<Checked> {
    use std::io::{BufRead as _, Write as _};
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    cmd.creation_flags(0x0800_0000).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let (mut rows, mut skipped, mut todo) = (vec![], vec![], vec![files.to_vec()]);
    while let Some(batch) = todo.pop() {
        let (mut started, mut done) = (HashSet::new(), HashSet::new());
        if let Ok(mut child) = cmd.spawn() {
            let (mut stdin, stdout) = (child.stdin.take()?, child.stdout.take()?);
            let input: String = batch.iter().map(|(p, dl)| format!("{}{}\n", *dl as u8, p.display())).collect();
            // a thread each, so a child that neither reads nor writes cannot hold us up
            std::thread::spawn(move || stdin.write_all(input.as_bytes()));
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || std::io::BufReader::new(stdout).lines().map_while(Result::ok).try_for_each(|l| tx.send(l)));
            while let Ok(line) = rx.recv_timeout(limit) {
                let v: Value = serde_json::from_str(&line).unwrap_or_default();
                if let Some(i) = v.as_u64() { started.insert(i as usize); }
                let Some(i) = v[0].as_u64().map(|i| i as usize) else { continue };
                done.insert(i);
                if let (Some((path, _)), Some(sha256), Some(found)) = (batch.get(i), v[1].as_str(), v[2].as_array()) {
                    rows.push((path.clone(), sha256.to_string(), found.iter().map(|f| engine::Finding {
                        kind: if f[0] == "threat" { "threat" } else { "suspicious" },
                        name: f[1].as_str().unwrap_or_default().into(), path: f[2].as_str().unwrap_or_default().into(),
                    }).collect()));
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        let left = (0..batch.len()).filter(|i| !done.contains(i));
        let (open, rest): (Vec<usize>, Vec<usize>) = left.partition(|i| started.contains(i));
        if open.is_empty() && rest.is_empty() { continue }
        broke();
        let pick = |list: Vec<usize>| list.into_iter().map(|i| batch[i].clone()).collect::<Vec<_>>();
        if open.is_empty() {
            if started.is_empty() && batch.len() == files.len() { return None }
            skipped.extend(pick(rest).into_iter().map(|(p, _)| p));
            continue;
        }
        if !rest.is_empty() { todo.push(pick(rest)); }
        // several were open at once: each alone in a child of its own shows which one it was
        match &open[..] {
            [i] => skipped.push(batch[*i].0.clone()),
            _ => todo.extend(pick(open).into_iter().map(|f| vec![f])),
        }
    }
    Some((rows, skipped))
}

/// A stand-in child: opens the first three files at once, dies on "crash", hangs on "hang", passes the rest.
#[test]
fn a_file_that_breaks_the_child_is_skipped_and_the_rest_checked() {
    let run = |script: &str, names: &[&str]| {
        let mut cmd = std::process::Command::new("powershell");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
        let broke = std::cell::Cell::new(0);
        let files: Vec<_> = names.iter().map(|n| (PathBuf::from(n), false)).collect();
        let out = check_in_child(cmd, &files, Duration::from_secs(10), || broke.set(broke.get() + 1));
        let text = |p: &PathBuf| p.display().to_string();
        (out.map(|(rows, skipped)| (rows.iter().map(|r| text(&r.0)).collect::<Vec<_>>(), skipped.iter().map(text).collect::<Vec<_>>())), broke.get())
    };
    let child = "$o=[Console]::Out; $f=[Console]::In.ReadToEnd().Trim() -split '\n'; $n=[Math]::Min(3,$f.Count); 0..($n-1) | % { $o.WriteLine($_) }
        for ($i=0; $i -lt $f.Count; $i++) { if ($i -ge 3) { $o.WriteLine($i) }; if ($f[$i] -match 'crash') { exit 3 }; if ($f[$i] -match 'hang') { Start-Sleep 60 }; $o.WriteLine('[' + $i + ',\"aa\",[]]') }";
    let (out, broke) = run(child, &["ok1", "crash", "hang", "ok2"]);
    let (mut rows, mut skipped) = out.unwrap();
    rows.sort();
    skipped.sort();
    assert_eq!((rows, skipped, broke), (vec!["ok1".into(), "ok2".into()], vec!["crash".into(), "hang".into()], 3));
    // a child that never got to a file: no file is to blame, the caller checks them itself
    assert_eq!(run("exit 3", &["ok1"]), (None, 1));
}

/// One Spinykit per data folder. The first one gets the lock (held until it exits); a later one hands its request
/// (a path to scan, or empty: just show the window) to the first through a file in `open` and gets None.
fn only_instance(request: Option<&str>) -> Option<std::fs::File> {
    let _ = std::fs::create_dir_all(data_dir().join("open"));
    let lock = std::fs::File::create(data_dir().join("instance.lock")).ok()?;
    if !matches!(lock.try_lock(), Err(std::fs::TryLockError::WouldBlock)) {
        return Some(lock);
    }
    if let Some(r) = request {
        let tmp = data_dir().join(format!("open-{}.tmp", std::process::id()));
        // renamed in, so the first one never reads half a path
        let _ = std::fs::write(&tmp, r).and_then(|_| std::fs::rename(&tmp, data_dir().join("open").join("request")));
    }
    None
}

fn main() -> wry::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--check") {
        check_mode();
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("--thaw") {
        sys::thaw_mode();
        return Ok(());
    }
    std::panic::set_hook(Box::new(|e| log_event(&format!("error: {}", e.to_string().replace('\n', " ")))));
    if std::env::args().nth(1).as_deref() == Some("--update") {
        if let Err(e) = update::update_signatures(&data_dir()) { println!("{e}") }
        return Ok(());
    }
    let minimized = std::env::args().any(|a| a == "--minimized");
    let scan = std::env::args().skip_while(|a| a != "--scan").nth(1);
    let Some(_instance) = only_instance((!minimized).then_some(scan.as_deref().unwrap_or(""))) else { return Ok(()) };
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let mut settings = json!({"cloud": false, "realtime": true, "daily": true, "last_quick": 0, "usb": true, "weekly": false, "last_full": 0,
        "suspicious": true, "game": true, "battery": false, "toasts": true, "sound": true, "on_threat": "ask", "keep_days": 0});
    if let Value::Object(saved) = read_json(&data_dir().join("settings.json")) {
        settings.as_object_mut().unwrap().extend(saved);
    }
    if settings.get("autostart").is_none() {
        settings["autostart"] = json!(sys::get_autostart("Spinykit")); // from before the wish was saved
    }
    let app = Arc::new(App {
        sigs: Mutex::new(None), loaded: Condvar::new(), busy: Mutex::new(()), updating: Mutex::new(()), stop: AtomicBool::new(false), paused: AtomicU64::new(0),
        published: Mutex::new(None), settings: Mutex::new(settings), notes: Mutex::new(()), proxy: Mutex::new(event_loop.create_proxy()),
        open: Mutex::new(scan),
    });
    {
        let app = app.clone();
        std::thread::spawn(move || {
            let request = data_dir().join("open").join("request");
            let _ = std::fs::remove_file(&request); // left by a run that ended before reading it
            let (tx, rx) = crossbeam_channel::unbounded();
            let _watch = sys::watch(data_dir().join("open"), false, tx);
            for _ in rx {
                let Ok(path) = std::fs::read_to_string(&request) else { continue }; // the event of our own delete
                let _ = std::fs::remove_file(&request);
                *app.open.lock().unwrap() = Some(path).filter(|p| !p.is_empty());
                app.send(UserEvent::Show);
                app.js("open", &[]);
            }
        });
    }
    let _ = std::fs::remove_file(data_dir().join("cache.json")); // old Python in-RAM cache
    // archive scratch files of scans that were killed mid-file; an hour old so a running --check keeps its own
    for e in std::fs::read_dir(data_dir()).into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let old = e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|a| a.as_secs() > 3600));
        if old && (n.starts_with("inner-") || n.starts_with("unpack-")) {
            let _ = std::fs::remove_file(e.path()).or_else(|_| std::fs::remove_dir_all(e.path()));
        }
    }
    {
        let app = app.clone();
        std::thread::spawn(move || {
            let sigs = update::load_sigs(&data_dir(), false); // window opens meanwhile
            let changed = sig_findings(&sigs);
            *app.sigs.lock().unwrap() = Some(Arc::new(sigs));
            app.loaded.notify_all();
            if !changed.is_empty() {
                log_event(&format!("signature files changed: {}", changed.len()));
                app.alert(changed.iter().map(|f| json!([f.kind, f.name, f.path])).collect(), None);
            }
            let procs = app.clone();
            std::thread::spawn(move || procs.procmon());
            let drives = app.clone();
            std::thread::spawn(move || drives.drives());
            let guard = app.clone();
            std::thread::spawn(move || loop {
                // the user's "start with Windows": malware removes it so the next boot comes up unprotected
                if guard.setting("autostart") && sys::ensure_autostart(sys::RUN_KEY, "Spinykit") {
                    log_event("autostart entry was removed; restored");
                    guard.alert(vec![json!(["suspicious", "Spinykit's start-with-Windows entry was removed (put back)",
                                            format!(r"HKCU\{}\Spinykit", sys::RUN_KEY)])], None);
                }
                std::thread::sleep(Duration::from_secs(60));
            });
            let fresh = app.clone();
            std::thread::spawn(move || for hour in 0u64.. {
                let days = fresh.settings.lock().unwrap()["keep_days"].as_u64().unwrap_or(0);
                match store::clean_quarantine(&App::qdir(), days) { 0 => {} n => log_event(&format!("{n} quarantined files older than {days} days deleted")) }
                if std::env::var_os("SPINY_NO_UPDATE").is_none() {
                    // only looks whether there are new signatures; the user decides when to download them
                    if let Some(date) = update::published() {
                        *fresh.published.lock().unwrap() = Some(date);
                        fresh.js("signatures", &[fresh.info()]);
                    }
                    if hour % 24 == 0 && let Some(tag) = update::newer_app() {
                        fresh.js("newVersion", &[json!(tag)]);
                        fresh.notify("A new Spinykit is out", &format!("Version {tag} is ready to download."));
                    }
                }
                std::thread::sleep(Duration::from_secs(3600));
            });
            // real-time protection must not stay off because its thread died: start it again
            loop {
                let a = app.clone();
                let r = std::thread::spawn(move || a.watch()).join();
                log_event(&format!("real-time watcher stopped ({}); restarting", if r.is_err() { "panic" } else { "returned" }));
                std::thread::sleep(Duration::from_secs(5));
            }
        });
    }

    // a test copy (own data folder) must not point the installed app's notifications at an icon in a temp folder
    if std::env::var_os("SPINYKIT_DATA").is_none() {
        sys::register_app_id(&data_dir(), include_bytes!("../../assets/icon.png"));
    }
    let (w, h, x, y) = event_loop.primary_monitor().map(|m| m.size().to_logical::<f64>(m.scale_factor()))
        .map_or((1100.0, 740.0, 40.0, 40.0), |s| window_fit(s.width, s.height));
    let window = WindowBuilder::new()
        .with_title("Spinykit Antivirus")
        .with_theme(Some(tao::window::Theme::Dark))
        .with_inner_size(tao::dpi::LogicalSize::new(w, h))
        .with_position(tao::dpi::LogicalPosition::new(x, y))
        .with_min_inner_size(tao::dpi::LogicalSize::new(900.0, 560.0))
        .with_visible(!minimized)
        .build(&event_loop)
        .expect("window");
    // started with Windows: straight to the taskbar, never on screen or focused. tao's own show/minimize calls
    // activate the window, so Windows shows it; tao still thinks it hidden (and would hide it again on its next
    // state change) until the user first opens it, when `synced` tells tao it is visible.
    let mut synced = !minimized;
    {
        use tao::platform::windows::WindowExtWindows;
        sys::set_icon(window.hwnd(), include_bytes!("../../assets/icon.png"));
    }
    if minimized {
        use tao::platform::windows::WindowExtWindows;
        sys::show_minimized_quietly(window.hwnd());
    }

    let mut context = WebContext::new(Some(data_dir().join("webview")));
    let ipc_app = app.clone();
    let mut args = String::from("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection"); // wry's defaults
    if let Ok(port) = std::env::var("SPINYKIT_DEVTOOLS_PORT") {
        args += &format!(" --remote-debugging-port={port}"); // automated UI tests only; off unless set
    }
    let webview = WebViewBuilder::new_with_web_context(&mut context)
        .with_additional_browser_args(args)
        .with_background_color((12, 14, 17, 255))
        .with_initialization_script(SHIM)
        .with_custom_protocol("spiny".into(), |_, req: http::Request<Vec<u8>>| {
            match asset(req.uri().path()) {
                Some((body, mime)) => http::Response::builder().header("Content-Type", mime).body(Cow::Borrowed(body)),
                None => http::Response::builder().status(404).body(Cow::Borrowed(&b""[..])),
            }
            .unwrap()
        })
        .with_navigation_handler(|url| own_page(&url))
        .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
        .with_ipc_handler(move |req: http::Request<String>| {
            if !own_page(&req.uri().to_string()) { return }
            let Ok(msg) = serde_json::from_str::<Value>(req.body()) else { return };
            let app = ipc_app.clone();
            std::thread::spawn(move || {
                let args = msg["args"].as_array().cloned().unwrap_or_default();
                let reply = app.call(msg["fn"].as_str().unwrap_or(""), &args);
                app.send(UserEvent::Js(format!("__reply({},{})", msg["id"], reply)));
            });
        })
        .with_url("http://spiny.localhost/ui.html")
        .build(&window)?;

    // the X button only hides the window: protection keeps running in the tray until "Quit"
    let menu = tray_icon::menu::Menu::new();
    let open = tray_icon::menu::MenuItem::new("Open Spinykit", true, None);
    let quit = tray_icon::menu::MenuItem::new("Quit (turns protection off)", true, None);
    let _ = menu.append_items(&[&open, &quit]);
    let png = png::Decoder::new(std::io::Cursor::new(&include_bytes!("../../assets/icon.png")[..])).read_info().map(|mut r| {
        let mut buf = vec![0; r.output_buffer_size().unwrap_or(0)];
        let info = r.next_frame(&mut buf).ok();
        (buf, info)
    });
    let icon = png.ok().and_then(|(buf, info)| info.and_then(|i| tray_icon::Icon::from_rgba(buf[..i.buffer_size()].to_vec(), i.width, i.height).ok()));
    let _tray = tray_icon::TrayIconBuilder::new().with_tooltip("Spinykit Antivirus").with_menu(Box::new(menu))
        .with_menu_on_left_click(false).with_icon(icon.unwrap_or_else(|| tray_icon::Icon::from_rgba(vec![0; 4], 1, 1).unwrap()))
        .build().ok();
    let p = app.proxy.lock().unwrap().clone();
    tray_icon::TrayIconEvent::set_event_handler(Some(move |e| {
        if let tray_icon::TrayIconEvent::Click { button: tray_icon::MouseButton::Left, button_state: tray_icon::MouseButtonState::Up, .. } = e {
            let _ = p.send_event(UserEvent::Show);
        }
    }));
    let p = app.proxy.lock().unwrap().clone();
    let (open_id, quit_id) = (open.id().clone(), quit.id().clone());
    tray_icon::menu::MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: tray_icon::menu::MenuEvent| {
        if e.id == open_id { let _ = p.send_event(UserEvent::Show); }
        if e.id == quit_id { let _ = p.send_event(UserEvent::Quit); }
    })));

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UserEvent::Js(code)) => {
                let _ = webview.evaluate_script(&code);
            }
            Event::UserEvent(UserEvent::Attention) => {
                // never pop over what the user is doing (a film, a game): only flash the taskbar button
                if !window.is_focused() {
                    if !window.is_visible() {
                        // closed to the tray: put it back on the taskbar (minimized, unfocused) so the flash is seen
                        use tao::platform::windows::WindowExtWindows;
                        sys::show_minimized_quietly(window.hwnd());
                        synced = false;
                    }
                    window.request_user_attention(Some(tao::window::UserAttentionType::Informational));
                }
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                use tao::platform::windows::WindowExtWindows;
                window.set_visible(false);
                // tao skips that for a window it believes hidden: started minimized and never opened (`synced`)
                unsafe { windows_sys::Win32::UI::WindowsAndMessaging::ShowWindow(window.hwnd() as _, 0) }; // SW_HIDE
            }
            Event::UserEvent(UserEvent::Show) => {
                synced = true;
                window.set_visible(true);
                window.set_minimized(false);
                window.set_focus();
            }
            Event::UserEvent(UserEvent::Quit) => {
                thaw_all();
                *flow = ControlFlow::Exit;
            }
            Event::WindowEvent { event: WindowEvent::Focused(true), .. } if !synced => {
                synced = true;
                window.set_visible(true); // already on screen and active: only tao's record changes
            }
            _ => {}
        }
    });
}
