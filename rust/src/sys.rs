//! Windows APIs: Authenticode, Mark-of-the-Web, running processes and their memory, fixed disks, autostart.
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::WinTrust::*;
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::ProcessStatus::K32EnumProcesses;
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::Threading::*;

/// This thread only gets processor time that the user's own programs leave free.
pub fn yield_to_user() {
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST) };
}

pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// Authenticode check via WinVerifyTrust. No network: revocation is not checked.
/// shortcut: embedded signatures only; catalog-signed system files count as unsigned, fine for Downloads.
pub fn is_signed(path: &Path) -> bool {
    let p = wide(path);
    let mut file = WINTRUST_FILE_INFO { cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: p.as_ptr(), ..Default::default() };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    data.Anonymous.pFile = &mut file;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let result = WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as *mut c_void);
        data.dwStateAction = WTD_STATEACTION_CLOSE; // frees the verify state
        WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as *mut c_void);
        result == 0
    }
}

/// Whether the file is in one of Windows' signature catalogs, which only administrators can add to: most of Windows'
/// own files are signed there and not in the file itself. Slow, so only asked about a file something was found in.
pub fn in_catalog(path: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::Cryptography::Catalog::*;
    let Ok(f) = std::fs::File::open(path) else { return false };
    ["SHA256", "SHA1"].iter().any(|algorithm| unsafe {
        let (mut admin, mut hash, mut len) = (0isize, [0u8; 32], 32u32);
        if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), wide(algorithm).as_ptr(), std::ptr::null(), 0) == 0 { return false }
        let hashed = CryptCATAdminCalcHashFromFileHandle2(admin, f.as_raw_handle() as HANDLE, &mut len, hash.as_mut_ptr(), 0) != 0;
        let found = if hashed { CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, std::ptr::null_mut()) } else { 0 };
        if found != 0 { CryptCATAdminReleaseCatalogContext(admin, found, 0); }
        CryptCATAdminReleaseContext(admin, 0);
        found != 0
    })
}

#[test]
fn windows_own_files_are_in_a_catalog() {
    assert!(in_catalog(Path::new(&(std::env::var("SystemRoot").unwrap() + r"\System32\notepad.exe"))));
    assert!(!in_catalog(&std::env::current_exe().unwrap()));
}

/// Mark-of-the-Web, from one read of the file's Zone.Identifier stream (a scan asks for every file): whether
/// Windows marked the file as downloaded from the internet (zone 3 or 4), and the address a browser says it came from.
pub fn motw(path: &Path) -> (bool, Option<String>) {
    let mut ads = path.as_os_str().to_owned();
    ads.push(":Zone.Identifier");
    let mut text = vec![];
    // a few hundred bytes from a browser; anything can write gigabytes there
    if std::fs::File::open(&ads).and_then(|f| std::io::Read::read_to_end(&mut std::io::Read::take(f, 64 << 10), &mut text)).is_err() { return (false, None) }
    let text = String::from_utf8_lossy(&text);
    let web = text.lines().any(|l| matches!(l.trim(), "ZoneId=3" | "ZoneId=4"));
    let url = text.lines().find_map(|l| l.trim().strip_prefix("HostUrl=").map(str::to_string)).filter(|u| u.starts_with("http"));
    (web, url)
}

/// Opens a file to read it and then delete it through the same handle (`delete_open`): what goes is the
/// file that was read, whatever its path leads to by then.
pub fn open_to_delete(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().access_mode(windows_sys::Win32::Foundation::GENERIC_READ | windows_sys::Win32::Storage::FileSystem::DELETE).open(path)
}

/// Deletes an open file, read-only ones too; it is gone when the handle closes.
pub fn delete_open(f: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::*;
    let ex = FILE_DISPOSITION_INFO_EX { Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE };
    let old = FILE_DISPOSITION_INFO { DeleteFile: true as _ }; // all that FAT disks know
    unsafe {
        SetFileInformationByHandle(f.as_raw_handle() as _, FileDispositionInfoEx, &ex as *const _ as *const c_void, size_of_val(&ex) as u32) != 0
            || SetFileInformationByHandle(f.as_raw_handle() as _, FileDispositionInfo, &old as *const _ as *const c_void, size_of_val(&old) as u32) != 0
    }
}

/// Where an open file really is, links and junctions resolved (`\\?\` form, as std::fs::canonicalize gives).
pub fn final_path(f: &std::fs::File) -> Option<PathBuf> {
    use std::os::windows::io::AsRawHandle;
    let mut buf = vec![0u16; 32768];
    let n = unsafe { windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW(f.as_raw_handle() as _, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    (n > 0 && n < buf.len()).then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])))
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> Option<Handle> {
    let h = unsafe { OpenProcess(access, 0, pid) };
    (!h.is_null()).then_some(Handle(h))
}

pub fn pids() -> Vec<u32> {
    let mut pids = vec![0u32; 8192];
    let mut needed = 0u32;
    unsafe { K32EnumProcesses(pids.as_mut_ptr(), (pids.len() * 4) as u32, &mut needed) };
    pids.truncate(needed as usize / 4);
    pids
}

/// {executable path: [pids]} of running processes (the ones we're allowed to query).
pub fn running_programs() -> BTreeMap<PathBuf, Vec<u32>> {
    let mut out: BTreeMap<PathBuf, Vec<u32>> = BTreeMap::new();
    for pid in pids() {
        // absolute: drops "Registry", "MemCompression"; a path that no longer exists is kept (deleted while running)
        if let Some(p) = image(pid).filter(|p| p.is_absolute()) {
            out.entry(p).or_default().push(pid);
        }
    }
    out
}

/// Executable path of a running process.
pub fn image(pid: u32) -> Option<PathBuf> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut buf = vec![0u16; 32768]; // the longest path there is: a program deeper than the buffer would go unchecked
    let mut size = buf.len() as u32;
    (unsafe { QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut size) } != 0)
        .then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..size as usize])))
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(h: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
}

/// Command line of a running process (ProcessCommandLineInformation, Windows 8.1+; no admin needed for our own user).
pub fn command_line(pid: u32) -> Option<String> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    // a UNICODE_STRING header and the text it points to, 64 KB at most: a padded command line must fit too
    let mut buf = vec![0u64; 8192 + 8];
    let mut got = 0u32;
    if unsafe { NtQueryInformationProcess(h.0, 60, buf.as_mut_ptr() as *mut c_void, (buf.len() * 8) as u32, &mut got) } != 0 {
        return None;
    }
    let len = (buf[0] & 0xffff) as usize / 2;
    if len == 0 || buf[1] == 0 {
        return Some(String::new());
    }
    let text = unsafe { std::slice::from_raw_parts(buf[1] as *const u16, len) }; // points inside `buf`
    Some(String::from_utf16_lossy(text))
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSuspendProcess(h: HANDLE) -> i32;
    fn NtResumeProcess(h: HANDLE) -> i32;
}

/// A process whose every thread is frozen: a new program waits while it is checked. Dropping this lets it run on.
/// On Windows 11 so does the end of our own process, however it comes: the installer ends the running app by force,
/// and a setup file that waited for its check would otherwise stay frozen for good.
/// Windows 10 has no such call: there a small helper process (`thaw_mode`) lets the frozen ones run on when we are gone.
/// shortcut: ending all Spinykit.exe by name also ends the helper, a watchdog service would be needed for that.
pub struct Frozen {
    pid: u32,
    process: Handle,
    state: Option<Handle>, // Windows 11's "state change" object: the process is frozen as long as it is open
}

unsafe impl Send for Frozen {} // only handles, valid on every thread

type CreateStateChange = unsafe extern "system" fn(*mut HANDLE, u32, *const c_void, HANDLE, u64) -> i32;
type ChangeState = unsafe extern "system" fn(HANDLE, HANDLE, i32, *const c_void, usize, u64) -> i32;

fn state_change(process: HANDLE) -> Option<Handle> {
    if cfg!(test) && std::env::var_os("SPINY_WIN10").is_some() { return None }
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    unsafe {
        let ntdll = GetModuleHandleW(wide("ntdll.dll").as_ptr());
        let create: CreateStateChange = std::mem::transmute(GetProcAddress(ntdll, c"NtCreateProcessStateChange".as_ptr().cast())?);
        let change: ChangeState = std::mem::transmute(GetProcAddress(ntdll, c"NtChangeProcessState".as_ptr().cast())?);
        let mut h: HANDLE = std::ptr::null_mut();
        if create(&mut h, 0x000F_0001, std::ptr::null(), process, 0) < 0 { return None } // PROCESS_STATE_ALL_ACCESS
        let state = Handle(h);
        (change(state.0, process, 0, std::ptr::null(), 0, 0) >= 0).then_some(state) // 0: suspend
    }
}

pub fn freeze(pid: u32) -> Option<Frozen> {
    if let Some(process) = open(pid, PROCESS_SUSPEND_RESUME | PROCESS_SET_INFORMATION) && let Some(state) = state_change(process.0) {
        return Some(Frozen { pid, process, state: Some(state) });
    }
    let process = open(pid, PROCESS_SUSPEND_RESUME)?;
    tell_helper('+', pid); // before it is frozen, so there is no moment without someone to free it
    if unsafe { NtSuspendProcess(process.0) } < 0 {
        tell_helper('-', pid);
        return None;
    }
    Some(Frozen { pid, process, state: None })
}

/// Tells the helper process which programs are frozen; starts it if it isn't running.
fn tell_helper(what: char, pid: u32) {
    use std::io::Write;
    use std::process::{Child, Command, Stdio};
    static HELPER: std::sync::Mutex<Option<Child>> = std::sync::Mutex::new(None);
    let args: &[&str] = if cfg!(test) { &["--exact", "tests::thaw_helper", "--ignored"] } else { &["--thaw"] };
    let mut helper = HELPER.lock().unwrap();
    for _ in 0..2 {
        if helper.is_none() {
            *helper = std::env::current_exe().and_then(|exe| Command::new(exe).args(args)
                .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()).ok();
        }
        let Some(child) = helper.as_mut() else { return };
        if writeln!(child.stdin.as_ref().unwrap(), "{what}{pid}").is_ok() { return }
        *helper = None; // it was ended: once more with a new one
    }
}

/// The helper: reads "+pid" (about to be frozen) and "-pid" (no longer our business) until our main process ends,
/// then lets all that are left run on. Its open handles keep Windows from giving their ids to other programs.
pub fn thaw_mode() {
    let mut frozen = BTreeMap::new();
    for line in std::io::stdin().lines().map_while(Result::ok) {
        let Some((what, Ok(pid))) = line.split_at_checked(1).map(|(w, p)| (w, p.parse::<u32>())) else { continue };
        if what == "-" {
            frozen.remove(&pid);
        } else if let Some(process) = open(pid, PROCESS_SUSPEND_RESUME) {
            frozen.insert(pid, process);
        }
    }
    for process in frozen.values() { unsafe { NtResumeProcess(process.0) }; }
}

impl Frozen {
    /// Frozen for good, also after we end: a threat that could not be stopped.
    pub fn keep(self) {
        if self.state.is_some() { unsafe { NtSuspendProcess(self.process.0) }; } else { tell_helper('-', self.pid); std::mem::forget(self) }
    }

    #[cfg(test)]
    pub fn ends_with_us(&self) -> bool { self.state.is_some() }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        if self.state.take().is_none() {
            unsafe { NtResumeProcess(self.process.0) };
            tell_helper('-', self.pid);
        }
    }
}

/// Stops a process and waits up to 2 s for it to exit, so its program file can be moved afterwards.
pub fn kill(pid: u32) -> bool {
    let Some(h) = open(pid, PROCESS_TERMINATE | PROCESS_SYNCHRONIZE) else { return false };
    unsafe { TerminateProcess(h.0, 1) != 0 && WaitForSingleObject(h.0, 2000) == 0 }
}

/// A running program with all its processes, for the "Memory & apps" page.
pub struct Running {
    pub path: PathBuf,
    pub name: String,
    pub processes: usize,
    pub mb: u64,
    pub cpu: f64, // percent of the whole processor since the last call
    pub locked: bool, // Windows itself, us, or the browser part that draws our window: not to be ended from here
}

fn part_of_windows(exe: &Path) -> bool {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase() + r"\";
    exe.to_string_lossy().to_lowercase().starts_with(&root)
}

fn locked(exe: &Path) -> bool {
    part_of_windows(exe) || exe.file_name().is_some_and(|n| n.eq_ignore_ascii_case("msedgewebview2.exe"))
        || std::env::current_exe().is_ok_and(|me| me == exe)
}

/// Processor use of every process, in percent of the whole processor, as `apps` measured it last.
static CPU: std::sync::Mutex<BTreeMap<u32, f64>> = std::sync::Mutex::new(BTreeMap::new());

/// Every running program this user may ask about, the ones that belong to Windows as one entry.
pub fn apps() -> Vec<Running> {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Instant;
    static LAST: Mutex<Option<(Instant, HashMap<u32, u64>)>> = Mutex::new(None);
    static NAMES: Mutex<BTreeMap<PathBuf, String>> = Mutex::new(BTreeMap::new());
    let mut last = LAST.lock().unwrap();
    let (mut times, mut out, mut load) = (HashMap::new(), BTreeMap::<PathBuf, Running>::new(), BTreeMap::new());
    // 100 ns units one processor thread had since the last call, times the threads there are
    let span = last.as_ref().map_or(f64::INFINITY, |(t, _)| t.elapsed().as_nanos() as f64 / 100.0 * crate::engine::cpu_threads() as f64);
    for (path, pids) in running_programs() {
        let windows = part_of_windows(&path);
        let key = if windows { PathBuf::from("Windows") } else { path.clone() };
        let app = out.entry(key).or_insert_with(|| Running {
            name: if windows { "Windows".into() } else if std::env::current_exe().is_ok_and(|me| me == path) { "Spinykit".into() } else { NAMES.lock().unwrap().entry(path.clone()).or_insert_with(|| description(&path)).clone() },
            locked: locked(&path), path, processes: 0, mb: 0, cpu: 0.0,
        });
        for pid in pids {
            let Some((bytes, time)) = use_of(pid) else { continue };
            app.processes += 1;
            app.mb += bytes >> 10; // KB while adding up
            // a process that is new, or has the number of one that ended, counts from its next time on
            let before = last.as_ref().and_then(|(_, t)| t.get(&pid)).copied().unwrap_or(time);
            let cpu = time.saturating_sub(before) as f64 / span * 100.0;
            load.insert(pid, cpu);
            app.cpu += cpu;
            times.insert(pid, time);
        }
    }
    *last = Some((Instant::now(), times));
    *CPU.lock().unwrap() = load;
    out.into_values().filter(|a| a.processes > 0).map(|a| Running { mb: a.mb >> 10, ..a }).collect()
}

/// (memory only this process uses in bytes, processor time in 100 ns) of a process.
fn use_of(pid: u32) -> Option<(u64, u64)> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2};
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    unsafe {
        let mut m: PROCESS_MEMORY_COUNTERS_EX2 = std::mem::zeroed();
        let p = &mut m as *mut _ as *mut PROCESS_MEMORY_COUNTERS;
        let mut bytes = 0;
        if K32GetProcessMemoryInfo(h.0, p, size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32) != 0 {
            bytes = m.PrivateWorkingSetSize as u64;
        } else if K32GetProcessMemoryInfo(h.0, p, size_of::<PROCESS_MEMORY_COUNTERS>() as u32) != 0 {
            bytes = m.WorkingSetSize as u64; // older Windows 10: with what it shares
        }
        let (mut a, mut b, mut kernel, mut user) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        if GetProcessTimes(h.0, &mut a, &mut b, &mut kernel, &mut user) == 0 { return None }
        let n = |f: FILETIME| (f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64;
        Some((bytes, n(kernel) + n(user)))
    }
}

/// The name a program gives itself ("Google Chrome"), else its file name.
fn description(exe: &Path) -> String {
    use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
    let file = exe.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let w = wide(exe);
    let mut buf = vec![0u8; unsafe { GetFileVersionInfoSizeW(w.as_ptr(), std::ptr::null_mut()) } as usize];
    if buf.is_empty() || unsafe { GetFileVersionInfoW(w.as_ptr(), 0, buf.len() as u32, buf.as_mut_ptr().cast()) } == 0 { return file }
    let ask = |what: &str| {
        let (mut p, mut n) = (std::ptr::null_mut::<c_void>(), 0u32);
        (unsafe { VerQueryValueW(buf.as_ptr().cast(), wide(what).as_ptr(), &mut p, &mut n) } != 0 && !p.is_null() && n > 0).then_some((p as *const u16, n as usize))
    };
    let Some((p, _)) = ask(r"\VarFileInfo\Translation").filter(|(_, bytes)| *bytes >= 4) else { return file };
    let (lang, page) = unsafe { (p.read_unaligned(), p.add(1).read_unaligned()) }; // points inside `buf`
    let Some((p, n)) = ask(&format!(r"\StringFileInfo\{lang:04x}{page:04x}\FileDescription")) else { return file };
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) });
    let text = text.split('\0').next().unwrap_or_default().trim(); // some give a length that runs into the next field
    if text.is_empty() { file } else { text.chars().take(80).collect() }
}

/// One process of a program, for the list behind "10 processes".
pub struct Process {
    pub pid: u32,
    pub what: String,
    pub mb: u64,
    pub cpu: f64,
}

/// The processes of a program, with what tells them apart: the window's title, a browser part's job or what it was started with.
pub fn processes(exe: &Path) -> Vec<Process> {
    let load = CPU.lock().unwrap().clone();
    let pids = if exe == Path::new("Windows") { running_programs().into_iter().filter(|(p, _)| part_of_windows(p)).flat_map(|(_, v)| v).collect() }
        else { running_programs().remove(exe).unwrap_or_default() };
    let titles = window_titles();
    pids.into_iter().filter_map(|pid| {
        let what = if exe == Path::new("Windows") { image(pid)?.file_name()?.to_string_lossy().into_owned() }
            else { titles.get(&pid).cloned().unwrap_or_else(|| job(&command_line(pid).unwrap_or_default())) };
        Some(Process { pid, what, mb: use_of(pid)?.0 >> 20, cpu: load.get(&pid).copied().unwrap_or(0.0) })
    }).collect()
}

/// What a command line says about its process.
fn job(line: &str) -> String {
    let line = line.trim();
    let args = match line.strip_prefix('"') {
        Some(rest) => rest.split_once('"').map_or("", |(_, a)| a),
        None => line.to_ascii_lowercase().find(".exe").map_or("", |i| &line[i + 4..]),
    }.trim();
    let kind = args.split_whitespace().find_map(|a| a.strip_prefix("--type="));
    match kind {
        _ if args.is_empty() => "Main process".into(),
        Some("renderer") if args.contains("--extension-process") => "Extension".into(),
        Some("renderer") => "Page or tab".into(),
        Some("gpu-process") => "Graphics".into(),
        Some("crashpad-handler") => "Crash reporter".into(),
        Some("utility") if args.contains("network.mojom") => "Network".into(),
        Some("utility") if args.contains("audio.mojom") => "Sound".into(),
        Some(_) => "Helper".into(),
        None => args.chars().take(160).collect(),
    }
}

/// {process: title of its topmost visible window}
fn window_titles() -> BTreeMap<u32, String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible};
    unsafe extern "system" fn each(hwnd: *mut c_void, out: isize) -> i32 {
        let (mut pid, mut text) = (0u32, [0u16; 200]);
        unsafe {
            let out = &mut *(out as *mut BTreeMap<u32, String>); // ours, for as long as EnumWindows runs
            let n = if IsWindowVisible(hwnd) != 0 { GetWindowTextW(hwnd, text.as_mut_ptr(), text.len() as i32) } else { 0 };
            if n > 0 {
                GetWindowThreadProcessId(hwnd, &mut pid);
                out.entry(pid).or_insert_with(|| String::from_utf16_lossy(&text[..n as usize]));
            }
        }
        1
    }
    let mut out = BTreeMap::new();
    unsafe { EnumWindows(Some(each), &mut out as *mut _ as isize) };
    out
}

/// Ends the given processes of a program; a number that belongs to another program by now is left alone. Returns how many still run.
pub fn end_processes(exe: &Path, pids: &[u32]) -> usize {
    if locked(exe) { return pids.len() }
    pids.iter().filter(|pid| image(**pid).is_some_and(|p| p == exe) && !kill(**pid)).count()
}

/// A program's icon, ICON x ICON pixels, 4 bytes each: red, green, blue, opacity.
pub const ICON: usize = 48;
pub fn icon(exe: &Path) -> Option<Vec<u8>> {
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO, PrivateExtractIconsW};
    let mut path = wide(exe);
    if path.len() > 260 { return None } // the call takes a fixed 260 characters
    path.resize(260, 0);
    unsafe {
        let mut h: HICON = std::ptr::null_mut();
        let n = PrivateExtractIconsW(path.as_ptr().cast(), 0, ICON as i32, ICON as i32, &mut h, std::ptr::null_mut(), 1, 0);
        if n == 0 || n == u32::MAX || h.is_null() { return None }
        let mut info: ICONINFO = std::mem::zeroed();
        let mut px = vec![0u8; ICON * ICON * 4];
        let mut ok = false;
        if GetIconInfo(h, &mut info) != 0 {
            let mut b: BITMAPINFO = std::mem::zeroed();
            b.bmiHeader = BITMAPINFOHEADER { biSize: size_of::<BITMAPINFOHEADER>() as u32, biWidth: ICON as i32, biHeight: -(ICON as i32), biPlanes: 1, biBitCount: 32, ..Default::default() };
            let dc = GetDC(std::ptr::null_mut());
            ok = !info.hbmColor.is_null() && GetDIBits(dc, info.hbmColor, 0, ICON as u32, px.as_mut_ptr().cast(), &mut b, DIB_RGB_COLORS) == ICON as i32;
            ReleaseDC(std::ptr::null_mut(), dc);
            if !info.hbmColor.is_null() { DeleteObject(info.hbmColor); }
            DeleteObject(info.hbmMask);
        }
        DestroyIcon(h);
        // old icons without an opacity of their own would be invisible: the page shows the letter instead
        if !ok || px.iter().skip(3).step_by(4).all(|a| *a == 0) { return None }
        for p in px.chunks_exact_mut(4) { p.swap(0, 2) }
        Some(px)
    }
}

/// Asks every program except the one in front to give back memory it isn't using right now. Returns the MB that got free.
/// It comes back as programs need it, so this helps once, before something big, not as a habit.
pub fn free_memory() -> u64 {
    use windows_sys::Win32::System::ProcessStatus::K32EmptyWorkingSet;
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
    let mut front = 0;
    unsafe { GetWindowThreadProcessId(GetForegroundWindow(), &mut front) };
    let before = free_ram_mb();
    for pid in pids().into_iter().filter(|p| *p != front) {
        if let Some(h) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA) { unsafe { K32EmptyWorkingSet(h.0) }; }
    }
    std::thread::sleep(std::time::Duration::from_secs(1)); // Windows counts it as free a moment later
    free_ram_mb().saturating_sub(before)
}

/// Ends every process of a program. False: it is a locked one, or something of it still runs.
pub fn end_app(exe: &Path) -> bool {
    if locked(exe) { return false }
    // again if it starts a new one meanwhile, as browsers do
    (0..3).any(|_| match running_programs().get(exe) {
        None => true,
        Some(pids) => { for pid in pids { kill(*pid); } !running_programs().contains_key(exe) }
    })
}

#[test]
fn programs_are_listed_and_ended_but_not_windows_or_us() {
    let dir = std::env::temp_dir().join(format!("spiny-end-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ping = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\ping.exe");
    let exe = dir.join("spinyping.exe");
    std::fs::copy(&ping, &exe).unwrap();
    let start = |exe: &Path| std::process::Command::new(exe).args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
    let (mut a, mut b, mut windows) = (start(&exe), start(&exe), start(&ping));
    let list = apps();
    let app = list.iter().find(|a| a.path == exe).unwrap();
    assert!(app.processes == 2 && !app.locked && !app.name.is_empty());
    assert!(list.iter().filter(|a| a.name == "Windows").count() == 1 && list.iter().any(|a| a.mb > 0));
    assert!(list.iter().all(|a| !a.name.contains('\0')));
    // one of the two, and nothing that belongs to another program
    let both = processes(&exe);
    assert!(both.len() == 2 && both.iter().all(|p| p.what == "-n 30 127.0.0.1"));
    assert_eq!(end_processes(&exe, &[a.id(), windows.id()]), 0);
    assert!(a.try_wait().unwrap().is_some() && b.try_wait().unwrap().is_none() && windows.try_wait().unwrap().is_none());
    assert_eq!(end_processes(&ping, &[windows.id()]), 1);
    let mut c = start(&exe);
    assert!(end_app(&exe) && c.try_wait().unwrap().is_some() && b.try_wait().unwrap().is_some());
    assert!(!end_app(&ping) && windows.try_wait().unwrap().is_none());
    assert!(!end_app(&std::env::current_exe().unwrap()));
    windows.kill().unwrap();
    let _ = (windows.wait(), std::fs::remove_dir_all(&dir));
}

#[test]
fn processes_are_named_and_icons_read() {
    assert_eq!(job(r#""C:\a b\chrome.exe" --type=renderer --lang=en"#), "Page or tab");
    assert_eq!(job(r#""C:\a b\chrome.exe" --type=renderer --extension-process"#), "Extension");
    assert_eq!((job(r"C:\x\Node.EXE  server.js"), job(r#""C:\x\a.exe""#)), ("server.js".into(), "Main process".into()));
    let px = icon(&PathBuf::from(std::env::var("SystemRoot").unwrap()).join("explorer.exe")).unwrap();
    assert!(px.len() == ICON * ICON * 4 && px.chunks_exact(4).any(|p| p[3] == 255) && px.chunks_exact(4).any(|p| p[3] == 0));
    assert!(icon(Path::new(r"C:\no\such.exe")).is_none());
}

/// Sends the path of every file created, written, renamed or deleted under `root` (Windows change notifications,
/// no polling) from a thread of its own, until the folder goes away or `tx` is dropped.
/// Folder watchers that can be started again: `revive` restarts each one whose thread ended while its folder
/// exists again, and returns those folders.
pub struct Watchers {
    tx: crossbeam_channel::Sender<PathBuf>,
    list: Vec<(PathBuf, bool, std::thread::JoinHandle<()>)>,
}

impl Watchers {
    pub fn new(tx: crossbeam_channel::Sender<PathBuf>) -> Self {
        Watchers { tx, list: vec![] }
    }

    pub fn add(&mut self, root: PathBuf, subtree: bool) {
        let h = watch(root.clone(), subtree, self.tx.clone());
        self.list.push((root, subtree, h));
    }

    pub fn revive(&mut self) -> Vec<PathBuf> {
        let mut out = vec![];
        for (root, subtree, h) in &mut self.list {
            if h.is_finished() && root.is_dir() {
                *h = watch(root.clone(), *subtree, self.tx.clone());
                out.push(root.clone());
            }
        }
        out
    }
}

/// Its thread ends when the folder can't be watched any more (deleted, handle gone bad): the caller restarts it.
/// Windows drops all pending events when too many come at once, and reports a folder moved in as one event: the
/// new files are then looked up on the disk.
pub fn watch(root: PathBuf, subtree: bool, tx: crossbeam_channel::Sender<PathBuf>) -> std::thread::JoinHandle<()> {
    use windows_sys::Win32::Storage::FileSystem::*;
    std::thread::spawn(move || {
        let h = unsafe {
            CreateFileW(wide(&root).as_ptr(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut())
        };
        if h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return;
        }
        let h = Handle(h);
        let mut buf = vec![0u32; 16384]; // 64 KB (the limit for network folders), DWORD-aligned as required
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE;
        // everything before this was reported; 2 s early, since file times are coarser than the clock
        let now = || std::time::SystemTime::now() - std::time::Duration::from_secs(2);
        let mut seen = now();
        loop {
            let mut got = 0u32;
            let ok = unsafe {
                ReadDirectoryChangesW(h.0, buf.as_mut_ptr() as *mut c_void, (buf.len() * 4) as u32, subtree as i32,
                                      filter, &mut got, std::ptr::null_mut(), None)
            };
            let back = now();
            if ok == 0 {
                return;
            }
            if got == 0 {
                // on a thread of its own: AppData can take minutes, and more events would be lost meanwhile
                let (root, tx) = (root.clone(), tx.clone());
                std::thread::spawn(move || {
                    yield_to_user();
                    files_since(&root, subtree, Some(seen)).all(|p| tx.send(p).is_ok())
                });
            }
            let mut off = 0usize;
            while got > 0 {
                let info = unsafe { &*((buf.as_ptr() as *const u8).add(off) as *const FILE_NOTIFY_INFORMATION) };
                let name = unsafe { std::slice::from_raw_parts(info.FileName.as_ptr(), info.FileNameLength as usize / 2) };
                let path = root.join(std::ffi::OsString::from_wide(name));
                let new_dir = subtree && matches!(info.Action, FILE_ACTION_ADDED | FILE_ACTION_RENAMED_NEW_NAME)
                    && std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
                if new_dir && !files_since(&path, true, None).all(|p| tx.send(p).is_ok()) || tx.send(path).is_err() {
                    return;
                }
                if info.NextEntryOffset == 0 {
                    break;
                }
                off += info.NextEntryOffset as usize;
            }
            seen = back;
        }
    })
}

/// Files under `root` made or changed after `since` (all without it), links not followed. A copied or unpacked file
/// keeps its old change time but gets a new creation time.
/// shortcut: an old file moved here keeps both, so it is missed when events were dropped; the next scan finds it.
fn files_since(root: &Path, subtree: bool, since: Option<std::time::SystemTime>) -> impl Iterator<Item = PathBuf> {
    walkdir::WalkDir::new(root).max_depth(if subtree { usize::MAX } else { 1 }).into_iter().flatten()
        .filter(move |e| e.file_type().is_file() && since.is_none_or(|t| e.metadata()
            .is_ok_and(|m| m.created().is_ok_and(|c| c >= t) || m.modified().is_ok_and(|c| c >= t))))
        .map(|e| e.into_path())
}

/// Processes that have `path` open right now (Restart Manager), with their executable when we may see it.
/// COM for this thread (once): Restart Manager and the shell call into COM, and on threads without it two of them
/// starting urlmon at the same moment crashed the process (access violation in a critical section).
fn com() {
    thread_local!(static INIT: () = unsafe {
        windows_sys::Win32::System::Com::CoInitializeEx(std::ptr::null(), windows_sys::Win32::System::Com::COINIT_MULTITHREADED as u32);
    });
    INIT.with(|_| {});
}

pub fn lockers(path: &Path) -> Vec<(u32, String)> {
    use windows_sys::Win32::System::RestartManager::*;
    com();
    let (mut session, mut key) = (0u32, [0u16; CCH_RM_SESSION_KEY as usize + 1]);
    if unsafe { RmStartSession(&mut session, 0, key.as_mut_ptr()) } != 0 {
        return vec![];
    }
    let p = wide(path);
    let mut infos: [RM_PROCESS_INFO; 16] = unsafe { std::mem::zeroed() };
    let (mut needed, mut count, mut reasons) = (0u32, infos.len() as u32, 0u32);
    let ok = unsafe {
        RmRegisterResources(session, 1, &p.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null()) == 0
            && RmGetList(session, &mut needed, &mut count, infos.as_mut_ptr(), &mut reasons) == 0
    };
    unsafe { RmEndSession(session) };
    if !ok {
        return vec![];
    }
    infos[..count as usize].iter().map(|i| {
        let pid = i.Process.dwProcessId;
        let name = String::from_utf16_lossy(&i.strAppName[..i.strAppName.iter().position(|&c| c == 0).unwrap_or(256)]);
        (pid, image(pid).map_or(name, |p| p.to_string_lossy().into()))
    }).collect()
}

/// Calls `each(bytes, suspicious)` with the committed, readable memory regions of a process (up to `budget` bytes
/// in all, regions over 64 MB skipped). Suspicious: executable memory that no file on disk backs, or writable and
/// executable memory: where injected, unpacked or fileless code lives. With `only_suspicious` the rest is skipped.
pub fn read_memory(pid: u32, budget: usize, only_suspicious: bool, mut each: impl FnMut(&[u8], bool) -> bool) {
    let Some(h) = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) else { return };
    let (mut addr, mut left, mut buf) = (0usize, budget, Vec::new());
    loop {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { VirtualQueryEx(h.0, addr as *const c_void, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>()) } == 0 {
            return;
        }
        let size = mbi.RegionSize;
        let readable = mbi.State == MEM_COMMIT && mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0 && mbi.Protect != 0;
        let exec = mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY) != 0;
        let suspicious = exec && (mbi.Type != MEM_IMAGE || mbi.Protect & PAGE_EXECUTE_READWRITE != 0);
        if readable && (suspicious || !only_suspicious) && size <= 64 << 20 && size <= left {
            buf.resize(size, 0);
            let mut got = 0usize;
            if unsafe { ReadProcessMemory(h.0, mbi.BaseAddress, buf.as_mut_ptr() as *mut c_void, size, &mut got) } != 0 && got > 0 {
                left -= got;
                if !each(&buf[..got], suspicious) {
                    return;
                }
            }
        }
        addr = mbi.BaseAddress as usize + size;
        if size == 0 || left == 0 {
            return;
        }
    }
}

/// Loaded modules whose PE headers in memory differ from the file on disk (process hollowing, module stomping).
/// The loader rewrites ImageBase when it relocates a module, so that field is not compared.
pub fn tampered_modules(pid: u32) -> Vec<PathBuf> {
    use windows_sys::Win32::System::ProcessStatus::{K32EnumProcessModulesEx, K32GetModuleFileNameExW, LIST_MODULES_ALL};
    use std::io::Read;
    let Some(h) = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) else { return vec![] };
    let mut mods = vec![std::ptr::null_mut(); 2048];
    let mut needed = 0u32;
    if unsafe { K32EnumProcessModulesEx(h.0, mods.as_mut_ptr(), (mods.len() * size_of::<usize>()) as u32, &mut needed, LIST_MODULES_ALL) } == 0 {
        return vec![];
    }
    mods.truncate((needed as usize / size_of::<usize>()).min(mods.len()));
    let mut out = vec![];
    for m in mods {
        let mut name = [0u16; 1024];
        let n = unsafe { K32GetModuleFileNameExW(h.0, m, name.as_mut_ptr(), name.len() as u32) } as usize;
        let mut path = PathBuf::from(std::ffi::OsString::from_wide(&name[..n]));
        let (mut mem, mut disk) = (vec![0u8; 4096], vec![0u8; 4096]);
        let mut got = 0usize;
        let read = unsafe { ReadProcessMemory(h.0, m as *const c_void, mem.as_mut_ptr() as *mut c_void, 4096, &mut got) } != 0;
        let Ok(mut disk_n) = std::fs::File::open(&path).and_then(|mut f| f.read(&mut disk)) else { continue };
        let u16at = |b: &[u8], o: usize| b.get(o..o + 2).map_or(0, |x| u16::from_le_bytes([x[0], x[1]]) as usize);
        let pe = u16at(&disk, 0x3C); // e_lfanew is small in practice; the PE check below rejects anything odd
        if u16at(&mem, pe + 4) != u16at(&disk, pe + 4) {
            // a 32-bit process: Windows names its 32-bit system DLLs by their System32 path, but they live in SysWOW64
            path = PathBuf::from(path.to_string_lossy().to_lowercase().replace(r"\system32\", r"\syswow64\"));
            let Ok(n) = std::fs::File::open(&path).and_then(|mut f| f.read(&mut disk)) else { continue };
            disk_n = n;
        }
        let opt = pe + 24;
        if !read || got < 4096 || !disk.starts_with(b"MZ") || opt + 240 > disk_n || disk.get(pe..pe + 4) != Some(b"PE\0\0") {
            continue;
        }
        // .NET assemblies are mapped by the .NET runtime itself, not by Windows' loader
        let dirs = if u16at(&disk, opt) == 0x20b { opt + 112 } else { opt + 96 };
        if disk[dirs + 14 * 8..dirs + 14 * 8 + 4] != [0; 4] {
            continue;
        }
        let headers = (u32::from_le_bytes(disk[opt + 60..opt + 64].try_into().unwrap()) as usize).min(disk_n);
        for b in [&mut mem, &mut disk] {
            b[opt + 24..opt + 32].fill(0); // ImageBase (PE32+), BaseOfData + ImageBase (PE32)
        }
        if mem[..headers] != disk[..headers] {
            out.push(path);
        }
    }
    out
}

/// Fixed disks only (no USB sticks, network or optical drives).
pub fn fixed_drives() -> Vec<PathBuf> {
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| format!("{}:\\", (b'A' + i) as char))
        .filter(|d| unsafe { GetDriveTypeW(wide(d).as_ptr()) } == 3)
        .map(PathBuf::from)
        .collect()
}

/// Drives that appeared since the last call (USB sticks, SD cards, and external disks, which report as fixed).
/// `mask` holds the drive letters seen so far; one GetLogicalDrives call when nothing changed.
pub fn new_drives(mask: &mut u32) -> Vec<PathBuf> {
    let now = unsafe { GetLogicalDrives() };
    let added = now & !*mask;
    *mask = now;
    (0..26u8)
        .filter(|i| added & (1 << i) != 0)
        .map(|i| format!("{}:\\", (b'A' + i) as char))
        .filter(|d| matches!(unsafe { GetDriveTypeW(wide(d).as_ptr()) }, 2 | 3))
        .map(PathBuf::from)
        .collect()
}

/// (drive, file number) of a file that has more than one name (hard links). Asks without opening its content.
pub fn shared_file(path: &Path) -> Option<(u32, u64)> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    let f = std::fs::OpenOptions::new().access_mode(0).open(path).ok()?;
    let mut i = windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION::default();
    let ok = unsafe { windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle(f.as_raw_handle(), &mut i) } != 0;
    (ok && i.nNumberOfLinks > 1).then_some((i.dwVolumeSerialNumber, (i.nFileIndexHigh as u64) << 32 | i.nFileIndexLow as u64))
}

/// True for files on drives that can disappear mid-read: removable, network (also UNC paths) and optical.
pub fn can_vanish(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    if s.starts_with(r"\\") || s.to_lowercase().starts_with(r"unc\") {
        return true;
    }
    let root = s.get(..2).filter(|r| r.ends_with(':')).map(|r| format!(r"{r}\"));
    root.is_some_and(|r| matches!(unsafe { GetDriveTypeW(wide(r).as_ptr()) }, 2 | 4 | 5))
}

pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// Start with Windows (current user only, HKCU Run key) so real-time watching keeps going after a reboot.
pub fn set_autostart(on: bool, name: &str) {
    set_autostart_in(RUN_KEY, on, name)
}

pub fn get_autostart(name: &str) -> bool {
    get_autostart_in(RUN_KEY, name)
}

/// Puts our autostart entry back if something removed it; true when it had to. `key` is the Run key (tests use
/// a throwaway one).
pub fn ensure_autostart(key: &str, name: &str) -> bool {
    let gone = !get_autostart_in(key, name);
    if gone {
        set_autostart_in(key, true, name);
    }
    gone
}

pub fn set_autostart_in(key: &str, on: bool, name: &str) {
    let exe = std::env::current_exe().unwrap_or_default();
    let cmd = wide(format!("\"{}\" --minimized", exe.display()));
    unsafe {
        if on {
            RegSetKeyValueW(HKEY_CURRENT_USER, wide(key).as_ptr(), wide(name).as_ptr(), REG_SZ,
                            cmd.as_ptr() as *const c_void, (cmd.len() * 2) as u32);
        } else {
            RegDeleteKeyValueW(HKEY_CURRENT_USER, wide(key).as_ptr(), wide(name).as_ptr());
        }
    }
}

pub fn get_autostart_in(key: &str, name: &str) -> bool {
    let mut size = 0u32;
    let r = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, wide(key).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_SZ,
                     std::ptr::null_mut(), std::ptr::null_mut(), &mut size)
    };
    r == 0 && size > 2
}

fn hive(machine: bool) -> HKEY {
    if machine { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER }
}

/// A DWORD registry value (64-bit view); None if missing or not readable.
pub fn reg_dword(machine: bool, path: &str, name: &str) -> Option<u32> {
    let (mut v, mut size) = (0u32, 4u32);
    let r = unsafe {
        RegGetValueW(hive(machine), wide(path).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
                     std::ptr::null_mut(), &mut v as *mut u32 as *mut c_void, &mut size)
    };
    (r == 0).then_some(v)
}

/// A string registry value; None if missing, empty or not readable.
pub fn reg_string(machine: bool, path: &str, name: &str) -> Option<String> {
    let mut buf = vec![0u16; 4096];
    let mut size = (buf.len() * 2) as u32;
    let r = unsafe {
        RegGetValueW(hive(machine), wide(path).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                     std::ptr::null_mut(), buf.as_mut_ptr() as *mut c_void, &mut size)
    };
    // up to the NUL: for a value with %variables% the size Windows gives is more than the text
    let s = String::from_utf16_lossy(&buf[..buf.iter().position(|&c| c == 0).unwrap_or(0)]);
    (r == 0 && !s.trim().is_empty()).then_some(s)
}

/// Value names of a registry key (Defender keeps its exclusions as names); empty if missing or access is denied.
pub fn reg_names(machine: bool, path: &str) -> Vec<String> {
    let mut key: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(hive(machine), wide(path).as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut key) } != 0 {
        return vec![];
    }
    let mut out = vec![];
    for i in 0.. {
        let mut name = [0u16; 1024];
        let mut len = name.len() as u32;
        let r = unsafe { RegEnumValueW(key, i, name.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        if r != 0 { break }
        out.push(String::from_utf16_lossy(&name[..len as usize]));
    }
    unsafe { RegCloseKey(key) };
    out
}

/// (SHA-1 thumbprint, subject) of the certificates in one registry certificate store. Only that physical store:
/// "Root" for the current user is what was added to the user (any program can, no admin needed), not the merged view.
pub fn certs(machine: bool, store: &str) -> Vec<(String, String)> {
    use windows_sys::Win32::Security::Cryptography::*;
    let place = if machine { CERT_SYSTEM_STORE_LOCAL_MACHINE } else { CERT_SYSTEM_STORE_CURRENT_USER };
    let name = wide(store);
    let s = unsafe { CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, place | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, name.as_ptr() as *const c_void) };
    if s.is_null() {
        return vec![];
    }
    let (mut out, mut c) = (vec![], std::ptr::null_mut());
    loop {
        c = unsafe { CertEnumCertificatesInStore(s, c) };
        if c.is_null() { break }
        let (mut hash, mut n) = ([0u8; 20], 20u32);
        let mut subject = [0u16; 512];
        unsafe {
            CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, hash.as_mut_ptr() as *mut c_void, &mut n);
            let len = CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, std::ptr::null(), subject.as_mut_ptr(), 512) as usize;
            out.push((hex::encode_upper(hash), String::from_utf16_lossy(&subject[..len.saturating_sub(1)])));
        }
    }
    unsafe { CertCloseStore(s, 0) };
    out
}

/// Expands %VARS% in a path (registry autostart entries use them).
fn expand(s: &str) -> String {
    let src = wide(s);
    let mut buf = vec![0u16; 2048];
    let n = unsafe { windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize > buf.len() { return s.to_string() }
    String::from_utf16_lossy(&buf[..n as usize - 1])
}

/// Existing files named in an autostart command line: the program itself plus file arguments
/// (e.g. the DLL that rundll32 loads, the script powershell runs).
pub fn files_in_command(cmd: &str) -> Vec<PathBuf> {
    let cmd = expand(cmd);
    let mut parts: Vec<String> = cmd.split('"').enumerate().filter(|(i, _)| i % 2 == 1).map(|(_, s)| s.to_string()).collect();
    let unquoted: String = cmd.split('"').enumerate().filter(|(i, _)| i % 2 == 0).map(|(_, s)| s).collect::<Vec<_>>().join(" ");
    parts.extend(unquoted.split_whitespace().map(|t| t.split(',').next().unwrap_or(t).to_string()));
    // an unquoted path with spaces: take everything up to the first ".exe"
    if let Some(i) = unquoted.to_lowercase().find(".exe") {
        parts.push(unquoted[..i + 4].trim().to_string());
    }
    let mut out: Vec<PathBuf> = parts.into_iter().map(PathBuf::from).filter(|p| p.is_absolute() && p.is_file()).collect();
    out.sort();
    out.dedup();
    out
}

/// Programs started by the Run/RunOnce registry keys (current user and machine, 64- and 32-bit views).
const AUTOSTART_KEYS: [(&str, &str); 5] = [
    ("HKCU", RUN_KEY), ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", RUN_KEY), ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
];

fn root_key(root: &str) -> HKEY {
    if root == "HKCU" { HKEY_CURRENT_USER } else { HKEY_LOCAL_MACHINE }
}

/// (hive, key, value name, command) of every Run/RunOnce autostart entry.
pub fn autostart_entries() -> Vec<(&'static str, &'static str, String, String)> {
    let mut out = vec![];
    for (root, path) in AUTOSTART_KEYS {
        let mut key: HKEY = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(root_key(root), wide(path).as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut key) } != 0 {
            continue;
        }
        for i in 0.. {
            let (mut name, mut data) = ([0u16; 512], [0u8; 8192]);
            let (mut nlen, mut dlen, mut kind) = (name.len() as u32, data.len() as u32, 0u32);
            let r = unsafe { RegEnumValueW(key, i, name.as_mut_ptr(), &mut nlen, std::ptr::null(), &mut kind, data.as_mut_ptr(), &mut dlen) };
            if r == 259 { break } // ERROR_NO_MORE_ITEMS
            if r != 0 || !(kind == REG_SZ || kind == REG_EXPAND_SZ) { continue }
            let w: Vec<u16> = data[..dlen as usize].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
            out.push((root, path, String::from_utf16_lossy(&name[..nlen as usize]), String::from_utf16_lossy(&w)));
        }
        unsafe { RegCloseKey(key) };
    }
    out
}

pub fn autostart_files() -> Vec<PathBuf> {
    autostart_entries().iter().flat_map(|e| files_in_command(&e.3)).collect()
}

/// Deletes the Run/RunOnce entries that start `file`; returns them so they can be put back.
pub fn remove_autostart_of(file: &Path) -> Vec<(String, String, String, String)> {
    let mut removed = vec![];
    for (root, path, name, cmd) in autostart_entries() {
        if files_in_command(&cmd).iter().any(|f| f.to_string_lossy().eq_ignore_ascii_case(&file.to_string_lossy())) {
            let mut key: HKEY = std::ptr::null_mut();
            let ok = unsafe { RegOpenKeyExW(root_key(root), wide(path).as_ptr(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &mut key) } == 0
                && unsafe { RegDeleteValueW(key, wide(&name).as_ptr()) } == 0; // HKLM needs admin: then it stays
            if !key.is_null() { unsafe { RegCloseKey(key) }; }
            if ok { removed.push((root.to_string(), path.to_string(), name, cmd)) }
        }
    }
    removed
}

/// Puts back an entry removed by remove_autostart_of.
pub fn add_autostart(root: &str, path: &str, name: &str, cmd: &str) {
    let w = wide(cmd);
    let kind = if cmd.contains('%') { REG_EXPAND_SZ } else { REG_SZ }; // Windows expands %APPDATA% only in the first
    unsafe { RegSetKeyValueW(root_key(root), wide(path).as_ptr(), wide(name).as_ptr(), kind, w.as_ptr() as *const c_void, (w.len() * 2) as u32) };
}

/// Where Windows really keeps Downloads, Desktop and Startup (users often move Downloads to another drive).
pub fn known_folders() -> Option<[PathBuf; 3]> {
    use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, FOLDERID_Downloads, FOLDERID_Startup};
    Some([known_folder(&FOLDERID_Downloads)?, known_folder(&FOLDERID_Desktop)?, known_folder(&FOLDERID_Startup)?])
}

pub fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    com();
    unsafe {
        let mut p: *mut u16 = std::ptr::null_mut();
        let ok = windows_sys::Win32::UI::Shell::SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p) == 0;
        let path = ok.then(|| {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            PathBuf::from(std::ffi::OsString::from_wide(std::slice::from_raw_parts(p, len)))
        });
        windows_sys::Win32::System::Com::CoTaskMemFree(p as *const c_void);
        path
    }
}

// --- persistence beyond the Run keys --------------------------------------------------------

/// One way something starts again after a reboot: where it is registered, the command it runs, and an alarm
/// (kind, reason) when the registration itself is a red flag whatever file it names.
pub struct Persist {
    pub source: String,
    pub command: String,
    pub alarm: Option<(&'static str, &'static str)>,
}

fn reg_str(root: HKEY, path: &str, name: &str) -> Option<String> {
    let (p, n) = (wide(path), wide(name));
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND | RRF_SUBKEY_WOW6464KEY;
    let mut buf = vec![0u16; 4096];
    let mut size = (buf.len() * 2) as u32;
    let r = unsafe { RegGetValueW(root, p.as_ptr(), n.as_ptr(), flags, std::ptr::null_mut(), buf.as_mut_ptr() as *mut c_void, &mut size) };
    (r == 0).then(|| String::from_utf16_lossy(&buf[..(size as usize / 2).saturating_sub(1)]))
}

fn subkeys(root: HKEY, path: &str) -> Vec<String> {
    let mut key: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut key) } != 0 {
        return vec![];
    }
    let mut out = vec![];
    for i in 0.. {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        let r = unsafe { RegEnumKeyExW(key, i, name.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        if r != 0 {
            break;
        }
        out.push(String::from_utf16_lossy(&name[..len as usize]));
    }
    unsafe { RegCloseKey(key) };
    out
}

/// Services' ImagePath uses NT forms: "\SystemRoot\...", "System32\..." relative to Windows, "\??\C:\...".
fn service_path(p: &str) -> String {
    let p = p.strip_prefix(r"\??\").unwrap_or(p);
    let l = p.to_lowercase();
    if l.starts_with(r"\systemroot\") {
        format!("%SystemRoot%{}", &p[11..])
    } else if l.starts_with(r"system32\") || l.starts_with(r"syswow64\") {
        format!(r"%SystemRoot%\{p}")
    } else {
        p.to_string()
    }
}

const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
// sticky keys, ease of access & co. run on the logon screen as SYSTEM: a debugger on them is a backdoor
const ACCESSIBILITY: &[&str] = &["sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"];

/// Registry persistence: services (ImagePath, ServiceDll), Winlogon Shell/Userinit, IFEO debuggers, AppInit_DLLs
/// and per-user COM servers (HKCU CLSID, which wins over the machine-wide registration).
pub fn persistence_registry() -> Vec<Persist> {
    let mut out = vec![];
    let mut add = |source: String, command: String, alarm| out.push(Persist { source, command, alarm });
    let svc = r"SYSTEM\CurrentControlSet\Services";
    for s in subkeys(HKEY_LOCAL_MACHINE, svc) {
        let key = format!(r"{svc}\{s}");
        if let Some(p) = reg_str(HKEY_LOCAL_MACHINE, &key, "ImagePath") {
            add(format!("Service {s}"), service_path(&p), None);
        }
        if let Some(p) = reg_str(HKEY_LOCAL_MACHINE, &format!(r"{key}\Parameters"), "ServiceDll") {
            add(format!("Service {s}"), format!("\"{}\"", service_path(&p)), None);
        }
    }
    let winlogon = format!(r"{NT}\Winlogon");
    for (root, hive) in [(HKEY_LOCAL_MACHINE, "HKLM"), (HKEY_CURRENT_USER, "HKCU")] {
        if let Some(shell) = reg_str(root, &winlogon, "Shell").filter(|s| !s.trim().is_empty()) {
            let normal = shell.trim().to_lowercase().rsplit('\\').next() == Some("explorer.exe");
            add(format!(r"{hive}\Winlogon Shell"), shell, (!normal).then_some(("suspicious", "Windows shell replaced")));
        }
    }
    if let Some(init) = reg_str(HKEY_LOCAL_MACHINE, &winlogon, "Userinit") {
        let normal = init.split(',').map(str::trim).filter(|t| !t.is_empty()).all(|t| t.to_lowercase().ends_with(r"\userinit.exe"));
        add(r"HKLM\Winlogon Userinit".into(), init, (!normal).then_some(("suspicious", "Extra program runs at every logon")));
    }
    let ifeo = format!(r"{NT}\Image File Execution Options");
    for exe in subkeys(HKEY_LOCAL_MACHINE, &ifeo) {
        if let Some(d) = reg_str(HKEY_LOCAL_MACHINE, &format!(r"{ifeo}\{exe}"), "Debugger").filter(|d| !d.trim().is_empty()) {
            let alarm = ACCESSIBILITY.contains(&exe.to_lowercase().as_str()).then_some(("threat", "Logon-screen backdoor (accessibility program hijacked)"));
            add(format!("Runs instead of {exe} (IFEO debugger)"), d, alarm);
        }
    }
    for path in [format!(r"{NT}\Windows"), format!(r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows")] {
        if let Some(dlls) = reg_str(HKEY_LOCAL_MACHINE, &path, "AppInit_DLLs").filter(|d| !d.trim().is_empty()) {
            add("AppInit_DLLs".into(), dlls, Some(("suspicious", "DLL loaded into every program (AppInit_DLLs)")));
        }
    }
    let clsid = r"Software\Classes\CLSID";
    for c in subkeys(HKEY_CURRENT_USER, clsid) {
        for server in ["InprocServer32", "LocalServer32"] {
            if let Some(p) = reg_str(HKEY_CURRENT_USER, &format!(r"{clsid}\{c}\{server}"), "").filter(|p| !p.trim().is_empty()) {
                let quoted = if p.starts_with('"') { p } else { format!("\"{p}\"") }; // DLL paths with spaces come unquoted
                add(format!(r"HKCU COM object {c}"), quoted, None);
            }
        }
    }
    // browser extensions malware adds: forced in by policy from outside the stores, or loaded unpacked / from the
    // command line (ChromeLoader) into a Chromium profile
    for (root, hive) in [(HKEY_LOCAL_MACHINE, "HKLM"), (HKEY_CURRENT_USER, "HKCU")] {
        for browser in [r"Google\Chrome", r"Microsoft\Edge", r"BraveSoftware\Brave"] {
            let key = format!(r"Software\Policies\{browser}\ExtensionInstallForcelist");
            for n in reg_names(root == HKEY_LOCAL_MACHINE, &key) {
                if let Some(v) = reg_str(root, &key, &n).filter(|v| forced_from_outside(v)) {
                    add(format!(r"{hive}\{key}"), v, Some(("suspicious", "Browser extension force-installed from outside the stores")));
                }
            }
        }
    }
    let bad: std::collections::HashMap<String, String> = std::fs::read_to_string(crate::store::data_dir().join("extensions.txt"))
        .unwrap_or_default().lines().filter_map(|l| l.split_once('\t')).map(|(i, n)| (i.into(), n.into())).collect();
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default();
    for browser in [r"Google\Chrome", r"Microsoft\Edge", r"BraveSoftware\Brave-Browser"] {
        let Ok(dirs) = std::fs::read_dir(local.join(browser).join("User Data")) else { continue };
        for profile in dirs.flatten().map(|d| d.path()) {
            for prefs in ["Secure Preferences", "Preferences"] {
                let Ok(text) = std::fs::read_to_string(profile.join(prefs)) else { continue };
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
                let shown = format!("{browser} {}", profile.file_name().unwrap_or_default().to_string_lossy());
                for p in sideloaded_extensions(&shown, &v, &bad) {
                    add(p.source, p.command, p.alarm);
                }
            }
        }
    }
    let roaming = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_default();
    for profile in std::fs::read_dir(roaming.join(r"Mozilla\Firefox\Profiles")).into_iter().flatten().flatten().map(|d| d.path()) {
        let Ok(v) = std::fs::read_to_string(profile.join("extensions.json")).map(|t| serde_json::from_str(&t).unwrap_or_default()) else { continue };
        for p in firefox_extensions(&format!("Firefox {}", profile.file_name().unwrap_or_default().to_string_lossy()), &v, &bad) {
            add(p.source, p.command, p.alarm);
        }
    }
    // Office macro security switched off (a macro document does this so the next ones run without a prompt)
    for base in [r"Software\Microsoft\Office", r"Software\Policies\Microsoft\Office"] {
        for p in macro_security_off(base) {
            add(p.source, p.command, p.alarm);
        }
    }
    // ClickFix: a fake "verify you are human" page tells the user to paste a command into Win+R; Windows keeps it
    let mru = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU";
    for n in reg_names(false, mru).into_iter().filter(|n| n != "MRUList") {
        if let Some(cmd) = reg_str(HKEY_CURRENT_USER, mru, &n) {
            let cmd = cmd.strip_suffix(r"\1").unwrap_or(&cmd).to_string();
            let alarm = clickfix(&cmd).then_some(("suspicious", "Command pasted into the Run box (ClickFix attack)"));
            add(r"Run box history (HKCU\...\Explorer\RunMRU)".into(), cmd, alarm);
        }
    }
    out
}

/// An ExtensionInstallForcelist value ("<id>;<update url>", or a bare id meaning the browser's own store) that
/// points anywhere but the Chrome Web Store or Edge Add-ons.
pub fn forced_from_outside(value: &str) -> bool {
    value.split_once(';').is_some_and(|(_, url)| {
        let u = url.trim().to_lowercase();
        !["https://clients2.google.com/", "https://edge.microsoft.com/"].iter().any(|s| u.starts_with(s))
    })
}

/// Extensions in a Chromium profile's (Secure) Preferences that no store installed: location 4 is "Load unpacked"
/// (developer mode), 8 the --load-extension command line.
pub fn sideloaded_extensions(profile: &str, prefs: &serde_json::Value, bad: &std::collections::HashMap<String, String>) -> Vec<Persist> {
    let Some(all) = prefs.pointer("/extensions/settings").and_then(|s| s.as_object()) else { return vec![] };
    all.iter().filter_map(|(id, e)| {
        let (kind, why) = match (bad.contains_key(id), e["location"].as_u64()) {
            (true, _) => ("threat", "Known malicious browser extension (remove it in the browser)"),
            (_, Some(4)) => ("suspicious", "Browser extension loaded unpacked (not from a store)"),
            (_, Some(8)) => ("suspicious", "Browser extension loaded from the command line (ChromeLoader-style)"),
            _ => return None,
        };
        let name = e.pointer("/manifest/name").and_then(|n| n.as_str()).or(bad.get(id).map(String::as_str)).unwrap_or(id);
        let path = e["path"].as_str().unwrap_or_default().to_string();
        Some(Persist { source: format!("Browser extension: {name} ({id}) in {profile}"), command: path, alarm: Some((kind, why)) })
    }).collect()
}

/// Office 2010+ apps under `base` (an HKCU path; tests use a throwaway one) set to run every macro or to let
/// programs rewrite macros.
pub fn macro_security_off(base: &str) -> Vec<Persist> {
    let mut out = vec![];
    for ver in ["14.0", "15.0", "16.0"] {
        for app in ["Word", "Excel", "PowerPoint", "Access"] {
            let key = format!(r"{base}\{ver}\{app}\Security");
            for (value, why) in [("VBAWarnings", "Office runs all macros without asking"),
                                 ("AccessVBOM", "Programs may rewrite Office macros (VBA project access on)")] {
                if reg_dword(false, &key, value) == Some(1) {
                    out.push(Persist { source: format!(r"HKCU\{key}"), command: format!("{value}=1"), alarm: Some(("suspicious", why)) });
                }
            }
        }
    }
    out
}

/// Add-ons in a Firefox profile's extensions.json that are on the known-bad list.
pub fn firefox_extensions(profile: &str, json: &serde_json::Value, bad: &std::collections::HashMap<String, String>) -> Vec<Persist> {
    json["addons"].as_array().into_iter().flatten().filter_map(|a| {
        let id = a["id"].as_str()?;
        let listed = bad.get(id)?;
        let name = a.pointer("/defaultLocale/name").and_then(|n| n.as_str()).unwrap_or(listed);
        Some(Persist { source: format!("Browser extension: {name} ({id}) in {profile}"), command: a["path"].as_str().unwrap_or_default().into(),
                       alarm: Some(("threat", "Known malicious browser extension (remove it in the browser)")) })
    }).collect()
}

/// A script host or downloader started from the Run box with a web address or a hidden/encoded command: what
/// ClickFix pages hand out. Typing `powershell` or `cmd` alone is normal.
pub fn clickfix(cmd: &str) -> bool {
    let l = cmd.to_lowercase();
    let host = ["powershell", "pwsh", "mshta", "cmd", "curl", "conhost", "wscript", "cscript", "rundll32", "msiexec", "certutil", "bitsadmin"]
        .iter().any(|h| l.split(|c: char| !c.is_alphanumeric()).any(|w| w == *h));
    let tell = l.contains("http") || l.contains("\\\\") || [" -e ", " -enc", " -ec ", " -w h", "-windowstyle h", "frombase64", "iex", "irm "].iter().any(|t| l.contains(t));
    host && tell
}

/// Scheduled tasks and WMI event subscriptions. Both need admin to read from disk/registry directly, but the
/// user may list them through PowerShell (~3 s, so callers run this on a thread of its own).
pub fn persistence_tasks() -> Vec<Persist> {
    let script = r#"[Console]::OutputEncoding=[Text.Encoding]::UTF8
        Get-ScheduledTask | % { foreach ($a in $_.Actions) { if ($a.Execute) { 'T' + $_.TaskPath + $_.TaskName + "`t" + $a.Execute + ' ' + $a.Arguments } } }
        Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer | % { 'W' + $_.Name + "`t" + $_.CommandLineTemplate }
        Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer | % { 'W' + $_.Name + "`t" + ($_.ScriptText -replace '\s+', ' ') }"#;
    let ps = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let Some(o) = crate::engine::run(std::process::Command::new(ps).args(["-NoProfile", "-NonInteractive", "-Command", script]), 60) else { return vec![] };
    String::from_utf8_lossy(&o.stdout).lines().filter_map(|l| {
        let (src, cmd) = l.split_once('\t')?;
        Some(match src.split_at(1) {
            ("T", name) => Persist { source: format!("Scheduled task {name}"), command: cmd.trim().into(), alarm: None },
            (_, name) => Persist { source: format!("WMI subscription {name}"), command: cmd.trim().into(),
                                   alarm: Some(("suspicious", "WMI event subscription runs a command")) },
        })
    }).collect()
}

/// A game, film or presentation fills the screen.
pub fn full_screen() -> bool {
    use windows_sys::Win32::UI::Shell::{SHQueryUserNotificationState, QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN};
    let mut s = 0;
    let ok = unsafe { SHQueryUserNotificationState(&mut s) } == 0;
    ok && matches!(s, QUNS_BUSY | QUNS_RUNNING_D3D_FULL_SCREEN | QUNS_PRESENTATION_MODE)
}

pub fn on_battery() -> bool {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    let mut s: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
    unsafe { GetSystemPowerStatus(&mut s) != 0 && s.ACLineStatus == 0 } // 255: unknown
}

/// Free physical memory in MB.
pub fn free_ram_mb() -> u64 {
    ram_mb().1
}

/// (installed, free) physical memory in MB.
pub fn ram_mb() -> (u64, u64) {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    if unsafe { GlobalMemoryStatusEx(&mut m) } == 0 { return (u64::MAX, u64::MAX) }
    (m.ullTotalPhys >> 20, m.ullAvailPhys >> 20)
}

/// Puts a hidden window on the taskbar minimized, without it ever showing on screen or taking focus (cloaked
/// through the minimize animation): how "start with Windows" opens.
pub fn show_minimized_quietly(hwnd: isize) {
    use windows_sys::Win32::Graphics::Dwm::{DWMWA_CLOAK, DwmSetWindowAttribute};
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_SHOWMINNOACTIVE, ShowWindow};
    let cloak = |on: i32| unsafe { DwmSetWindowAttribute(hwnd as _, DWMWA_CLOAK as u32, &on as *const i32 as *const c_void, 4) };
    cloak(1);
    unsafe { ShowWindow(hwnd as _, SW_SHOWMINNOACTIVE) };
    cloak(0);
}

/// Gives the window the mascot icon (title bar, taskbar, Alt+Tab). Windows reads PNG data as an icon resource.
pub fn set_icon(hwnd: isize, png: &[u8]) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateIconFromResourceEx, ICON_BIG, ICON_SMALL, LR_DEFAULTCOLOR, SendMessageW, WM_SETICON};
    for (kind, px) in [(ICON_BIG, 32), (ICON_SMALL, 16)] {
        let icon = unsafe { CreateIconFromResourceEx(png.as_ptr(), png.len() as u32, 1, 0x30000, px, px, LR_DEFAULTCOLOR) };
        if !icon.is_null() { unsafe { SendMessageW(hwnd as _, WM_SETICON, kind as usize, icon as isize) }; }
    }
}

pub const APP_ID: &str = "Spinykit.Antivirus";

/// Lets an unpackaged exe send Windows notifications under its own name and icon (HKCU, no installer needed).
pub fn register_app_id(dir: &std::path::Path, png: &[u8]) {
    let icon = dir.join("icon.png");
    let _ = std::fs::write(&icon, png);
    let key = wide(format!(r"Software\Classes\AppUserModelId\{APP_ID}"));
    for (name, value) in [("DisplayName", "Spinykit Antivirus".to_string()), ("IconUri", icon.display().to_string())] {
        let v = wide(value);
        unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), wide(name).as_ptr(), REG_SZ, v.as_ptr() as *const c_void, (v.len() * 2) as u32) };
    }
}
