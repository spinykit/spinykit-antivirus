//! Programs that carry their real payload inside them: PyInstaller executables, Electron app.asar archives,
//! .NET single-file bundles, NSIS and Inno Setup installers and cabinets (.cab, an .msi's media, IExpress and SfxCA payloads). Their files come out as archive members, so the normal checks
//! run on the script, module or program that does the work. At most MAX_FILES files and BUDGET bytes each.

use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::io::Read;

const BUDGET: usize = 64 << 20;
const MAX_FILES: usize = 5000;

fn be32(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 4).map(|x| u32::from_be_bytes(x.try_into().unwrap()) as usize)
}
fn le32(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()) as usize)
}
fn le64(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 8).map(|x| u64::from_le_bytes(x.try_into().unwrap()) as usize)
}

/// zlib (`zlib`) or raw deflate, at most `cap` bytes; what decoded before an error is kept.
fn inflate(raw: &[u8], zlib: bool, cap: usize) -> Vec<u8> {
    let mut out = vec![];
    let r: &mut dyn Read = if zlib { &mut flate2::read::ZlibDecoder::new(raw) } else { &mut flate2::read::DeflateDecoder::new(raw) };
    let _ = r.take(cap as u64).read_to_end(&mut out);
    out
}

/// Files inside a program or app archive, with a container name for ClamAV's Container rules (none apply).
pub fn members(data: &[u8]) -> Option<(&'static str, Vec<(String, Vec<u8>)>)> {
    if let Some(f) = asar(data) {
        return Some((".asar", f));
    }
    if data.starts_with(b"MSCF\0\0\0\0") {
        return cab(data).map(|f| (".cab", f));
    }
    if !data.starts_with(b"MZ") {
        return None;
    }
    pyinstaller(data).map(|f| (".pyinstaller", f))
        .or_else(|| dotnet_bundle(data).map(|f| (".netbundle", f)))
        .or_else(|| nsis(data).map(|f| (".nsis", f)))
        .or_else(|| inno(data).map(|f| (".inno", f)))
        // IExpress packages and WiX custom-action DLLs (SfxCA) carry a cabinet with the real program
        .or_else(|| (0..data.len().min(BUDGET)).filter(|&i| data[i..].starts_with(b"MSCF\0\0\0\0")).take(64).find_map(|i| cab(&data[i..])).map(|f| (".cab", f)))
}

// --- Cabinet -------------------------------------------------------------------------------

/// Files of a cabinet (.cab, an .msi's media stream, the payload of an IExpress or SfxCA program), stored or
/// MSZIP. MSZIP blocks are deflate streams that may refer back to the previous block's last 32 KB: that window is
/// fed first as a stored deflate block and dropped from the output. LZX (most .msi media) is one stream across
/// the folder's blocks. Quantum (obsolete) folders are skipped.
fn cab(c: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let u16at = |o: usize| c.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize);
    let strz = |o: usize| c.get(o..).and_then(|s| s.iter().position(|&b| b == 0)).map(|n| (&c[o..o + n], o + n + 1));
    if c.get(24..26) != Some(&[3, 1]) {
        return None;
    }
    let (files_at, nfolders, nfiles, flags) = (le32(c, 16)?, u16at(26)?, u16at(28)?, u16at(30)?);
    let (mut p, mut folder_res, mut data_res) = (36, 0, 0);
    if flags & 4 != 0 {
        (p, folder_res, data_res) = (40 + u16at(36)?, *c.get(38)? as usize, *c.get(39)? as usize);
    }
    for _ in 0..(flags & 1) * 2 + (flags & 2) {
        p = strz(p)?.1; // previous/next cabinet and disk names
    }
    let mut folders = vec![];
    // folders never share data: `fresh` input bytes are left, so many folders over the same blocks end soon
    let (mut left, mut fresh) = (BUDGET, c.len());
    for _ in 0..nfolders.min(MAX_FILES) {
        let (mut q, blocks, kind, window) = (le32(c, p)?, u16at(p + 4)?, u16at(p + 6)? & 0xf, u16at(p + 6)? >> 8 & 0x1f);
        p += 8 + folder_res;
        let mut out: Vec<u8> = vec![];
        if kind == 3 {
            let (mut input, mut total) = (vec![], 0);
            for _ in 0..blocks {
                let (Some(n), Some(u)) = (u16at(q + 4), u16at(q + 6)) else { break };
                let Some(raw) = c.get(q + 8 + data_res..q + 8 + data_res + n).filter(|_| n + 8 <= fresh) else { break };
                fresh -= n + 8;
                input.extend(raw);
                total += u;
                q += 8 + data_res + n;
            }
            out = lzx(&input, total.min(left), window as u32);
        }
        for _ in 0..if kind == 3 { 0 } else { blocks } {
            let (Some(n), true) = (u16at(q + 4), matches!(kind, 0 | 1) && out.len() < left) else { break };
            let Some(raw) = c.get(q + 8 + data_res..q + 8 + data_res + n).filter(|_| n + 8 <= fresh) else { break };
            fresh -= n + 8;
            q += 8 + data_res + n;
            if kind == 0 {
                out.extend(raw);
                continue;
            }
            let Some(body) = raw.strip_prefix(b"CK") else { break };
            let win = &out[out.len().saturating_sub(32768)..];
            let s = [&[0u8][..], &(win.len() as u16).to_le_bytes(), &(!(win.len() as u16)).to_le_bytes(), win, body].concat();
            let d = inflate(&s, false, win.len() + 32768);
            if d.len() <= win.len() {
                break;
            }
            let w = win.len();
            out.extend(&d[w..]);
            if d.len() < w + 32768 {
                break; // only a folder's last block is short
            }
        }
        left = left.saturating_sub(out.len());
        folders.push(out);
    }
    let (mut out, mut p, mut left) = (vec![], files_at, BUDGET);
    for _ in 0..nfiles.min(MAX_FILES) {
        let (size, off, folder) = (le32(c, p)?, le32(c, p + 4)?, u16at(p + 8)?);
        let (name, next) = strz(p + 16)?;
        p = next;
        if let Some(b) = folders.get(folder).and_then(|f| f.get(off..off + size)).filter(|_| size <= left) {
            left -= size;
            out.push((String::from_utf8_lossy(name).replace('\\', "/"), b.to_vec()));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// LZX bits: 16-bit little-endian words, read from the top bit down.
struct Bits<'a> {
    d: &'a [u8],
    p: usize,
    buf: u64,
    n: u32,
}

impl Bits<'_> {
    fn need(&mut self, k: u32) {
        while self.n < k {
            let w = self.d.get(self.p..self.p + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
            self.buf |= (w as u64) << (48 - self.n);
            self.n += 16;
            self.p += 2;
        }
    }
    fn read(&mut self, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        self.need(k);
        let v = (self.buf >> (64 - k)) as u32;
        self.buf <<= k;
        self.n -= k;
        v
    }
    fn over(&self) -> bool {
        self.p > self.d.len() + 4
    }
}

/// Canonical Huffman code from code lengths (shorter codes first, then by symbol), decoded a bit at a time.
struct Huff {
    count: [u16; 17],
    syms: Vec<u16>,
}

impl Huff {
    fn new(lens: &[u8]) -> Huff {
        let mut count = [0u16; 17];
        lens.iter().for_each(|&l| count[l as usize] += 1);
        count[0] = 0;
        let mut syms: Vec<u16> = (0..lens.len() as u16).filter(|&s| lens[s as usize] > 0).collect();
        syms.sort_by_key(|&s| lens[s as usize]);
        Huff { count, syms }
    }
    fn sym(&self, b: &mut Bits) -> Option<usize> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=16 {
            code |= b.read(1) as i32;
            let n = self.count[len] as i32;
            if code - first < n {
                return self.syms.get((index + code - first) as usize).map(|&s| s as usize);
            }
            index += n;
            first = (first + n) << 1;
            code <<= 1;
        }
        None
    }
}

/// Code lengths `lens[from..to]` sent as changes to the previous block's, through a 20-symbol pretree.
fn lzx_lens(b: &mut Bits, lens: &mut [u8], from: usize, to: usize) -> Option<()> {
    let pre: Vec<u8> = (0..20).map(|_| b.read(4) as u8).collect();
    let pre = Huff::new(&pre);
    let mut x = from;
    while x < to {
        let z = pre.sym(b)?;
        let (run, val) = match z {
            17 => (b.read(4) as usize + 4, 0),
            18 => (b.read(5) as usize + 20, 0),
            19 => {
                let run = b.read(1) as usize + 4;
                let z = pre.sym(b)?;
                (run, (lens[x] as i32 - z as i32).rem_euclid(17) as u8)
            }
            _ => (1, (lens[x] as i32 - z as i32).rem_euclid(17) as u8),
        };
        for l in lens.get_mut(x..(x + run).min(to))? {
            *l = val;
        }
        x += run;
    }
    Some(())
}

/// A cabinet folder's LZX stream, `size` bytes out: verbatim, aligned-offset and stored blocks over 32 KB frames,
/// then the E8 (x86 CALL) address translation undone. What decoded before an error is kept.
fn lzx(input: &[u8], size: usize, window: u32) -> Vec<u8> {
    let slots = match window { 15..=19 => window as usize * 2, 20 => 42, 21 => 50, _ => return vec![] };
    let mut extra = [0u32; 52];
    let mut base = [0u32; 52];
    let mut j = 0;
    for i in (0..51).step_by(2) {
        (extra[i], extra[i + 1]) = (j, j);
        if i != 0 && j < 17 {
            j += 1;
        }
    }
    for i in 1..52 {
        base[i] = base[i - 1] + (1 << extra[i - 1]);
    }
    let mut b = Bits { d: input, p: 0, buf: 0, n: 0 };
    let mut out: Vec<u8> = vec![]; // `size` is only what the file claims
    let e8_size = if b.read(1) == 1 { (b.read(16) << 16 | b.read(16)) as i64 } else { 0 };
    let (mut main_lens, mut len_lens) = (vec![0u8; 256 + slots * 8], vec![0u8; 249]);
    let (mut r, mut e8_started) = ([1usize; 3], false);
    let (mut kind, mut remaining, mut trees) = (0, 0usize, None::<(Huff, Huff, Huff)>);
    let mut frame_end = 32768.min(size);
    'out: while out.len() < size && !b.over() {
        while out.len() >= frame_end && frame_end < size {
            b.read(b.n % 16); // frames end on a 16-bit boundary
            frame_end = (frame_end + 32768).min(size);
        }
        if remaining == 0 {
            kind = b.read(3);
            remaining = (b.read(16) << 8 | b.read(8)) as usize;
            match kind {
                1 | 2 => {
                    let aligned: Vec<u8> = (0..if kind == 2 { 8 } else { 0 }).map(|_| b.read(3) as u8).collect();
                    let ok = lzx_lens(&mut b, &mut main_lens, 0, 256).and_then(|_| lzx_lens(&mut b, &mut main_lens, 256, 256 + slots * 8))
                        .and_then(|_| lzx_lens(&mut b, &mut len_lens, 0, 249));
                    if ok.is_none() {
                        break;
                    }
                    e8_started |= main_lens[0xe8] != 0;
                    trees = Some((Huff::new(&main_lens), Huff::new(&len_lens), Huff::new(&aligned)));
                }
                3 => {
                    // 1-16 bits of padding to the next word, then R0-R2 and the bytes as they are
                    let drop = if b.n % 16 == 0 { b.need(16); 16 } else { b.n % 16 };
                    b.read(drop);
                    let mut p = b.p - (b.n / 8) as usize;
                    (b.buf, b.n) = (0, 0);
                    for v in r.iter_mut() {
                        *v = le32(input, p).unwrap_or(1);
                        p += 4;
                    }
                    let n = remaining.min(size - out.len());
                    let Some(raw) = input.get(p..p + n) else { break };
                    out.extend(raw);
                    b.p = p + remaining + (remaining & 1);
                    e8_started = true;
                    remaining = 0;
                    continue;
                }
                _ => break,
            }
        }
        let Some((main, lens, aligned)) = &trees else { break };
        while remaining > 0 && out.len() < frame_end {
            let Some(s) = main.sym(&mut b) else { break 'out };
            if s < 256 {
                out.push(s as u8);
                remaining -= 1;
                continue;
            }
            let (mut len, slot) = ((s - 256) & 7, (s - 256) >> 3);
            if len == 7 {
                let Some(l) = lens.sym(&mut b) else { break 'out };
                len += l;
            }
            len += 2;
            let off = if slot > 2 {
                let e = extra[slot];
                let mut o = base[slot] as usize - 2;
                if kind == 2 && e >= 3 {
                    o += (b.read(e - 3) as usize) << 3;
                    let Some(a) = aligned.sym(&mut b) else { break 'out };
                    o += a;
                } else {
                    o += b.read(e) as usize;
                }
                r = [o, r[0], r[1]];
                o
            } else {
                r.swap(0, slot);
                r[0]
            };
            if off == 0 || off > out.len() || b.over() {
                break 'out;
            }
            for _ in 0..len.min(size - out.len()) {
                out.push(out[out.len() - off]);
            }
            remaining = remaining.saturating_sub(len);
        }
    }
    // E8 translation: the compressor turned each CALL's relative target into an absolute one
    if e8_size > 0 && e8_started {
        for (f, frame) in out.chunks_mut(32768).enumerate().take(32768) {
            let (mut i, n) = (0, frame.len());
            while n > 10 && i < n - 10 {
                if frame[i] != 0xe8 {
                    i += 1;
                    continue;
                }
                let cur = (f * 32768 + i) as i64;
                let abs = i32::from_le_bytes(frame[i + 1..i + 5].try_into().unwrap()) as i64;
                if abs >= -cur && abs < e8_size {
                    let rel = if abs >= 0 { abs - cur } else { abs + e8_size };
                    frame[i + 1..i + 5].copy_from_slice(&(rel as i32).to_le_bytes());
                }
                i += 5;
            }
        }
    }
    out
}

/// An installer whose compressed payload follows the program (NSIS, Inno Setup): that overlay is normal.
/// `rsrc` is the program's resource section, where Inno's loader keeps its offset table.
pub fn installer(data: &[u8], rsrc: &[u8]) -> Option<&'static str> {
    if nsis_header(data).is_some() {
        Some("NSIS")
    } else if rsrc.windows(6).any(|w| w == b"rDlPtS") {
        Some("Inno Setup")
    } else {
        None
    }
}

// --- PyInstaller ---------------------------------------------------------------------------

const MEI: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

/// The CArchive PyInstaller appends: a cookie at its end (magic, package length, TOC offset and length, Python
/// version, and since 2.1 the Python DLL name), a TOC of (position, sizes, zlib flag, type, name), and the
/// entries. 's' entries are the program's own scripts; 'z' is the PYZ archive holding the bundled modules.
fn pyinstaller(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let from = data.len().saturating_sub(64 << 10); // the cookie ends the file (or sits before a signature)
    let at = from + data[from..].windows(8).rposition(|w| w == MEI)?;
    let (pkg_len, toc, toc_len) = (be32(data, at + 8)?, be32(data, at + 12)?, be32(data, at + 16)?);
    // 88-byte cookie (2.1+) or 24 (2.0): the one whose TOC parses
    for cookie in [88, 24] {
        let Some(start) = (at + cookie).checked_sub(pkg_len) else { continue };
        let Some(t) = data.get(start + toc..start + toc + toc_len) else { continue };
        let mut out = vec![];
        let (mut p, mut left, mut modules, mut fresh) = (0, BUDGET, BUDGET, data.len()); // entries never share data
        while p + 18 <= t.len() && out.len() < MAX_FILES {
            let size = be32(t, p)?;
            if size < 18 || p + size > t.len() {
                break;
            }
            let (pos, clen, ulen, zlib, kind) = (be32(t, p + 4)?, be32(t, p + 8)?, be32(t, p + 12)?, t[p + 16] == 1, t[p + 17]);
            let name: String = String::from_utf8_lossy(&t[p + 18..p + size]).trim_end_matches('\0').replace('\\', "/");
            p += size;
            let Some(raw) = data.get(start + pos..start + pos + clen).filter(|_| clen <= fresh) else { continue };
            fresh -= clen;
            let body = if zlib { inflate(raw, true, ulen.min(left)) } else { raw[..raw.len().min(left)].to_vec() };
            left -= body.len();
            match kind {
                b'o' => {} // runtime options
                b'z' | b'Z' => out.extend(pyz(&body, &name, &mut modules)),
                b's' | b'm' | b'M' => out.push((format!("{name}.pyc"), body)),
                _ => out.push((name, body)),
            }
            if left == 0 {
                break;
            }
        }
        if !out.is_empty() {
            return Some(out);
        }
    }
    None
}

/// The modules in a PYZ archive ("PYZ\0", pyc magic, TOC offset, zlib-compressed code objects, marshalled TOC
/// of (name, (type, position, length))). Names come from the TOC; a module it doesn't name gets its number.
fn pyz(b: &[u8], archive: &str, left: &mut usize) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![];
    if !b.starts_with(b"PYZ\0") {
        return out;
    }
    let Some(toc) = be32(b, 8).filter(|&t| t <= b.len()) else { return out };
    let names = pyz_names(&b[toc..]);
    let mut p = 12;
    while p < toc && out.len() < MAX_FILES && *left > 0 {
        let mut d = flate2::bufread::ZlibDecoder::new(&b[p..toc]);
        let mut body = vec![];
        if (&mut d).take(*left as u64).read_to_end(&mut body).is_err() || d.total_in() == 0 {
            break;
        }
        let name = names.get(&p).cloned().unwrap_or_else(|| format!("module{}", out.len() + 1));
        *left -= body.len();
        out.push((format!("{archive}/{}.pyc", name.replace('.', "/")), body));
        p += d.total_in() as usize;
    }
    out
}

/// {position: module name} from a marshalled PYZ TOC, read as a flat stream of strings and integers: each name is
/// followed by its type (or package flag), position and length.
fn pyz_names(b: &[u8]) -> std::collections::HashMap<usize, String> {
    enum Tok { S(String), I(i64) }
    let mut toks = vec![];
    let mut p = 0;
    while p < b.len() && toks.len() < 4 * MAX_FILES {
        let t = b[p] & 0x7f; // without FLAG_REF
        p += 1;
        match t {
            b'[' | b'(' | b'{' => p += 4,
            b')' => p += 1,
            b'0' | b'}' | b'N' => {}
            b'T' | b'F' => toks.push(Tok::I((t == b'T') as i64)),
            b'i' => { if let Some(v) = le32(b, p) { toks.push(Tok::I(v as i32 as i64)) } p += 4 }
            b'r' => p += 4,
            b'z' | b'Z' => {
                let n = *b.get(p).unwrap_or(&0) as usize;
                toks.push(Tok::S(String::from_utf8_lossy(b.get(p + 1..p + 1 + n).unwrap_or(&[])).into_owned()));
                p += 1 + n;
            }
            b'a' | b'A' | b'u' | b't' | b's' => {
                let n = le32(b, p).unwrap_or(usize::MAX);
                let Some(s) = b.get(p + 4..p.saturating_add(4).saturating_add(n)) else { break };
                toks.push(Tok::S(String::from_utf8_lossy(s).into_owned()));
                p += 4 + n;
            }
            _ => break,
        }
    }
    let mut out = std::collections::HashMap::new();
    for w in toks.windows(4) {
        if let [Tok::S(name), Tok::I(_), Tok::I(pos), Tok::I(_)] = w {
            out.insert(*pos as usize, name.clone());
        }
    }
    out
}

// --- Electron app.asar --------------------------------------------------------------------

/// An asar archive: Chromium pickles holding a JSON tree of files ({"files": {name: {"offset", "size"} or
/// {"files": ...}}}), then the file data. Its scripts and programs come out; unpacked files live beside it.
fn asar(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    if le32(data, 0)? != 4 {
        return None;
    }
    let (header, json_len) = (le32(data, 4)?, le32(data, 12)?);
    // parsed JSON takes many times its size in memory; big apps have headers of a few MB
    let json = data.get(16..16 + json_len).filter(|j| j.len() <= 32 << 20 && j.starts_with(b"{\"files\""))?;
    let tree: serde_json::Value = serde_json::from_slice(json).ok()?;
    let base = 8 + header;
    let mut out = vec![];
    let mut left = BUDGET;
    let mut todo = vec![(&tree["files"], String::new(), 0)];
    while let Some((dir, prefix, depth)) = todo.pop() {
        for (name, e) in dir.as_object().into_iter().flatten() {
            let path = format!("{prefix}{name}");
            if e["files"].is_object() {
                if depth < 32 { todo.push((&e["files"], format!("{path}/"), depth + 1)) }
                continue;
            }
            let ext = crate::engine::ext_of(&path);
            let wanted = [".js", ".mjs", ".cjs", ".exe", ".dll", ".node", ".ps1", ".bat", ".vbs"].contains(&ext.as_str());
            if !wanted || e["unpacked"] == true || out.len() >= MAX_FILES {
                continue;
            }
            let off: usize = e["offset"].as_str().and_then(|o| o.parse().ok()).unwrap_or(usize::MAX);
            let size = e["size"].as_u64().unwrap_or(0) as usize;
            let Some(body) = base.checked_add(off).and_then(|s| data.get(s..s.saturating_add(size.min(left)))) else { continue };
            left -= body.len();
            out.push((path, body.to_vec()));
            if left == 0 {
                return Some(out);
            }
        }
    }
    Some(out)
}

// --- .NET single-file bundles ---------------------------------------------------------------

// the apphost's bundle marker: the header's offset (0 when nothing is bundled), then this signature
const NET_SIG: [u8; 32] = [0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
                           0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae];

/// A .NET 5+ string: 7-bit encoded length, then UTF-8.
fn net_str(b: &[u8], p: &mut usize) -> Option<String> {
    let (mut n, mut shift) = (0usize, 0);
    loop {
        let c = *b.get(*p)?;
        *p += 1;
        n |= ((c & 0x7f) as usize) << shift;
        if c & 0x80 == 0 { break }
        shift += 7;
        if shift > 28 { return None }
    }
    let s = String::from_utf8_lossy(b.get(*p..*p + n)?).into_owned();
    *p += n;
    Some(s)
}

/// The files of a single-file bundle: header (version, file count, bundle id; v2+ adds deps.json/runtimeconfig
/// locations and flags), then per file offset, size, compressed size (v6+, deflate) and relative path.
fn dotnet_bundle(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let head = &data[..data.len().min(2 << 20)]; // the marker is in the apphost itself, before the bundle
    let at = head.windows(32).position(|w| w == NET_SIG)?;
    let mut p = le64(data, at.checked_sub(8)?).filter(|&h| h > 0 && h < data.len())?;
    let major = le32(data, p)?;
    let count = le32(data, p + 8)?;
    p += 12;
    net_str(data, &mut p)?; // bundle id
    if major >= 2 {
        p += 8 * 4 + 8;
    }
    let (mut out, mut left, mut fresh) = (vec![], BUDGET, data.len()); // files never share data
    for _ in 0..count.min(MAX_FILES) {
        let (off, size) = (le64(data, p)?, le64(data, p + 8)?);
        p += 16;
        let packed = if major >= 6 { let c = le64(data, p)?; p += 8; c } else { 0 };
        p += 1; // type: assembly, native, deps.json, runtimeconfig, symbols
        let name = net_str(data, &mut p)?.replace('\\', "/");
        let raw = data.get(off..off.saturating_add(if packed > 0 { packed } else { size.min(left) })).filter(|r| r.len() <= fresh).unwrap_or(&[]);
        fresh -= raw.len();
        let body = if packed > 0 { inflate(raw, false, size.min(left)) } else { raw.to_vec() };
        left -= body.len();
        out.push((name, body));
        if left == 0 {
            break;
        }
    }
    Some(out)
}

// --- LZMA ----------------------------------------------------------------------------------

/// The range decoder's bits: each has its own 11-bit probability that it is 0. None at the end of the input.
struct Range<'a> { input: &'a [u8], at: usize, range: u32, code: u32 }

impl Range<'_> {
    fn new(input: &[u8]) -> Option<Range<'_>> {
        Some(Range { input, at: 5, range: u32::MAX, code: u32::from_be_bytes(input.get(1..5)?.try_into().unwrap()) })
    }
    fn fill(&mut self) -> Option<()> {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = self.code << 8 | *self.input.get(self.at)? as u32;
            self.at += 1;
        }
        Some(())
    }
    fn bit(&mut self, p: &mut u16) -> Option<usize> {
        self.fill()?;
        let bound = (self.range >> 11) * *p as u32;
        if self.code < bound {
            self.range = bound;
            *p += (2048 - *p) >> 5;
            Some(0)
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> 5;
            Some(1)
        }
    }
    /// `n` bits, the top one first; `p` is indexed by the bits read so far.
    fn tree(&mut self, p: &mut [u16], n: u32) -> Option<usize> {
        let mut m = 1;
        for _ in 0..n { m = m << 1 | self.bit(&mut p[m])? }
        Some(m - (1 << n))
    }
    /// `n` bits, the lowest one first.
    fn low(&mut self, p: &mut [u16], n: u32) -> Option<usize> {
        let (mut m, mut v) = (1, 0);
        for i in 0..n {
            let b = self.bit(&mut p[m])?;
            m = m << 1 | b;
            v |= b << i;
        }
        Some(v)
    }
}

const HALF: u16 = 1024;

/// How long a repeat is: 2..=273 bytes.
struct Len { choice: [u16; 2], low: [[u16; 8]; 16], mid: [[u16; 8]; 16], high: [u16; 256] }

impl Len {
    fn new() -> Self {
        Len { choice: [HALF; 2], low: [[HALF; 8]; 16], mid: [[HALF; 8]; 16], high: [HALF; 256] }
    }
    fn read(&mut self, r: &mut Range, pos: usize) -> Option<usize> {
        Some(2 + if r.bit(&mut self.choice[0])? == 0 {
            r.tree(&mut self.low[pos], 3)?
        } else if r.bit(&mut self.choice[1])? == 0 {
            8 + r.tree(&mut self.mid[pos], 3)?
        } else {
            16 + r.tree(&mut self.high, 8)?
        })
    }
}

/// An LZMA decoder: its probabilities live from one LZMA2 chunk to the next.
struct Lzma { lc: u32, lp: u32, pb: u32, lit: Vec<u16>, is_match: [[u16; 16]; 12], is_rep: [[u16; 12]; 4], rep0_long: [[u16; 16]; 12],
    slot: [[u16; 64]; 4], far: [[u16; 32]; 14], align: [u16; 16], len: Len, rep_len: Len, reps: [usize; 4], state: usize }

impl Lzma {
    fn new(props: u8) -> Option<Self> {
        let (lc, lp, pb) = (props as u32 % 9, props as u32 / 9 % 5, props as u32 / 45);
        (pb < 5).then(|| Lzma { lc, lp, pb, lit: vec![HALF; 0x300 << (lc + lp)], is_match: [[HALF; 16]; 12], is_rep: [[HALF; 12]; 4],
            rep0_long: [[HALF; 16]; 12], slot: [[HALF; 64]; 4], far: [[HALF; 32]; 14], align: [HALF; 16], len: Len::new(), rep_len: Len::new(),
            reps: [0; 4], state: 0 })
    }

    /// Decodes onto `out` until it holds `end` bytes; None when the input ends, breaks or says it is over.
    /// `base` is where this stream's own bytes start in `out`.
    fn run(&mut self, r: &mut Range, out: &mut Vec<u8>, base: usize, end: usize) -> Option<()> {
        while out.len() < end {
            let (st, at) = (self.state, out.len() - base);
            let pos = at & ((1 << self.pb) - 1);
            if r.bit(&mut self.is_match[st][pos])? == 0 {
                let last = if at > 0 { out[out.len() - 1] as usize } else { 0 };
                let k = ((at & ((1 << self.lp) - 1)) << self.lc) + (last >> (8 - self.lc));
                let p = &mut self.lit[0x300 * k..][..0x300];
                let mut m = 1;
                if st >= 7 {
                    // after a repeat the byte that would have continued it is a hint
                    let mut hint = *out.get(out.len().checked_sub(self.reps[0] + 1)?)? as usize;
                    while m < 256 {
                        hint <<= 1;
                        let h = hint >> 8 & 1;
                        let b = r.bit(&mut p[((1 + h) << 8) + m])?;
                        m = m << 1 | b;
                        if h != b { break }
                    }
                }
                while m < 256 { m = m << 1 | r.bit(&mut p[m])? }
                out.push(m as u8);
                self.state = match st { 0..=3 => 0, 4..=9 => st - 3, _ => st - 6 };
                continue;
            }
            let n = if r.bit(&mut self.is_rep[0][st])? == 0 {
                self.reps.copy_within(0..3, 1);
                let n = self.len.read(r, pos)?;
                self.state = if st < 7 { 7 } else { 10 };
                let slot = r.tree(&mut self.slot[(n - 2).min(3)], 6)?;
                self.reps[0] = if slot < 4 { slot } else {
                    let bits = (slot >> 1) as u32 - 1;
                    let top = (2 | slot & 1) << bits;
                    if slot < 14 {
                        top + r.low(&mut self.far[slot - 4], bits)?
                    } else {
                        let mut v = 0;
                        for _ in 0..bits - 4 {
                            r.fill()?;
                            r.range >>= 1;
                            let b = (r.code >= r.range) as u32;
                            r.code -= r.range * b;
                            v = v << 1 | b as usize;
                        }
                        top + (v << 4) + r.low(&mut self.align, 4)?
                    }
                };
                if self.reps[0] == u32::MAX as usize { return None } // the end mark
                n
            } else {
                if r.bit(&mut self.is_rep[1][st])? == 0 {
                    if r.bit(&mut self.rep0_long[st][pos])? == 0 {
                        out.push(*out.get(out.len().checked_sub(self.reps[0] + 1)?)?);
                        self.state = if st < 7 { 9 } else { 11 };
                        continue;
                    }
                } else {
                    let i = if r.bit(&mut self.is_rep[2][st])? == 0 { 1 } else { 2 + r.bit(&mut self.is_rep[3][st])? };
                    self.reps[..=i].rotate_right(1);
                }
                let n = self.rep_len.read(r, pos)?;
                self.state = if st < 7 { 8 } else { 11 };
                n
            };
            let from = out.len().checked_sub(self.reps[0] + 1).filter(|&f| f >= base)?;
            for i in from..from + n.min(end - out.len()) { out.push(out[i]) }
        }
        Some(())
    }
}

/// An LZMA stream (properties, dictionary size, data), at most `cap` bytes; what decoded before an error is kept.
fn lzma(raw: &[u8], cap: usize) -> Vec<u8> {
    let mut out = vec![];
    if let (Some(mut d), Some(mut r)) = (raw.first().and_then(|&p| Lzma::new(p)), raw.get(5..).and_then(Range::new)) {
        d.run(&mut r, &mut out, 0, cap);
    }
    out
}

/// LZMA2: chunks of LZMA or plain bytes behind a control byte each, up to a zero one.
fn lzma2(raw: &[u8], cap: usize) -> Vec<u8> {
    let (mut out, mut p, mut base, mut props, mut d) = (vec![], 0, 0, 0, None);
    let mut next = || -> Option<()> {
        let two = |p: usize| raw.get(p..p + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize + 1);
        let c = *raw.get(p)?;
        if c == 1 || c >= 0xe0 { base = out.len() } // a new dictionary
        if c < 0x80 {
            let n = two(p + 1).filter(|_| c == 1 || c == 2)?;
            out.extend(raw.get(p + 3..p + 3 + n)?);
            p += 3 + n;
        } else {
            let (size, packed) = (((c as usize & 0x1f) << 16) + two(p + 1)?, two(p + 3)?);
            p += 5;
            if c >= 0xc0 { props = *raw.get(p)?; p += 1 }
            if c >= 0xa0 { d = Lzma::new(props) }
            let end = out.len() + size;
            d.as_mut()?.run(&mut Range::new(raw.get(p..p + packed)?)?, &mut out, base, end)?;
            p += packed;
        }
        (out.len() < cap).then_some(())
    };
    while next().is_some() {}
    out
}

// --- NSIS ----------------------------------------------------------------------------------

/// Offset of NSIS's first header (flags, 0xDEADBEEF, "NullsoftInst", header and archive sizes), which sits at
/// a 512-byte boundary after the stub.
fn nsis_header(data: &[u8]) -> Option<usize> {
    (512..data.len().saturating_sub(28)).step_by(512).find(|&o| data.get(o + 4..o + 20) == Some(b"\xef\xbe\xad\xdeNullsoftInst"))
}

/// The data blocks of an NSIS installer compressed with zlib (raw deflate), LZMA or stored: each block is a length
/// (top bit: compressed) and its bytes; a solid installer is one stream of length-prefixed blocks. The first block
/// is the install script. bzip2 installers (rare) aren't opened.
fn nsis(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let at = nsis_header(data)?;
    let end = (at + le32(data, at + 24)?).min(data.len());
    let body = data.get(at + 28..end)?;
    let first = le32(body, 0)?;
    // NSIS always writes the same LZMA properties, with a dictionary of whole 64 KB steps
    let unpack = |raw: &[u8], cap| if raw.starts_with(b"\x5d\0\0") { lzma(raw, cap) } else { inflate(raw, false, cap) };
    let mut blocks = vec![];
    let (mut left, mut p) = (BUDGET, 0);
    if (first & 0x7fff_ffff) + 4 <= body.len() && first & 0x7f00_0000 == 0 && !body.starts_with(b"\x5d\0\0") {
        while p + 4 <= body.len() && blocks.len() < MAX_FILES && left > 0 {
            let n = le32(body, p)?;
            let len = n & 0x7fff_ffff;
            let Some(raw) = body.get(p + 4..p + 4 + len) else { break };
            let b = if n & 0x8000_0000 != 0 { unpack(raw, left) } else { raw[..raw.len().min(left)].to_vec() };
            if b.is_empty() && len > 0 {
                return None; // bzip2
            }
            left -= b.len();
            blocks.push(b);
            p += 4 + len;
        }
    } else {
        let all = unpack(body, BUDGET);
        while p + 4 <= all.len() && blocks.len() < MAX_FILES {
            let len = le32(&all, p)? & 0x7fff_ffff;
            let Some(b) = all.get(p + 4..p + 4 + len) else { break };
            blocks.push(b.to_vec());
            p += 4 + len;
        }
    }
    let out: Vec<_> = blocks.into_iter().enumerate()
        .map(|(i, b)| (if i == 0 { "install-script.bin".to_string() } else { format!("file{i}.{}", crate::docs::guess_ext(&b)) }, b)).collect();
    (!out.is_empty()).then_some(out)
}

// --- Inno Setup ----------------------------------------------------------------------------

/// A block of an installer's setup data at `p`: checksum, size (32 bits, 64 since 6.7), compressed flag, then up to
/// 4096 bytes behind a checksum each. Returns its contents and where it ends.
fn inno_block(data: &[u8], p: usize) -> Option<(Vec<u8>, usize)> {
    [4, 8].into_iter().find_map(|wide| {
        let head = data.get(p + 4..p + 5 + wide)?;
        let mut crc = flate2::Crc::new();
        crc.update(head);
        let end = p + 5 + wide + le32(head, 0).filter(|&n| n > 0 && crc.sum() as usize == le32(data, p).unwrap_or(0))?;
        let raw: Vec<u8> = data.get(p + 5 + wide..end)?.chunks(4100).flat_map(|c| c.get(4..).unwrap_or(&[])).copied().collect();
        Some((if head[wide] == 0 { raw } else if raw.first() == Some(&0x5d) { lzma(&raw, BUDGET) } else { inflate(&raw, true, BUDGET) }, end))
    })
}

/// Inno Setup stores the targets of CALL and JMP in programs as absolute addresses, which compress better: back again.
fn inno_calls(b: &mut [u8]) {
    let mut i = 0;
    while i + 5 <= b.len() {
        if b[i] & 0xfe != 0xe8 || i % 0x10000 > 0x10000 - 5 {
            i += 1;
            continue;
        }
        if matches!(b[i + 4], 0 | 255) {
            let to = u32::from_le_bytes([b[i + 1], b[i + 2], b[i + 3], 0]).wrapping_sub(i as u32 + 5);
            b[i + 1..i + 4].copy_from_slice(&to.to_le_bytes()[..3]);
            if to & 0x80_0000 != 0 { b[i + 4] = !b[i + 4] }
        }
        i += 5;
    }
}

/// The files of an Inno Setup installer (5.5 to 7.0), and its setup data with the compiled script first. The setup
/// data's second block has one entry per file: where its chunk starts, its place in the unpacked chunk, its size, its
/// hash, and after its size the chunk's packed size. Password-protected ones and bzip2 stay closed.
fn inno(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    const ID: &[u8] = b"Inno Setup Setup Data (";
    // the loader's code has this text too; since 6.5 there is an encryption header before the first block
    let at = (0..data.len().saturating_sub(ID.len())).filter(|&i| data[i] == b'I' && data[i..].starts_with(ID)).take(8);
    let (script, next) = at.into_iter().find_map(|i| (0..128).find_map(|skip| inno_block(data, i + 64 + skip)))?;
    let mut out = vec![("install-script.bin".to_string(), script)];
    let table = inno_block(data, next).map_or(vec![], |b| b.0);
    let first = data.windows(4).position(|w| w == b"zlb\x1a").unwrap_or(data.len());
    // the entry's length depends on the version; the right one has every file start where the one before ended
    let layout = (60..=100).filter(|&n| !table.is_empty() && table.len() % n == 0).flat_map(|n| [(n, 12), (n, 16)]).find(|&(n, o)| {
        let mut end = 0;
        table.chunks(n).all(|e| {
            let (Some(start), Some(size)) = (le64(e, o), le64(e, o + 8)) else { return false };
            let fits = start == 0 || start == end;
            end = start.saturating_add(size);
            fits && size < 1 << 40
        })
    });
    let Some((n, o)) = layout else { return Some(out) };
    let (mut chunk, mut open, mut left) = (vec![], usize::MAX, BUDGET);
    for (i, e) in table.chunks(n).take(MAX_FILES).enumerate() {
        let at = if o == 12 { le32(e, 8)? } else { le64(e, 8)? };
        if at != open {
            open = at;
            chunk = match data.get(first.saturating_add(at)..).and_then(|c| c.strip_prefix(b"zlb\x1a")) {
                Some(c) if le64(e, o + 16) == le64(e, o + 8) => c[..c.len().min(le64(e, o + 8)?).min(left)].to_vec(), // stored
                Some(c) if c.first() == Some(&0x5d) => lzma(c, left),
                Some(c) if c.first() == Some(&0x78) => inflate(c, true, left),
                Some(c) => lzma2(c.get(1..).unwrap_or(&[]), left), // after the dictionary size
                None => vec![],
            };
            left = left.saturating_sub(chunk.len());
        }
        let (start, size) = (le64(e, o)?, le64(e, o + 8)?);
        let Some(mut f) = chunk.get(start..start.saturating_add(size)).filter(|f| !f.is_empty()).map(<[u8]>::to_vec) else { continue };
        if f.starts_with(b"MZ") && ![&Sha256::digest(&f)[..], &Sha1::digest(&f)[..]].iter().any(|h| e[o + 24..].starts_with(h)) {
            inno_calls(&mut f);
        }
        out.push((format!("file{}.{}", i + 1, crate::docs::guess_ext(&f)), f));
    }
    // the files are there, but noise in place of any known compression: encrypted
    if out.len() == 1 && data.get(first + 4..).is_some_and(|c| !c.starts_with(b"BZh")) {
        out[0].0 = LOCKED.into();
    }
    Some(out)
}

const LOCKED: &str = "locked-install-script.bin";

/// An installer with nothing to install (the GuLoader kind): no program besides small plugin DLLs, a block of hidden
/// code, and junk files that repeat one byte. Compressed files are left out by their even higher entropy.
pub fn empty_installer(files: &[(String, Vec<u8>)]) -> bool {
    use crate::engine::entropy;
    let (programs, data): (Vec<_>, Vec<_>) = files.iter().skip(1).map(|f| &f.1).filter(|b| b.len() >= 1000).partition(|b| b.starts_with(b"MZ"));
    let plugin = |b: &[u8]| b.len() < 150 << 10 && le32(b, 0x3C).and_then(|p| b.get(p.saturating_add(23))).is_some_and(|c| c & 0x20 != 0);
    programs.iter().all(|b| plugin(b)) && data.iter().any(|b| entropy(&b[..b.len().min(300_000)]) < 0.6)
        && data.iter().any(|b| b.len() > 50 << 10 && (7.2..7.9).contains(&entropy(&b[..b.len().min(300_000)])))
}

/// What gives away an Inno Setup installer that puts none of its files in the program's folder. `files` is what
/// `inno` found; a clean web installer has a small script, and one with a password still installs its program.
pub fn inno_lure(files: &[(String, Vec<u8>)]) -> Option<&'static str> {
    let (name, setup) = files.first()?;
    let script = setup.windows(4).position(|w| w == b"IFPS")?;
    let text: Vec<u8> = setup.iter().filter(|&&b| b != 0).map(u8::to_ascii_lowercase).collect(); // UTF-16 names as ASCII
    let calls = setup[script..].to_ascii_lowercase();
    let has = |b: &[u8], w: &[u8]| b.windows(w.len()).any(|x| x == w);
    if has(&text, b"{app}\\") {
        None
    } else if name == LOCKED {
        Some("Suspicious program: an installer that locks its files with a password and installs no program")
    } else if calls.len() > 300 << 10 && has(&calls, b"downloadtemporaryfile") && has(&calls, b"exec") {
        Some("Suspicious program: an installer that only downloads and runs other programs")
    } else {
        None
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::Write;

    pub fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    pub fn deflate(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::DeflateEncoder::new(vec![], flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// A program stub ("MZ" and padding) with a PyInstaller CArchive: one entry script and a PYZ of `modules`.
    pub fn pyinstaller_exe(script: &[u8], modules: &[(&str, &[u8])]) -> Vec<u8> {
        let mut pyz = b"PYZ\0\x6f\x0d\x0d\x0a\0\0\0\0".to_vec();
        let mut toc = vec![b'[' | 0x80];
        toc.extend((modules.len() as u32).to_le_bytes());
        for (name, code) in modules {
            let pos = pyz.len();
            let z = zlib(code);
            pyz.extend(&z);
            // (name, (typecode, pos, length))
            toc.extend([b'(' | 0x80, 2, 0, 0, 0, b'z' | 0x80, name.len() as u8]);
            toc.extend(name.as_bytes());
            toc.extend([b')', 3, b'i']);
            toc.extend(0i32.to_le_bytes());
            toc.push(b'i');
            toc.extend((pos as i32).to_le_bytes());
            toc.push(b'i');
            toc.extend((z.len() as i32).to_le_bytes());
        }
        let toc_at = pyz.len() as u32;
        pyz[8..12].copy_from_slice(&toc_at.to_be_bytes());
        pyz.extend(toc);
        let mut pkg = vec![];
        let mut ctoc = vec![];
        for (name, body, z, kind) in [("main", zlib(script), true, b's'), ("PYZ-00.pyz", pyz.clone(), false, b'z')] {
            let pos = pkg.len() as u32;
            pkg.extend(&body);
            let mut e = vec![];
            e.extend(pos.to_be_bytes());
            e.extend((body.len() as u32).to_be_bytes());
            e.extend((if z { script.len() } else { body.len() } as u32).to_be_bytes());
            e.extend([z as u8, kind]);
            e.extend(name.as_bytes());
            e.push(0);
            let mut entry = ((e.len() + 4) as u32).to_be_bytes().to_vec();
            entry.extend(e);
            ctoc.extend(entry);
        }
        let toc_off = pkg.len() as u32;
        pkg.extend(&ctoc);
        let mut cookie = MEI.to_vec();
        cookie.extend(((pkg.len() + 88) as u32).to_be_bytes());
        cookie.extend(toc_off.to_be_bytes());
        cookie.extend((ctoc.len() as u32).to_be_bytes());
        cookie.extend(311u32.to_be_bytes());
        let mut lib = b"python311.dll".to_vec();
        lib.resize(64, 0);
        cookie.extend(lib);
        let mut exe = b"MZ".to_vec();
        exe.resize(4096, 0);
        [exe, pkg, cookie].concat()
    }

    pub fn asar_file(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tree = serde_json::Map::new();
        let mut data: Vec<u8> = vec![];
        for (path, body) in files {
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            let mut node = &mut tree;
            for part in dir.split('/').filter(|p| !p.is_empty()) {
                node = node.entry(part).or_insert(serde_json::json!({"files": {}}))["files"].as_object_mut().unwrap();
            }
            node.insert(name.into(), serde_json::json!({"size": body.len(), "offset": data.len().to_string()}));
            data.extend(*body);
        }
        let json = serde_json::to_vec(&serde_json::json!({"files": tree})).unwrap();
        let padded = json.len().div_ceil(4) * 4;
        let mut out = vec![];
        out.extend(4u32.to_le_bytes());
        out.extend(((padded + 8) as u32).to_le_bytes());
        out.extend(((padded + 4) as u32).to_le_bytes());
        out.extend((json.len() as u32).to_le_bytes());
        out.extend(&json);
        out.resize(16 + padded, 0);
        out.extend(data);
        out
    }

    /// An apphost stub with a .NET 6+ bundle: `files` stored, the first one deflated.
    pub fn dotnet_exe(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut exe = b"MZ".to_vec();
        exe.resize(1024, 0);
        let marker = exe.len();
        exe.extend([0u8; 8]);
        exe.extend(NET_SIG);
        exe.resize(4096, 0);
        let mut entries = vec![];
        for (i, (name, body)) in files.iter().enumerate() {
            let off = exe.len();
            let stored = if i == 0 { deflate(body) } else { body.to_vec() };
            exe.extend(&stored);
            entries.extend((off as u64).to_le_bytes());
            entries.extend((body.len() as u64).to_le_bytes());
            entries.extend((if i == 0 { stored.len() } else { 0 } as u64).to_le_bytes());
            entries.push(1);
            entries.push(name.len() as u8);
            entries.extend(name.as_bytes());
        }
        let header = exe.len();
        exe.extend(6u32.to_le_bytes());
        exe.extend(0u32.to_le_bytes());
        exe.extend((files.len() as u32).to_le_bytes());
        exe.extend([4, b'a', b'b', b'c', b'd']);
        exe.extend([0u8; 40]);
        exe.extend(entries);
        exe[marker..marker + 8].copy_from_slice(&(header as u64).to_le_bytes());
        exe
    }

    /// An NSIS installer: stub, first header, a stored install script and zlib (deflate) blocks.
    pub fn nsis_exe(blocks: &[&[u8]]) -> Vec<u8> {
        let mut exe = b"MZ".to_vec();
        exe.resize(1024, 0);

        let mut body = vec![];
        for (i, b) in blocks.iter().enumerate() {
            let packed = if i == 0 { b.to_vec() } else { deflate(b) };
            let flag = if i == 0 { 0 } else { 0x8000_0000u32 };
            body.extend((packed.len() as u32 | flag).to_le_bytes());
            body.extend(packed);
        }
        exe.extend(0u32.to_le_bytes());
        exe.extend(b"\xef\xbe\xad\xdeNullsoftInst");
        exe.extend((blocks[0].len() as u32).to_le_bytes());
        exe.extend(((28 + body.len()) as u32).to_le_bytes());
        exe.extend(body);
        exe
    }

    #[test]
    fn pyinstaller_entries_and_modules() {
        let exe = pyinstaller_exe(b"import os\nos.system('calc')", &[("mod.util", b"helper code"), ("app", b"app code")]);
        let (kind, files) = members(&exe).unwrap();
        assert_eq!(kind, ".pyinstaller");
        assert_eq!(files, [("main.pyc".to_string(), b"import os\nos.system('calc')".to_vec()),
                           ("PYZ-00.pyz/mod/util.pyc".into(), b"helper code".to_vec()), ("PYZ-00.pyz/app.pyc".into(), b"app code".to_vec())]);
    }

    #[test]
    fn asar_scripts_and_programs() {
        let a = asar_file(&[("package.json", b"{}"), ("dist/main.js", b"console.log(1)"), ("bin/helper.exe", b"MZ\x90")]);
        let mut files = members(&a).unwrap().1;
        files.sort();
        assert_eq!(files, [("bin/helper.exe".to_string(), b"MZ\x90".to_vec()), ("dist/main.js".into(), b"console.log(1)".to_vec())]);
    }

    #[test]
    fn dotnet_bundle_files() {
        let exe = dotnet_exe(&[("App.dll", b"MZ app assembly"), ("App.deps.json", b"{}")]);
        assert_eq!(members(&exe).unwrap(), (".netbundle", vec![("App.dll".to_string(), b"MZ app assembly".to_vec()), ("App.deps.json".into(), b"{}".to_vec())]));
        // an apphost with nothing bundled (offset 0) is no bundle
        let mut plain = exe.clone();
        plain[1024..1032].fill(0);
        assert!(members(&plain).is_none());
    }

    // made with Python's lzma module: a script, 700 words behind "MZ", and for Inno a program with calls and a text
    pub const NSIS_LZMA: &str = "5d0000010000030036cfa486af1fd4d616277669d1079354221f4d09fd427bea3ec3063845f0e9552053771ecd0a79835107ed9f92ae2477cd54e54c2471d6715873406dd1105e06ab6c1bca3469fc46abd0e7b1480682ca8caba15546642236fef60777233142b17f00543085a18da71f3510dc213b0a233dcc6e4df0639b6e8a8837a3694aedd9750c83f97e021641a70464c4f2cbbc647fd2e2e76ba4c261988282b5b2b2ea8f7ec5a9ef91bf11fbb4eadd60f4d6935391078d0fc1cf70cf01c68da372fa5db93db7dd39fcfc24db7549916229abcae1702f69b2aeea3329babf3cfcff135eb97ddd90e4af052f914dbe38ed40c8aff5e5ce6ec91bd1305db2600739a5a7582b1f0b68d6ed3f00012f11d0053983131e9735bae381a453bd48ef44a852b857fc9a130e709df1322cb3785df809ec7130411ff5a947be72fae8affc710739757744346657495184f304dd9aec827dee3146bc0a2246784171b1a15df59329eb3d2661614d57e196ebf1692b3b5f426fcb980d9601efd50bcd2125d3ac7e4fe9bb04f394a3a7dd6e69ca136c1bd45d43705f66e151a468cac2bded8e2f2469fd2b5a104a22bd49eeb5d4c027592dfb4893fc32527c9bc146495e33ad00e230193285bae65ed1b2fa8240d8c49c56d42cac497615d1d8514898179f26a2c9043a2d57cbce3b749c4c018766530ff98556dfbaa292eed2fea19c7c7a179ba98eb65637a7083bc094819866267dd541523476b58bf4ee4eff20cc7bbb670c8c25d8671247fca50188826c62292a0788bae638b937807a34a95e99cd72740f5563d149e5b01bb7699c1b9c837210a0f5623271be6805221e2ea92e4230742fc1901b76dd5f621dda604960736d1dd78cdad05519ab86893f736320cc058d760ffffdc89f85";
    pub const INNO_55: &str = "4d5a496e6e6f205365747570205365747570204461746120287829000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007a6c621a08e0113902915d0026968e70074490cfa1b7ab39f087e1314aa32e892f201da5afdc5120b48939bbc7fdafdd6b2b922e6a39584f6f6044093de51e95dbf14f2117993cec0a5ef361404cef43c7cf40cbcf265744ea005666b43473ef15466086b612b78c0ef829df58318dd1e7ed91b560bf49be445ff55abc8a0df0e91ba77e4f36db715aef1d6371035246b7d0a4f9c1ce83ec35e23c492d5183f4196254dda6db0a67dffe9e7c475657a2d99bd5434d17a5cb85ceda61633a044f411041c71a11eaabd9297c00d4749e80db9819d75c8f9b1232fb2e4b40e12dcfceb22c5b24f5b4efb50eb1472cfb60b716980781a2dc0f056f24018c706091a2225d27f38f33bc092e6f55d43f42536080c0e51e97247912f604d0fd0528840e902652dc15c69a61b5568452c2416b91f955e5ed06ba02648f36e2bfc9d2ae7b7dd72c30fdbcee2e1e476633a69f3e2743234a43deb2cc48570bfd457410af46f26b7820bf9efb0e740a86d472205e9bda6c6a1d0345030e6c97d28779e01ea1593233a708e5e6c4a33b07bc13bcbd4176a50ba640ea57279bbff116cfa89594b16b60940c13b45931e09f602369c89805a129d06f3ba4ecba94b88b42c08acf6874231bd82d1e9771c8186f336635a6492694dc419499606dc85f47080365a67c903561293bc1dfbd74894e4b176927d7a6ebccc72351f6e53bc81cfe8ec9ed6d6089251e5cea36e0a75afb02b408f226a3e79b629ca2d485ed7336ff02588d4bb456f8ce51cb397c3a3e688ab94abd3eacc7b7ab096dea4c4f17a0f8a5597392741c98d067e8a91f9c2679b3345ab2f5197f744eae4b6d4fa90e9a3ea0940794f1e0052d19b793130232e3746cea950c27cf0156a1644a908751c71b6503813d0922914a1dcaccc607487c54507976c2e0c3d961d9d226782d73974400496e6e6f20536574757020536574757020446174612028352e352e302900000000000000000000000000000000000000000000000000000000000000000000003fc1844d210000000134b818b25d0000010000349b8ace1fbc050bd6d055bdcc5d643c3cadfffb5860004427f74870000000019f3b0eee5d0000010000006e00738bac32db5b19c3470ddddc0b593f9c4169a17f04ffbbe1a40b6611a3dad365294d8e608ab4978e5f959cab3f9901438ae4ce6de8122033ab55bcd4db34e2103080eab98dc9b92e654beafbeb1d080a3b6b8fb9613133c2d9da5bfd0ffffff7b58000";
    // one stored file, two in a zlib chunk
    const INNO_MIXED: &str = "4d5a7a6c621a4d5a9000e810000000616263e9f0ffffffe810000000616263e9f0ffffffe810000000616263e9f0ffffff7a6c621a789c7d575b6ec3300cbb4a2eb40bec2f6bdd6540860c4130ecf803ac1821452a3f5d2b4bb24c518fbdbd7f6eeb6bfad8e7dfedfc7c2cf3be7eb5e9d9d6639eda63d9ceaff139af3fcb3cbdb6bf63df8ed364d98eb69ee7f1bd9b852a7bedd7f5d3fe31c4a11ab6431686e1b59bc5f1b89a439068bbc575dbd00e1f5d3e44fd1cc20e87e33422bb221e72b870043cfeba67841b96f17bb297d0a14819ad2c8588bad5907bbdf834afe4573865c6d2d102dca1d238be72c366a1e5c8082c55f2803c6e0bafc0193813418629c355fd36f48194212a78080ce37c3006ae7484e85064881cebb30ce89ff9c6b9e3eaf2dc44b0098da106017a0a4be6c8f2a2095be568c8881883b0e077be0cdf61422f722b694ead2d8e5c32848d5a6ae0a1ea0fd262cb86c8efd40c21268a21d4293cf94a90c99e020ec1321ff2ebe036b0a470b5177b72e59ec1edd6f4176d4faeacf28c0162089a1920e5a32bfedb4e930fd1a5eb21f793d88d25c30d7095e66a7e27c34b225360c2bca25d03dcbe05f04812df0c0cf8916d85224e15cd24cf6b0690a15c26840ac032d72f20304f4aa452b5b108a67c5386d0b738a8fa622f433d94f8a2c88cc27460c3752dc5519f7383439161c925ab3386f3ebf69abbed4dfba729aadbe6a7cbb4d9045d2f1374f56d2522ec4993818120eca899371389476660c6c1e0c50f06d648a55dc5ea336d462a449c436145893c1749065cfeabc27cda7eee08ce894208e06a0a3f039f67207a72de012fb32aea800425ac7fc355d788b968cd9a62b89233ecd7098ad4ac9677eba8f46772e6d7e46a63b2a67e8417e3bad89f00244752b715c804102a9553941dc9d0c4d417189a7fe00126a40368bacb99254ec3d5f8ddaf1ec2dee6e777fb07ce2e5058496e6e6f20536574757020536574757020446174612028362e372e302900000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d8b2840421000000000000000134b818b25d0000010000349b8ace1fbc050bd6d055bdcc5d643c3cadfffb586000cf0bfa3f970000000000000001cf0f03645d0000010000006e0873817dd5cc5d2fa578f2ca0843f3e803635a43ee6b7458af0e605861f0f44259863a440667bdc38692e03ceb4c7d4396ee34c665a6b4c9b7c169c64bc4e547d5fba50c2fe96b9b7e79744978c45ce00e88c482be1fbeda7649c305b064c95ccfefbedb2bda9a01a85d722afb29a9f0cc44acd9b4d1cfbcf7363f070c508b699258a83f36ffffdb340000";
    pub const INNO_67: &str = "4d5a496e6e6f205365747570205365747570204461746120287829000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007a6c621a08e0113902915d0026968e70074490cfa1b7ab39f087e1314aa32e892f201da5afdc5120b48939bbc7fdafdd6b2b922e6a39584f6f6044093de51e95dbf14f2117993cec0a5ef361404cef43c7cf40cbcf265744ea005666b43473ef15466086b612b78c0ef829df58318dd1e7ed91b560bf49be445ff55abc8a0df0e91ba77e4f36db715aef1d6371035246b7d0a4f9c1ce83ec35e23c492d5183f4196254dda6db0a67dffe9e7c475657a2d99bd5434d17a5cb85ceda61633a044f411041c71a11eaabd9297c00d4749e80db9819d75c8f9b1232fb2e4b40e12dcfceb22c5b24f5b4efb50eb1472cfb60b716980781a2dc0f056f24018c706091a2225d27f38f33bc092e6f55d43f42536080c0e51e97247912f604d0fd0528840e902652dc15c69a61b5568452c2416b91f955e5ed06ba02648f36e2bfc9d2ae7b7dd72c30fdbcee2e1e476633a69f3e2743234a43deb2cc48570bfd457410af46f26b7820bf9efb0e740a86d472205e9bda6c6a1d0345030e6c97d28779e01ea1593233a708e5e6c4a33b07bc13bcbd4176a50ba640ea57279bbff116cfa89594b16b60940c13b45931e09f602369c89805a129d06f3ba4ecba94b88b42c08acf6874231bd82d1e9771c8186f336635a6492694dc419499606dc85f47080365a67c903561293bc1dfbd74894e4b176927d7a6ebccc72351f6e53bc81cfe8ec9ed6d6089251e5cea36e0a75afb02b408f226a3e79b629ca2d485ed7336ff02588d4bb456f8ce51cb397c3a3e688ab94abd3eacc7b7ab096dea4c4f17a0f8a5597392741c98d067e8a91f9c2679b3345ab2f5197f744eae4b6d4fa90e9a3ea0940794f1e0052d19b793130232e3746cea950c27cf0156a1644a908751c71b6503813d0922914a1dcaccc607487c54507976c2e0c3d961d9d226782d73974400496e6e6f20536574757020536574757020446174612028362e372e302900000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d8b2840421000000000000000134b818b25d0000010000349b8ace1fbc050bd6d055bdcc5d643c3cadfffb5860008c1f8128960000000000000001f0765f8e5d0000010000006e08736bac32db5aa6fe7ba3372ad672b8eab901d497e0442927af3a6589da681c065688707c722a1d8c52d870aead6602dfa7f99ce17402ad60d88115ef46f7f8f8a22ef652c886a065f451a4e4daa1f8ad57bfa13dd1f3ce184f0bc3bc5d66d35a945f95cda7c1d4fdb9351cde8a0bebd5b9b7075045fb37919d188eb1022a6fc60beaeefffff2d88000";

    pub fn nsis_lzma() -> Vec<u8> {
        let body = hex::decode(NSIS_LZMA).unwrap();
        let mut exe = nsis_exe(&[b""])[..1024 + 24].to_vec();
        exe.extend(((28 + body.len()) as u32).to_le_bytes());
        [exe, body].concat()
    }

    #[test]
    fn installers_with_nothing_to_install() {
        let mut x = 7u32;
        // 7 of 8 bits random: entropy of code in disguise, below that of compressed files
        let hidden: Vec<u8> = (0..100_000).map(|_| { x = x.wrapping_mul(1103515245).wrapping_add(12345); (x >> 24) as u8 % 180 }).collect();
        let mut dll = b"MZ".to_vec();
        dll.resize(2000, 0);
        (dll[0x3C], dll[0x40 + 23]) = (0x40, 0x20);
        let exe = { let mut e = dll.clone(); e[0x40 + 23] = 0; e };
        let set = |f: &[&[u8]]| [&[&b"script"[..]], f].concat().iter().map(|b| (String::new(), b.to_vec())).collect::<Vec<_>>();
        assert!(empty_installer(&set(&[&dll, &hidden, &[0xc3; 5000]])));
        assert!(!empty_installer(&set(&[&dll, &hidden, &[0xc3; 5000], &exe]))); // it installs a program
        assert!(!empty_installer(&set(&[&dll, &hidden])));
        assert!(!empty_installer(&set(&[&dll, &[0xc3; 5000]])));
    }

    #[test]
    fn installers_that_install_nothing_of_their_own() {
        let lure = |name: &str, dest: &str, size: usize| {
            let names: Vec<u8> = dest.encode_utf16().flat_map(u16::to_le_bytes).collect();
            inno_lure(&[(name.into(), [&names[..], b"IFPS", &vec![b'x'; size], b"DOWNLOADTEMPORARYFILE ShellExec"].concat())])
        };
        assert!(lure("", r"{tmp}\a.dll", 400_000).is_some_and(|m| m.contains("downloads")));
        assert_eq!((lure("", r"{app}\a.exe", 400_000), lure("", r"{tmp}\a.dll", 40_000)), (None, None));
        assert!(lure(LOCKED, r"{tmp}\a.dll", 40_000).is_some_and(|m| m.contains("password")));
        assert_eq!(lure(LOCKED, r"{app}\a.exe", 40_000), None);
        // an encrypted chunk is noise where the packed data should start
        let mut exe = hex::decode(INNO_67).unwrap();
        let at = exe.windows(4).position(|w| w == b"zlb\x1a").unwrap();
        exe[at + 4..at + 40].fill(0xc7);
        let files = members(&exe).unwrap().1;
        assert_eq!((files.len(), &files[0].0[..]), (1, LOCKED));
    }

    #[test]
    fn lzma_installers() {
        let mut x = 7u32;
        let words: Vec<&str> = (0..700).map(|_| {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"][(x >> 29) as usize]
        }).collect();
        let text = format!("MZ{}", words.join(" ")).into_bytes();
        let files = members(&nsis_lzma()).unwrap();
        assert_eq!((files.0, &files.1[0].1[..], &files.1[1].1), (".nsis", &b"script"[..], &text));
        let code = [&b"MZ\x90\0"[..], &b"\xe8\x10\0\0\0abc\xe9\xf0\xff\xff\xff".repeat(3)].concat();
        for exe in [INNO_55, INNO_67, INNO_MIXED] {
            let exe = hex::decode(exe).unwrap();
            let (kind, files) = members(&exe).unwrap();
            assert_eq!((kind, files.len(), &files[0].1[..]), (".inno", 4, &b"install script"[..]));
            assert!(files[1].1 == code && files[2].1 == text && files[3].1 == b"readme");
            for cut in 0..exe.len() { members(&exe[..cut]); } // broken files must not panic
            for i in 0..exe.len() { let mut e = exe.clone(); e[i] ^= 0x55; members(&e); }
        }
    }

    #[test]
    fn nsis_zlib_blocks() {
        let exe = nsis_exe(&[b"install script", b"MZ\x90\0payload", b"readme text"]);
        assert_eq!(installer(&exe, &[]), Some("NSIS"));
        assert_eq!(members(&exe).unwrap().1, [("install-script.bin".to_string(), b"install script".to_vec()),
                   ("file1.exe".into(), b"MZ\x90\0payload".to_vec()), ("file2.bin".into(), b"readme text".to_vec())]);
    }

    #[test]
    fn cabinet_files_stored_mszip_and_lzx() {
        let dir = std::env::temp_dir().join(format!("spiny-cab-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // 200 KB of text spans several 32 KB blocks, so later blocks refer back into earlier ones
        let big: Vec<u8> = (0..20_000).flat_map(|i| format!("line {} {}\n", i, i * 7919 % 1000).into_bytes()).collect();
        // a real program: LZX rewrites its CALL targets (E8 translation); noise: LZX stores it as is
        let prog = std::fs::read(std::path::PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\cmd.exe")).unwrap();
        let mut x = 0x2545_f491u32;
        let noise: Vec<u8> = (0..100_001).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
        let files: [(&str, &[u8]); 4] = [("a.txt", &big), ("b.exe", b"MZ\x90\0payload"), ("c.exe", &prog), ("d.bin", &noise)];
        for (n, b) in files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let want: Vec<(String, Vec<u8>)> = files.iter().map(|(n, b)| (n.to_string(), b.to_vec())).collect();
        for (kind, name) in [("CompressionType=MSZIP", "m.cab"), ("Compress=OFF", "n.cab"), ("CompressionType=LZX\n.Set CompressionMemory=15", "l15.cab"),
                             ("CompressionType=LZX\n.Set CompressionMemory=21", "l21.cab")] {
            std::fs::write(dir.join("list.ddf"), format!(".Set {kind}\n.Set DiskDirectoryTemplate=\n.Set CabinetNameTemplate={name}\na.txt\nb.exe\nc.exe\nd.bin\n")).unwrap();
            let ok = std::process::Command::new("makecab").args(["/F", "list.ddf"]).current_dir(&dir).output().unwrap().status.success();
            assert!(ok);
            let cab = std::fs::read(dir.join(name)).unwrap();
            let got = members(&cab).unwrap();
            assert_eq!(got.0, ".cab");
            for (g, w) in got.1.iter().zip(&want) {
                assert!(g == w, "{name}: {} differs (got {} bytes, want {})", w.0, g.1.len(), w.1.len());
            }
            assert_eq!(got.1.len(), 4, "{name}");
            // the same cabinet carried by a program (IExpress, SfxCA)
            let mut exe = b"MZ".to_vec();
            exe.resize(4096, 0);
            exe.extend(&cab);
            assert_eq!(members(&exe).unwrap().1.len(), 4);
            // a damaged cabinet (cut short, bytes changed) gives what it can, never a crash
            for i in (40..cab.len()).step_by(cab.len() / 97) {
                let _ = members(&cab[..i]);
                let mut bad = cab.clone();
                bad[i] ^= 0x5a;
                let _ = members(&bad);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_program_has_no_bundle() {
        let exe = std::fs::read(std::path::PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\find.exe")).unwrap();
        assert!(members(&exe).is_none());
        assert!(installer(&exe, &exe).is_none());
    }
}
