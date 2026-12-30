//! Files inside virtual disks (.vhd, .vhdx) holding NTFS, exFAT or FAT. Windows opens these with a double click, and
//! files in them carry no "from the internet" mark, so malware is mailed this way. Read-only, never mounted.
use std::collections::{HashMap, HashSet};

pub const DISK_EXT: &[&str] = &[".vhd", ".vhdx"];
const MAX_FILES: usize = 5000;
/// A path is only shown, so a longer one just loses its first folders.
const MAX_PATH: usize = 1000;
const MAX_FILE: u64 = 64 << 20;
const BUDGET: u64 = 128 << 20;
/// Real ones are 512 KB and more.
const MIN_BLOCK: u64 = 4096;
/// Most that is read of a file system's own lists (the MFT, a folder).
const MAX_LIST: u64 = 64 << 20;

/// `n` (at most 8) bytes at `o` as a number, 0 past the end.
fn le(b: &[u8], o: usize, n: usize) -> u64 {
    b.get(o..o.saturating_add(n)).map_or(0, |x| x.iter().rev().fold(0, |v, &c| v << 8 | c as u64))
}
fn be(b: &[u8], o: usize, n: usize) -> u64 {
    b.get(o..o.saturating_add(n)).map_or(0, |x| x.iter().fold(0, |v, &c| v << 8 | c as u64))
}
fn wide(b: &[u8]) -> String {
    String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
}

/// A piece of the disk: offset and length; None: a hole, read as zeros.
type Run = (Option<u64>, u64);

struct Disk<'a> { data: &'a [u8], block: u64, map: Option<Vec<Option<u64>>> }

pub fn is_disk(data: &[u8]) -> bool {
    data.starts_with(b"vhdxfile") || data.len() > 1024 && data[data.len() - 512..].starts_with(b"conectix")
}

impl<'a> Disk<'a> {
    fn open(data: &'a [u8]) -> Option<Self> {
        if data.starts_with(b"vhdxfile") {
            let region = |id: [u8; 4]| (0..le(data, 0x30008, 4).min(64) as usize).map(|i| 0x30010 + 32 * i)
                .find(|&e| data.get(e..e + 4) == Some(&id)).map(|e| le(data, e + 16, 8) as usize).filter(|&o| o < data.len());
            let (bat, meta) = (region([0x66, 0x77, 0xc2, 0x2d])?, region([0x06, 0xa2, 0x7c, 0x8b])?);
            let item = |id: [u8; 4]| (0..le(data, meta.checked_add(10)?, 2).min(64) as usize).map(|i| meta + 32 + 32 * i)
                .find(|&e| data.get(e..e + 4) == Some(&id)).map(|e| meta + le(data, e + 16, 4) as usize);
            let block = le(data, item([0x37, 0x67, 0xa1, 0xca])?, 4);
            let (size, sector) = (le(data, item([0x24, 0x42, 0xa5, 0x2f])?, 8), item([0x1d, 0xbf, 0x41, 0x81]).map_or(512, |o| le(data, o, 4)));
            // the table names a bitmap after every `ratio` blocks
            let ratio = (sector << 23).checked_div(block).filter(|&r| r > 0 && block >= MIN_BLOCK)?;
            let map = (0..size.div_ceil(block).min(data.len() as u64 / 8)).map(|i| {
                let e = le(data, bat.saturating_add(8 * (i + i / ratio) as usize), 8);
                (e & 7 >= 6).then_some(e >> 20 << 20)
            }).collect();
            return Some(Disk { data, block, map: Some(map) });
        }
        let foot = &data[data.len().checked_sub(512)?..];
        match foot.starts_with(b"conectix").then(|| be(foot, 60, 4))? {
            2 => Some(Disk { data, block: 0, map: None }),
            3 => {
                let head = be(foot, 16, 8) as usize;
                let (table, count, block) = (be(data, head.checked_add(16)?, 8) as usize, be(data, head.checked_add(28)?, 4), be(data, head.checked_add(32)?, 4));
                let bitmap = (block / 512).div_ceil(8).div_ceil(512) * 512; // which sectors are in use, before each block
                let map = (0..count.min(data.len() as u64 / 4) as usize).map(|i| be(data, table.saturating_add(4 * i), 4))
                    .map(|s| (s != 0xffff_ffff).then_some(s * 512 + bitmap)).collect();
                (block >= MIN_BLOCK).then_some(Disk { data, block, map: Some(map) })
            }
            _ => None, // differencing: the rest is in another file
        }
    }

    /// `n` bytes of the disk at `at`; holes and what lies past the end are zeros.
    fn read(&self, mut at: u64, n: u64) -> Vec<u8> {
        let Some(map) = &self.map else {
            let start = (at.min(self.data.len() as u64)) as usize;
            let mut v = self.data[start..start.saturating_add(n as usize).min(self.data.len())].to_vec();
            v.resize(n as usize, 0);
            return v;
        };
        let (mut out, n) = (Vec::with_capacity(n as usize), n as usize);
        while out.len() < n {
            let from = out.len();
            let (i, r) = ((at / self.block) as usize, at % self.block);
            let k = (self.block - r).min((n - out.len()) as u64);
            if let Some(s) = map.get(i).copied().flatten().and_then(|b| b.checked_add(r)).filter(|&s| s < self.data.len() as u64) {
                out.extend_from_slice(&self.data[s as usize..(s + k).min(self.data.len() as u64) as usize]);
            }
            at = at.saturating_add(k);
            out.resize(from + k as usize, 0);
        }
        out
    }

    /// The first `size` bytes of what lies in these pieces.
    fn gather(&self, runs: &[Run], size: u64) -> Vec<u8> {
        let mut out = vec![];
        for (at, len) in runs {
            let n = (size - out.len() as u64).min(*len);
            match at {
                Some(at) => out.extend(self.read(*at, n)),
                None => out.resize(out.len() + n as usize, 0),
            }
        }
        out
    }

    /// Where the disk's file systems start.
    fn volumes(&self) -> Vec<u64> {
        let boot = self.read(0, 512);
        if boot[510..] != [0x55, 0xaa] {
            return vec![];
        }
        if boot[3..].starts_with(b"NTFS") || boot[3..].starts_with(b"EXFAT") || boot[54..].starts_with(b"FAT") || boot[82..].starts_with(b"FAT") {
            return vec![0]; // no partition table
        }
        let Some(sector) = [512, 4096].into_iter().find(|&s| self.read(s, 8) == b"EFI PART") else {
            return (0..4).map(|i| 446 + 16 * i).filter(|&e| boot[e + 4] != 0).map(|e| le(&boot, e + 8, 4) * 512).collect();
        };
        let head = self.read(sector, 512);
        let (count, size) = (le(&head, 80, 4).min(128), le(&head, 84, 4).clamp(128, 4096));
        let table = self.read(le(&head, 72, 8).saturating_mul(sector), count * size);
        table.chunks(size as usize).filter(|e| e[..16] != [0; 16]).map(|e| le(e, 32, 8).saturating_mul(sector)).collect()
    }
}

/// Files of a virtual disk, smallest first, so that one huge file can't use up the budget before the rest is read.
pub fn files(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![];
    let Some(disk) = Disk::open(data) else { return out };
    for base in disk.volumes().into_iter().filter(|&b| b < 1 << 50).take(8) {
        let boot = disk.read(base, 512);
        if boot[3..].starts_with(b"NTFS    ") {
            ntfs(&disk, base, &boot, &mut out);
        } else {
            fat(&disk, base, &boot, &mut out);
        }
    }
    out
}

/// A disk with little more than a program and a DLL, or a program next to a small encrypted file: a clean program made
/// to load the attacker's DLL. Nobody ships software that way in a virtual disk; more files are someone's own disk.
pub fn sideload_kit(files: &[(String, Vec<u8>)]) -> bool {
    let folder = |n: &str| n.rfind('/').map_or(0, |i| i + 1);
    let odd = |n: &str| [".dat", ".bin", ".cfg", ".ini", ".log", ".txt", ".db", ".tmp", ""].contains(&crate::engine::ext_of(n).as_str());
    // without what Windows itself keeps on every disk
    let own: Vec<_> = files.iter().filter(|f| !f.0.starts_with('$') && !f.0.starts_with("System Volume Information/")).collect();
    let secret = |f: &(String, Vec<u8>)| odd(&f.0) && (1500..4 << 20).contains(&f.1.len()) && crate::engine::entropy(&f.1) > 7.8;
    planted_dll(&own.iter().map(|f| (f.0.as_str(), f.1.starts_with(b"MZ"))).collect::<Vec<_>>(), 20)
        || own.len() <= 60 && own.iter().any(|f| secret(f) && own.iter().any(|p| p.1.starts_with(b"MZ") && p.0[..folder(&p.0)] == f.0[..folder(&f.0)]))
}

/// At most `most` files (name, is a program), a program and a DLL side by side among them.
pub fn planted_dll(files: &[(&str, bool)], most: usize) -> bool {
    let folders = |kind: &str| files.iter().filter(|f| f.1 && crate::engine::ext_of(f.0) == kind).map(|f| f.0.rfind('/').map_or("", |i| &f.0[..i])).collect::<HashSet<_>>();
    files.len() <= most && !folders(".exe").is_disjoint(&folders(".dll"))
}

/// Reads the listed files (path, size, place) within the budget; the rest are listed empty, so a big disk never looks small.
fn collect<T>(mut list: Vec<(String, u64, T)>, out: &mut Vec<(String, Vec<u8>)>, read: impl Fn(&T, u64) -> Vec<u8>) {
    list.sort_by_key(|f| f.1);
    let mut left = BUDGET.saturating_sub(out.iter().map(|f| f.1.len() as u64).sum());
    for (name, size, at) in list {
        if size == 0 { continue }
        if out.len() >= MAX_FILES { break }
        let fits = size <= left.min(MAX_FILE);
        if fits { left -= size }
        out.push((name, if fits { read(&at, size) } else { vec![] }));
    }
}

// --- NTFS ------------------------------------------------------------------------------------

/// Runs: the list as NTFS keeps it, read by `runs`.
enum Place { Runs(Vec<u8>), Inline(Vec<u8>) }

/// Name and parent folder of an MFT record, and its content if it is a file.
struct Record { name: Option<(String, u64)>, folder: bool, body: Option<(u64, Place)> }

fn ntfs(disk: &Disk, base: u64, boot: &[u8], out: &mut Vec<(String, Vec<u8>)>) {
    let sector = le(boot, 11, 2);
    // small counts as they are, large ones as a negative power of two
    let cluster = sector * if boot[13] > 0x80 { 1 << (256 - boot[13] as u64).min(20) } else { boot[13] as u64 };
    let size = if boot[64] >= 0x80 { 1 << (256 - boot[64] as u64).min(20) } else { boot[64] as u64 * cluster };
    if !(256..=4096).contains(&sector) || !(256..=2 << 20).contains(&cluster) || !(512..=65536).contains(&size) {
        return;
    }
    let start = base.saturating_add(le(boot, 48, 8).saturating_mul(cluster));
    // the MFT is a file itself, its own first record
    let Some((len, Place::Runs(list))) = record(&mut disk.read(start, size), sector).and_then(|r| r.body) else { return };
    let mut table = disk.gather(&runs(&list, cluster, base), len.min(MAX_LIST));
    let mut folders = HashMap::new();
    let mut found = vec![];
    for (i, raw) in table.chunks_exact_mut(size as usize).enumerate() {
        let Some(Record { name: Some((name, parent)), folder, body }) = record(raw, sector) else { continue };
        if folder {
            folders.insert(i as u64, (name, parent));
        } else if let Some((len, place)) = body.filter(|_| i >= 24) { // the first ones are NTFS's own
            found.push(((name, parent), len, place));
        }
    }
    let path = |(name, mut parent): (String, u64)| {
        let mut path = name;
        for _ in 0..16 {
            let Some((folder, up)) = folders.get(&parent).filter(|_| parent != 5) else { break }; // 5: the root folder
            if path.len() + folder.len() > MAX_PATH { break }
            path = format!("{folder}/{path}");
            parent = *up;
        }
        path
    };
    collect(found.into_iter().map(|(n, len, place)| (path(n), len, place)).collect(), out, |place, len| match place {
        Place::Runs(list) => disk.gather(&runs(list, cluster, base), len),
        Place::Inline(body) => body.clone(),
    });
}

fn record(raw: &mut [u8], sector: u64) -> Option<Record> {
    if !raw.starts_with(b"FILE") || le(raw, 22, 2) & 1 == 0 { // not in use: deleted
        return None;
    }
    // the last two bytes of every sector are kept in a list at the start
    let list = le(raw, 4, 2) as usize;
    for i in 1..le(raw, 6, 2) as usize {
        let (from, to) = (list + 2 * i, i * sector as usize - 2);
        if from + 2 > raw.len() || to + 2 > raw.len() { break }
        raw.copy_within(from..from + 2, to);
    }
    let mut r = Record { name: None, folder: le(raw, 22, 2) & 2 != 0, body: None };
    let mut p = le(raw, 20, 2) as usize;
    while let Some(a) = raw.get(p..).filter(|a| a.len() >= 24 && le(a, 0, 4) != 0xffff_ffff) {
        let len = le(a, 4, 4) as usize;
        let a = a.get(..len).filter(|a| a.len() >= 24)?;
        let inline = || a.get(le(a, 20, 2) as usize..).and_then(|v| v.get(..le(a, 16, 4) as usize));
        match (le(a, 0, 4), a[8]) {
            (0x30, 0) => if let Some(v) = inline().filter(|v| v.len() > 66 && (v[65] != 2 || r.name.is_none())) { // 2: the short DOS name
                r.name = Some((wide(v.get(66..66 + 2 * v[64] as usize)?), le(v, 0, 6)));
            }
            (0x80, 0) if a[9] == 0 => r.body = inline().map(|v| (v.len() as u64, Place::Inline(v.to_vec()))),
            // shortcut: files NTFS keeps compressed or encrypted, or in so many pieces that their list has records of its own, are skipped
            (0x80, _) if a[9] == 0 && le(a, 12, 2) & 0x4001 == 0 && le(a, 16, 8) == 0 => r.body = Some((le(a, 48, 8), Place::Runs(a.get(le(a, 32, 2) as usize..)?.to_vec()))),
            _ => {}
        }
        p += len;
    }
    Some(r)
}

/// NTFS's list of pieces: how many bytes the length and the step take, then both; steps count from the piece before.
fn runs(list: &[u8], cluster: u64, base: u64) -> Vec<Run> {
    let (mut out, mut p, mut at) = (vec![], 0, 0i64);
    while let Some(&h) = list.get(p).filter(|&&h| h != 0) {
        let (n, step) = ((h & 15) as usize, (h >> 4) as usize);
        if n > 8 || step > 8 || p + 1 + n + step > list.len() { break }
        let len = le(list, p + 1, n).saturating_mul(cluster);
        if step == 0 {
            out.push((None, len));
        } else {
            let shift = 64 - 8 * step as u32;
            at = at.wrapping_add((le(list, p + 1 + n, step) << shift) as i64 >> shift);
            out.push((Some(base.saturating_add((at.max(0) as u64).saturating_mul(cluster))), len));
        }
        p += 1 + n + step;
    }
    out
}

// --- FAT and exFAT -----------------------------------------------------------------------------

fn fat(disk: &Disk, base: u64, boot: &[u8], out: &mut Vec<(String, Vec<u8>)>) {
    let ex = boot[3..].starts_with(b"EXFAT   ");
    // where the table and the clusters start, cluster size, the root folder's first cluster, bits per table entry
    let (table, table_len, heap, cluster, root, bits, fixed_root);
    if ex {
        let sector = 1u64 << boot[108].min(12);
        (table, table_len, heap) = (le(boot, 80, 4) * sector, le(boot, 84, 4) * sector, le(boot, 88, 4) * sector);
        (cluster, root, bits, fixed_root) = (sector << boot[109].min(16), le(boot, 96, 4), 32, None);
    } else {
        let sector = le(boot, 11, 2);
        if ![512, 1024, 2048, 4096].contains(&sector) || !boot[13].is_power_of_two() {
            return;
        }
        let or = |a: u64, b: u64| if a != 0 { a } else { b };
        (table, table_len) = (le(boot, 14, 2) * sector, or(le(boot, 22, 2), le(boot, 36, 4)) * sector);
        let (roots, root_len) = (table + boot[16] as u64 * table_len, le(boot, 17, 2) * 32);
        (heap, cluster) = (roots + root_len.div_ceil(sector) * sector, boot[13] as u64 * sector);
        let clusters = (or(le(boot, 19, 2), le(boot, 32, 4)) * sector).saturating_sub(heap) / cluster;
        bits = if le(boot, 22, 2) == 0 { 32 } else if clusters < 4085 { 12 } else { 16 };
        (root, fixed_root) = if bits == 32 { (le(boot, 44, 4), None) } else { (0, Some((roots, root_len))) };
    }
    let links = disk.read(base + table, table_len.min(MAX_LIST));
    let next = |c: u64| match bits {
        12 => le(&links, (c * 3 / 2) as usize, 2) >> (4 * (c & 1)) & 0xfff,
        16 => le(&links, 2 * c as usize, 2),
        _ => le(&links, 4 * c as usize, 4) & if ex { u32::MAX as u64 } else { 0xfff_ffff },
    };
    let end = links.len() as u64 * 8 / bits;
    let read = |first: u64, whole: bool, size: u64| {
        let place = |c: u64| base.saturating_add(heap).saturating_add((c - 2).saturating_mul(cluster));
        if whole && first >= 2 {
            return disk.read(place(first), size); // exFAT: in one piece, no links
        }
        let (mut v, mut c) = (vec![], first);
        while (2..end).contains(&c) && (v.len() as u64) < size {
            v.extend(disk.read(place(c), cluster.min(size - v.len() as u64)));
            c = next(c);
        }
        v
    };
    let first = fixed_root.map_or_else(|| read(root, false, 1 << 20), |(at, len)| disk.read(base + at, len));
    let (mut todo, mut seen, mut found) = (vec![(String::new(), first)], HashSet::new(), vec![]);
    while let Some((prefix, list)) = todo.pop() {
        for (name, folder, whole, first, size) in if ex { exfat_folder(&list) } else { fat_folder(&list) } {
            let path = if prefix.len() + name.len() > MAX_PATH { name } else { format!("{prefix}{name}") };
            if !folder {
                found.push((path, size, (first, whole)));
            } else if seen.len() < 1000 && seen.insert(first) {
                todo.push((path + "/", read(first, whole, if ex { size.min(1 << 20) } else { 1 << 20 })));
            }
        }
        if found.len() >= 100_000 { break }
    }
    collect(found, out, |&(first, whole), size| read(first, whole, size));
}

/// Name, is a folder, lies in one piece, first cluster, size.
type Item = (String, bool, bool, u64, u64);

fn fat_folder(list: &[u8]) -> Vec<Item> {
    let (mut out, mut long) = (vec![], vec![]);
    for e in list.chunks_exact(32) {
        match (e[0], e[11]) {
            (0, _) => break,
            (0xe5, _) => long.clear(), // deleted
            (_, 0x0f) => { long.splice(0..0, [&e[1..11], &e[14..26], &e[28..32]].concat()); } // a long name, its last part first
            (_, kind) => {
                let name = std::mem::take(&mut long);
                if kind & 8 != 0 || e[0] == b'.' { continue } // the disk's label, "." and ".."
                let part = |b: &[u8]| String::from_utf8_lossy(b).trim_end().to_string();
                let short = [part(&e[..8]), part(&e[8..11])];
                let name = if name.is_empty() { short.join(".").trim_end_matches('.').to_string() } else { wide(&name).split('\0').next().unwrap_or("").to_string() };
                out.push((name, kind & 16 != 0, false, le(e, 20, 2) << 16 | le(e, 26, 2), le(e, 28, 4)));
            }
        }
    }
    out
}

fn exfat_folder(list: &[u8]) -> Vec<Item> {
    let (mut out, mut item): (Vec<Item>, Option<(Item, usize)>) = (vec![], None);
    for e in list.chunks_exact(32) {
        match e[0] {
            0 => break,
            0x85 => item = Some(((String::new(), le(e, 4, 2) & 16 != 0, false, 0, 0), 0)),
            0xc0 => if let Some(((_, _, whole, first, size), n)) = &mut item {
                (*whole, *n, *first, *size) = (e[1] & 2 != 0, e[3] as usize, le(e, 20, 4), le(e, 24, 8));
            }
            0xc1 => if let Some((mut i, n)) = item.take() {
                let part = &e[2..2 + 2 * n.min(15)];
                i.0 += &wide(part);
                if n > 15 { item = Some((i, n - 15)) } else { out.push(i) }
            }
            _ => item = None, // deleted or the disk's own
        }
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn put(disk: &mut Vec<u8>, at: usize, bytes: &[u8]) {
        if disk.len() < at + bytes.len() { disk.resize(at + bytes.len(), 0) }
        disk[at..at + bytes.len()].copy_from_slice(bytes);
    }
    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    /// The volume at 64 KB, behind a partition table.
    fn partitioned(volume: &[u8]) -> Vec<u8> {
        let mut d = vec![0; 512];
        d[450] = 7;
        d[454] = 128;
        put(&mut d, 510, &[0x55, 0xaa]);
        put(&mut d, 64 << 10, volume);
        d.resize(d.len().next_multiple_of(1 << 20), 0);
        d
    }
    fn footer(kind: u8, header: u64) -> Vec<u8> {
        let mut f = vec![0; 512];
        f[..8].copy_from_slice(b"conectix");
        f[16..24].copy_from_slice(&header.to_be_bytes());
        f[63] = kind;
        f
    }
    fn vhd_fixed(disk: &[u8]) -> Vec<u8> {
        [disk, &footer(2, 0)].concat()
    }
    /// 512 KB blocks, stored last one first, empty ones left out.
    fn vhd_dynamic(disk: &[u8]) -> Vec<u8> {
        let blocks: Vec<&[u8]> = disk.chunks(512 << 10).collect();
        let mut v = [footer(3, 512), vec![0; 1024]].concat();
        put(&mut v, 512, b"cxsparse");
        put(&mut v, 512 + 16, &1536u64.to_be_bytes());
        put(&mut v, 512 + 28, &(blocks.len() as u32).to_be_bytes());
        put(&mut v, 512 + 32, &(512u32 << 10).to_be_bytes());
        v.resize(2048, 0xff);
        for (i, b) in blocks.iter().enumerate().rev().filter(|b| b.1.iter().any(|&x| x != 0)) {
            let at = v.len();
            put(&mut v, 1536 + 4 * i, &(at as u32 / 512).to_be_bytes());
            v.extend([vec![0xff; 512], b.to_vec()].concat());
        }
        v.extend(footer(3, 512));
        v
    }
    /// 1 MB blocks, stored last one first.
    fn vhdx(disk: &[u8]) -> Vec<u8> {
        let mut v = b"vhdxfile".to_vec();
        put(&mut v, 0x30000, b"regi\0\0\0\0\x02\0\0\0");
        put(&mut v, 0x30010, &[0x66, 0x77, 0xc2, 0x2d]);
        put(&mut v, 0x30020, &(2u64 << 20).to_le_bytes());
        put(&mut v, 0x30030, &[0x06, 0xa2, 0x7c, 0x8b]);
        put(&mut v, 0x30040, &(1u64 << 20).to_le_bytes());
        put(&mut v, (1 << 20) + 10, &[3]);
        for (i, (id, value)) in [([0x37, 0x67, 0xa1, 0xca], 1u64 << 20), ([0x24, 0x42, 0xa5, 0x2f], disk.len() as u64), ([0x1d, 0xbf, 0x41, 0x81], 512)].into_iter().enumerate() {
            put(&mut v, (1 << 20) + 32 + 32 * i, &id);
            put(&mut v, (1 << 20) + 32 + 32 * i + 16, &(0x10000 + 8 * i as u32).to_le_bytes());
            put(&mut v, (1 << 20) + 0x10000 + 8 * i, &value.to_le_bytes());
        }
        v.resize(3 << 20, 0);
        for (i, b) in disk.chunks(1 << 20).enumerate().rev() {
            let at = v.len() as u64;
            put(&mut v, (2 << 20) + 8 * i, &(at | 6).to_le_bytes());
            v.extend(b);
        }
        v
    }

    /// NTFS: "docs/<name>" in two pieces, the second before the first, and "a.txt" kept in its own record.
    fn ntfs(name: &str, body: &[u8]) -> Vec<u8> {
        let attr = |kind: u32, outside: bool, value: &[u8], size: usize| {
            let mut a = vec![0; if outside { 64 } else { 24 }];
            a[8] = outside as u8;
            if outside {
                a[32] = 64;
                a[48..56].copy_from_slice(&(size as u64).to_le_bytes());
            } else {
                a[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
                a[20] = 24;
            }
            a.extend(value);
            a.resize(a.len().next_multiple_of(8), 0);
            let len = a.len() as u32;
            a[..4].copy_from_slice(&kind.to_le_bytes());
            a[4..8].copy_from_slice(&len.to_le_bytes());
            a
        };
        let named = |name: &str, parent: u8| {
            let mut v = vec![0; 66];
            (v[0], v[64], v[65]) = (parent, name.len() as u8, 1);
            attr(0x30, false, &[v, utf16(name)].concat(), 0)
        };
        let record = |flags: u8, attrs: &[Vec<u8>]| {
            let mut r = b"FILE\x30\0\x03\0".to_vec();
            r.resize(56, 0);
            (r[20], r[22]) = (56, flags);
            r.extend(attrs.concat());
            r.extend([0xff; 4]);
            r.resize(1024, 0);
            for i in [1, 2] { // the ends of its sectors, kept in the list
                let end = [r[i * 512 - 2], r[i * 512 - 1]];
                put(&mut r, 48 + 2 * i, &end);
                put(&mut r, i * 512 - 2, &[7, 7]);
            }
            r
        };
        let mut v = vec![0; 512];
        v[3..11].copy_from_slice(b"NTFS    ");
        (v[12], v[13], v[48], v[64]) = (2, 8, 4, 0xf6); // 512-byte sectors, 4 KB clusters, MFT at cluster 4, 1 KB records
        put(&mut v, 510, &[0x55, 0xaa]);
        let half = body.len().div_ceil(8192) * 4096;
        let n = (half / 4096) as u8;
        let mut mft = vec![record(1, &[attr(0x80, true, &[0x11, 7, 4, 0], 28 * 1024)])];
        mft.resize(24, vec![0; 1024]);
        mft.push(record(3, &[named("docs", 5)]));
        mft.push(record(1, &[named(name, 24), attr(0x80, true, &[0x11, n, 20 + n, 0x11, n, n.wrapping_neg(), 0], body.len())]));
        mft.push(record(1, &[named("a.txt", 5), attr(0x80, false, b"hello", 0)]));
        mft.push(record(0, &[named("deleted.txt", 5), attr(0x80, false, b"gone", 0)]));
        put(&mut v, 4 * 4096, &mft.concat());
        put(&mut v, (20 + n as usize) * 4096, &body[..half.min(body.len())]);
        put(&mut v, 20 * 4096, &body[half.min(body.len())..]);
        v
    }

    /// FAT16 or exFAT with "docs/<name>" in every second cluster and "a.txt" in one.
    fn fat(ex: bool, name: &str, body: &[u8]) -> Vec<u8> {
        let mut v = vec![0; 512];
        let (table, heap, root) = (512, 128 << 10, 64 << 10);
        let mut links = vec![(2, u32::MAX), (3, u32::MAX), (4, u32::MAX)];
        let parts = body.chunks(512).count() as u32;
        links.extend((0..parts).map(|i| (5 + 2 * i, if i + 1 < parts { 7 + 2 * i } else { u32::MAX })));
        let at = |c: u32| heap + (c as usize - 2) * 512;
        let item = |name: &str, folder: bool, first: u32, size: usize| {
            if ex {
                let letters = utf16(name);
                let mut e = vec![0; 64];
                (e[0], e[4], e[32], e[33], e[35]) = (0x85, (folder as u8) << 4, 0xc0, 1, name.len() as u8);
                e[52..56].copy_from_slice(&first.to_le_bytes());
                e[56..64].copy_from_slice(&(size as u64).to_le_bytes());
                for part in letters.chunks(30) {
                    e.extend([0xc1, 0]);
                    e.extend(part);
                    e.resize(e.len().next_multiple_of(32), 0);
                }
                return e;
            }
            let mut long = [utf16(name), vec![0, 0]].concat();
            long.resize(long.len().next_multiple_of(26), 0xff);
            let mut e = vec![];
            for (i, p) in long.chunks(26).enumerate().rev() {
                e.extend([&[i as u8 + 1][..], &p[..10], &[0x0f, 0, 0], &p[10..22], &[0, 0], &p[22..]].concat());
            }
            let mut short = b"SHORT~1 TXT".to_vec();
            short.resize(32, 0);
            short[11] = if folder { 16 } else { 32 };
            short[26..28].copy_from_slice(&(first as u16).to_le_bytes());
            short[28..].copy_from_slice(&(if folder { 0 } else { size as u32 }).to_le_bytes());
            [e, short].concat()
        };
        put(&mut v, 510, &[0x55, 0xaa]);
        if ex {
            v[3..11].copy_from_slice(b"EXFAT   ");
            for (o, n) in [(80, 1u32), (84, 127), (88, heap as u32 / 512), (96, 2)] { put(&mut v, o, &n.to_le_bytes()) }
            v[108] = 9;
        } else {
            v[54..59].copy_from_slice(b"FAT16");
            // 512-byte sectors, 1 per cluster, table at 1 of 127 sectors, 1 table, 2048 root entries, 65000 sectors
            (v[12], v[13], v[14], v[16], v[18], v[22]) = (2, 1, 1, 1, 8, 127);
            put(&mut v, 19, &65000u16.to_le_bytes());
        }
        for (c, next) in links {
            if ex { put(&mut v, table + 4 * c as usize, &next.to_le_bytes()) } else { put(&mut v, table + 2 * c as usize, &(next as u16).to_le_bytes()) }
        }
        put(&mut v, if ex { at(2) } else { root }, &[item("docs", true, 3, 512), item("a.txt", false, 4, 5)].concat());
        put(&mut v, at(3), &item(name, false, 5, body.len()));
        put(&mut v, at(4), b"hello");
        for (i, p) in body.chunks(512).enumerate() { put(&mut v, at(5 + 2 * i as u32), p) }
        v
    }

    /// One of each disk format, each with another file system.
    pub fn images(name: &str, body: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
        vec![("ntfs.vhdx", vhdx(&partitioned(&ntfs(name, body)))), ("fat.vhd", vhd_dynamic(&partitioned(&fat(false, name, body)))),
             ("exfat.vhd", vhd_fixed(&partitioned(&fat(true, name, body)))), ("bare.vhd", vhd_fixed(&ntfs(name, body)))]
    }

    #[test]
    fn files_too_large_to_read_are_still_counted() {
        let mut out = vec![];
        collect(vec![("big".into(), MAX_FILE + 1, ()), ("small".into(), 3, ())], &mut out, |_, n| vec![1; n as usize]);
        assert_eq!(out, [("small".to_string(), vec![1; 3]), ("big".to_string(), vec![])]);
    }

    #[test]
    fn files_in_virtual_disks_are_listed() {
        let body: Vec<u8> = (0..20_000u32).flat_map(|i| (i as u16).to_le_bytes()).collect();
        for (kind, image) in images("Invoice for December.pdf.js", &body) {
            assert!(is_disk(&image));
            let found = files(&image);
            let names: Vec<_> = found.iter().map(|f| f.0.as_str()).collect();
            assert_eq!(names, ["a.txt", "docs/Invoice for December.pdf.js"], "{kind}");
            assert!(found[0].1 == b"hello" && found[1].1 == body, "{kind}");
        }
    }

    /// Most of an image is empty: here only bytes that mean something are changed.
    #[test]
    fn damaged_disks_never_crash_or_hang() {
        let mut x = 0x9e37_79b9u32;
        let mut rnd = |n: usize| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as usize % n };
        for (kind, mut image) in images("a.js", b"var a = 1;") {
            let used: Vec<usize> = (0..image.len()).filter(|&i| image[i] != 0 && image[i] != 0xff).collect();
            for _ in 0..3000 {
                let changed: Vec<(usize, u8)> = (0..=rnd(3)).map(|_| (used[rnd(used.len())] + rnd(4)).min(image.len() - 1)).map(|i| (i, image[i])).collect();
                for c in &changed { image[c.0] = [0, 1, 0x7f, 0x80, 0xff, rnd(256) as u8][rnd(6)] }
                let t0 = std::time::Instant::now();
                files(&image);
                assert!(t0.elapsed().as_secs() < 5, "{kind} {changed:?}");
                for c in changed.iter().rev() { image[c.0] = c.1 }
            }
        }
    }

    #[test]
    fn a_program_next_to_encrypted_data_is_a_kit() {
        let mut x = 1u32;
        let secret: Vec<u8> = (0..4000).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
        let kit = |names: [&str; 2], data: &[u8]| sideload_kit(&[(names[0].into(), b"MZ".to_vec()), (names[1].into(), data.to_vec())]);
        assert!(kit(["a.exe", "a.dat"], &secret));
        assert!(!kit(["a.exe", "a.dat"], &[7; 4000]));
        assert!(kit(["a.exe", "a.dll"], b"MZ"));
        assert!(!kit(["a.exe", "b.exe"], b"MZ"));
        assert!(!kit(["a.exe", "$RECYCLE.BIN/a.dll"], b"MZ"));
        assert!(!kit(["a.exe", "a.zip"], &secret));
        assert!(!kit(["a.exe", "System Volume Information/a.dat"], &secret));
    }
}
