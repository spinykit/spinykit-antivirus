"""Shared by the model tools: the abuse.ch key (read from Spinykit's own settings, never stored here) and in-memory
decryption of MalwareBazaar's WinZip-AES sample zips (Windows' bcrypt + hashlib PBKDF2). Nothing touches disk."""
import csv, ctypes, hashlib, io, json, os, struct, subprocess, sys, threading, zipfile, zlib, collections

KEY = json.load(open(os.path.join(os.environ["LOCALAPPDATA"], "Spinykit", "settings.json")))["abuse_key"]
bc = ctypes.windll.bcrypt


def aes_ecb(key, blocks):
    alg, hkey, n = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_ulong()
    assert bc.BCryptOpenAlgorithmProvider(ctypes.byref(alg), "AES", None, 0) == 0
    mode = "ChainingModeECB\0".encode("utf-16-le")
    assert bc.BCryptSetProperty(alg, "ChainingMode", mode, len(mode), 0) == 0
    assert bc.BCryptGenerateSymmetricKey(alg, ctypes.byref(hkey), None, 0, key, len(key), 0) == 0
    out = ctypes.create_string_buffer(len(blocks))
    assert bc.BCryptEncrypt(hkey, blocks, len(blocks), None, None, 0, out, len(blocks), ctypes.byref(n), 0) == 0
    bc.BCryptDestroyKey(hkey); bc.BCryptCloseAlgorithmProvider(alg, 0)
    return out.raw


def unzip_aes(b, pwd=b"infected"):
    z = zipfile.ZipFile(io.BytesIO(b))
    i = z.infolist()[0]
    if i.compress_type != 99:
        return z.read(i, pwd=pwd)
    ex, aes = i.extra, None
    while len(ex) >= 4:
        tag, ln = struct.unpack("<HH", ex[:4])
        if tag == 0x9901:
            aes = ex[4:4 + ln]
        ex = ex[4 + ln:]
    strength, method = aes[4], struct.unpack("<H", aes[5:7])[0]
    klen, slen = {1: (16, 8), 2: (24, 12), 3: (32, 16)}[strength]
    off = i.header_offset
    nlen, xlen = struct.unpack("<HH", b[off + 26:off + 30])
    raw = b[off + 30 + nlen + xlen: off + 30 + nlen + xlen + i.compress_size]
    salt, ver, enc = raw[:slen], raw[slen:slen + 2], raw[slen + 2:-10]
    dk = hashlib.pbkdf2_hmac("sha1", pwd, salt, 1000, 2 * klen + 2)
    assert dk[-2:] == ver, "wrong password"
    nblk = (len(enc) + 15) // 16
    ks = aes_ecb(dk[:klen], b"".join(c.to_bytes(16, "little") for c in range(1, nblk + 1)))[:len(enc)]
    plain = (int.from_bytes(enc, "little") ^ int.from_bytes(ks, "little")).to_bytes(len(enc), "little")
    return zlib.decompress(plain, -15) if method == 8 else plain



def fetch(sha):
    import subprocess
    r = subprocess.run(["curl", "-s", "--max-time", "120", "-H", "Auth-Key: " + KEY, "-d", f"query=get_file&sha256_hash={sha}",
                        "https://mb-api.abuse.ch/api/v1/"], capture_output=True)
    return unzip_aes(r.stdout)
