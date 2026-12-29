<div align="center">

<img src="assets/mascot.svg" alt="Puff, the Spinykit mascot" width="150" />

# Spinykit Antivirus

Free, open-source malware protection for Windows. Every file is checked on your PC and never leaves it.

![version](https://img.shields.io/github/v/release/spinykit/spinykit-antivirus?style=flat-square&label=version&color=6aa9ff)
![version](https://img.shields.io/badge/version-1.0.0-e8b268?style=flat-square)
![platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-111?style=flat-square&logo=windows)
![built with](https://img.shields.io/badge/built%20with-Rust-111?style=flat-square&logo=rust)
![license](https://img.shields.io/badge/license-GPL--3.0-8ccaae?style=flat-square)
[![signatures](https://img.shields.io/github/actions/workflow/status/spinykit/spinykit-antivirus/signatures.yml?style=flat-square&label=signatures)](https://github.com/spinykit/spinykit-antivirus/actions/workflows/signatures.yml)

**[⬇️ Download for Windows](https://github.com/spinykit/spinykit-antivirus/releases/latest/download/SpinykitSetup.exe)** · **[spinykit.com](https://spinykit.com)** · **[Report a vulnerability](SECURITY.md)**

</div>

Spinykit runs next to Microsoft Defender and does not replace it: leave Defender on. It checks files right after they are written, so it cannot stop every threat before it runs.

## Features

- ✅ **Three scans**: quick (running programs and their memory, startup items, Downloads, Desktop, Temp), full, or any folder
- ✅ **Real-time protection** for Downloads, Desktop, Startup, Temp and AppData, plus USB drives when plugged in
- ✅ **New programs are paused** moments after they start: unsigned ones in your user folder wait until they are checked, and malware is stopped
- ✅ **Trained models** that judge Windows programs, JavaScript, PowerShell, Python and Java files no signature knows yet
- ✅ **Ransomware decoys**: hidden documents that raise an alarm when something changes them, and stop the program if it is unsigned and can be identified
- ✅ **Malicious downloads** recognised by where they came from (URLhaus)
- ✅ **Archives and installers** opened in memory: zip, rar, 7z, cab, tar, iso, vhd, self-extractors, UPX, NSIS, PyInstaller, .NET bundles
- ✅ **Right-click scan** of any file or folder in Explorer
- ✅ **Quarantine** that locks threats away and can restore them
- ✅ **New signatures every day**, ready-made and signed: Spinykit tells you, you choose when to download them, and anything not signed by us is refused
- ✅ **Memory & apps**: see what uses your memory and processor, end an app, free up memory
- ✅ **Lives in the tray** with Windows notifications when a scan or update ends

## Signatures

| Source | What it adds |
|---|---|
| **YARA Forge** | Curated YARA rules from the security community |
| **abuse.ch MalwareBazaar** | Hashes of the newest malware samples |
| **abuse.ch URLhaus** | Addresses that serve malware |
| **malicious-hash, awesome-lists** | Malware hash lists and known-bad browser extensions |

The bundle is rebuilt several times a day by [GitHub Actions](.github/workflows/signatures.yml) and published as the [`signatures`](https://github.com/spinykit/spinykit-antivirus/releases/tag/signatures) release.

**ClamAV**'s signatures (about 3.2 million, plus 400,000 rules that look inside files) come as a separate signed download of about 170 MB, rebuilt every week. From version 1.0.0 on, Spinykit gets it with your signature updates.

## Download

1. **[Download SpinykitSetup.exe](https://github.com/spinykit/spinykit-antivirus/releases/latest/download/SpinykitSetup.exe)**
2. Open it. Windows will probably say "Windows protected your PC", because the installer is not code-signed yet. Click **More info → Run anyway**.
3. Click **Install**. No admin password needed. The first signatures download by themselves, later ones when you choose.

## Privacy

- 🔒 Files are scanned on your PC and are never uploaded.
- 🔒 With **Cloud check** on, only SHA-1 hashes of programs are sent to CIRCL hashlookup.
- 🔒 Settings and your optional abuse.ch key stay in `%LOCALAPPDATA%\Spinykit`.

## Tech stack

- **Rust** `2024` · **YARA-X** rule engine · **redb** scan cache
- **wry** + **tao** (WebView2) for the window, **tray-icon** for the tray
- **windows-sys** for Authenticode, process memory, Restart Manager and change notifications
- **Inno Setup** installer, built by [GitHub Actions](.github/workflows/release.yml) and [test-installed](installer/test.ps1) there

## Security

Found a vulnerability? Please report it privately: see [SECURITY.md](SECURITY.md).

<details>
<summary><b>Build from source</b> (for developers)</summary>

```powershell
cd rust
cargo build --release
```

`WebView2Loader.dll` is copied next to `spinykit.exe` by the build. Run the tests with `cargo test --release`.

A copy you build yourself refuses our signature downloads until `rust/src/bundle.pub.pem` holds our public key. Without it, the app downloads the sources and builds its rules on your PC (about 2 GB of RAM while updating).

</details>

## License

[GPL-3.0](LICENSE). Signature sources and libraries keep their own licenses: see [THIRD_PARTY.md](THIRD_PARTY.md).
