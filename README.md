<h1 align="center">🔍 ctf-lens</h1>

<p align="center"><b>Drop in a file. Get the flag — and the story of how it was hidden.</b></p>

<p align="center">
  <a href="https://github.com/s1nkhole/ctf-lens/actions/workflows/ci.yml"><img src="https://github.com/s1nkhole/ctf-lens/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/s1nkhole/ctf-lens/releases/latest"><img src="https://img.shields.io/github/v/release/s1nkhole/ctf-lens" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-0%20required-brightgreen" alt="Zero required dependencies">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey" alt="Linux and Windows">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license">
</p>

<p align="center">
  <a href="#try-it-in-60-seconds">Try it</a> ·
  <a href="#challenge-cheat-sheet">Cheat sheet</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#what-it-detects">What it detects</a> ·
  <a href="#trust-but-verify">Verification</a> ·
  <a href="#platform-support">Platforms</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

**ctf-lens** is a static analyzer for challenge files: images, archives, executables, packet captures, documents. It tries the tricks challenge authors actually use — appended data, pixel LSBs, tampered headers, stacked encodings, DNS exfiltration, packers — tells you which one worked and **where**, and is built to stay quiet when nothing is there. Pure Python, zero mandatory dependencies, and it never executes the file it analyses.

```text
$ ctf-lens examples/example_polyglot.png
  Type           PNG (image)
  Size           59,608 bytes (58.2 KB)
  🔴 Critical: 3  🟡 Medium: 1  ⚪ Info: 2

🔴 🚩 Flag found!  Flag Pattern
   Source: direct file content
   flag{appended_after_eof_example}

🔴 Data after PNG IEND  File Carving  (offset 0xE8A4)
   52 bytes follow the IEND chunk. Classic polyglot / appended-payload trick.
   💡 Re-run with --extract DIR to save the trailing bytes.

🔴 🚩 Flag found!  Flag Pattern
   Source: LSB [R bit 0, rows, msb-first]
   flag{lsb_steganography_example}
```

One file, two independent hiding techniques, both reported — with the exact offset and the extraction layout, so the finding can be reproduced by hand.

**Why it is useful**

- **Quiet by design.** Carving validates structure instead of matching bare magic bytes, and IOC extraction validates checksums and filters benign domains, so random or compressed data produces almost no phantom findings (measured numbers below). False-positive fixes come with regression tests.
- **Explains, not just finds.** Each finding carries a severity, the technique, the offset where one exists and a hint for reproducing it by hand. Anything that is only a lead (an imported API, a high-entropy section) says so.
- **Survives damaged files.** PNG and JPEG structure is parsed without Pillow, and the PE, ELF and PCAP parsers are fuzzed with truncated and corrupted input; a tampered header is a finding, not a crash.
- **Triage without a disassembler.** PE and ELF structure, hardening, packers, imports mapped to ATT&CK ids, overlay payloads, imphash, IOCs.
- **Reads network captures.** TCP streams are reassembled; HTTP downloads, cleartext logins, DNS tunnelling and ICMP covert channels are decoded.
- **Built for pipelines.** `--json`, `-q`, `--exit-code`, `--report`, status on stderr, clean stdout.

---

## Try it in 60 seconds

```bash
git clone https://github.com/s1nkhole/ctf-lens.git && cd ctf-lens
python -m venv .venv && source .venv/bin/activate
pip install -e ".[full]"
for f in examples/*; do printf '%-24s' "$(basename "$f")"; ctf-lens "$f" -q | paste -sd' ' -; done
```

```text
example_archive.zip     flag{zip_archive_hidden_flag_example}
example_base64.txt      flag{base64_encoded_flag_example}
example_chain.txt       flag{peeled_two_layers_example}
example_hex.txt         flag{hex_encoded_flag_example}
example_lsb.png         flag{lsb_steganography_example}
example_polyglot.png    flag{appended_after_eof_example} flag{lsb_steganography_example}
example_text.txt        flag{this_is_a_plaintext_flag_example}
```

Seven files, seven different tricks (the polyglot hides two flags). Now break something yourself.

**Crop a PNG by lying about its height** — ctf-lens notices the CRC no longer matches and recovers the real size:

```bash
python - <<'EOF'
import struct, pathlib
data = bytearray(pathlib.Path("examples/example_lsb.png").read_bytes())
data[20:24] = struct.pack(">I", 50)                 # claim the image is only 50 px tall
pathlib.Path("/tmp/cropped.png").write_bytes(data)
EOF
ctf-lens /tmp/cropped.png
```

```text
[HIGH] PNG IHDR CRC mismatch  (offset 0x8)
  IHDR CRC does not match the stored size 200×50. The CRC is valid for 200×100 — the dimensions were tampered with (often to crop part of the image away).
  💡 Patch IHDR to 200×100: width = bytes 16–19, height = bytes 20–23 (big-endian), then reopen the image.
```

**Hide a flag in DNS queries** (run from the repository root; the test helpers build the capture):

```bash
python - <<'EOF'
import sys; sys.path.insert(0, "tests")
from helpers import build_pcap, frame_udp, dns_query
hexed = b"flag{dns_exfil_via_labels_and_more_data_here}".hex()
labels = [hexed[i:i + 18] for i in range(0, len(hexed), 18)]
frames = [frame_udp("10.0.0.5", "8.8.8.8", 5000 + i, 53, dns_query(f"{c}.x.exfil-domain.test", txid=i))
          for i, c in enumerate(labels)]
open("/tmp/exfil.pcap", "wb").write(build_pcap(frames))
EOF
ctf-lens /tmp/exfil.pcap
```

```text
[HIGH]   🚩 Flag found!  flag{dns_exfil_via_labels_and_more_data_here}
[MEDIUM] DNS tunnelling / exfiltration suspected: exfil-domain.test
  5 distinct queries to one domain with long, high-entropy sub-domains (avg 20 chars, entropy 3.1). Data may be encoded in the labels.
  💡 The labels were concatenated and run through the decoder chain (hex/base32/base64 …).
```

---

## Challenge cheat sheet

| The challenge hides it by… | ctf-lens reports |
|---|---|
| Appending bytes after the end of a PNG/JPEG | `Data after PNG IEND` with the offset; the bytes are saved with `--extract` |
| Lying about a PNG's size to "crop" the picture | `PNG IHDR CRC mismatch` and the original width × height, recovered from the CRC |
| Writing bits into pixel LSBs | Brute force over channels, bit planes (`--deep` adds plane 1), scan order and bit order; files hidden in LSBs too |
| Stacking encodings, e.g. `rot13(base64(gzip(flag)))` | The decoding chain that works (`base64 → gzip`, …); `--depth` sets the maximum length |
| PowerShell `-EncodedCommand` | The `base64 → utf16` chain |
| XOR with a repeating key | Key recovery with `--xor`; a flag-prefix crib for short keys |
| A lazily protected ZIP | Built-in CTF passwords (`infected`, `password`, …) and `--wordlist` |
| Text inside a compressed PDF stream | Flate streams inflated, text split by kerning operators reassembled |
| Packing an executable | UPX/VMProtect/… section names, high-entropy code, W+X sections, TLS callbacks (PE); UPX marker and high-entropy code (ELF) |
| A pwn target | NX/PIE/RELRO/canary/FORTIFY table, `gets`/`strcpy` imports, executable stack; works even without section headers |
| Network traffic | Flags in streams, HTTP downloads (saved with `--extract`), cleartext logins, DNS TXT and tunnelling, ICMP payloads |
| An event-specific flag format | `--flag-format 'EVT\{[^}]+\}'`; unknown-prefix flags otherwise appear as "flag-shaped strings" |

---

## Installation

```bash
# everything (recommended): coloured output + image steganography
pip install "ctf-lens[full] @ git+https://github.com/s1nkhole/ctf-lens.git"

# standard library only
pip install "ctf-lens @ git+https://github.com/s1nkhole/ctf-lens.git"

# from a clone (development)
git clone https://github.com/s1nkhole/ctf-lens.git && cd ctf-lens
pip install -e ".[full]"
```

Optional extras: `rich` (coloured terminal output) and `Pillow` + `numpy` (image LSB analysis). **Python 3.10+; zero mandatory dependencies.**

The tool used to be a single `ctf_lens.py` script. The old invocation still works through a compatibility shim: `python ctf_lens.py challenge.png`.

---

## Usage

### Interactive mode

```bash
ctf-lens
```

A keyboard-driven TUI (built with `rich`): ASCII banner, tool description, mode selection. Drag & drop a file into the terminal to set the path.

### Direct analysis

```bash
ctf-lens challenge.png          # standard analysis
ctf-lens challenge.png --deep   # extended checks (slower)
ctf-lens challenge.png --xor    # + XOR attacks: single-byte, repeating-key, flag-prefix crib
ctf-lens challenge.png --deep --xor
ctf-lens --version
```

| Option | What it does |
|---|---|
| `--flag-format REGEX` | Treat your event's flags as real flags, e.g. `--flag-format 'EVT2026\{[^}]+\}'` |
| `--depth N` | Longest decoding chain to try (`base64 → hex → rot13 → …`), default 4, `0` = off |
| `--extract DIR` | Save carved embedded files, data after EOF, HTTP downloads and decoded binary layers into `DIR` |
| `--wordlist FILE` | Extra passwords for encrypted ZIPs (a built-in CTF list is always tried first) |
| `--iocs` | Print only indicators of compromise as `type<TAB>value` lines (domains, IPs, e-mails, registry keys, wallets, …); `--iocs-format csv\|json` changes the format |
| `--report FILE` | Write a Markdown report (flags, findings by severity, IOC table, PE/ELF/PCAP details) for a write-up or ticket |
| `--json` | Full result as JSON on stdout |
| `-q`, `--quiet` | Print only the flags found, one per line |
| `--exit-code` | Exit with status `10` when a flag was found (otherwise `0`) |

**Exit status:** `0` analysed (or no flag with `--exit-code`) · `10` flag found (only with `--exit-code`) · `1` error (missing file, bad option value) · `2` invalid command line.

**`--json` result** (stable top-level keys): `file`, `size`, `type`, `category`, `md5`, `sha256`, `entropy`, `flags` (deduplicated flag strings), `findings` and `decoded` (lists of `{title, description, severity, data, technique, hint, offset}`), `extracted` (paths written by `--extract`), `iocs` (`{type: [values]}`), `details` (structured per-format data: `details.pe` — sections, imports, delay imports, imphash, PDB, overlay; `details.elf` — hardening, segments, sections, imports; `details.pcap` — streams, HTTP transfers, DNS names, credentials).

Progress messages and errors go to **stderr**, so stdout is always safe to pipe:

```bash
ctf-lens challenge.png --json | jq '.flags'
ctf-lens challenge.png -q --exit-code && echo "no flag" || echo "got one"
for f in dump/*; do ctf-lens "$f" -q; done        # one flag per line across many files
```

### As a Python package

```python
from ctf_lens import analyze, AnalysisResult, Finding

result = analyze("challenge.png")

for finding in result.findings:
    print(f"[{finding.severity}] {finding.title}")
    print(f"  {finding.data}")

for decoded in result.decoded:
    print(f"{decoded.title}: {decoded.data}")
```

---

## More output samples

**A synthetic UPX-style Windows executable** (built by `tests/helpers.py`; no real malware is shipped), abridged:

```text
[HIGH]   Packer indicator: UPX
[HIGH]   High-entropy code section 'UPX1' (7.89)
[MEDIUM] Executable section 'UPX0' is empty on disk
[MEDIUM] Writable + executable section 'UPX1'
[MEDIUM] TLS callbacks (1)
[MEDIUM] Very few imports (2)
[INFO]   PE EXE: x86-64, PE32+, Windows console
```

A normal program (the setuptools launchers used while testing) produces only `INFO` lines.

**A real `gcc` build that calls `gets`, `ptrace` and `system`**, abridged:

```text
[INFO]   ELF PIE executable: x86-64, 64-bit little-endian
         NX: enabled · PIE: enabled · RELRO: full · Stack canary: found · FORTIFY_SOURCE: no
[MEDIUM] Unsafe libc functions imported (1)          gets
[MEDIUM] Imports suggest: anti-debugging (ptrace) (T1622)
```

**A synthetic capture** with a gzip-compressed HTTP response, an FTP login and one DNS query:

```text
[HIGH]   🚩 Flag found!                    flag{http_gzip_body_flag}   (HTTP response #1 GET files.example.test/secret.txt)
[HIGH]   Cleartext credentials (2)         HTTP Basic …: alice:secret · FTP …: admin:s3cret
[MEDIUM] HTTP requests (1)
[INFO]   PCAP: 13 packets, 2 TCP streams
[INFO]   Network indicators from the capture (2 domains, 2 public IPs)
```

---

## How it works

```mermaid
flowchart LR
    F[file] --> T["type detection<br/>validated signatures"]
    T --> S["strings<br/>ASCII + UTF-16"]
    S --> G["general pass<br/>entropy · flags · decode chains · carving · IOCs"]
    G --> A["analyzer by category<br/>image · audio · archive · text · PE · ELF · PCAP · PDF"]
    G -.->|"--xor"| X["XOR attacks<br/>single-byte · repeating-key · crib"]
    A --> R["findings sorted by severity"]
    X --> R
    R --> O1[console]
    R --> O2["--json"]
    R --> O3["-q flags only"]
    R --> O4["--extract files"]
    R --> O5["--report .md"]
```

Flags found by the analyzers are deduplicated through one registry (`registry.py`), so the same flag found via base64, LSB and a ZIP member is reported once, with the first source that found it; the `flags` list in the result merges any that were reported directly. Noisy raw-string matches are filtered by `flag_is_clean()`.

**Safety.** The analysis is static: the package contains no `subprocess`, `eval`/`exec` or network code, and decompression is capped (256 MB per stream, at most 20 ZIP members inspected, files above the size limit are read only partially). When you open suspicious samples, do it inside a VM anyway.

---

## What it detects

| Category | Techniques |
|---|---|
| **Flags** | 28 CTF platform prefixes: `flag{}`, `HTB{}`, `picoCTF{}`, `THM{}`, `DUCTF{}`, `CSAW{}`, `DEFCON{}` and more, with a garbage-guard (`flag_is_clean`) to filter false positives out of noisy binary strings; your own format via `--flag-format` |
| **Encodings** | Base64, Base32, Base85/Ascii85, Base58, Hex, ROT13, URL-encoding, HTML entities, binary code, Morse code, UTF-16 |
| **Decoding chains** | Multi-layer search up to `--depth` steps, e.g. `rot13 → base64 → gzip`; the winning chain is shown in the finding |
| **Ciphers** | Caesar (ROT1–25), Atbash, Vigenère hint (Index of Coincidence), single-byte XOR, repeating-key XOR (key length via Hamming distance), known-plaintext XOR with flag prefixes |
| **Steganography** | LSB brute-force over channel subsets (R/G/B/A, RGB, BGR, …) × bit planes × row/column order × bit order — finds short messages that entropy tests miss; hidden files inside LSB; whitespace stego |
| **Images** | EXIF metadata, PNG chunk tree with CRC verification, **tampered IHDR dimensions recovered via CRC**, data after IEND, tEXt/iTXt/zTXt/non-standard chunks, JPEG markers and comments, data after EOI. PNG/JPEG structure is parsed without Pillow, so deliberately corrupted files still get analysed |
| **Audio** | WAV LSB on samples, non-standard RIFF chunks, MP3 ID3 tags, data after last frame |
| **Archives** | ZIP (comment, file contents, encrypted entries cracked with built-in CTF passwords / `--wordlist`), GZIP, BZIP2 with decompression bomb protection |
| **PDF** | Flate streams are decompressed and searched (including text split by kerning operators), JavaScript, `/Launch`, `/OpenAction`, embedded files |
| **Windows executables** | PE32/PE32+ parsed without dependencies: sections with entropy and MD5, packer section names (UPX, ASPack, VMProtect, …), high-entropy code, W+X sections, entry point outside the code section, TLS callbacks, forged compile timestamps, overlay (with embedded-file detection), Authenticode presence, .NET detection, imports/exports/delay imports, imphash, CodeView PDB path. Import groups are mapped to MITRE ATT&CK ids (process injection/hollowing, service installation, downloaders, keylogging, …) as hints, not verdicts |
| **ELF (Linux)** | ELF32/64, both byte orders, parsed without dependencies and cross-checked against `readelf`. checksec-style hardening (NX, PIE, RELRO, stack canary, FORTIFY), executable stack, W+X segments, entry point outside code, UPX and high-entropy code, data after the image, RPATH/RUNPATH, unsafe libc imports (`gets`, `strcpy`, …) and behaviour groups (ptrace, exec, networking). Works when section headers were removed (symbols are recovered through the program headers) |
| **Network (PCAP)** | pcap (µs/ns, both byte orders) and pcapng; Ethernet/VLAN, Linux cooked, raw IP, loopback; IPv4 (with fragment reassembly) and IPv6. TCP streams are reassembled (out-of-order, retransmissions, overlaps, gaps). HTTP/1.x requests and responses (chunked, gzip) with file-type detection of downloaded objects, cleartext credentials (HTTP Basic/forms, FTP, POP3, IMAP), DNS queries/TXT records, DNS tunnelling detection with decoding of the labels, ICMP covert channels, flags in any stream or datagram |
| **Indicators (IOC)** | Domains, public IPv4, e-mails, registry keys (persistence keys called out), PDB paths, suspicious drop paths, Bitcoin addresses (Base58Check/Bech32 checksum verified), `.onion`, Telegram bot tokens, chat webhooks — from ASCII and UTF-16 strings. Common benign domains are filtered |
| **Other executables** | Strings and interesting keywords for Java CLASS and Mach-O |
| **General** | Embedded file carving with structural validation (no false hits on random data), UTF-16 strings, Shannon entropy, URL extraction, flag-shaped strings with unknown prefixes |

### Supported formats

| Type | Formats |
|---|---|
| Images | PNG, JPEG, BMP, TIFF, GIF, WEBP |
| Audio | WAV, MP3, FLAC, OGG |
| Archives | ZIP, GZIP, BZIP2, XZ, 7ZIP, RAR |
| Executables | ELF, EXE/DLL, Java .class, Mach-O |
| Documents | PDF, DOC |
| Network | PCAP, PCAPNG |
| Crypto | PEM, DER |
| Database / data | SQLite, HDF5 |
| Text | TXT, any printable file |

---

## Platform support

| Platform | Status |
|---|---|
| **Linux** | Supported. The whole suite runs in CI on Python 3.10–3.14, plus a run with no optional dependencies. |
| **Windows** | Works: the suite passes in CI on `windows-latest` (Python 3.12, informational job; the `gcc`-based ELF tests skip themselves there). Output never crashes on a non-UTF-8 console — characters it cannot show are replaced. For proper emoji use Windows Terminal or `$env:PYTHONUTF8 = "1"`. |
| **macOS** | Intentionally not supported and not tested. |

---

## Trust, but verify

A triage tool is only useful if you can tell when to believe it. This is how each part was checked — and what was **not**:

| Component | How it was checked |
|---|---|
| ELF parser | Compared with `readelf` on seven real `gcc` builds (PIE/non-PIE, RELRO levels, canary, `execstack`, static, stripped, shared object): segments, sections, needed libraries, imports and exports are identical. Synthetic test files are accepted by `readelf` in six layouts (32/64-bit, both byte orders). |
| PE parser | Cross-checked with `objdump` on real x86 and x64 binaries: header fields, section table and per-DLL import lists identical. |
| PCAP | The IPv4 header layout is anchored by a published checksum example; five container variants (pcap µs/ns, both byte orders, pcapng) reassemble to identical streams; truncated and corrupted captures never raise. |
| IOC extraction | Bitcoin validators pass the published BIP173/BIP350 vectors. Domain matching was tuned on random data: unfiltered it fired on 60 of 60 random 2 MB files, with the shipped filters on 1 of 200. |
| Flag search | The fast path gives exactly the answers of the plain regex on 20,000 random strings; on 8 MB of text without braces it takes well under a millisecond instead of about two seconds. |
| Everything | Over 230 tests, including false-positive guards and fuzzing of the PE, ELF and PCAP parsers, on Python 3.10–3.14. |
| **Not verified** | Real malware samples; PCAP against Wireshark; delay-load imports and CodeView against real PE files (synthetic only); imphash against other tools. If a result surprises you, compare it with the reference tool and open an issue. |

---

## Examples

The `examples/` folder contains sample files demonstrating different hiding techniques:

| File | Technique |
|---|---|
| `example_text.txt` | Flag directly in file |
| `example_base64.txt` | Flag encoded as Base64 |
| `example_hex.txt` | Flag encoded as hex |
| `example_archive.zip` | Flag inside an archive |
| `example_lsb.png` | Flag in LSB of channel R |
| `example_polyglot.png` | Flag appended after PNG EOF marker (and an LSB flag in the pixels) |
| `example_chain.txt` | Flag wrapped in two layers: Base64 of hex |

---

## FAQ

**Does it run the file I give it?** No. The analysis is static (see [Safety](#how-it-works)). Open unknown samples in a VM anyway.

**A flag was reported as `CTF{…}` but the real one is `MYCTF{…}`.** The built-in prefixes match as substrings. The finding carries a warning when a longer prefix is glued in front; pass `--flag-format 'MYCTF\{[^}]+\}'` to get the full flag.

**It printed "flag-shaped strings" instead of a flag.** The prefix is not in the built-in list. Use `--flag-format` with your event's pattern.

**Why do findings say "hint, not proof"?** An imported API or a high-entropy section is a lead for a human, not evidence of behaviour. `HIGH` is reserved for strong signals (a flag, a validated embedded file, a packer marker); everything else is a lead. Known limitations are listed below.

---

<details>
<summary><b>Known limitations</b></summary>

- XOR: single-byte, repeating-key (needs a few hundred bytes of readable plaintext for the statistics) and flag-prefix known-plaintext for short keys. RC4 and other stream ciphers are not supported.
- LSB: tries the common layouts (channel subsets, bit planes 0–1 with `--deep`, row/column order, MSB/LSB-first). Exotic schemes — key-seeded pixel permutations, palette-index (GIF/PNG-P) embedding, steghide — are out of scope.
- Encrypted ZIPs: only ZipCrypto is tested against passwords (stdlib limitation). AES-encrypted archives are reported with a `zip2john` hint. Other archive formats are not cracked.
- Archives are not recursively unpacked — nested ZIPs are detected and reported, not opened. (Decoded layers and carved files can be saved with `--extract` and analysed again.)
- PDF: Flate streams are inflated and searched; other filters (LZW, ASCII85, DCT) and encrypted PDFs are not decoded. For full PDF forensics use `pdf-parser.py` or `peepdf`.
- PE: resources, the Rich header and Authenticode validation are not parsed; delay-load imports and the CodeView record were verified on synthetic files only (no real PE with them was available); ordinal imports from `ws2_32`/`oleaut32` are hashed as `ordN`, so the imphash can differ from other tools for those; API-group findings are hints (an imported API is not proof of behaviour). The parser was cross-checked against `objdump` on x86 and x64 binaries; ARM64 files parse but had no independent reference.
- ELF: parser verified against `readelf` on real x86-64 binaries and on synthetic 32/64-bit, little/big-endian files; other architectures parse but were not compared. Symbols are recovered without section headers by finding the next structure after `.dynsym`, which assumes a conventional table layout.
- PCAP: HTTP/1.x only (no HTTP/2, QUIC or TLS decryption); TCP reassembly ignores SACK and timestamps and flags lost segments as gaps; IPv6 fragments are not reassembled; the parser stops at 500,000 packets. It was validated with synthetic captures (an RFC-style IPv4 header example anchors the layout) — no `tcpdump`/Wireshark reference was available when it was written, so compare surprising results with Wireshark.
- IOC: IPv6, Ethereum and Monero addresses are not extracted; domains need a known TLD and a registrable label of 4+ characters (5+ under two-letter country TLDs) because random bytes otherwise produce `rx.ai`-style matches; packed executables can still yield an occasional spurious short domain.
- Flags with an unknown prefix are reported as "flag-shaped strings" (MEDIUM); add `--flag-format` to promote them to real flags.
- FLAC analysis is basic (metadata string scan). PICTURE metadata blocks are not parsed.
- `flag_is_clean()` is applied to noisy raw-string extraction (`core.py`, `audio.py`, `binary.py`, `text.py`, `network.py`, `pdf.py`) but not to structured-field extraction (`archive.py`, `image.py`, `lsb_image.py`), since those pull flags from discrete metadata fields rather than raw string soup.

</details>

<details>
<summary><b>Project structure</b></summary>

```
ctf_lens/
├── config.py          — all constants, thresholds, flag prefixes, magic bytes
├── models.py          — Finding, AnalysisResult dataclasses
├── registry.py        — flag registration and deduplication
├── utils.py           — entropy, file type detection, hashing, string extraction, flag_is_clean
├── decoders.py        — Base64, Hex, ROT13, XOR, URL, HTML, binary, Morse
├── peel.py            — multi-layer decoding search (base64 → hex → gzip → …)
├── xorcrack.py        — repeating-key XOR and known-plaintext XOR
├── signatures.py      — structural validation of file signatures, embedded-file end estimation
├── carving.py         — embedded-file carving built on signatures.py
├── extract.py         — --extract: write carved files and decoded layers to disk
├── pe.py              — defensive stdlib PE parser (sections, imports, delay imports, exports, TLS, overlay, CodeView)
├── elf.py             — defensive stdlib ELF parser (segments, sections, dynamic section, symbols)
├── pcap.py            — pcap/pcapng parser, IPv4/IPv6, fragment reassembly, TCP stream reassembly
├── netproto.py        — HTTP, DNS and cleartext-credential decoders
├── report.py          — Markdown report (--report)
├── ioc.py             — indicator extraction with validators (checksums, TLD list, benign filter)
├── _lsb_common.py     — shared LSB math (used by image and audio independently)
├── core.py            — main analyze() orchestrator + general analysis
├── output.py          — Rich coloured output and plain-text fallback, __version__
├── tui.py             — interactive terminal UI
├── cli.py             — argparse CLI entry point (ctf-lens command)
└── analyzers/
    ├── image.py       — EXIF, PNG chunks, JPEG DCT
    ├── lsb_image.py   — LSB steganography for images
    ├── audio.py       — WAV, MP3, FLAC + audio LSB
    ├── archive.py     — ZIP, GZIP, BZIP2
    ├── text.py        — Caesar, Atbash, Vigenère, whitespace stego
    ├── binary.py      — strings + dispatch to the PE/ELF analyzers
    ├── elf.py         — ELF triage
    ├── pe.py          — PE triage
    ├── network.py     — PCAP analysis
    └── pdf.py         — PDF

tests/
├── conftest.py
├── helpers.py                           — builders for synthetic PNG / PE / ELF / PDF / PCAP / ZipCrypto test files
├── test_registry.py, test_decoders.py, test_utils.py
├── test_examples.py                     — end-to-end checks against examples/
├── test_lsb.py, test_png.py, test_pdf.py, test_peel.py, test_xor.py,
│   test_zip_crack.py, test_carving.py,
│   test_pe.py, test_ioc.py, test_elf.py,
│   test_pcap.py, test_report.py,
│   test_flag_search.py                  — one file per feature, incl. false-positive guards and fuzzing
├── test_cli.py                          — JSON / exit codes / --flag-format contract
├── test_project.py                      — version and .gitignore consistency
└── test_flag_consistency_regressions.py — flag_is_clean() ROT13/Atbash edge cases
```

</details>

---

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[test]"
pytest -q
```

Adding an analyzer: write `analyze_<name>(data: bytes, result: AnalysisResult) -> None` in `ctf_lens/analyzers/`, register it for a file category in the dispatcher inside `core.py`, report through `Finding(...)` and `register_flag(...)`. Test files are generated by `tests/helpers.py` at test time, so no binaries are committed. Found a false positive or a missed trick? Open an issue — fixes come with a test that fails without them.

### Testing & CI

Every push and pull request against `main` runs the full suite on Python 3.10–3.14, runs it again in a **stdlib-only** environment (no `rich`, `Pillow`, `numpy`) to keep the zero-dependency promise honest, runs it on Windows as an informational job, then builds and validates the sdist/wheel with `twine check`. See [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Roadmap

**Shipped**

- **0.6.0** — ELF triage, PCAP analysis, PE delay imports and CodeView, UTF-16 decode step, `--report`, IOC export formats
- **0.5.0** — PE triage, IOC extraction
- **0.4.0** — structural carving, LSB brute force, decoding chains, PNG/PDF fixes, JSON CLI

**Planned**

- [ ] PE: resources, Rich header, Authenticode validation; Mach-O triage
- [ ] PCAP: HTTP/2 and TLS metadata (SNI, JA3), SMB/SMTP object extraction
- [ ] YARA integration (optional `yara-python`) and built-in rules for packers
- [ ] Office/OLE macros, LNK and script deobfuscation
- [ ] Recursive unpacking of nested archives and carved files
- [ ] Static typing and linting in CI

See [CHANGELOG.md](CHANGELOG.md) for what each release added.

---

## License

MIT — see [LICENSE](LICENSE).
