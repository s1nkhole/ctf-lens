# Changelog

## 0.6.0

**Added**
- **ELF triage** (`ctf_lens/elf.py`, `analyzers/elf.py`): stdlib-only parser (ELF32/64, little/big endian). checksec-style hardening (NX, PIE, RELRO, canary, FORTIFY), executable stack, W+X segments, entry point checks, UPX and high-entropy code, data after the image (carved for `--extract`), RPATH/RUNPATH, unsafe libc imports and behaviour groups. Symbols are recovered even when the section header table was removed. `details.elf` in `--json`.
- **PCAP analysis** (`ctf_lens/pcap.py`, `netproto.py`, `analyzers/network.py`): pcap and pcapng, Ethernet/VLAN/cooked/raw/loopback, IPv4 (with fragment reassembly) and IPv6, TCP stream reassembly, HTTP/1.x with chunked and gzip bodies, downloaded-file detection and extraction, cleartext credentials (HTTP Basic/forms, FTP, POP3, IMAP), DNS queries and TXT records, DNS tunnelling detection with label decoding, ICMP covert channels, flags in any stream, domains and public IPs merged into the IOC list. `details.pcap` in `--json`.
- **PE**: delay-load imports (counted in behaviour groups, excluded from imphash) and the CodeView record (PDB path, GUID, age; account-name leak called out).
- **Decoder chains**: UTF-16 step, so PowerShell `-EncodedCommand` (`base64 → utf16`) and wide strings are unwrapped.
- **Reporting**: `--report FILE` writes a Markdown report; `--iocs-format csv|json`.

**Fixed**
- The CLI crashed with `UnicodeEncodeError` on consoles that cannot encode the emoji used in reports (Windows cp1252, ASCII pipes). Output is now written with replacement characters instead.
- Flag search on large text without any `{` took seconds per MB (a 9 MB single-line file: 10.2 s → 3.9 s overall). The check now looks only at the text before each brace; a randomized test confirms it answers exactly like the regex.
- The ELF check for the words "flag"/"ctf" fired HIGH on glibc strings such as `_dl_stack_flags`.

**Changed**
- ELF: `Suspicious ELF sections` (HIGH) is now only reported for a section named `flag`/`.ctf`; whole-word mentions in strings are a MEDIUM lead (`Strings mention 'flag' or 'ctf'`).
- PCAP: the old byte-pattern hints (`HTTP traffic in PCAP`, `Possible credentials in traffic`) remain only as a fallback for captures that cannot be decoded into packets.
- CI: an informational Windows job (`continue-on-error`) was added. macOS is intentionally not supported and is not tested.

**Verification**
- ELF parser vs `readelf` on seven real `gcc` builds (PIE/non-PIE, RELRO levels, canary, `execstack`, static, stripped, shared object): segments, sections (names, offsets, sizes), needed libraries, imports and exports are identical. The synthetic ELF files used in tests are accepted by `readelf` in six layouts (32/64-bit, both byte orders).
- PCAP: the IPv4 header layout is anchored by a published checksum example (`0xB861`); all five container variants reassemble to identical streams; parsers survive truncation and random corruption (fuzz tests); a 14 MB capture with 400 streams and 20,000 DNS queries analyses in about 5 s.
- Not verified: delay-load imports and CodeView against real PE files (synthetic only); Windows runs; PCAP against Wireshark.

**Known limitations**
- See the ELF, PCAP, PE and IOC notes in the README.

## 0.5.0

**Added**
- PE triage (`ctf_lens/pe.py`, `analyzers/pe.py`): stdlib-only parser; section entropy/MD5, packer section names, high-entropy code, W+X sections, empty executable sections, entry point anomalies, TLS callbacks, compile-timestamp sanity, overlay with embedded-file detection, Authenticode presence, .NET detection, imports/exports, imphash. Import groups are mapped to ATT&CK ids as hints. Structured data is available as `details.pe` in `--json`.
- IOC extraction (`ctf_lens/ioc.py`): domains, public IPv4, e-mails, registry keys (persistence keys highlighted), PDB paths, suspicious drop paths, Bitcoin addresses with checksum verification, `.onion`, Telegram bot tokens, chat webhooks. New `--iocs` option and `iocs` key in `--json`.

**Fixed**
- The "Re-run with --extract" hint no longer appears when `--extract` was already used.

**Verification**
- The PE parser was compared with `objdump` on real x86/x64 binaries: header fields, section table and per-DLL import lists are identical. Synthetic test files are validated with `objdump` as well.
- IOC false positives were measured on random data: unfiltered domain matching fired on 60/60 random 2 MB files; with the shipped filters 1/200 (and none once high-entropy unknown files are skipped).

**Known limitations**
- See the PE and IOC notes in the README. Searching for flags in very large single-line files is slow (pre-existing; every 9 MB of such text costs several seconds) — planned.

## 0.4.0

**Fixed**
- `example_lsb.png`: the hidden flag was not found. LSB extraction no longer depends on an entropy verdict; layouts are brute-forced instead.
- False `Embedded EXE/GZIP` findings on random and compressed data: carving and type detection now validate structure behind the magic bytes. Text starting with `BM` or `MZ` is no longer classified as BMP/EXE.
- A deliberately corrupted PNG no longer aborts image analysis (PNG/JPEG structure is parsed without Pillow).
- PNG data after `IEND` is reported explicitly instead of as "Corrupted PNG structure".
- PDF: flags inside Flate-compressed streams are found.
- Hex strings are no longer decoded as base64 garbage.
- `.gitignore` started with a BOM.

**Added**
- LSB brute-force (channel subsets, bit planes, row/column order, bit order) and hidden-file detection in LSB.
- PNG CRC verification and recovery of tampered IHDR width/height.
- Multi-layer decoding (`--depth`): base16/32/58/64/85, rot13, atbash, url, html, binary, morse, zlib/gzip/bzip2/lzma.
- Repeating-key XOR and flag-prefix known-plaintext XOR (`--xor`).
- ZIP password guessing with a built-in CTF list and `--wordlist`.
- UTF-16 string extraction; flag-shaped strings with an unknown prefix; a warning when a flag match is glued to a longer prefix.
- CLI: `--json`, `-q`, `--exit-code`, `--flag-format`, `--depth`, `--wordlist`, `--extract`; status and errors on stderr; broken pipes handled.
- CI job that runs the suite with no optional dependencies; tests per feature with false-positive guards.

**Known limitations**
- Flag patterns have no word boundary: `MYCTF{x}` matches as `CTF{x}` (a hint is attached; use `--flag-format`).
- About 25% slower than 0.3.0 on very large random files because of UTF-16 scanning.
