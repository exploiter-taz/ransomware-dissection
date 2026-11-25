# تشريح الـ Ransomware

Dissecting ransomware, component by component, in C.

Covers cryptography, Windows internals, evasion, detection, reverse engineering, and incident response. Every concept is implemented, attacked, and defended.

> The README is in English for accessibility. Articles are in Arabic.

## Why study ransomware

Ransomware touches almost every layer a security practitioner needs to understand. A single sample can involve PE parsing, Windows process management, cryptographic design, file system traversal, privilege escalation, process injection, C2 communication, and anti-analysis techniques. Responding to an incident adds forensic analysis, memory examination, timeline reconstruction, and detection engineering on top.

That density is what makes it a useful subject. Working through how a locker encrypts files means understanding AES-CBC internals, RSA key wrapping, file I/O at the Windows API level, and NTFS behavior. Not because those are separate lessons, but because you cannot build an encryption engine without all of them.

This series uses ransomware as the thread that connects these topics. The goal is understanding the mechanisms well enough to analyze real samples independently and build defenses grounded in that analysis.

## What depth looks like

Every topic is taught through implementation. Here are three examples of what that looks like.

### Encryption is not "it uses AES"

The cryptography module starts with why symmetric encryption alone is insufficient. The attacker cannot embed the key in the binary without the victim extracting it. RSA alone is impractical: RSA-2048 with OAEP encrypts a maximum of 190 bytes and runs roughly 1000x slower than AES on bulk data. So the course builds the full hybrid scheme: generate a random AES-256 key per file, encrypt file data with AES-CBC, encrypt the AES key with the attacker's RSA public key, and pack everything into a 288-byte footer containing the encrypted key, IV, original file size, and a magic signature. Then it implements the whole pipeline in C.

### The locker runs 9 phases in order

The locker's `main()` has 9 phases in a specific sequence, and the ordering is not arbitrary. Process killing (phase 4) happens before encryption because SQL Server and Outlook hold file locks that block the encryptor. VSS deletion (phase 5) happens before encryption because doing it after would leave shadow copies of the still-unencrypted files. The course covers each phase with its timing, its dependencies, and its reason for existing, then builds the complete orchestration in C.

```
Phase   Operation                 Why this position
  1     Safety check              Must be first (lab only)
  2     Anti-debug / Anti-VM      Bail early if analyzed
  3     Privilege escalation      Needed for phases 4-6
  4     Process killing           Release file locks before encryption
  5     VSS deletion              Remove recovery points while files are still intact
  6     File enumeration + encrypt The actual payload
  7     C2 beacon                 Report success, send keys
  8     Ransom note drop          After encryption completes
  9     Wallpaper change          Last, cosmetic
```

### Every attack has a detection side

Process injection is covered through four techniques (classic remote thread, APC injection, early bird, thread hijacking), each implemented in C with the specific API calls involved. But each technique also comes with its detection strategy. What system calls does it make? What artifacts does it leave? What behavioral signals can a defender write rules against? The same structure applies to every offensive topic in the series.

## Course roadmap

The series covers 13 areas. Articles are drawn from them and published over time.

| Module | Topics | Lessons |
|--------|--------|---------|
| 01 | PE format, Windows API, x64 assembly, PEB, entropy analysis | 10 |
| 02 | AES internals, ChaCha20, RSA, elliptic curves, hybrid encryption, key derivation | 10 |
| 03 | Windows executive, PEB internals, threads, synchronization, file I/O, virtual memory, privileges | 10 |
| 04 | Directory traversal, extension and size filtering, network shares, MFT enumeration, threaded enumeration | 10 |
| 05 | File read/write, memory-mapped files, chunked processing, file footer structure, encryption engine | 10 |
| 06 | Locker architecture, key management, builder tool, process killer, VSS deletion, ransom notes, decryptor | 10 |
| 07 | API hashing, string encryption, anti-debug, anti-VM, anti-sandbox, process injection, process hollowing, ETW/AMSI bypass | 10 |
| 08 | Registry, service, WMI, and scheduled task persistence, DLL hijacking, UAC bypass, privilege escalation, token manipulation | 10 |
| 09 | HTTP beacons, domain generation, DNS tunneling, Tor C2, data exfiltration, victim identification, fallback channels | 10 |
| 10 | File monitoring, entropy analysis, honeypot tripwires, process behavior, memory scanning, network detection, YARA rules, EDR concepts | 10 |
| 11 | RE methodology, static and dynamic analysis, crypto identification, unpacking, config extraction, key recovery, family classification | 10 |
| 12 | Linux ransomware, ESXi targeting, wiper malware, RaaS, double extortion, lateral movement, Active Directory | 10 |
| 13 | IR lifecycle, triage collection, timeline analysis, memory forensics, network forensics, containment, recovery, hardening | 10 |

Implementations are in C, Python, PowerShell, YARA, and shell scripts.

## Articles

| # | المقال | Topic | Status |
|---|--------|-------|--------|
| 01 | [ليه السلسلة دي وليه دلوقتي](articles/01-the-big-picture.md) | Why this series | Published |

New articles are added as they are written.

## Repository structure

```
├── articles/
│   └── 01-the-big-picture.md
├── .gitignore
└── README.md
```

Code implementations will be published alongside their corresponding articles in a `code/` directory, following the module numbering from the roadmap above.

## Lab

All code runs inside an isolated VM with no network connectivity. Snapshots are taken before each experiment for clean recovery. The locker code includes a safety check that refuses to execute without a specific marker file on disk. No compiled binaries are stored in this repository.

The second article covers the full lab setup.

## License

Educational and defensive security research only. Do not use any code or technique from this repository against systems you do not own or have written authorization to test.
