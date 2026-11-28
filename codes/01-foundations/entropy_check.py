"""
entropy_check.py

PE entropy analyzer for malware triage. Calculates Shannon entropy
per section, detects overlay data (distinguishing PE certificates
from appended payloads), identifies likely packers by section-name
heuristics, maps the entry point, and runs a sliding window to
pinpoint high-entropy regions inside a section.

Entropy alone does not identify what data IS. This tool reports
entropy levels and flags anomalies; the analyst decides what they mean.

Usage:
    python entropy_check.py suspicious.exe
    python entropy_check.py sample1.exe sample2.exe
    python entropy_check.py --raw firmware.bin
    python entropy_check.py --json suspicious.exe
    python entropy_check.py --window 512 suspicious.exe

Requirements:
    pip install pefile
"""

import math
import sys
import os
import json
import argparse
from collections import Counter

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


# ── entropy core ──────────────────────────────────────────────

def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    ent = 0.0
    for count in counts.values():
        p = count / total
        ent -= p * math.log2(p)
    return ent


def sliding_entropy(data, window_size=256):
    """Slide a fixed-size window across data and return per-window entropy.

    The stride equals the window size (no overlap). The last chunk may
    be shorter than window_size if len(data) is not a multiple; its
    entropy is still computed but marked partial.
    """
    results = []
    if not data:
        return results
    if window_size < 1:
        window_size = 256

    for offset in range(0, len(data), window_size):
        chunk = data[offset:offset + window_size]
        partial = len(chunk) < window_size
        results.append({
            "offset": offset,
            "size": len(chunk),
            "entropy": round(entropy(chunk), 4),
            "partial": partial,
        })
    return results


def describe_entropy(ent):
    """Describe the entropy level without claiming to know the content."""
    if ent > 7.5:
        return "very high (near-random distribution)"
    if ent > 7.0:
        return "high (reduced byte diversity)"
    if ent > 6.0:
        return "moderate-high"
    if ent > 4.0:
        return "moderate"
    if ent > 1.0:
        return "low"
    return "near-zero"


# ── packer heuristics (section-name based) ────────────────────
#
# These are indicators, not definitive detection. A section named
# "UPX0" strongly suggests UPX, but an attacker can name sections
# anything. Absence of matches does not mean the binary is unpacked.

PACKER_INDICATORS = {
    "UPX0":      "UPX",
    "UPX1":      "UPX",
    "UPX2":      "UPX",
    ".upx":      "UPX",
    ".themida":  "Themida / WinLicense",
    ".vmp0":     "VMProtect",
    ".vmp1":     "VMProtect",
    ".vmp2":     "VMProtect",
    "VProtect":  "VMProtect",
    ".aspack":   "ASPack",
    ".adata":    "ASPack",
    "ASPack":    "ASPack",
    ".packed":   "generic packer",
    ".petite":   "Petite",
    "PECompact": "PECompact",
    ".nsp0":     "NsPack",
    ".nsp1":     "NsPack",
    ".nsp2":     "NsPack",
    "MEW":       "MEW",
    ".mew":      "MEW",
    ".yP":       "Y0da Protector",
    ".enigma1":  "Enigma Protector",
    ".enigma2":  "Enigma Protector",
    ".perplex":  "Perplex PE Protector",
    ".sforce":   "StarForce",
    ".shrink":   "Shrinker",
    "PELOCK":    "PELock",
    ".RLPack":   "RLPack",
    "FSG!":      "FSG",
    ".taz":      "PESpin",
}


def match_packer_indicators(section_names):
    found = set()
    for name in section_names:
        indicator = PACKER_INDICATORS.get(name)
        if indicator:
            found.add(indicator)
    return sorted(found) if found else None


# ── PE analysis ───────────────────────────────────────────────

def find_entry_section(pe):
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    for section in pe.sections:
        start = section.VirtualAddress
        end = start + section.Misc_VirtualSize
        if start <= ep_rva < end:
            name = section.Name.decode(errors="replace").rstrip("\x00")
            return name or "(unnamed)"
    return None


def get_overlay_info(pe, file_data):
    """Detect data appended after the last PE section.

    The PE Certificate Table (IMAGE_DIRECTORY_ENTRY_SECURITY, index 4)
    stores Authenticode signatures in the overlay area. If the overlay
    matches the certificate table's offset and size, we report it as
    certificate data rather than a suspicious payload.
    """
    last_section_end = 0
    for section in pe.sections:
        end = section.PointerToRawData + section.SizeOfRawData
        if end > last_section_end:
            last_section_end = end

    file_size = len(file_data)
    if last_section_end >= file_size:
        return None

    overlay_offset = last_section_end
    overlay_size = file_size - last_section_end
    overlay_data = file_data[overlay_offset:]
    overlay_ent = round(entropy(overlay_data), 4)

    # check if the overlay is (entirely) the PE certificate table
    cert_entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    ]
    is_certificate = False
    if cert_entry.VirtualAddress > 0 and cert_entry.Size > 0:
        cert_offset = cert_entry.VirtualAddress  # raw file offset, not RVA
        cert_size = cert_entry.Size
        if cert_offset == overlay_offset and cert_size >= overlay_size:
            is_certificate = True

    return {
        "offset": overlay_offset,
        "size": overlay_size,
        "entropy": overlay_ent,
        "description": describe_entropy(overlay_ent),
        "is_certificate": is_certificate,
    }


def analyze_pe(filepath, window_size=None, as_json=False):
    if not HAS_PEFILE:
        if not as_json:
            print("[!] pefile not installed. Run: pip install pefile")
            print("[*] Falling back to whole-file entropy.\n")
        return analyze_raw(filepath, as_json=as_json)

    try:
        pe = pefile.PE(filepath)
    except pefile.PEFormatError:
        if not as_json:
            print(f"[!] {filepath} is not a valid PE. Calculating raw entropy.\n")
        return analyze_raw(filepath, as_json=as_json)
    except Exception as e:
        if not as_json:
            print(f"[!] Error reading {filepath}: {e}")
        return {"file": filepath, "error": str(e)}

    with open(filepath, "rb") as f:
        file_data = f.read()

    file_ent = entropy(file_data)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_va = image_base + ep_rva
    ep_section = find_entry_section(pe)

    # sections
    sections = []
    section_names = []
    high_entropy_count = 0

    for section in pe.sections:
        name = section.Name.decode(errors="replace").rstrip("\x00")
        if not name:
            name = "(unnamed)"
        section_names.append(name)

        data = section.get_data()
        ent = round(entropy(data), 4)
        virt_size = section.Misc_VirtualSize
        raw_size = section.SizeOfRawData

        flags = []
        if ent > 7.0:
            high_entropy_count += 1
            flags.append("high_entropy")
        if raw_size == 0 and virt_size > 0:
            flags.append("empty_on_disk")
        if name == ep_section:
            flags.append("entry_point")

        chars = section.Characteristics
        perms = []
        if chars & 0x20000000:
            perms.append("EXEC")
        if chars & 0x40000000:
            perms.append("READ")
        if chars & 0x80000000:
            perms.append("WRITE")
        if chars & 0xE0000000 == 0xE0000000:
            flags.append("RWX")

        sec_info = {
            "name": name,
            "virtual_size": virt_size,
            "raw_size": raw_size,
            "entropy": ent,
            "description": describe_entropy(ent),
            "permissions": "+".join(perms),
            "flags": flags,
        }

        if window_size and raw_size > 0:
            windows = sliding_entropy(data, window_size)
            hot = [w for w in windows if w["entropy"] > 7.0 and not w["partial"]]
            sec_info["sliding_window"] = {
                "window_size": window_size,
                "total_windows": len(windows),
                "hot_windows": len(hot),
            }
            if hot:
                sec_info["sliding_window"]["hot_offsets"] = [
                    {"section_offset": w["offset"],
                     "file_offset": section.PointerToRawData + w["offset"],
                     "entropy": w["entropy"]}
                    for w in hot
                ]

        sections.append(sec_info)

    # overlay
    overlay = get_overlay_info(pe, file_data)

    # packer indicators
    packer_matches = match_packer_indicators(section_names)

    pe.close()

    # build report
    report = {
        "file": filepath,
        "size": len(file_data),
        "entropy": round(file_ent, 4),
        "entry_point": {
            "rva": hex(ep_rva),
            "va": hex(ep_va),
            "section": ep_section if ep_section else "UNMAPPED",
        },
        "sections": sections,
        "high_entropy_sections": high_entropy_count,
    }

    if packer_matches:
        report["packer_indicators"] = packer_matches
    if overlay:
        report["overlay"] = overlay

    # indicators (not a verdict on the file, just what stands out)
    indicators = []
    if packer_matches:
        indicators.append(
            f"section names suggest: {', '.join(packer_matches)}"
        )
    if high_entropy_count > 0:
        indicators.append(
            f"{high_entropy_count} section(s) with entropy above 7.0"
        )
    if overlay and not overlay["is_certificate"] and overlay["entropy"] > 7.0:
        indicators.append("non-certificate overlay with high entropy")
    if any("RWX" in s.get("flags", []) for s in sections):
        indicators.append("section with read+write+execute permissions")
    if ep_section is None:
        indicators.append("entry point does not map to any section")
    elif ep_section not in (".text", "CODE", ".code"):
        for s in sections:
            if s["name"] == ep_section and s["entropy"] > 7.0:
                indicators.append(
                    f"entry point in high-entropy section ({ep_section})"
                )
                break

    if indicators:
        report["indicators"] = indicators
        report["assessment"] = "anomalies detected"
        report["recommendation"] = "dynamic analysis recommended (sandbox + memory dump)"
    else:
        report["assessment"] = "no anomalies detected"
        report["recommendation"] = "static analysis should be effective"

    if as_json:
        return report

    print_report(report)
    return report


def analyze_raw(filepath, as_json=False):
    try:
        with open(filepath, "rb") as f:
            data = f.read()
    except Exception as e:
        if as_json:
            return {"file": filepath, "error": str(e)}
        print(f"[!] Cannot read {filepath}: {e}")
        return None

    ent = round(entropy(data), 4)
    report = {
        "file": filepath,
        "size": len(data),
        "entropy": ent,
        "description": describe_entropy(ent),
    }
    if as_json:
        return report
    print(f"File:    {filepath}")
    print(f"Size:    {len(data):,} bytes")
    print(f"Entropy: {ent:.4f}")
    print(f"         {describe_entropy(ent)}")
    return report


# ── output ────────────────────────────────────────────────────

def print_report(report):
    print(f"File:    {report['file']}")
    print(f"Size:    {report['size']:,} bytes")
    print(f"Entropy: {report['entropy']:.4f}")

    ep = report.get("entry_point", {})
    if ep:
        section_name = ep.get("section", "?")
        print(f"Entry:   RVA {ep.get('rva', '?')}  VA {ep.get('va', '?')}  ({section_name})")

    packer = report.get("packer_indicators")
    if packer:
        print(f"Packer:  {', '.join(packer)} (section-name heuristic)")

    print()

    hdr = f"{'Section':<12} {'VirtSize':>10} {'RawSize':>10} {'Entropy':>8}  {'Perms':<10} {'Description'}"
    print(hdr)
    print("-" * len(hdr) + "----------")

    for s in report["sections"]:
        marker = ""
        flags = s.get("flags", [])
        if "high_entropy" in flags:
            marker += " <<<"
        if "RWX" in flags:
            marker += " [RWX!]"
        if "entry_point" in flags:
            marker += " [EP]"
        if "empty_on_disk" in flags:
            marker += " [empty]"

        sw = s.get("sliding_window")
        if sw and sw.get("hot_windows", 0) > 0:
            marker += f" [{sw['hot_windows']}/{sw['total_windows']} windows hot]"

        print(f"{s['name']:<12} {s['virtual_size']:>10,} {s['raw_size']:>10,} "
              f"{s['entropy']:>8.4f}  {s['permissions']:<10} "
              f"{s['description']}{marker}")

    overlay = report.get("overlay")
    if overlay:
        print()
        label = "Certificate" if overlay["is_certificate"] else "Overlay"
        print(f"{label}: {overlay['size']:,} bytes at offset 0x{overlay['offset']:X}")
        print(f"         entropy {overlay['entropy']:.4f} ({overlay['description']})")
        if overlay["is_certificate"]:
            print("         (PE Authenticode signature, not a payload)")

    print()

    indicators = report.get("indicators", [])
    assessment = report.get("assessment", "")

    if indicators:
        print(f"[!] {assessment.upper()}")
        for ind in indicators:
            print(f"    - {ind}")
        rec = report.get("recommendation", "")
        if rec:
            print(f"    >> {rec}")
    else:
        print(f"[*] {assessment.upper()}")
        rec = report.get("recommendation", "")
        if rec:
            print(f"    >> {rec}")


# ── CLI ───────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="PE entropy analyzer for malware triage",
        epilog="Part of the Ransomware Dissection series"
    )
    parser.add_argument("files", nargs="+", help="PE files to analyze")
    parser.add_argument("--raw", action="store_true",
                        help="treat input as raw binary (skip PE parsing)")
    parser.add_argument("--json", action="store_true",
                        help="output as JSON")
    parser.add_argument("--window", type=int, default=None, metavar="SIZE",
                        help="sliding window size in bytes (e.g. 256, 512)")

    args = parser.parse_args()

    if args.window is not None and args.window < 16:
        print("[!] Window size must be at least 16 bytes.")
        sys.exit(1)

    reports = []

    for i, filepath in enumerate(args.files):
        if not os.path.isfile(filepath):
            if args.json:
                reports.append({"file": filepath, "error": "file not found"})
            else:
                print(f"[!] {filepath} not found, skipping.")
            continue

        if not args.json and i > 0:
            print("\n" + "=" * 75 + "\n")

        if args.raw:
            report = analyze_raw(filepath, as_json=args.json)
        else:
            report = analyze_pe(filepath, window_size=args.window,
                                as_json=args.json)
        if report:
            reports.append(report)

    if args.json:
        output = reports[0] if len(reports) == 1 else reports
        print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
