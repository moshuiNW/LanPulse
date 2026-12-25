#!/usr/bin/env python3
"""Build src/oui_data.bin from IEEE oui/mam/mas CSV files or Wireshark manuf.

Usage:
    python3 scripts/build_oui.py oui.csv src/oui_data.bin
    python3 scripts/build_oui.py manuf   src/oui_data.bin
    python3 scripts/build_oui.py --v2 oui.csv mam.csv mas.csv -o src/oui_data.bin

Supports:
  - 24-bit MA-L (6 hex chars, or XX:XX:XX)
  - 28-bit MA-M (7 hex chars, or XX:XX:XX:X0/28)
  - 36-bit MA-S (9 hex chars, or XX:XX:XX:XX:X0/36)
"""

import argparse
import csv
import re
import struct
from pathlib import Path


def parse_ieee_csv(path: Path, t24: dict[bytes, str], t28: dict[bytes, str], t36: dict[bytes, str]) -> None:
    with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            assignment = (row.get("Assignment") or "").strip().upper()
            org = (row.get("Organization Name") or "").strip()
            if not org:
                continue
            try:
                if len(assignment) == 6:
                    t24[bytes.fromhex(assignment)] = org
                elif len(assignment) == 7:
                    b = bytes.fromhex(assignment + "0")
                    t28[bytes([b[0], b[1], b[2], b[3] & 0xF0])] = org
                elif len(assignment) == 9:
                    b = bytes.fromhex(assignment + "0")
                    t36[bytes([b[0], b[1], b[2], b[3], b[4] & 0xF0])] = org
            except ValueError:
                continue


def parse_wireshark_manuf(path: Path, t24: dict[bytes, str], t28: dict[bytes, str], t36: dict[bytes, str]) -> None:
    pat = re.compile(r"^([0-9A-Fa-f:\-]+)(?:/(\d+))?\s+(\S+)(?:\s+(.*))?$")
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = pat.match(line)
            if not m:
                continue
            raw_hex = re.sub(r"[:\-]", "", m.group(1)).upper()
            mask = int(m.group(2)) if m.group(2) else len(raw_hex) * 4
            vendor = (m.group(4) or m.group(3)).strip()
            if not vendor:
                continue
            try:
                if mask == 24 and len(raw_hex) >= 6:
                    t24[bytes.fromhex(raw_hex[:6])] = vendor
                elif mask == 28 and len(raw_hex) >= 7:
                    b = bytes.fromhex((raw_hex[:8]).ljust(8, "0"))
                    t28[bytes([b[0], b[1], b[2], b[3] & 0xF0])] = vendor
                elif mask == 36 and len(raw_hex) >= 9:
                    b = bytes.fromhex((raw_hex[:10]).ljust(10, "0"))
                    t36[bytes([b[0], b[1], b[2], b[3], b[4] & 0xF0])] = vendor
            except ValueError:
                continue


def write_oui_bin_v2(
    t24: dict[bytes, str],
    t28: dict[bytes, str],
    t36: dict[bytes, str],
    out_path: Path,
) -> None:
    name_to_id: dict[str, int] = {}
    names: list[bytes] = []

    def intern(vendor: str) -> int:
        if vendor not in name_to_id:
            if len(names) >= 65535:
                raise RuntimeError("Vendor name table exceeds u16 limit (65535)")
            name_to_id[vendor] = len(names)
            names.append(vendor.encode("utf-8"))
        return name_to_id[vendor]

    e24 = [(k, intern(v)) for k, v in sorted(t24.items())]
    e28 = [(k, intern(v)) for k, v in sorted(t28.items())]
    e36 = [(k, intern(v)) for k, v in sorted(t36.items())]

    out = bytearray()
    out += b"LPO2"
    out += struct.pack("<IIII", len(e24), len(e28), len(e36), len(names))
    for k, nid in e24:
        out += k + struct.pack("<H", nid)
    for k, nid in e28:
        out += k + struct.pack("<H", nid)
    for k, nid in e36:
        out += k + struct.pack("<H", nid)

    offset = 0
    for n in names:
        out += struct.pack("<I", offset)
        offset += len(n)
    out += struct.pack("<I", offset)
    for n in names:
        out += n

    out_path.write_bytes(out)
    print(
        f"Wrote {out_path} ({len(out):,} bytes, MA-L={len(e24):,}, MA-M={len(e28):,}, MA-S={len(e36):,}, vendors={len(names):,})"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Build LanPulse LPO2 OUI binary table")
    parser.add_argument("inputs", nargs="+", help="Input oui.csv/mam.csv/mas.csv/manuf files (last arg is output if -o omitted)")
    parser.add_argument("-o", "--output", help="Output binary path")
    args = parser.parse_args()

    if args.output:
        src_paths = [Path(p) for p in args.inputs]
        dst = Path(args.output)
    else:
        if len(args.inputs) < 2:
            raise SystemExit("Need at least one input file and an output path")
        src_paths = [Path(p) for p in args.inputs[:-1]]
        dst = Path(args.inputs[-1])

    t24: dict[bytes, str] = {}
    t28: dict[bytes, str] = {}
    t36: dict[bytes, str] = {}
    for src in src_paths:
        if src.suffix.lower() == ".csv":
            parse_ieee_csv(src, t24, t28, t36)
        else:
            parse_wireshark_manuf(src, t24, t28, t36)

    if not (t24 or t28 or t36):
        raise SystemExit("No OUI entries parsed")
    write_oui_bin_v2(t24, t28, t36, dst)


if __name__ == "__main__":
    main()
