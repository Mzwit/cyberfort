"""SYNTHETIC PE corpus for testing the pipeline's mechanics (extraction, splitting, training, export,
parity). The files are structurally valid but meaningless PE images and the labels come from a
made-up rule, so a model trained on them says nothing about real malware. `dataset.json` marks the
corpus synthetic and the gates refuse to deploy anything trained on it."""

from __future__ import annotations

import csv
import json
import random
import struct
from datetime import date, timedelta
from pathlib import Path

SCN_CODE, SCN_EXEC, SCN_READ, SCN_WRITE, SCN_IDATA = 0x20, 0x2000_0000, 0x4000_0000, 0x8000_0000, 0x40


def build_pe(sections: list[tuple[str, int, bytes]], entry_rva: int, timestamp: int = 0, dll: bool = False) -> bytes:
    """Minimal PE32+ image, same layout as scan-core's test builder."""
    out = bytearray(0x200)
    out[0:2] = b"MZ"
    out[0x3C:0x40] = struct.pack("<I", 0x40)
    h = bytearray(b"PE\0\0")
    h += struct.pack("<HHIIIHH", 0x8664, len(sections), timestamp, 0, 0, 240, 0x2022 if dll else 0x22)
    size_of_image = 0x1000 + 0x1000 * len(sections)
    opt = bytearray(struct.pack("<HBB", 0x20B, 14, 0)) + bytes(12)
    opt += struct.pack("<IIQII", entry_rva, 0x1000, 0x1_4000_0000, 0x1000, 0x200)
    opt += bytes([6, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0])
    opt += struct.pack("<IIIHH", size_of_image, 0x200, 0, 3, 0x8160)
    opt += struct.pack("<QQQQ", 0x100000, 0x1000, 0x100000, 0x1000)
    opt += struct.pack("<II", 0, 16) + bytes(128)
    assert len(opt) == 240
    h += opt
    raw_ptr = 0x200
    bodies = []
    for i, (name, ch, data) in enumerate(sections):
        raw_size = -(-len(data) // 0x200) * 0x200
        h += name.encode()[:8].ljust(8, b"\0")
        h += struct.pack("<IIII", len(data), 0x1000 + 0x1000 * i, raw_size, raw_ptr) + bytes(12) + struct.pack("<I", ch)
        bodies.append(data.ljust(raw_size, b"\0"))
        raw_ptr += raw_size
    out[0x40 : 0x40 + len(h)] = h
    for b in bodies:
        out += b
    return bytes(out)


def _code_like(rng: random.Random, n: int) -> bytes:
    ops = [0x48, 0x89, 0x8B, 0xE8, 0xC3, 0x55, 0x5D, 0x83, 0xEC, 0x90, 0x0F, 0x1F, 0x00, 0xFF, 0x15]
    return bytes(rng.choice(ops) if rng.random() < 0.8 else rng.randrange(256) for _ in range(n))


def _strings(rng: random.Random, n: int, urls: bool) -> bytes:
    words = ["Copyright", "Microsoft", "Version", "Settings", "Error", "Config", "Update", "Window", "Open"]
    parts = []
    while sum(len(p) for p in parts) < n:
        w = " ".join(rng.choice(words) for _ in range(rng.randint(1, 4)))
        if urls and rng.random() < 0.3:
            w = f"http://{rng.randrange(1, 255)}.{rng.randrange(255)}.{rng.randrange(255)}.{rng.randrange(255)}/x"
        parts.append(w.encode() + b"\0")
    return b"".join(parts)[:n]


def sample(rng: random.Random, malicious: bool) -> bytes:
    """One synthetic image. 'Malicious' images *tend* to look packed (high entropy, W+X, odd names);
    10% of each class gets the other class's traits so the task is not trivially separable."""
    trait = malicious if rng.random() > 0.1 else not malicious
    secs = []
    if trait:
        name = rng.choice(["UPX0", ".text", "x", ".aspack", ".data"])
        secs.append(
            (
                name,
                SCN_CODE | SCN_EXEC | SCN_READ | (SCN_WRITE if rng.random() < 0.7 else 0),
                rng.randbytes(rng.randint(2048, 16384)),
            )
        )
        secs.append((".rsrc", SCN_IDATA | SCN_READ, _strings(rng, rng.randint(256, 2048), urls=True)))
    else:
        secs.append((".text", SCN_CODE | SCN_EXEC | SCN_READ, _code_like(rng, rng.randint(2048, 16384))))
        secs.append((".rdata", SCN_IDATA | SCN_READ, _strings(rng, rng.randint(512, 4096), urls=False)))
        if rng.random() < 0.5:
            secs.append((".data", SCN_IDATA | SCN_READ | SCN_WRITE, bytes(rng.randint(512, 2048))))
    data = build_pe(
        secs,
        0x1000 + rng.randrange(0, 0x100),
        timestamp=rng.randrange(1_500_000_000, 1_750_000_000),
        dll=rng.random() < 0.2,
    )
    if trait and rng.random() < 0.4:
        data += rng.randbytes(rng.randint(512, 4096))  # overlay
    return data


def write_corpus(root: Path, n: int = 1200, seed: int = 7, start: date = date(2025, 1, 1), days: int = 300) -> Path:
    rng = random.Random(seed)
    files = root / "files"
    files.mkdir(parents=True, exist_ok=True)
    rows = []
    for i in range(n):
        mal = rng.random() < 0.4
        p = files / f"s{i:05d}.exe"
        p.write_bytes(sample(rng, mal))
        rows.append(
            {
                "path": f"files/{p.name}",
                "label": int(mal),
                "first_seen": (start + timedelta(days=rng.randrange(days))).isoformat(),
                "source": "synthetic",
            }
        )
    # A few non-PE files and a duplicate exercise the skip paths.
    (files / "readme.txt").write_text("not a PE")
    rows.append({"path": "files/readme.txt", "label": 0, "first_seen": start.isoformat(), "source": "synthetic"})
    rows.append(dict(rows[0]))
    manifest = root / "manifest.csv"
    with manifest.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["path", "label", "first_seen", "source"])
        w.writeheader()
        w.writerows(rows)
    (root / "dataset.json").write_text(
        json.dumps(
            {
                "name": "cyberfort-synthetic-pe",
                "license": "generated (no third-party content)",
                "commercial_use_approved": False,
                "synthetic": True,
                "notes": "Generated by cyberfort_ml.synthetic for pipeline tests only. Labels are a made-up rule.",
            },
            indent=2,
        )
    )
    return manifest
