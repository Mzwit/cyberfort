"""Builds the daily content files that the content-daily workflow signs and publishes.

  yara:        content/yara/base.yar + ReversingLabs YARA rules (MIT licence), each rule file compiled
               with YARA-X and dropped if it does not compile, so one bad rule never blocks an update.
  signatures:  EICAR test entry + MalwareBazaar SHA-256 hashes, accumulated over a rolling window.
               Only built when MALWAREBAZAAR_AUTH_KEY is set: abuse.ch requires a (free) key, and its
               terms say commercial use of MalwareBazaar may need a Spamhaus subscription.
  web:         domain blocklist for web protection (the signed `reputation` component):
               Phishing.Database active phishing domains (MIT licence), plus URLhaus malware hosts only
               when URLHAUS_COMMERCIAL_OK=1 (abuse.ch terms: commercial use may need a Spamhaus
               subscription). Entries are validated again on every device before use.

Usage: python build_content.py yara --rules-dir <checkout> --out yara.yar
       python build_content.py web --out web.json [--cap 150000]
       python build_content.py signatures --previous <state.json or missing> --out signatures.json --state-out state.json
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EICAR = {"sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "name": "EICAR-Test-File",
         "family": "EICAR", "severity": "low"}


def build_yara(rules_dir: Path, out: Path) -> int:
    import yara_x

    parts = [(ROOT / "yara" / "base.yar").read_text()]
    licence = rules_dir / "LICENSE"
    if licence.exists():
        parts.append("/*\nReversingLabs YARA rules, https://github.com/reversinglabs/reversinglabs-yara-rules\n"
                     + licence.read_text().replace("*/", "* /") + "\n*/")
    kept = skipped = 0
    seen: set[str] = set()
    for f in sorted(rules_dir.rglob("*.yar*")):
        src = f.read_text(errors="replace")
        try:
            c = yara_x.Compiler()
            c.add_source(src)
            c.build()
        except Exception as e:  # noqa: BLE001 - any compile problem drops that file only
            print(f"skip {f.relative_to(rules_dir)}: {str(e).splitlines()[0][:160]}", file=sys.stderr)
            skipped += 1
            continue
        # Rule identifiers must be unique across the merged ruleset.
        names = {line.split()[1].split(":")[0].strip("{") for line in src.splitlines()
                 if line.lstrip().startswith("rule ") and len(line.split()) > 1}
        if names & seen:
            skipped += 1
            continue
        seen |= names
        parts.append(f"// ---- {f.relative_to(rules_dir)}\n{src}")
        kept += 1
    merged = "\n\n".join(parts) + "\n"
    c = yara_x.Compiler()
    c.add_source(merged)
    c.build()  # the merged ruleset must compile as a whole, exactly as the engine loads it
    out.write_text(merged)
    print(f"yara: kept {kept} rule files, skipped {skipped}")
    return 0


def _malwarebazaar_rows(key: str) -> list[dict]:
    url = os.environ.get("MALWAREBAZAAR_EXPORT_URL", "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv")
    req = urllib.request.Request(url.format(key=key), headers={"User-Agent": "cyberfort-content"})
    with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 - fixed https URL
        text = r.read().decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    cols = ["first_seen_utc", "sha256_hash", "md5_hash", "sha1_hash", "reporter", "file_name", "file_type_guess",
            "mime_type", "signature", "clamav", "vtpercent", "imphash", "ssdeep", "tlsh"]
    rows = []
    for rec in csv.reader(io.StringIO("\n".join(lines)), skipinitialspace=True):
        if len(rec) >= 9 and len(rec[1].strip()) == 64:
            rows.append(dict(zip(cols, (v.strip() for v in rec), strict=False)))
    return rows


def build_signatures(previous: Path | None, out: Path, state_out: Path, window_days: int, cap: int) -> int:
    key = os.environ.get("MALWAREBAZAAR_AUTH_KEY")
    if not key:
        print("signatures: MALWAREBAZAAR_AUTH_KEY not set, skipping")
        return 3
    state: dict[str, dict] = {}
    if previous and previous.exists():
        state = {e["sha256"]: e for e in json.loads(previous.read_text())["entries"]}
    for r in _malwarebazaar_rows(key):
        sig = r.get("signature") or ""
        name = sig if sig and sig.lower() != "n/a" else (r.get("file_type_guess") or "generic")
        state[r["sha256_hash"].lower()] = {
            "sha256": r["sha256_hash"].lower(), "name": f"MalwareBazaar.{name}"[:120],
            "family": sig if sig and sig.lower() != "n/a" else None, "severity": "high",
            "first_seen": (r.get("first_seen_utc") or "")[:10],
        }
    cutoff = (datetime.now(UTC) - timedelta(days=window_days)).strftime("%Y-%m-%d")
    entries = sorted((e for e in state.values() if e.get("first_seen", "") >= cutoff),
                     key=lambda e: e.get("first_seen", ""), reverse=True)[:cap]
    state_out.write_text(json.dumps({"entries": entries}, separators=(",", ":")))
    content = [EICAR] + [{k: v for k, v in e.items() if k != "first_seen"} for e in entries]
    out.write_text(json.dumps({"entries": content}, separators=(",", ":")))
    print(f"signatures: {len(content)} entries")
    return 0


WEB_SOURCES = [
    {"name": "Phishing.Database (active phishing domains)", "licence": "MIT",
     "url": "https://phish.co.za/latest/phishing-domains-ACTIVE.txt", "kind": "domains"},
]
TRACKER_SOURCES = [
    {"name": "EasyPrivacy (tracking servers)", "licence": "GPL-3.0-or-later OR CC-BY-SA-3.0+ (https://easylist.to)",
     "url": "https://easylist.to/easylist/easyprivacy.txt", "kind": "abp"},
]
URLHAUS = {"name": "URLhaus (malware hosts)", "licence": "abuse.ch terms (commercial use needs Spamhaus subscription)",
           "url": "https://urlhaus.abuse.ch/downloads/hostfile/", "kind": "hosts"}
_DOMAIN = __import__("re").compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "cyberfort-content-pipeline"})
    with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 - fixed https URLs above
        return r.read().decode("utf-8", "replace")


def parse_domain_lines(text: str, kind: str) -> list[str]:
    """Plain domain lists ('example.com') and hosts files ('127.0.0.1 example.com'); comments skipped.

    kind "abp" (Adblock Plus filter lists): only whole-host rules with no options or paths
    ('||tracker.example^'), the only kind that can be enforced by blocking a host name without
    breaking first-party sites ('$third-party' rules and URL patterns are skipped).
    """
    out = []
    if kind == "abp":
        for line in text.splitlines():
            line = line.strip().lower()
            if line.startswith("||") and line.endswith("^") and "$" not in line and "/" not in line and "*" not in line:
                d = line[2:-1]
                if _DOMAIN.match(d):
                    out.append(d)
        return out
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        parts = line.split()
        d = parts[-1] if kind == "hosts" and len(parts) >= 2 else parts[0] if kind == "domains" else None
        if d and _DOMAIN.match(d.rstrip(".")):
            out.append(d.rstrip("."))
    return out


def build_web(out: Path, cap: int) -> int:
    sources = list(WEB_SOURCES) + ([URLHAUS] if os.environ.get("URLHAUS_COMMERCIAL_OK") == "1" else [])
    seen: dict[str, None] = {}
    used = []
    for src in sources:
        try:
            domains = parse_domain_lines(_fetch_text(src["url"]), src["kind"])
        except OSError as e:
            print(f"web: {src['name']} unavailable ({e}); skipped", file=sys.stderr)
            continue
        before = len(seen)
        for d in domains:
            if len(seen) >= cap:
                break
            seen.setdefault(d, None)
        used.append({k: src[k] for k in ("name", "url", "licence")} | {"domains": len(seen) - before})
    if not seen:
        print("web: no source produced domains; nothing to publish", file=sys.stderr)
        return 1
    trackers: dict[str, None] = {}
    # Microsoft's own services are never listed as trackers: Microsoft Defender reports a hosts file that
    # redirects them as SettingsModifier:Win32/HostsFileHijack and then blocks changes to the file.
    os_owned = ("microsoft.com", "microsoftonline.com", "windows.com", "windows.net", "windowsupdate.com", "msn.com", "bing.com", "live.com", "office.com", "office.net", "msedge.net", "azureedge.net", "azure.com", "skype.com", "xbox.com", "visualstudio.com", "msftncsi.com", "msauth.net", "clarity.ms", "linkedin.com", "github.com", "githubusercontent.com")
    for src in TRACKER_SOURCES:
        try:
            domains = parse_domain_lines(_fetch_text(src["url"]), src["kind"])
        except OSError as e:
            print(f"web: {src['name']} unavailable ({e}); trackers skipped", file=sys.stderr)
            continue
        before = len(trackers)
        for d in domains[:60_000]:
            if d not in seen and not any(d == o or d.endswith("." + o) for o in os_owned):
                trackers.setdefault(d, None)
        used.append({k: src[k] for k in ("name", "url", "licence")} | {"trackers": len(trackers) - before})
    out.write_text(json.dumps({"format": 1, "built_at": datetime.now(UTC).isoformat(), "sources": used,
                               "domains": sorted(seen), "trackers": sorted(trackers)[:60_000]}, separators=(",", ":")))
    print(f"web: {len(seen)} domains, {len(trackers)} trackers from {len(used)} source(s)"
          + (" (capped)" if len(seen) >= cap else ""))
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    y = sub.add_parser("yara")
    y.add_argument("--rules-dir", type=Path, required=True)
    y.add_argument("--out", type=Path, required=True)
    s = sub.add_parser("signatures")
    s.add_argument("--previous", type=Path)
    s.add_argument("--out", type=Path, required=True)
    s.add_argument("--state-out", type=Path, required=True)
    s.add_argument("--window-days", type=int, default=120)
    s.add_argument("--cap", type=int, default=400_000)
    w = sub.add_parser("web")
    w.add_argument("--out", type=Path, required=True)
    w.add_argument("--cap", type=int, default=150_000)
    a = p.parse_args()
    if a.cmd == "web":
        return build_web(a.out, a.cap)
    if a.cmd == "yara":
        return build_yara(a.rules_dir, a.out)
    return build_signatures(a.previous, a.out, a.state_out, a.window_days, a.cap)


if __name__ == "__main__":
    sys.exit(main())
