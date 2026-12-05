"""Map installed software and operating systems to CPE vendor/product names.

Identification methods and what they may produce:
  * `cpe` / `curated` / `os` - agent-reported CPE, the reviewed table below, or the OS mapping:
    can produce `affected`;
  * `exact` - normalised vendor *and* product equal a CPE vendor/product: produces `needs_review` only.
No fuzzy name guessing is used, which keeps false positives out.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.intel import cpe


@dataclass(frozen=True)
class Identity:
    vendor: str
    product: str
    method: str  # cpe | curated | exact | os
    sw_edition: str | None = None  # e.g. "esr" / "-" (plain release); None = unknown, matches any edition


# (vendor regex, product regex) on normalised registry/Play names -> CPE vendor, product.
# Reviewed against NVD CPE dictionary naming. Extend through code review, not at runtime.
_CURATED: list[tuple[str, str, str, str]] = [
    (r"mozilla", r"^mozilla firefox esr", "mozilla", "firefox|esr"),
    (r"mozilla", r"^mozilla firefox", "mozilla", "firefox|-"),
    (r"mozilla", r"^mozilla thunderbird", "mozilla", "thunderbird"),
    (r"google", r"^google chrome$", "google", "chrome"),
    (r"microsoft", r"^microsoft edge$", "microsoft", "edge_chromium"),
    (r"igor pavlov|7-zip", r"^7-zip", "7-zip", "7-zip"),
    (r"rarlab|alexander roshal|win\.rar", r"^winrar", "rarlab", "winrar"),
    (r"adobe", r"^adobe acrobat reader", "adobe", "acrobat_reader_dc"),
    (r"adobe", r"^adobe acrobat( dc| pro)?", "adobe", "acrobat_dc"),
    (r"notepad\+\+|don ho", r"^notepad\+\+", "notepad-plus-plus", "notepad++"),
    (r"videolan", r"^vlc media player", "videolan", "vlc_media_player"),
    (r"python software foundation", r"^python \d", "python", "python"),
    (r"the git development community|git", r"^git$", "git-scm", "git"),
    (r"node\.js foundation|openjs", r"^node\.js", "nodejs", "node.js"),
    (r"wireshark", r"^wireshark", "wireshark", "wireshark"),
    (r"simon tatham", r"^putty", "putty", "putty"),
    (r"dominik reichl", r"^keepass", "keepass", "keepass"),
    (r"teamviewer", r"^teamviewer", "teamviewer", "teamviewer"),
    (r"anydesk|philandro", r"^anydesk", "anydesk", "anydesk"),
    (r"tim kosse", r"^filezilla", "filezilla-project", "filezilla_client"),
    (r"zoom", r"^zoom( workplace)?$", "zoom", "zoom"),
    (r"oracle", r"^java( \d+)?( update \d+)?$", "oracle", "jre"),
    (r"oracle", r"^virtualbox", "oracle", "vm_virtualbox"),
    (r"microsoft", r"^microsoft visual studio code$", "microsoft", "visual_studio_code"),
    (r"openvpn", r"^openvpn", "openvpn", "openvpn"),
    (r"winscp|martin prikryl", r"^winscp", "winscp", "winscp"),
]
_COMPILED = [(re.compile(v), re.compile(p), cv, cp) for v, p, cv, cp in _CURATED]


def identify_software(name: str, vendor: str | None, cpe23: str | None, normalized_vendor: str | None = None,
                      normalized_product: str | None = None) -> Identity | None:
    if cpe23:
        c = cpe.parse(cpe23)
        if c is not None:
            return Identity(c.vendor, c.product, "cpe", None if c.sw_edition in ("*", "") else c.sw_edition)
    n, v = name.strip().lower(), (vendor or "").strip().lower()
    for vr, pr, cv, cp in _COMPILED:
        if vr.search(v) and pr.search(n):
            product, _, edition = cp.partition("|")
            return Identity(cv, product, "curated", edition or None)
    nv, np_ = cpe.norm(normalized_vendor or vendor), cpe.norm(normalized_product or n)
    if nv and np_:
        return Identity(nv, np_, "exact")
    return None


_WIN = re.compile(r"windows (10|11)", re.IGNORECASE)
_SERVER = re.compile(r"windows server (\d{4})( r2)?", re.IGNORECASE)


def identify_windows(os_name: str, display_version: str | None) -> Identity | None:
    """Windows 10/11 CPEs are per feature update (windows_10_22h2). Older 1507 has no display version."""
    m = _SERVER.search(os_name)
    if m:
        return Identity("microsoft", f"windows_server_{m.group(1)}" + ("_r2" if m.group(2) else ""), "os")
    m = _WIN.search(os_name)
    if not m:
        return None
    if not display_version:
        return None  # cannot pick the feature-update CPE: report nothing rather than guess
    return Identity("microsoft", f"windows_{m.group(1)}_{display_version.strip().lower()}", "os")
