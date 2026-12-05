import os
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def cfscan() -> Path:
    env = os.environ.get("CFSCAN")
    candidates = [Path(env)] if env else []
    candidates += [ROOT / "engines/scan-core/target/release/cfscan", ROOT / "engines/scan-core/target/debug/cfscan"]
    for c in candidates:
        if c.exists():
            return c
    found = shutil.which("cfscan")
    if found:
        return Path(found)
    pytest.fail("cfscan binary not found: build engines/scan-core (cargo build --release) or set CFSCAN")
