"""Writes docs/api/openapi.json from the FastAPI app (the portal's TypeScript types are generated from it)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.main import app  # noqa: E402

out = Path(__file__).resolve().parents[2] / "docs/api/openapi.json"
text = json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n"
if "--check" in sys.argv:
    if out.read_text() != text:
        sys.exit("docs/api/openapi.json is out of date: run python scripts/export_openapi.py")
else:
    out.write_text(text)
