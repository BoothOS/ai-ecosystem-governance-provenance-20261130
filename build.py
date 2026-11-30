"""Deterministic tiny artifact with no personal or system data."""
import json
from pathlib import Path
from app import sample, total_pence

value = {"fixture": "AE041_SYNTHETIC", "orders": 3, "total_pence": total_pence(sample())}
out = Path("dist/synthetic-release.json")
out.parent.mkdir(exist_ok=True, parents=True)
out.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
print("BUILT", out, "PENCE", value["total_pence"])
