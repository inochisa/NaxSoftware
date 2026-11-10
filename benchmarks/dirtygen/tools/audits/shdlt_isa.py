"""Repository locations retained for ISA readers; use audits.files for integrity."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.audits.files import sha256

ROOT = Path(__file__).resolve().parents[6]
NAX = Path(__file__).resolve().parents[4]
DIRTYGEN = NAX / "benchmarks/dirtygen"

if __name__ == "__main__":
    raise SystemExit("Use python3 -m tools.audits.files with an explicit file plan")
