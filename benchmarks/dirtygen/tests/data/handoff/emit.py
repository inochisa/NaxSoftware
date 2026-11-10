"""Fake process: emit a checked-in transcript, never run a simulator."""
from pathlib import Path
import sys
print(Path(sys.argv[1]).read_text(), end="")
