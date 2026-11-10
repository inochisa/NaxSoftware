"""Ready/release handshake and descendant fixture for executor safety tests."""
import os
from pathlib import Path
import sys
import time

ready, release = map(Path, sys.argv[1:3])
if len(sys.argv) > 3:
    child = os.fork()
    if child:
        ready.write_text(str(child))
        os.waitpid(child, 0)
        raise SystemExit(0)
else:
    ready.write_text(str(os.getpid()))
while not release.exists():
    time.sleep(0.01)
