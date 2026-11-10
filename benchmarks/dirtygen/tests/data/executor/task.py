"""Short subprocess fixture; no benchmark imports."""
import json
import os
from pathlib import Path
import sys
import time

label, delay, code = sys.argv[1:4]
print(json.dumps({"label": label, "cwd": str(Path.cwd()),
                  "value": os.environ.get("EXECUTOR_TEST_VALUE"),
                  "argv": sys.argv[1:]}), flush=True)
if len(sys.argv) > 4:
    Path(sys.argv[4]).write_text('{"jobs": 0}')
time.sleep(float(delay))
raise SystemExit(int(code))
