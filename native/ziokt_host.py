"""Run a trusted host module with this native tree selected before any app import."""
import os
from pathlib import Path
import sys

if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: python ziokt_host.py [-m module | script.py | -c code] ...")
    native = str(Path(__file__).resolve().parent)
    paths = [native]
    if os.getenv("ZIOKT_PQ_PATH"):
        pq = Path(os.environ["ZIOKT_PQ_PATH"])
        if not pq.is_absolute() or not pq.is_dir():
            raise SystemExit("ZIOKT_PQ_PATH must point to an existing absolute directory")
        paths.append(str(pq))
    paths.extend(filter(None, os.getenv("PYTHONPATH", "").split(os.pathsep)))
    os.environ["PYTHONPATH"] = os.pathsep.join(paths)
    os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
