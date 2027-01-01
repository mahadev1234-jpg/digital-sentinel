"""Collect events and apply blocks. Needs administrator rights.

    python -m sentinel.collector [LOG]         run in a window
    python -m sentinel.collector --service     run from Task Scheduler, writing to logs/collector.log
    python -m sentinel.collector --once LOG    read a log once, then stop
"""
import os, sqlite3, sys, time
from pathlib import Path
from .core import collect
from .blocking import process
from . import devices, logons, outgoing, policy, signs

DEFAULT_LOG = os.path.expandvars(r"%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log")

def main(args):
    service = "--service" in args
    paths = [a for a in args if not a.startswith("--")]
    log = paths[0] if paths else DEFAULT_LOG
    if "--once" in args:
        print(f"{collect(log + '.old') + collect(log)} new events")
        return
    if service:
        folder = Path(__file__).resolve().parent.parent / "logs"
        folder.mkdir(exist_ok=True)
        sys.stdout = sys.stderr = open(folder / "collector.log", "w", encoding="utf-8", buffering=1)
    print(f"Watching {log}" + ("" if service else " (Ctrl+C to stop)"))
    jobs = [{"name": "failed Windows logons", "run": logons.collect, "every": 30, "next": 0, "error": None},
            {"name": "break-in signs", "run": signs.collect, "every": 60, "next": 0, "error": None},
            {"name": "outgoing connections", "run": outgoing.record, "every": 10, "next": 0, "error": None},
            {"name": "new devices", "run": devices.collect, "every": 60, "next": 0, "error": None}]
    next_purge, last_retry = 0, None
    while True:
        try:
            n = collect(log + ".old") + collect(log)
            if n and not service:
                print(f"{n} new events")
            process()
            if time.time() >= next_purge:
                next_purge = time.time() + 3600
                removed = policy.purge()
                if removed:
                    print(f"{removed} records older than {policy.RETENTION_DAYS} days deleted")
            for job in jobs:
                if time.time() >= job["next"]:
                    job["next"] = time.time() + job["every"]
                    try:
                        found, job["error"] = job["run"](), None
                        if found:
                            print(f"{found} {job['name']}")
                    except RuntimeError as e:
                        if str(e) != job["error"]:   # report a repeating problem once
                            job["error"] = str(e)
                            print(f"Cannot read {job['name']}: {job['error']}")
            last_retry = None
        except PermissionError:
            sys.exit("Permission denied. Run this from an elevated PowerShell.")
        except (OSError, sqlite3.Error) as e:
            if str(e) != last_retry:   # report a repeating problem once
                last_retry = str(e)
                print(f"Retrying: {e}")
        time.sleep(5)

if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        print("Collector stopped.")
