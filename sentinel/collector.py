"""Collect events and apply blocks. Needs administrator rights.

    python -m sentinel.collector [LOG]         run in a window
    python -m sentinel.collector --service     run from Task Scheduler, writing to logs/collector.log
    python -m sentinel.collector --once LOG    read a log once, then stop
"""
import os, sqlite3, sys, time
from pathlib import Path
from .core import collect
from .blocking import process
from . import logons, policy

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
    next_logons, next_purge, last_error, last_retry = 0, 0, None, None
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
            if time.time() >= next_logons:
                next_logons = time.time() + 30
                try:
                    failed, last_error = logons.collect(), None
                    if failed:
                        print(f"{failed} failed Windows logons")
                except RuntimeError as e:
                    if str(e) != last_error:
                        last_error = str(e)
                        print(f"Cannot read failed logons: {last_error}")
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
