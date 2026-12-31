"""Run elevated: python -m sentinel.collector [log path]"""
import os, sys, time
from .core import collect
from .blocking import process
from . import logons, policy

def main():
    default = os.path.expandvars(r"%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log")
    log = sys.argv[1] if len(sys.argv) > 1 else default
    print(f"Watching {log} (Ctrl+C to stop)")
    next_logons, last_error, next_purge = 0, None, 0
    while True:
        try:
            n = collect(log + ".old") + collect(log)
            if n:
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
        except PermissionError:
            sys.exit("Permission denied. Run this from an elevated PowerShell.")
        except OSError as e:
            print(f"Retrying: {e}")
        time.sleep(5)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Collector stopped.")
