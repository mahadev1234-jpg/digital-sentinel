"""Run elevated: python -m sentinel.collector [log path]"""
import os, sys, time
from .core import collect
from .blocking import process

def main():
    default = os.path.expandvars(r"%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log")
    log = sys.argv[1] if len(sys.argv) > 1 else default
    print(f"Watching {log} (Ctrl+C to stop)")
    while True:
        try:
            n = collect(log + ".old") + collect(log)
            if n:
                print(f"{n} new events")
            process()
        except PermissionError:
            sys.exit("Permission denied. Run this from an elevated PowerShell.")
        except OSError as e:
            print(f"Retrying: {e}")
        time.sleep(5)

if __name__ == "__main__":
    main()
