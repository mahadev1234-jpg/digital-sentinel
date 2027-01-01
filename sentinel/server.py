"""Start the dashboard and notifications as the normal user: python -m sentinel.server"""
import os, sys
from pathlib import Path

KEY_FILE = Path.home() / ".sentinel-key"

def open_log():
    """pythonw has no console, so write messages to a small log file instead."""
    folder = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "DigitalSentinel"
    folder.mkdir(parents=True, exist_ok=True)
    sys.stdout = sys.stderr = open(folder / "server.log", "w", encoding="utf-8", buffering=1)

def load_key():
    """Read the AbuseIPDB key, which Windows encrypted for this user account."""
    from . import ps
    if os.environ.get("ABUSEIPDB_KEY") or not KEY_FILE.exists():
        return
    try:
        os.environ["ABUSEIPDB_KEY"] = ps.run(
            "$ErrorActionPreference='Stop'; $s=Get-Content -LiteralPath $env:DS_FILE | ConvertTo-SecureString;"
            "(New-Object System.Net.NetworkCredential('', $s)).Password", {"DS_FILE": str(KEY_FILE)}, timeout=30)
    except Exception as e:
        print(f"AbuseIPDB key could not be read: {type(e).__name__}", flush=True)

def main():
    if sys.stderr is None:
        open_log()
    load_key()
    import uvicorn
    from . import api, notify, outgoing
    notify.start(api.day_alerts)
    outgoing.start()
    uvicorn.run(api.app, host="127.0.0.1", port=8001, log_level="warning", access_log=False)

if __name__ == "__main__":
    main()
