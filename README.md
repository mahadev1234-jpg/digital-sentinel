# Digital Sentinel (first working slice)

Needs Python 3.12+. In the project folder:

    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    pytest

## Demo (no admin, no network traffic)

    python simulate.py
    python -c "from sentinel.core import collect; print(collect('simulated.log'))"
    $env:SENTINEL_TOKEN = [guid]::NewGuid().ToString('N'); $env:SENTINEL_TOKEN
    uvicorn sentinel.api:app --host 127.0.0.1 --port 8000

Open http://127.0.0.1:8000 and paste the token. Delete sentinel.db* afterwards to clear demo data.

## Real data

Enable firewall logging once (elevated PowerShell):

    Set-NetFirewallProfile -Profile Domain,Private,Public -LogAllowed True -LogBlocked True -LogMaxSizeKilobytes 16384

Then run `python -m sentinel.collector` in an elevated PowerShell from this folder,
and the API in a normal one. Keep this folder writable only by you and administrators.

## Not built yet

IP blocking, public IP and interface discovery, threat intelligence, React UI,
login accounts, cloud deployment. Scans of ports 49152 and above are not detected.
Your old network_monitor.db is not touched or imported.
