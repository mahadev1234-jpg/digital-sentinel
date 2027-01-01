"""Windows notifications for new alerts, sent by the normal-user server."""
import subprocess, threading, time
from datetime import datetime
from . import ps
from .core import connect

REPEAT = 86400        # tell the user about the same source and severity once a day
STOPPED_AFTER = 300   # seconds without a collector check
SCRIPT = r"""
$ErrorActionPreference='Stop'
$id='DigitalSentinel'
$key="HKCU:\Software\Classes\AppUserModelId\$id"
if(-not(Test-Path $key)){ New-Item $key -Force | Out-Null }
New-ItemProperty $key -Name DisplayName -Value 'Digital Sentinel' -PropertyType String -Force | Out-Null
[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]
$title=[Security.SecurityElement]::Escape($env:DS_TITLE)
$body=[Security.SecurityElement]::Escape($env:DS_BODY)
$doc=New-Object Windows.Data.Xml.Dom.XmlDocument
$doc.LoadXml("<toast activationType='protocol' launch='http://127.0.0.1:8001/#incidents'><visual><binding template='ToastGeneric'><text>$title</text><text>$body</text></binding></visual></toast>")
$toast=New-Object Windows.UI.Notifications.ToastNotification $doc
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show($toast)
Start-Sleep -Seconds 1
"""

def send(title, body):
    ps.run(SCRIPT, {"DS_TITLE": title, "DS_BODY": body}, timeout=30)

def pending(alerts, checked, db=None, now=None):
    """Return (key, title, body) for everything the user has not been told about yet."""
    now = now or time.time()
    with connect(db) as c:
        c.execute("CREATE TABLE IF NOT EXISTS notified(key TEXT PRIMARY KEY, ts REAL)")
        told = {r["key"]: r["ts"] for r in c.execute("SELECT * FROM notified")}
        stopped = bool(checked) and now - checked > STOPPED_AFTER
        if not stopped and "collector" in told:
            c.execute("DELETE FROM notified WHERE key='collector'")  # it recovered, so a later stop is news again
    out = []
    for a in alerts:
        key = f"{a['kind']}|{a['src_ip']}|{a['severity']}"
        last = told.get(key, 0)
        if now - last > REPEAT and datetime.fromisoformat(a["time"]).timestamp() > last:
            out.append((key, f"{a['severity']} alert: {a['kind'].lower()}",
                        f"From {a['src_ip']}. Score {a['score']}, confidence {a['confidence'].lower()}. Click to investigate."))
    if stopped and "collector" not in told:
        out.append(("collector", "Collector stopped", "Digital Sentinel is not recording. Restart the laptop, or start it in Task Scheduler."))
    return out

def done(key, db=None, now=None):
    with connect(db) as c:
        c.execute("INSERT OR REPLACE INTO notified VALUES (?,?)", (key, now or time.time()))

def loop(read, every=30):
    """read() returns (alerts, time of the collector's last check)."""
    last_error, last_pass = None, time.time()
    time.sleep(60)   # give the collector time to start after a boot
    while True:
        if time.time() - last_pass > 60 + 4 * every:   # the laptop was asleep, so let the collector catch up
            time.sleep(60)
        last_pass = time.time()
        try:
            for key, title, body in pending(*read()):
                send(title, body)
                done(key)
            last_error = None
        except Exception as e:   # a failed notification must never stop the dashboard
            if str(e) != last_error:
                last_error = str(e)
                print(f"Notifications: {type(e).__name__}: {last_error}", flush=True)
        time.sleep(every)

def start(read):
    threading.Thread(target=loop, args=(read,), daemon=True).start()
