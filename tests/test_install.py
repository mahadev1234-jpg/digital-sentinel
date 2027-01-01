import json, time
from datetime import datetime, timezone
import pytest
from sentinel import collector, core, notify

NOW = time.time()

def alert(ip="192.0.2.10", severity="Medium", when=NOW - 5):
    return {"kind": "Port scan", "src_ip": ip, "severity": severity, "score": 35, "confidence": "Low",
            "time": datetime.fromtimestamp(when, timezone.utc).isoformat()}

def test_each_alert_is_sent_once_unless_it_gets_worse(tmp_path):
    db = str(tmp_path / "n.db")
    [(key, title, _)] = notify.pending([alert()], NOW, db, NOW)
    assert title == "Medium alert: port scan"
    assert notify.pending([alert()], NOW, db, NOW)          # not marked until it was really sent
    notify.done(key, db, NOW)
    assert notify.pending([alert()], NOW, db, NOW) == []
    assert len(notify.pending([alert(severity="High")], NOW, db, NOW)) == 1
    later = NOW + 90000
    assert notify.pending([alert()], later, db, later) == []  # the same old alert is not news tomorrow
    assert len(notify.pending([alert(when=later - 5)], later, db, later)) == 1

def test_collector_stop_is_reported_once_and_again_after_recovery(tmp_path):
    db = str(tmp_path / "c.db")
    stopped = lambda: [k for k, *_ in notify.pending([], NOW - 600, db, NOW)]
    assert stopped() == ["collector"]
    notify.done("collector", db, NOW)
    assert stopped() == []
    notify.pending([], NOW, db, NOW)
    assert stopped() == ["collector"]

def test_database_path_comes_from_the_installer(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINEL_DB", raising=False)
    config = tmp_path / "config.json"
    assert core.database(config) == "sentinel.db"
    config.write_text(json.dumps({"db": r"C:\ProgramData\DigitalSentinel\sentinel.db"}), encoding="utf-8")
    assert core.database(config).startswith("C:")

def test_old_log_can_be_read_once(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(core, "DB", str(tmp_path / "o.db"))
    log = tmp_path / "pfirewall.log"
    log.write_bytes(b"#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags path\n"
                    b"2026-12-31 10:00:00 DROP TCP 192.0.2.10 192.168.1.5 1 445 52 S RECEIVE\n")
    collector.main(["--once", str(log)])
    collector.main(["--once", str(log)])
    assert capsys.readouterr().out.split("\n")[:2] == ["1 new events", "0 new events"]
