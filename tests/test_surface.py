import socket
from types import SimpleNamespace as N
import psutil
from sentinel.surface import audit

def conn(ip, port, kind=socket.SOCK_STREAM, status=psutil.CONN_LISTEN, raddr=()):
    return N(laddr=N(ip=ip, port=port), raddr=raddr, type=kind, status=status, pid=1)

def test_audit_filters_and_ranks():
    rows = audit([conn("127.0.0.1", 445), conn("0.0.0.0", 445), conn("0.0.0.0", 8000),
                  conn("10.0.0.5", 50000, status="ESTABLISHED"),
                  conn("0.0.0.0", 60000, socket.SOCK_DGRAM, "NONE")], name=lambda pid: "x")
    assert [(r["port"], r["attention"]) for r in rows] == [(445, "High"), (8000, "-"), (445, "-")]
