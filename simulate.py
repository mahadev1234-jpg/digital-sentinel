"""Write a fake scan to simulated.log. No network traffic is sent."""
from datetime import datetime
now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
with open("simulated.log", "w", newline="\n") as f:
    f.write("#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path\n")
    for port in [22, 445, 3389, *range(8000, 8020)]:
        f.write(f"{now} DROP TCP 192.0.2.10 192.168.1.5 50000 {port} 52 S 1 0 64240 - - - RECEIVE\n")
