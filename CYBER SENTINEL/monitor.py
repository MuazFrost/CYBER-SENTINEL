import socket
import psutil
from collections import Counter

COMMON_PORTS = {20,21,22,23,25,53,80,110,123,143,443,445,465,587,993,995,3306,3389,5432,5900,8080,8443}

def address_parts(address):
    if not address:
        return "-", "-"
    try:
        return address.ip, str(address.port)
    except AttributeError:
        try:
            return address[0], str(address[1])
        except (IndexError, TypeError):
            return "-", "-"

def process_name(pid):
    if not pid:
        return "Unknown"
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return "Unknown"

def collect_connections():
    rows = []
    try:
        items = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return rows
    for item in items:
        lip, lp = address_parts(item.laddr)
        rip, rp = address_parts(item.raddr)
        if lip == "-" and rip == "-":
            continue
        rows.append({
            "Protocol": "TCP" if item.type == socket.SOCK_STREAM else "UDP",
            "Local Address": f"{lip}:{lp}",
            "Remote IP": rip,
            "Remote Port": rp,
            "Status": item.status or "UNKNOWN",
            "Process": process_name(item.pid)
        })
    return sorted(rows, key=lambda x: (x["Status"], x["Remote IP"], x["Remote Port"]))

def analyze_connections(connections):
    alerts = []
    ips = {x["Remote IP"] for x in connections if x["Remote IP"] not in ("-", "0.0.0.0", "::", "127.0.0.1", "::1")}
    if len(ips) >= 10:
        alerts.append({
            "severity": "MEDIUM",
            "title": "Many remote IP addresses",
            "details": f"{len(ips)} alamat IP remote berbeza kelihatan. Semak sama ada aktiviti ini dijangka."
        })
    unusual = Counter(x["Remote Port"] for x in connections if x["Remote Port"].isdigit() and int(x["Remote Port"]) not in COMMON_PORTS and x["Remote IP"] != "-")
    if unusual:
        sample = ", ".join(f"{p} ({n} connection)" for p,n in unusual.most_common(5))
        alerts.append({
            "severity": "LOW",
            "title": "Unusual destination port",
            "details": f"Port destinasi bukan dalam senarai port lazim: {sample}. Port luar biasa tidak semestinya berbahaya."
        })
    return alerts
