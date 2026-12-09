"""BackupExposure — the backup infrastructure as seen from the user network, without credentials.

Backups are the first thing ransomware operators destroy and the easiest place to steal everything at once. This
tool finds what is reachable: rsync daemons and the modules anyone can read, Veeam Backup & Replication service
ports, NDMP agents, the web consoles of backup products with known pre-auth bugs (NAKIVO, Commvault, Arcserve, Veeam
Enterprise Manager) and backup agent / media server ports (NetBackup, Bacula / Bareos, IBM Spectrum Protect)."""
from __future__ import annotations

import asyncio
import html
import re
import socket
import ssl
import struct

from . import __version__
from . import _core as core
from . import _http as http

# (port, product, tls, title regex) for web consoles
CONSOLES = [
    (9443, "Veeam Backup Enterprise Manager", True, r"Veeam Backup Enterprise Manager|Veeam Backup &amp; Replication Enterprise",
     "CVE-2024-29849 (authentication bypass, fixed in 12.1.2.172)"),
    (1280, "Veeam Service Provider Console", True, r"Veeam Service Provider Console|Veeam Availability Console", ""),
    (4443, "NAKIVO Backup & Replication", True, r"NAKIVO", "CVE-2024-48248 (unauthenticated file read, exploited in the wild)"),
    (443, "Commvault Command Center", True, r"Command Center|Commvault", "CVE-2025-34028 (pre-authentication code execution, exploited in the wild)"),
    (8014, "Arcserve UDP Console", False, r"Arcserve", "CVE-2023-26258 (authentication bypass)"),
    (8015, "Arcserve UDP Console", True, r"Arcserve", "CVE-2023-26258 (authentication bypass)"),
]
CONSOLE_PATHS = {443: "/commandcenter/"}
# ports that identify a product on their own (all of a group must be open unless noted)
AGENT_PORTS = [("Veritas NetBackup", (1556, 13724, 13782), 1), ("Bacula / Bareos", (9101, 9102, 9103), 1),
               ("IBM Spectrum Protect", (1500,), 1), ("Commvault CommServe / client", (8400, 8403), 2)]
VEEAM_PORTS = (9392, 9401, 9419, 6160, 6162)


def connect(host: str, port: int, timeout: float, tls: bool = False):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=host)
    return s


def is_open(host: str, port: int, timeout: float) -> bool:
    try:
        connect(host, port, timeout).close()
        return True
    except OSError:
        return False


def recv_line(s) -> str:
    b = b""
    while not b.endswith(b"\n") and len(b) < 4096:
        ch = s.recv(1)
        if not ch:
            break
        b += ch
    return b.decode("utf-8", "replace").rstrip("\r\n")


def rsync_greeting(s) -> str:
    g = recv_line(s)
    if not g.startswith("@RSYNCD:"):
        raise ValueError("not an rsync daemon")
    s.sendall(b"@RSYNCD: %s\n" % g.split()[1].encode())
    return g


def rsync_modules(host: str, timeout: float, limit: int = 50) -> tuple[str, list] | None:
    """-> (protocol, [(module, comment)]) from the daemon's module list, None when 873 is no rsync daemon."""
    try:
        with connect(host, 873, timeout) as s:
            g = rsync_greeting(s)
            s.sendall(b"\n")
            mods = []
            while len(mods) < limit:
                ln = recv_line(s)
                if not ln or ln.startswith("@RSYNCD: EXIT") or ln.startswith("@ERROR"):
                    break
                name, _, comment = ln.partition("\t")
                mods.append((name.strip(), comment.strip()))
            return g.split()[1], mods
    except (OSError, ValueError, IndexError):
        return None


def rsync_access(host: str, module: str, timeout: float) -> str:
    """'anonymous', 'password', 'denied: ...' or 'error'. Stops right after the daemon's answer to the module name."""
    try:
        with connect(host, 873, timeout) as s:
            rsync_greeting(s)
            s.sendall(module.encode() + b"\n")
            while True:
                ln = recv_line(s)
                if ln.startswith("@RSYNCD: OK"):
                    return "anonymous"
                if ln.startswith("@RSYNCD: AUTHREQD"):
                    return "password"
                if ln.startswith("@ERROR"):
                    return "denied: " + ln[7:].strip()
                if not ln:
                    return "error"
    except (OSError, ValueError, IndexError):
        return "error"


def ndmp_banner(host: str, port: int, timeout: float) -> dict | None:
    """NDMP agents send NDMP_NOTIFY_CONNECTION_STATUS (0x502) as soon as the TCP connection opens."""
    try:
        with connect(host, port, timeout) as s:
            data = b""
            while len(data) < 4:
                ch = s.recv(4 - len(data))
                if not ch:
                    return None
                data += ch
            n = struct.unpack(">I", data)[0] & 0x7FFFFFFF
            if not 24 <= n <= 4096:
                return None
            msg = b""
            while len(msg) < n:
                ch = s.recv(n - len(msg))
                if not ch:
                    break
                msg += ch
    except OSError:
        return None
    if len(msg) < 32 or struct.unpack_from(">I", msg, 12)[0] != 0x502:
        return None
    reason, version = struct.unpack_from(">II", msg, 24)
    text = ""
    if len(msg) >= 36:
        ln = struct.unpack_from(">I", msg, 32)[0]
        text = msg[36:36 + ln].decode("latin-1", "replace")
    return {"version": version, "status": {0: "connected", 1: "shutdown", 2: "refused"}.get(reason, str(reason)), "text": text}


def web_title(host: str, port: int, tls: bool, path: str, timeout: float) -> str | None:
    try:
        r = http.request(host, port, path, tls=tls, timeout=timeout)
    except (OSError, ValueError):
        return None
    m = re.search(r"<title>([^<]*)</title>", r.text, re.I)
    return html.unescape(m.group(1)).strip() if m else ""


def tls_subject(host: str, port: int, timeout: float) -> str:
    try:
        with connect(host, port, timeout, tls=True) as s:
            der = s.getpeercert(binary_form=True) or b""
    except (OSError, ssl.SSLError):
        return ""
    m = re.search(rb"Veeam[ -~]{0,60}", der)
    return m.group(0).decode() if m else ""


def probe(host: str, args) -> list:
    t, rows = args.timeout, []
    skip = set(args.skip or [])
    if "rsync" not in skip:
        r = rsync_modules(host, t)
        if r:
            proto, mods = r
            for name, comment in mods[:args.max_modules]:
                access = rsync_access(host, name, t) if not args.no_module_check else ""
                rows.append({"host": host, "port": 873, "product": "rsync daemon", "service": "rsync", "item": name,
                             "access": access, "detail": comment, "protocol": proto})
            if not mods:
                rows.append({"host": host, "port": 873, "product": "rsync daemon", "service": "rsync", "item": "",
                             "access": "", "detail": "module list empty (unlisted modules may still exist)", "protocol": proto})
    if "veeam" not in skip:
        open_ports = [p for p in VEEAM_PORTS if is_open(host, p, t)]
        if 9392 in open_ports or 9401 in open_ports:
            cn = tls_subject(host, 9401, t) if 9401 in open_ports else ""
            rows.append({"host": host, "port": 9401 if 9401 in open_ports else 9392, "product": "Veeam Backup & Replication",
                         "service": "veeam", "item": ", ".join(map(str, open_ports)), "access": "",
                         "detail": ("certificate: " + cn) if cn else "service ports open"})
    if "ndmp" not in skip:
        n = ndmp_banner(host, 10000, t)
        if n:
            rows.append({"host": host, "port": 10000, "product": "NDMP agent", "service": "ndmp", "item": "NDMP v%d" % n["version"],
                         "access": n["status"], "detail": n["text"]})
    if "consoles" not in skip:
        for port, product, tls, rx, cve in CONSOLES:
            title = web_title(host, port, tls, CONSOLE_PATHS.get(port, "/"), t)
            if title and re.search(rx, title, re.I):
                rows.append({"host": host, "port": port, "product": product, "service": "console", "item": title, "access": "",
                             "detail": cve})
    if "agents" not in skip:
        for product, ports, need in AGENT_PORTS:
            op = [p for p in ports if is_open(host, p, min(t, 3))]
            if len(op) >= need:
                rows.append({"host": host, "port": op[0], "product": product, "service": "agent", "item": ", ".join(map(str, op)),
                             "access": "", "detail": "identified by port"})
    return rows


def findings(rows: list) -> list[core.Finding]:
    out = []
    by_host = {}
    for r in rows:
        by_host.setdefault((r["host"], r["service"]), []).append(r)
    for (host, service), rs in sorted(by_host.items()):
        if service == "rsync":
            anon = [r["item"] for r in rs if r["access"] == "anonymous"]
            listed = [r["item"] for r in rs if r["item"]]
            if anon:
                out.append(core.Finding(host, 873, "backup-rsync-anonymous", "rsync modules readable without a password: %s" % ", ".join(anon),
                                        "high", "The rsync daemon accepts these modules without authentication (%s). Anyone on the "
                                        "network can download them with 'rsync -av rsync://%s/%s/ .' — backup modules typically hold "
                                        "database dumps, configuration and password files." % (
                                            "; ".join("%s: %s" % (r["item"], r["detail"]) for r in rs if r["access"] == "anonymous"), host, anon[0]),
                                        {"modules": anon, "all_modules": listed},
                                        "Set 'auth users' and a 'secrets file' on every module, 'hosts allow' to the backup "
                                        "clients, and 'list = no' for modules nobody needs to see."))
            elif listed:
                out.append(core.Finding(host, 873, "backup-rsync-listing", "rsync daemon lists its modules: %s" % ", ".join(listed), "low",
                                        "Every module asks for a password, but the module names and comments are public, and rsync "
                                        "passwords are often weak and never locked out.", {"modules": listed},
                                        "Set 'list = no' and 'hosts allow' on the modules; use strong secrets."))
        elif service == "veeam":
            r = rs[0]
            out.append(core.Finding(host, r["port"], "backup-veeam-exposed", "Veeam Backup & Replication service reachable (%s)" % r["item"], "high",
                                    "The Veeam Backup Service (9401) / Veeam Backup Server (9392) ports answer from here. They carried "
                                    "CVE-2023-27532 (stored credentials readable without authentication), CVE-2024-40711 (remote code "
                                    "execution without credentials, fixed in 12.2.0.334) and CVE-2025-23120 (code execution for any "
                                    "domain user, fixed in 12.3.1.1139); ransomware operators go for Veeam first to steal the "
                                    "credentials and delete the backups. %s" % r["detail"], {"ports": r["item"], "detail": r["detail"]},
                                    "Allow these ports only from the Veeam console, proxies and repositories; keep the server on the "
                                    "latest build (12.3.1 or later), out of the production domain, with MFA on the console."))
        elif service == "ndmp":
            r = rs[0]
            out.append(core.Finding(host, 10000, "backup-ndmp-exposed", "NDMP agent answers (%s)" % (r["detail"] or r["item"]), "medium",
                                    "An NDMP %s agent accepts connections%s. NDMP agents run with full read access to the host's "
                                    "data (Backup Exec remote agents run as SYSTEM and have had pre-authentication bugs); with the "
                                    "agent password, which is often the default, any client can stream every file." % (
                                        r["item"], " and introduces itself as '%s'" % r["detail"] if r["detail"] else ""),
                                    {"version": r["item"], "banner": r["detail"]},
                                    "Restrict TCP 10000 to the media server, and set a unique NDMP password on the agent."))
        elif service == "console":
            for r in rs:
                out.append(core.Finding(host, r["port"], "backup-console-exposed", "%s reachable" % r["product"], "medium",
                                        "The management console of %s answers here (title '%s').%s Whoever controls the backup "
                                        "console can read every backup and delete them all." % (
                                            r["product"], r["item"], " Known bug: %s — check the installed version." % r["detail"] if r["detail"] else ""),
                                        {"title": r["item"], "known_issues": r["detail"]},
                                        "Expose the console only to the backup administrators (jump host / management VLAN) "
                                        "and keep it on the latest release."))
        elif service == "agent":
            for r in rs:
                out.append(core.Finding(host, r["port"], "backup-agent-ports", "%s ports reachable (%s)" % (r["product"], r["item"]), "low",
                                        "Backup agent / media-server ports of %s are open to this network. Backup agents run with "
                                        "full read access; their protocols have had authentication bypasses." % r["product"],
                                        {"ports": r["item"]}, "Allow agent ports only from the backup / media servers."))
    return out


async def run(args) -> int:
    targets = core.build_targets(args, services=("rsync", "ndmp", "veeam"), ports=(873, 10000, 9392, 9401, 4443, 9443, 1556, 9102))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("backupexposure", __version__, targets=len(hosts))
    core.info("backupexposure: %d host(s)" % len(hosts), args.quiet)
    found = await core.run_all(hosts, lambda h: asyncio.to_thread(probe, h, args), args.concurrency, args.rate, not args.quiet, "hosts")
    rows = [r for rs in found if rs for r in rs]
    report.findings = findings(rows)
    report.results = sorted(rows, key=lambda r: (r["host"], r["port"], r["item"]))
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("product", "PRODUCT"), ("item", "MODULE / PORTS"), ("access", "ACCESS"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("backupexposure", "Find backup infrastructure reachable from the user network without credentials: rsync "
                         "modules anyone can read, Veeam service ports, NDMP agents, backup consoles with known pre-auth bugs, "
                         "agent and media-server ports.", __version__,
                         epilog="examples:\n  backupexposure 10.0.0.0/24\n  backupexposure --from portprobe.json -o backup.json\n"
                                "  backupexposure 10.0.5.20 --skip consoles,agents")
    g = p.add_argument_group("checks")
    g.add_argument("--skip", type=lambda s: [x.strip() for x in s.split(",") if x.strip()],
                   help="skip check groups: rsync, veeam, ndmp, consoles, agents")
    g.add_argument("--max-modules", type=int, default=30, help="rsync modules checked per daemon (default %(default)s)")
    g.add_argument("--no-module-check", action="store_true", help="list rsync modules without asking for each one")
    p.set_defaults(concurrency=32, timeout=4.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
