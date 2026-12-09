import argparse
import socket
import struct
import threading

from backupexposure import cli

# the dialogue of a real rsync 3.2 daemon (recorded in the lab)
GREETING = b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n"
MODULES = {"dumps": (b"Nightly SQL dumps", b"@RSYNCD: OK\n"), "sysstate": (b"DC system state", b"@RSYNCD: AUTHREQD GAqmCt4DxWo8XS0aA4mRgA\n"),
           "hidden": (b"", b"@ERROR: access denied to hidden from 10.0.0.9 (10.0.0.9)\n")}


def serve(handler):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


def readline(c):
    b = b""
    while not b.endswith(b"\n"):
        ch = c.recv(1)
        if not ch:
            break
        b += ch
    return b.decode().strip()


def rsyncd(c, listed=("dumps", "sysstate")):
    with c:
        c.sendall(GREETING)
        assert readline(c).startswith("@RSYNCD: 31.0")
        mod = readline(c)
        if not mod:
            for m in listed:
                c.sendall(("%-15s\t%s\n" % (m, MODULES[m][0].decode())).encode())
            c.sendall(b"@RSYNCD: EXIT\n")
        else:
            c.sendall(MODULES.get(mod, (b"", b"@ERROR: Unknown module\n"))[1])


def ndmp_agent(c):
    with c:
        text = b"Backup Exec Remote Agent"
        body = struct.pack(">III", 0, 4, len(text)) + text
        msg = struct.pack(">IIIIII", 1, 0, 0, 0x502, 0, 0) + body
        c.sendall(struct.pack(">I", 0x80000000 | len(msg)) + msg)


def redirect(monkeypatch, ports):
    real = socket.create_connection

    def fake(addr, timeout=None):
        if addr[1] not in ports:
            raise ConnectionRefusedError(addr)
        return real(("127.0.0.1", ports[addr[1]]), timeout=timeout)
    monkeypatch.setattr(cli.socket, "create_connection", fake)


def test_rsync_listing_and_access(monkeypatch):
    redirect(monkeypatch, {873: serve(rsyncd)})
    proto, mods = cli.rsync_modules("10.0.0.5", 2)
    assert proto == "31.0" and mods == [("dumps", "Nightly SQL dumps"), ("sysstate", "DC system state")]
    assert cli.rsync_access("10.0.0.5", "dumps", 2) == "anonymous"
    assert cli.rsync_access("10.0.0.5", "sysstate", 2) == "password"
    assert cli.rsync_access("10.0.0.5", "hidden", 2).startswith("denied: access denied")


def test_not_rsync(monkeypatch):
    def http(c):
        with c:
            c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    redirect(monkeypatch, {873: serve(http)})
    assert cli.rsync_modules("10.0.0.5", 2) is None


def test_ndmp(monkeypatch):
    redirect(monkeypatch, {10000: serve(ndmp_agent)})
    assert cli.ndmp_banner("10.0.0.5", 10000, 2) == {"version": 4, "status": "connected", "text": "Backup Exec Remote Agent"}


def test_ndmp_port_is_webmin(monkeypatch):
    def webmin(c):
        with c:
            c.recv(10)
    redirect(monkeypatch, {10000: serve(webmin)})
    assert cli.ndmp_banner("10.0.0.5", 10000, 1) is None


def args(**kw):
    a = argparse.Namespace(timeout=2, skip=[], max_modules=30, no_module_check=False)
    a.__dict__.update(kw)
    return a


def test_probe_and_findings(monkeypatch):
    redirect(monkeypatch, {873: serve(rsyncd), 10000: serve(ndmp_agent), 9401: serve(lambda c: c.close()),
                           9392: serve(lambda c: c.close()), 1556: serve(lambda c: c.close())})
    monkeypatch.setattr(cli, "tls_subject", lambda h, p, t: "Veeam Backup Server Certificate")
    monkeypatch.setattr(cli, "web_title", lambda h, p, tls, path, t: "NAKIVO Backup & Replication" if p == 4443 else None)
    rows = cli.probe("10.0.0.5", args())
    assert [(r["service"], r["item"]) for r in rows] == [("rsync", "dumps"), ("rsync", "sysstate"), ("veeam", "9392, 9401"),
                                                         ("ndmp", "NDMP v4"), ("console", "NAKIVO Backup & Replication"),
                                                         ("agent", "1556")]
    f = {x.check: x for x in cli.findings(rows)}
    assert set(f) == {"backup-rsync-anonymous", "backup-veeam-exposed", "backup-ndmp-exposed", "backup-console-exposed", "backup-agent-ports"}
    assert f["backup-rsync-anonymous"].evidence["modules"] == ["dumps"] and "certificate: Veeam" in f["backup-veeam-exposed"].detail
    assert "CVE-2024-48248" in f["backup-console-exposed"].detail


def test_rsync_all_protected(monkeypatch):
    redirect(monkeypatch, {873: serve(lambda c: rsyncd(c, ("sysstate",)))})
    rows = cli.probe("10.0.0.5", args(skip=["veeam", "ndmp", "consoles", "agents"]))
    assert [x.check for x in cli.findings(rows)] == ["backup-rsync-listing"]


def test_nothing_open(monkeypatch):
    redirect(monkeypatch, {})
    monkeypatch.setattr(cli, "web_title", lambda *a: None)
    assert cli.probe("10.0.0.5", args()) == []
