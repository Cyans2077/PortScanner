\
\
   
from __future__ import annotations

import re
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from fingerprint.version_hints import extract_version_hints
from probes.tcp import _SMB_NEGOTIATE as _SMB1_NEGOTIATE


@dataclass(frozen=True)
class SoftwareIdentity:
                                
    product: str                           
    version: str                     
    ecosystem: str                                                          
    osv_name: str                           
    debian_binary: str                      
    method: str                             


_PRODUCT_META = {
    "openssh": ("openssh", "openssh"),
    "apache": ("apache2", "apache2"),
    "httpd": ("apache2", "apache2"),
    "nginx": ("nginx", "nginx"),
    "vsftpd": ("vsftpd", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "mysql": ("mysql-8.0", "mysql-server-8.0"),           
    "mariadb": ("mariadb-10.5", "mariadb-server"),
    "postgresql": ("postgresql-13", "postgresql-13"),
    "postgres": ("postgresql-13", "postgresql-13"),
    "php": ("php", "php"),
    "tomcat": ("tomcat", "tomcat"),
    "samba": ("samba", "samba"),
    "openssl": ("openssl", "openssl"),
    "redis": ("redis", "redis"),
    "unrealircd": ("unrealircd", None),
    "distcc": ("distcc", "distcc"),
    "postfix": ("postfix", "postfix"),
    "bind": ("bind9", "bind9"),
}

_HINT_PRODUCTS = frozenset(_PRODUCT_META.keys())


def _valid_version(ver: str) -> bool:
    if not ver or len(ver) > 48:
        return False
    if re.match(r"^[0-9]{2}[A-Z][0-9]{2}$", ver):
        return False
    return bool(re.match(r"^\d+\.\d+", ver))


def _ecosystem_from_banner(text: str) -> str:
    t = text or ""
    if re.search(r"ubuntu", t, re.I):
        return "Ubuntu"
    if re.search(r"debian", t, re.I):
        return "Debian"
    if re.search(r"red\s*hat|el\d+", t, re.I):
        return "Red Hat"
    return ""


def _merge_debian_version(upstream: str, banner: str) -> str:
                                                        
    m = re.search(
        r"OpenSSH[_/-]" + re.escape(upstream) + r"\s+Debian-(\S+)",
        banner,
        re.I,
    )
    if m:
        return f"{upstream}-{m.group(1)}"
    m = re.search(
        r"Debian-(\S+)",
        banner,
        re.I,
    )
    if m and upstream:
        return f"{upstream}-{m.group(1)}"
    return upstream


def _identity(
    product: str,
    version: str,
    banner: str,
    method: str,
    ecosystem: str = "",
) -> Optional[SoftwareIdentity]:
    if not _valid_version(version):
        return None
    product = product.lower().strip()
    meta = _PRODUCT_META.get(product)
    if not meta:
        return None
    osv_name, deb = meta
    eco = ecosystem or _ecosystem_from_banner(banner)
    if product == "openssh" and eco in ("Debian", "Ubuntu"):
        version = _merge_debian_version(version.split("-")[0], banner)
    if product in ("apache", "httpd") and eco in ("Debian", "Ubuntu"):
        m = re.search(r"\((?:Debian|Ubuntu)[^)]*/([^;)]+)\)", banner, re.I)
        if m:
            version = f"{version}-{m.group(1).strip()}" if "-" not in version else version
    if product == "mysql":
        major = version.split(".")[0]
        osv_name = f"mysql-{major}.0" if major.isdigit() else "mysql-8.0"
        deb = f"mysql-server-{major}.0" if major.isdigit() else "mysql-server-8.0"
    if product in ("postgresql", "postgres"):
        parts = version.split(".")
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            osv_name = f"postgresql-{parts[0]}"
            deb = f"postgresql-{parts[0]}"
        elif parts[0].isdigit():
            osv_name = f"postgresql-{parts[0]}"
            deb = f"postgresql-{parts[0]}"
    return SoftwareIdentity(
        product=product,
        version=version,
        ecosystem=eco,
        osv_name=osv_name,
        debian_binary=deb or "",
        method=method,
    )


def _parse_openssh(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"SSH-2\.0-OpenSSH[_/-](\d+[\d.pP]+(?:-\S+)?)", banner, re.I)
    if not m:
        return None
    ver = m.group(1)
    base = re.match(r"(\d+[\d.pP]+)", ver)
    if not base:
        return None
    return _identity("openssh", base.group(1), banner, "ssh-banner")


def _parse_apache(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"Server:\s*Apache/([\d.]+)", banner, re.I)
    if not m:
        return None
    return _identity("apache", m.group(1), banner, "http-server-header")


def _parse_nginx(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"Server:\s*nginx/([\d.]+)", banner, re.I)
    if not m:
        return None
    return _identity("nginx", m.group(1), banner, "http-server-header")


def _parse_vsftpd(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"vs[fF][Tt][Pp]d\s+([\d.]+)", banner)
    if not m:
        return None
    return _identity("vsftpd", m.group(1), banner, "ftp-banner")


def _parse_proftpd(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"ProFTPD\s+(?:Version\s+)?([\d.]+[a-zA-Z]*)", banner, re.I)
    if not m:
        return None
    return _identity("proftpd", m.group(1), banner, "ftp-banner")


def _parse_mysql_banner(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"([\d.]+[a-zA-Z]?)-MySQL", banner, re.I)
    if not m:
        m = re.search(r"\b(\d+\.\d+\.\d+)[^\d]*mysql", banner, re.I)
    if not m:
        return None
    return _identity("mysql", m.group(1), banner, "mysql-banner")


def _parse_postgresql_banner(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"PostgreSQL\s+([\d.]+(?:beta\d+)?)", banner, re.I)
    if not m:
        return None
    return _identity("postgresql", m.group(1), banner, "pgsql-banner")


def _parse_php(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"PHP/([\d.]+)", banner, re.I)
    if not m:
        return None
    return _identity("php", m.group(1), banner, "http-x-powered-by")


def _parse_tomcat(banner: str) -> Optional[SoftwareIdentity]:
    text = banner or ""
    for pat in (
        r"Apache\s+Tomcat\s*/?\s*([\d.]+)",
        r"Tomcat/([\d.]+)",
        r"Servlet/([\d.]+)",
    ):
        m = re.search(pat, text, re.I)
        if m:
            return _identity("tomcat", m.group(1), banner, "tomcat-banner")
    return None


def _parse_postfix(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"Postfix\s+([\d.]+)", banner, re.I)
    if not m:
        return None
    return _identity("postfix", m.group(1), banner, "smtp-banner")


def _parse_unrealircd(banner: str, port: int = 0) -> Optional[SoftwareIdentity]:
    text = banner or ""
    m = re.search(
        r"Unreal(?:IRCd)?[/\s]+([\d.]+)|Unreal([\d.]+)",
        text,
        re.I,
    )
    if m:
        ver = m.group(1) or m.group(2)
        return _identity("unrealircd", ver, text, "irc-banner")
    if re.search(r"unreal\s*3\.2\.3\.1", text, re.I):
        return _identity("unrealircd", "3.2.3.1", text, "irc-banner")
    return None


def _parse_unrealircd_bytes(raw: bytes, banner: str, port: int = 0) -> Optional[SoftwareIdentity]:
    text = (banner or "") + " " + raw.decode("latin-1", errors="replace")
    if re.search(r"unreal\s*3\.2\.3\.1", text, re.I):
        return _identity("unrealircd", "3.2.3.1", banner, "irc-version-probe")
    m = re.search(r"351[^\n]*[Uu]nreal[^\d]*([\d.]+)", text)
    if m:
        return _identity("unrealircd", m.group(1), banner, "irc-351-reply")
    compact = text.lower().replace(" ", "")
    if "unreal3.2.3.1" in compact:
        return _identity("unrealircd", "3.2.3.1", banner, "irc-version-probe")
    return _parse_unrealircd(banner, port=port)


def _parse_from_hints(banner: str, raw: bytes, port: int) -> List[SoftwareIdentity]:
                                                         
    out: List[SoftwareIdentity] = []
    seen = set()
    hint_text = extract_version_hints(raw, port=port)
    blob = " ".join(x for x in (banner or "", hint_text) if x)
    for m in re.finditer(
        r"\b(" + "|".join(sorted(_HINT_PRODUCTS, key=len, reverse=True)) + r")\s+([\d.]+[a-zA-Z0-9]*)",
        blob,
        re.I,
    ):
        prod = m.group(1).lower()
        ver = m.group(2)
        if prod == "postgres":
            prod = "postgresql"
        hit = _identity(prod, ver, banner, "fingerprint-hint")
        if hit:
            key = (hit.product, hit.version)
            if key not in seen:
                seen.add(key)
                out.append(hit)
    return out


def _parse_redis(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"redis_version:([\d.]+)", banner, re.I)
    if not m:
        m = re.search(r"REDIS_VERSION\s*[:=]\s*([\d.]+)", banner, re.I)
    if not m:
        return None
    return _identity("redis", m.group(1), banner, "redis-info")


def _parse_distcc(banner: str) -> Optional[SoftwareIdentity]:
    m = re.search(r"distcc\s+([\d.]+)", banner, re.I)
    if not m:
        return None
    return _identity("distcc", m.group(1), banner, "distcc-banner")


_BANNER_PARSERS: Tuple[Callable[[str], Optional[SoftwareIdentity]], ...] = (
    _parse_openssh,
    _parse_apache,
    _parse_nginx,
    _parse_vsftpd,
    _parse_proftpd,
    _parse_mysql_banner,
    _parse_postgresql_banner,
    _parse_php,
    _parse_tomcat,
    _parse_postfix,
    _parse_redis,
    _parse_distcc,
)


def _tcp_lines(ip: str, port: int, lines: List[bytes], timeout: float) -> bytes:
    buf = b""
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        try:
            buf += s.recv(4096)
        except socket.timeout:
            pass
        for line in lines:
            s.sendall(line)
            try:
                buf += s.recv(4096)
            except socket.timeout:
                pass
        s.close()
    except OSError:
        pass
    return buf


def _probe_http_server(ip: str, port: int, timeout: float) -> bytes:
    host = ip
    req = (
        f"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    ).encode("ascii", errors="replace")
    return _tcp_lines(ip, port, [req], timeout)


def _probe_ftp(ip: str, port: int, timeout: float) -> bytes:
    return _tcp_lines(ip, port, [b"SYST\r\n", b"QUIT\r\n"], timeout)


def _pg_startup_packet(
    user: bytes = b"postgres",
    database: bytes = b"postgres",
    password: Optional[bytes] = None,
) -> bytes:
    params = b"user\x00" + user + b"\x00database\x00" + database + b"\x00"
    if password is not None:
        params += b"password\x00" + password + b"\x00"
    params += b"application_name\x00portscanner\x00"
    body = struct.pack("!I", 196608) + params + b"\x00"
    return struct.pack("!I", len(body) + 4) + body


def _pg_exchange(ip: str, port: int, timeout: float, password: Optional[bytes]) -> bytes:
    msg = _pg_startup_packet(password=password)
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(msg)
        chunks = []
        for _ in range(6):
            try:
                part = s.recv(4096)
                if not part:
                    break
                chunks.append(part)
            except socket.timeout:
                break
        s.close()
        return b"".join(chunks)
    except OSError:
        return b""


def _probe_postgresql(ip: str, port: int, timeout: float) -> bytes:
    best = b""
    for password in (None, b"postgres", b"password", b"root"):
        chunk = _pg_exchange(ip, port, timeout, password)
        if len(chunk) > len(best):
            best = chunk
        if b"server_version" in chunk or b"PostgreSQL" in chunk:
            return chunk
    return best


def _probe_mysql(ip: str, port: int, timeout: float) -> bytes:
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        data = s.recv(512)
        s.close()
        return data
    except OSError:
        return b""


def _probe_smtp(ip: str, port: int, timeout: float) -> bytes:
    return _tcp_lines(ip, port, [b"EHLO scanner\r\n"], timeout)


def _probe_distcc(ip: str, port: int, timeout: float) -> bytes:
    return _tcp_lines(ip, port, [b"VERSION\r\n"], timeout)


_IRC_PROBE_LOCK = threading.Lock()


def _probe_irc_version(ip: str, port: int, timeout: float) -> bytes:
    with _IRC_PROBE_LOCK:
        time.sleep(0.35)
        buf = b""
        try:
            s = socket.create_connection((ip, port), timeout=timeout)
            s.settimeout(timeout)
            try:
                buf += s.recv(4096)
            except socket.timeout:
                pass
            time.sleep(0.2)
            s.sendall(b"VERSION\r\n")
            deadline = time.time() + max(timeout, 4.0)
            while time.time() < deadline:
                try:
                    s.settimeout(0.8)
                    part = s.recv(4096)
                    if not part:
                        break
                    buf += part
                    if b"351" in buf or b"Unreal" in buf or b"unreal" in buf.lower():
                        break
                except socket.timeout:
                    if buf:
                        break
            s.close()
        except OSError:
            pass
        return buf


def _probe_smb(ip: str, port: int, timeout: float) -> bytes:
    smb2 = (
        b"\x00\x00\x00\xc0\xfeSMB@\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x1f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x24\x00\x08\x00\x01\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    )
    buf = b""
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        deadline = time.time() + max(timeout, 5.0)
        for pkt in (b"", smb2, _SMB1_NEGOTIATE):
            if time.time() >= deadline:
                break
            try:
                s.settimeout(max(1.0, deadline - time.time()))
                s.sendall(pkt)
                while time.time() < deadline:
                    try:
                        s.settimeout(0.6)
                        part = s.recv(8192)
                        if not part:
                            break
                        buf += part
                    except socket.timeout:
                        break
            except OSError:
                break
        s.close()
    except OSError:
        pass
    return buf


def _probe_redis(ip: str, port: int, timeout: float) -> bytes:
    return _tcp_lines(ip, port, [b"INFO\r\n", b"QUIT\r\n"], timeout)


def _parse_samba_smb(raw: bytes, banner: str) -> Optional[SoftwareIdentity]:
    if not raw:
        return None
    m = re.search(rb"Samba (\d+\.\d+(?:\.\d+)?)", raw)
    if m:
        ver = m.group(1).decode("ascii", errors="replace")
        return _identity("samba", ver, banner, "smb-negotiate")
    return None


def _parse_mysql_handshake(raw: bytes) -> Optional[SoftwareIdentity]:
    if len(raw) < 5:
        return None
    if raw[4] == 0x0A:
        nul = raw.find(b"\x00", 5)
        if nul >= 5:
            ver = raw[5:nul].decode("utf-8", errors="replace")
            m = re.match(r"(\d+\.\d+(?:\.\d+)?[a-zA-Z]?\d*)", ver)
            if m:
                return _identity("mysql", m.group(1), ver, "mysql-handshake")
    m = re.search(rb"\x0a([\d]+(?:\.[\d]+)*[a-zA-Z]?\d*)\x00", raw)
    if m:
        ver = m.group(1).decode("ascii", errors="ignore")
        if re.match(r"^\d+\.\d+", ver):
            return _identity("mysql", ver, ver, "mysql-handshake-bytes")
    m = re.search(rb"([\d]+\.[\d]+\.[\d]+[a-zA-Z]?\d*)", raw)
    if m and (b"mysql" in raw.lower() or raw[4:5] == b"\xff"):
        ver = m.group(1).decode("ascii", errors="ignore")
        return _identity("mysql", ver, ver, "mysql-raw-version")
    return None


def _parse_postgresql_binary(raw: bytes) -> Optional[SoftwareIdentity]:
    if not raw:
        return None
    pos = 0
    while pos + 5 <= len(raw):
        msg_len = struct.unpack("!I", raw[pos + 1 : pos + 5])[0]
        if msg_len < 4 or pos + 1 + msg_len > len(raw):
            break
        body = raw[pos + 5 : pos + 1 + msg_len]
        if raw[pos : pos + 1] == b"S":
            m = re.search(rb"server_version\x00([\d.]+(?:beta\d+)?)", body, re.I)
            if m:
                ver = m.group(1).decode("ascii", errors="ignore")
                return _identity("postgresql", ver, ver, "pgsql-parameterstatus")
        pos += 1 + msg_len
    m = re.search(rb"server_version\x00([\d.]+(?:beta\d+)?)", raw, re.I)
    if m:
        ver = m.group(1).decode("ascii", errors="ignore")
        return _identity("postgresql", ver, ver, "pgsql-server-version")
    m = re.search(rb"PostgreSQL\s+([\d.]+(?:beta\d+)?)", raw, re.I)
    if m:
        ver = m.group(1).decode("ascii", errors="ignore")
        return _identity("postgresql", ver, ver, "pgsql-error-msg")
    text = raw.decode("utf-8", errors="replace")
    hit = _parse_postgresql_banner(text)
    if hit:
        return hit
    text = raw.decode("latin-1", errors="replace")
    return _parse_postgresql_banner(text)


def _parse_from_bytes(raw: bytes, banner: str) -> Optional[SoftwareIdentity]:
    text = (banner or "") + " " + raw.decode("latin-1", errors="replace")
    for fn in _BANNER_PARSERS:
        hit = fn(text)
        if hit:
            return hit
    return None


_PORT_PROBE_CHAIN = {
    21: lambda ip, t: [_probe_ftp(ip, 21, t)],
    22: lambda ip, t: [],                                  
    25: lambda ip, t: [_probe_smtp(ip, 25, t)],
    80: lambda ip, t: [_probe_http_server(ip, 80, t)],
    443: lambda ip, t: [_probe_http_server(ip, 443, t)],
    8080: lambda ip, t: [_probe_http_server(ip, 8080, t)],
    8180: lambda ip, t: [_probe_http_server(ip, 8180, t)],
    3306: lambda ip, t: [_probe_mysql(ip, 3306, t)],
    5432: lambda ip, t: [_probe_postgresql(ip, 5432, t)],
    3632: lambda ip, t: [_probe_distcc(ip, 3632, t)],
    6667: lambda ip, t: [_probe_irc_version(ip, 6667, t)],
    6697: lambda ip, t: [_probe_irc_version(ip, 6697, t)],
    2121: lambda ip, t: [_probe_ftp(ip, 2121, t)],
    445: lambda ip, t: [_probe_smb(ip, 445, t)],
    139: lambda ip, t: [_probe_smb(ip, 139, t)],
    6379: lambda ip, t: [_probe_redis(ip, 6379, t)],
}


def _is_irc_port(port: int) -> bool:
    return 6660 <= port <= 6670 or 6697 <= port <= 7000


def resolve_software_identities(
    ip: str,
    port: int,
    service: str,
    banner: str,
    raw: bytes = b"",
    timeout: float = 4.0,
) -> List[SoftwareIdentity]:
\
\
\
       
    if not ip:
        return []

    found: List[SoftwareIdentity] = []
    seen = set()

    def add(hit: Optional[SoftwareIdentity]) -> None:
        if not hit:
            return
        key = (hit.product, hit.version, hit.ecosystem)
        if key in seen:
            return
        seen.add(key)
        found.append(hit)

    text = banner or ""
    for fn in _BANNER_PARSERS:
        add(fn(text))
    add(_parse_unrealircd(text, port=port))
    if raw:
        add(_parse_tomcat(text + " " + raw.decode("latin-1", errors="replace")))

    for hint in _parse_from_hints(text, raw, port):
        add(hint)

    if raw:
        add(_parse_mysql_handshake(raw))
        add(_parse_postgresql_binary(raw))
        if _is_irc_port(port):
            add(_parse_unrealircd_bytes(raw, text, port=port))
        for fn in _BANNER_PARSERS:
            add(fn(text + " " + raw.decode("latin-1", errors="replace")))
        hit = _parse_from_bytes(raw, text)
        add(hit)

    def _has_product(key: str) -> bool:
        return any(i.product == key for i in found)

    probe_chunks: List[bytes] = []
    probe_timeout = timeout
    if port in (3306, 5432, 445, 139, 2121, 3632, 6667, 6697, 8180, 25):
        probe_timeout = max(timeout, 5.0)

    need_probe = not found
    if port == 5432 and not _has_product("postgresql"):
        need_probe = True
    if port in (445, 139) and not _has_product("samba"):
        need_probe = True
    if port == 3632 and not _has_product("distcc"):
        need_probe = True
    if _is_irc_port(port) and not _has_product("unrealircd"):
        need_probe = True

    if need_probe:
        factory = _PORT_PROBE_CHAIN.get(port)
        if factory:
            probe_chunks.extend(factory(ip, probe_timeout))
        elif port in (443, 8443):
            probe_chunks.append(_probe_http_server(ip, port, probe_timeout))
        elif _is_irc_port(port):
            probe_chunks.append(_probe_irc_version(ip, port, probe_timeout))
        elif port >= 1024 and port not in (3306, 5432, 445, 139):
            probe_chunks.append(_probe_http_server(ip, port, probe_timeout))

    for extra in probe_chunks:
        if port == 3306 and extra:
            add(_parse_mysql_handshake(extra))
        if port == 5432 and extra:
            add(_parse_postgresql_binary(extra))
        if port in (445, 139) and extra:
            add(_parse_samba_smb(extra, text))
        if _is_irc_port(port):
            add(_parse_unrealircd_bytes(extra, text, port=port))
        add(_parse_from_bytes(extra, text))
        add(_parse_tomcat(text + " " + extra.decode("latin-1", errors="replace")))

    return found
