\
\
\
\
\
\
   
import ipaddress
import re
import socket
import struct


def _finding(vuln_id, desc, severity, match, source="plugin"):
    return {
        "port": 0,
        "service": "",
        "vuln_id": vuln_id,
        "desc": desc[:120],
        "severity": severity,
        "match": match[:200],
        "source": source,
    }


def _tcp_exchange(ip, port, send_lines, timeout=4.0, read_after=4096):
                                         
    chunks = []
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        try:
            s.setblocking(False)
            while True:
                try:
                    part = s.recv(2048)
                    if not part:
                        break
                    chunks.append(part)
                    if sum(len(c) for c in chunks) >= read_after:
                        break
                except BlockingIOError:
                    break
        except OSError:
            pass
        s.setblocking(True)
        s.settimeout(timeout)
        for line in send_lines:
            if isinstance(line, str):
                line = line.encode("latin-1", errors="replace")
            s.sendall(line)
            try:
                part = s.recv(read_after)
                if part:
                    chunks.append(part)
            except socket.timeout:
                pass
        s.close()
    except OSError:
        return b""
    return b"".join(chunks)


def _port_open(ip, port, timeout=2.0):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        ok = s.connect_ex((ip, port)) == 0
        s.close()
        return ok
    except OSError:
        return False


def _pg_version_probe(ip, port, timeout=4.0):
                                                   
    params = b"user\x00scanner\x00database\x00postgres\x00application_name\x00scan\x00"
    body = struct.pack("!I", 196608) + params + b"\x00"
    msg = struct.pack("!I", len(body) + 4) + body
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(msg)
        data = s.recv(4096)
        s.close()
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace")
    m = re.search(r"PostgreSQL\s+([\d.]+(?:beta\d+)?)", text, re.I)
    if m:
        return m.group(1)
    m = re.search(r"server_version[^\d]*([\d.]+)", text, re.I)
    if m:
        return m.group(1)
    return ""


def check_vsftpd_backdoor(ip, port, service, banner, raw, timeout):
    if port != 21:
        return []
    bl = (banner or "").lower()
    if "vsftpd" not in bl and "vsftp" not in bl:
        return []
    findings = []
    backdoor_port_open = False
    try:
        s = socket.create_connection((ip, 21), timeout=timeout)
        s.settimeout(timeout)
        try:
            s.recv(2048)
        except socket.timeout:
            pass
        s.sendall(b"USER security:)\r\n")
        try:
            s.recv(2048)
        except socket.timeout:
            pass
        s.close()
        backdoor_port_open = _port_open(ip, 6200, timeout=min(timeout, 3.0))
    except OSError:
        pass

    if backdoor_port_open:
        findings.append(_finding(
            "CVE-2011-2523",
            "vsftpd 2.3.4 backdoor: smiley USER triggers shell on port 6200",
            "critical",
            "probe USER ':)' then TCP 6200 open (behavioral)",
        ))
    elif "2.3.4" in bl:
        findings.append(_finding(
            "CVE-2011-2523",
            "vsFTPd 2.3.4 — publicly backdoored distribution (verify on 6200)",
            "critical",
            "banner vsFTPd 2.3.4",
        ))
    return findings


def is_lab_network(ip: str) -> bool:
                                     
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    if addr.is_loopback or addr.is_private or addr.is_link_local:
        return True
    return False


def check_unrealircd_backdoor(ip, port, service, banner, raw, timeout):
    if port not in (
        6667, 6660, 6661, 6662, 6663, 6664, 6665, 6666, 6668, 6669, 6697,
    ):
        return []
    resp = _tcp_exchange(ip, port, [b"VERSION\r\n"], timeout=timeout)
    text = ((banner or "") + " " + resp.decode("latin-1", errors="replace")).lower()
    if "unreal3.2.3.1" in text.replace(" ", ""):
        return [_finding(
            "CVE-2010-2075",
            "UnrealIRCd 3.2.3.1 backdoored tarball (command execution)",
            "critical",
            "VERSION/banner contains Unreal3.2.3.1",
        )]
    if "unrealircd" in text and "3.2.3" in text:
        return [_finding(
            "CVE-2010-2075",
            "UnrealIRCd 3.2.3.x — verify build (known backdoor era)",
            "high",
            "UnrealIRCd 3.2.3 in VERSION response",
        )]
    return []


def check_bind_shell(ip, port, service, banner, raw, timeout):
    if port != 1524:
        return []
    bl = banner or ""
    if re.search(r"root@.*#", bl) or "uid=0" in bl.lower() or "metasploitable" in bl.lower():
        return [_finding(
            "MS2-BINDSHELL-1524",
            "Possible root bind shell / backdoor on port 1524",
            "critical",
            "shell-like banner on 1524",
        )]
    if not is_lab_network(ip):
        return []
    if _port_open(ip, 1524, timeout):
        probe = _tcp_exchange(ip, 1524, [b"id\n"], timeout=timeout)
        pt = probe.decode("latin-1", errors="replace").lower()
        if "uid=" in pt or "root" in pt:
            return [_finding(
                "MS2-BINDSHELL-1524",
                "Root shell response on port 1524",
                "critical",
                "id command returned uid",
            )]
    return []


def check_distcc(ip, port, service, banner, raw, timeout):
    if port != 3632:
        return []
    ver = ""
    m = re.search(r"distcc\s+([\d.]+)", (banner or ""), re.I)
    if m:
        ver = m.group(1)
    if not ver:
        resp = _tcp_exchange(ip, 3632, [b"VERSION\r\n"], timeout=timeout)
        m = re.search(r"(\d+\.\d+(?:\.\d+)?)", resp.decode("latin-1", errors="replace"))
        if m:
            ver = m.group(1)
    if not ver:
        return []
    parts = [int(x) for x in ver.split(".") if x.isdigit()]
    if parts and parts[0] <= 3:
        return [_finding(
            "CVE-2004-2687",
            "distcc server allows remote command execution (old versions)",
            "critical",
            f"distcc {ver} — pre-patch branch",
        )]
    return []


def check_postgresql(ip, port, service, banner, raw, timeout):
    if port != 5432:
        return []
    ver = _pg_version_probe(ip, port, timeout)
    if not ver:
        return []
    parts = [int(x) for x in ver.split(".") if x.isdigit()]
    if len(parts) >= 2 and parts[0] == 8 and parts[1] <= 3:
        return [
            _finding(
                "CVE-2010-1169",
                "PostgreSQL 8.3 — privilege/integrity issues in legacy branch",
                "high",
                f"PostgreSQL {ver} (startup probe)",
            ),
            _finding(
                "CVE-2010-3433",
                "PostgreSQL 8.3 — buffer overflow in contribs (legacy)",
                "high",
                f"PostgreSQL {ver} (startup probe)",
            ),
        ]
    return []


def check_tomcat_manager(ip, port, service, banner, raw, timeout):
    if port not in (8080, 8180, 8443):
        return []
    bl = (banner or "").lower()
    if "coyote" not in bl and "tomcat" not in bl and "apache" not in bl:
        req = (
            f"GET /manager/html HTTP/1.0\r\nHost: {ip}\r\n"
            "Connection: close\r\n\r\n"
        )
        resp = _tcp_exchange(ip, port, [req], timeout=timeout)
        bl = resp.decode("latin-1", errors="replace").lower()
    if "tomcat" not in bl and "coyote" not in bl:
        return []
    req = (
        f"GET /manager/html HTTP/1.0\r\nHost: {ip}\r\n"
        "Connection: close\r\n\r\n"
    )
    resp = _tcp_exchange(ip, port, [req], timeout=timeout).decode("latin-1", errors="replace")
    if "401" in resp and "tomcat" in resp.lower():
        return [_finding(
            "CVE-2009-3548",
            "Tomcat /manager exposed — default/weak creds often present",
            "high",
            "HTTP 401 on /manager/html (Tomcat)",
        )]
    if "200" in resp[:20] and "manager" in resp.lower():
        return [_finding(
            "CVE-2009-3548",
            "Tomcat /manager accessible without authentication",
            "critical",
            "HTTP 200 on /manager/html",
        )]
    return []


def check_telnet_cleartext(ip, port, service, banner, raw, timeout):
    if port != 23:
        return []
    return [_finding(
        "CLEARTEXT-TELNET",
        "Telnet transmits credentials in cleartext",
        "medium",
        "port 23/tcp open",
    )]


def check_java_rmi(ip, port, service, banner, raw, timeout):
    if port != 1099:
        return []
    return [_finding(
        "CVE-2011-3554",
        "Java RMI registry — deserialization attack surface",
        "high",
        "port 1099/tcp (RMI registry)",
    )]


def check_smb_null(ip, port, service, banner, raw, timeout):
                                                        
    if port != 445:
        return []
    bl = (banner or "").lower()
    blob = (banner or "") + (raw or b"").decode("latin-1", errors="replace")
    if "samba" in bl or "smb" in bl.lower():
        if "未收到协商" in banner or "no negotiation" in bl:
            return []
        return [_finding(
            "SMB-EXPOSED",
            "SMB service responded — verify signing & null session",
            "medium",
            "smb banner/negotiate response",
        )]
    if raw and b"Samba" in raw:
        return [_finding(
            "SMB-EXPOSED",
            "Samba signature in SMB negotiate response",
            "medium",
            "smb2-negotiate",
        )]
    return []


def check_outdated_openssh(ip, port, service, banner, raw, timeout):
    if port != 22:
        return []
    m = re.search(r"OpenSSH[_/-](\d+[\d.pP]+)", banner or "", re.I)
    if not m:
        return []
    ver = m.group(1)
    parts = re.findall(r"\d+", ver)
    if not parts:
        return []
    major = int(parts[0])
    if major < 7:
        return [_finding(
            "SSH-OUTDATED",
            f"OpenSSH {ver} is end-of-life; numerous public CVEs apply",
            "high",
            f"banner OpenSSH_{ver}",
        )]
    return []


def check_apache_22(ip, port, service, banner, raw, timeout):
    if port not in (80, 443, 8080):
        return []
    m = re.search(r"Apache/(2\.2\.[\d]+)", banner or "", re.I)
    if not m:
        return []
    ver = m.group(1)
    return [_finding(
        "CVE-2011-3192",
        f"Apache httpd {ver} — Range header DoS (Apache Killer class)",
        "high",
        f"Server: Apache/{ver}",
    )]


def check_proftpd_modcopy(ip, port, service, banner, raw, timeout):
    if port not in (21, 2121):
        return []
    m = re.search(r"ProFTPD\s+(?:Version\s+)?(1\.3\.[23][a-z0-9]*)", banner or "", re.I)
    if not m:
        return []
    ver = m.group(1).lower()
    if ver.startswith("1.3.2") or ver.startswith("1.3.3"):
        return [_finding(
            "CVE-2010-4228",
            f"ProFTPD {ver} — mod_copy / 未授权复制类漏洞影响版本",
            "high",
            f"banner ProFTPD {ver}",
        )]
    return []


def check_mysql_legacy(ip, port, service, banner, raw, timeout):
                                               
    if port != 3306:
        return []
    ver = ""
    m = re.search(r"([\d.]+[a-zA-Z]?)\s*[- ]?mysql", banner or "", re.I)
    if m:
        ver = m.group(1)
    if not ver and raw:
        m = re.search(rb"([\d]+\.[\d]+\.[\d]+[a-zA-Z]?\d*)", raw)
        if m:
            ver = m.group(1).decode("ascii", errors="ignore")
    if not ver:
        return []
    parts = [int(x) for x in ver.split(".") if x.isdigit()]
    if len(parts) >= 2 and parts[0] == 5 and parts[1] == 0:
        return [_finding(
            "CVE-2012-2122",
            f"MySQL/MariaDB {ver} — auth bypass class (verify with scanner module)",
            "high",
            f"mysql banner/handshake {ver}",
        )]
    return []


def check_php_legacy(ip, port, service, banner, raw, timeout):
    if port not in (80, 443, 8080, 8180):
        return []
    m = re.search(r"PHP/([45]\.\d+\.\d+)", banner or "", re.I)
    if not m:
        return []
    ver = m.group(1)
    major = int(ver.split(".")[0])
    if major < 7:
        return [_finding(
            "PHP-LEGACY",
            f"PHP {ver} is EOL — pair with OSV/NVD for CVE list",
            "high",
            f"X-Powered-By PHP/{ver}",
        )]
    return []


def check_proftpd_active(ip, port, service, banner, raw, timeout):
    if port not in (21, 2121) or (banner or "").strip():
        return []
    if not is_lab_network(ip):
        return []
    resp = _tcp_exchange(ip, port, [], timeout=min(timeout, 3.0))
    text = resp.decode("latin-1", errors="replace")
    return check_proftpd_modcopy(ip, port, service, text, raw, timeout)


def check_irc_lab_port(ip, port, service, banner, raw, timeout):
                                                          
    if port not in (6667, 6697) or not is_lab_network(ip):
        return []
    hits = check_unrealircd_backdoor(ip, port, service, banner, raw, timeout)
    if hits:
        return hits
    bl = (banner or "").lower()
    if "unreal" in bl or "irc." in bl or "notice auth" in bl:
        return [_finding(
            "CVE-2010-2075",
            "IRC on lab host — UnrealIRCd 3.2.x backdoor era (confirm VERSION)",
            "high",
            f"port {port} irc",
        )]
    return []


def check_vnc_noauth(ip, port, service, banner, raw, timeout):
    if port != 5900:
        return []
    bl = (banner or "").lower()
    if "no authentication" in bl or "security types: 0" in bl.replace(" ", ""):
        return [_finding(
            "VNC-NOAUTH",
            "VNC allows connections without authentication",
            "critical",
            "RFB security type none",
        )]
    probe = _tcp_exchange(ip, 5900, [b""], timeout=min(timeout, 2.5), read_after=64)
    if b"\x01\x01" in probe or b"securityresult:0" in probe.lower():
        return [_finding(
            "VNC-NOAUTH",
            "VNC RFB handshake suggests no authentication required",
            "critical",
            "RFB probe",
        )]
    return []


_PASSIVE_PLUGINS = (
    check_outdated_openssh,
    check_apache_22,
    check_proftpd_modcopy,
    check_php_legacy,
    check_mysql_legacy,
    check_bind_shell,
    check_telnet_cleartext,
)

                
_ACTIVE_PLUGINS = (
    check_vsftpd_backdoor,
    check_unrealircd_backdoor,
    check_irc_lab_port,
    check_proftpd_active,
    check_distcc,
    check_postgresql,
    check_tomcat_manager,
    check_java_rmi,
    check_smb_null,
    check_vnc_noauth,
)


def run_plugins(ip, port, service, banner, raw=b"", timeout=4.0):
    if not ip:
        return []
    merged = []
    seen = set()
    lab = is_lab_network(ip)
    t_passive = min(float(timeout or 4.0), 2.0)
    t_active = min(float(timeout or 4.0), 3.5)

    def _run_group(fns, t):
        for fn in fns:
            try:
                for item in fn(
                    ip, port, service or "", banner or "", raw or b"", t,
                ):
                    vid = item.get("vuln_id", "")
                    if vid and vid not in seen:
                        seen.add(vid)
                        merged.append(item)
            except Exception:
                continue

    _run_group(_PASSIVE_PLUGINS, t_passive)
    if lab:
        _run_group(_ACTIVE_PLUGINS, t_active)

    merged.sort(
        key=lambda x: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(
            x.get("severity", "low"), 0
        ),
        reverse=True,
    )
    return merged[:8]
