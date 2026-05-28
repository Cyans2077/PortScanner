import re


def extract_version_hints(raw, port=None):
    if not raw:
        return ""

    hints = []
    seen = set()

    def add(product, version):
        product = (product or "").lower().strip()
        version = (version or "").strip().rstrip(".,;)")
        if not product or not version or len(version) > 32:
            return
        if not re.search(r"\d", version):
            return
        key = (product, version)
        if key in seen:
            return
        seen.add(key)
        hints.append(f"{product} {version}")

    for m in re.finditer(rb"\x0a([\d]+(?:\.[\d]+)*[a-zA-Z]?\d*)\x00", raw):
        ver = m.group(1).decode("ascii", errors="ignore")
        if re.match(r"^[\d]+\.[\d]+", ver):
            add("mysql", ver)
            break

    patterns = [
        (rb"UnrealIRCd[ _-]+([\d.]+)", "unrealircd"),
        (rb"Samba[ _-]+([\d.]+)", "samba"),
        (rb"ProFTPD[ _-]+([\d.]+)", "proftpd"),
        (rb"PostgreSQL[ _-]+([\d.]+)", "postgresql"),
        (rb"server_version\x00([\d.]+)", "postgresql"),
        (rb"distcc[ _-]+([\d.]+)", "distcc"),
        (rb"Tomcat/([\d.]+)", "tomcat"),
        (rb"Apache/([\d.]+)", "apache"),
        (rb"OpenSSH[_/-](\d+[\d.pP]+)", "openssh"),
        (rb"vs[fF][Tt][Pp]d\s+([\d.]+)", "vsftpd"),
        (rb"PHP/([\d.]+)", "php"),
        (rb"([\d.]+)-MariaDB", "mariadb"),
        (rb"([\d.]+)-MySQL", "mysql"),
    ]
    for pat, product in patterns:
        for m in re.finditer(pat, raw, re.IGNORECASE):
            ver = m.group(1)
            if isinstance(ver, bytes):
                ver = ver.decode("ascii", errors="ignore")
            add(product, ver)

    if port in (5900, 5901, 5902) and raw[:3] == b"RFB":
        add("vnc", "3.3")

    for m in re.finditer(rb"[Vv]ersion\s+([\d.]+)", raw):
        if b"vmware" in raw.lower() or b"authentication daemon" in raw.lower():
            add("vmware", m.group(1).decode("ascii", errors="ignore"))
            break

    for m in re.finditer(rb"Windows (?:for Workgroups )?([\d.]+)", raw):
        add("microsoft-ds", m.group(1).decode("ascii", errors="ignore"))
        break

    return " | ".join(hints)
