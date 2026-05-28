import re
from fingerprint import fingerprint_from_bytes
from .well_known_ports import service_by_port


_INVALID_PRODUCT_NAMES = frozenset({
    "version", "protocol", "daemon", "service", "unknown", "http", "https",
    "ok", "tcp", "udp", "tls", "ssl", "smtp", "ftp", "pop3", "imap", "ssh",
    "the", "and", "for", "ready", "authentication", "microsoft", "windows",
    "server", "client", "open", "closed", "error", "welcome", "esmtp",
    "rfb", "003", "irc", "notice", "auth", "closing", "link",
})


def is_valid_product_name(name):
    if not name:
        return False
    n = name.strip().strip("-_")
    if len(n) < 2 or len(n) > 48:
        return False
    low = n.lower()
    if low in _INVALID_PRODUCT_NAMES:
        return False
    if re.fullmatch(r"[\d.]+", n):
        return False
    if not re.search(r"[a-zA-Z]", n):
        return False
    return True


def format_product_name(name):
    known = {
        "openssh": "OpenSSH",
        "nginx": "nginx",
        "apache": "Apache",
        "httpd": "Apache httpd",
        "mysql": "MySQL",
        "mariadb": "MariaDB",
        "postgresql": "PostgreSQL",
        "postgres": "PostgreSQL",
        "mongodb": "MongoDB",
        "redis": "Redis",
        "vsftpd": "vsftpd",
        "proftpd": "ProFTPD",
        "samba": "Samba",
        "unrealircd": "UnrealIRCd",
        "microsoft-iis": "Microsoft IIS",
        "microsoft-httpapi": "Microsoft HTTPAPI",
        "microsoft-ds": "Microsoft-DS",
        "vmware": "VMware",
        "elasticsearch": "Elasticsearch",
        "memcached": "memcached",
        "vnc": "VNC",
        "tomcat": "Apache Tomcat",
        "distccd": "DistCC",
        "bind": "BIND",
        "rpcbind": "RPCBind",
        "rpc": "RPCBind",
        "druby": "Ruby DRb",
    }
    low = name.lower().strip()
    for key, label in known.items():
        if key in low.replace(" ", "").replace("-", ""):
            return label
    if " " in name.strip():
        first = name.strip().split()[0]
        if is_valid_product_name(first):
            return format_product_name(first)
    return name.strip()


def extract_service_from_banner(text):
    if not text:
        return None

    lower = text.lower()

    keyword_hits = (
        ("vmware", "VMware"),
        ("openssh", "OpenSSH"),
        ("mariadb", "MariaDB"),
        ("mysql", "MySQL"),
        ("postgresql", "PostgreSQL"),
        ("mongodb", "MongoDB"),
        ("elasticsearch", "Elasticsearch"),
        ("memcached", "memcached"),
        ("microsoft-iis", "Microsoft IIS"),
        ("microsoft-httpapi", "Microsoft HTTPAPI"),
        ("microsoft-ds", "Microsoft-DS"),
        ("microsoft-windows", "Microsoft Windows"),
        ("vsftpd", "vsftpd"),
        ("proftpd", "ProFTPD"),
        ("postfix", "Postfix"),
        ("exim", "Exim"),
        ("nginx", "nginx"),
        ("apache-coyote", "Apache Tomcat"),
        ("apache", "Apache"),
        ("samba", "Samba"),
        ("unrealircd", "UnrealIRCd"),
        ("redis", "Redis"),
        ("distcc", "DistCC"),
        ("bind", "BIND"),
        ("vnc", "VNC"),
        ("rpcbind", "RPCBind"),
        ("ruby", "Ruby DRb"),
        ("druby", "Ruby DRb"),
        ("drb", "Ruby DRb"),
    )
    for key, label in keyword_hits:
        if key in lower:
            return label

    if "irc" in lower and ("metasploitable" in lower or "unreal" in lower):
        return "UnrealIRCd"

    patterns = [
        r"SSH-[\d.]+-([A-Za-z][A-Za-z0-9_-]+)",
        r"Server:\s*([A-Za-z][A-Za-z0-9.+_-]+)",
        r"220\s+([A-Za-z][A-Za-z0-9][^\r\n|:]{1,55}?)(?:\s+Version\s+[\d.]+|,|\||$)",
        r"([A-Za-z][A-Za-z0-9][A-Za-z0-9 .-]{0,40}?)\s+[Vv]ersion\s+[\d.]+",
        r"(?:^|\|\s*)220[- ]([^\r\n|]{2,60}?)(?:\s+(?:FTP|ESMTP|Postfix|ready))(?:\s|\||$)",
        r"([A-Za-z][A-Za-z0-9][A-Za-z0-9._-]+)/(\d+[\d.]*)",
        r"([A-Za-z][A-Za-z0-9]{2,})[_-](\d+[\d.pP]*)",
        r"RFB\s+(\d{3})\.(\d{3})",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if not m:
            continue
        candidate = m.group(1).strip().rstrip(".,;:")
        if is_valid_product_name(candidate):
            return format_product_name(candidate)

    if lower.startswith("http/"):
        return "HTTP"
    if text.startswith("+OK"):
        return "POP3"
    if "* OK" in text:
        return "IMAP"
    if text.startswith("220"):
        return "SMTP"
    if lower.startswith("rfb "):
        return "VNC"

    return None


def service_identify(port, banner, raw=b""):
                                         
    name = ""

    if banner:
        text = banner.strip()
        from_banner = extract_service_from_banner(text)
        if from_banner:
            name = from_banner
        elif text.startswith("["):
            label = text[1:].split("]")[0].strip()
            if label:
                name = format_product_name(label)

    if not name and raw:
        fp = fingerprint_from_bytes(raw, port=port)
        if fp:
            name = fp

    if not name:
        name = service_by_port(port)

    return name or ""
