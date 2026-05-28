\
\
\
   

NVD_CPE_VENDOR_PRODUCT = {
    "apache": ("apache", "http_server"),
    "httpd": ("apache", "http_server"),
    "nginx": ("nginx", "nginx"),
    "openssh": ("openbsd", "openssh"),
    "ssh": ("openbsd", "openssh"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "postgres": ("postgresql", "postgresql"),
    "php": ("php", "php"),
    "tomcat": ("apache", "tomcat"),
    "samba": ("samba", "samba"),
    "openssl": ("openssl", "openssl"),
    "redis": ("redis", "redis"),
    "unrealircd": ("unrealircd", "unrealircd"),
    "distcc": ("distcc", "distcc"),
    "postfix": ("postfix", "postfix"),
}


def nvd_cpe_string(product: str, version: str) -> str:
                                         
    key = (product or "").lower().strip()
    pair = NVD_CPE_VENDOR_PRODUCT.get(key)
    if not pair or not version:
        return ""
    vendor, prod = pair
    ver = str(version).strip()
    base = ver.split("-")[0].split("+")[0].split("~")[0]
    if key == "openssh":
        m = __import__("re").match(r"(\d+\.\d+)([pP]\d+)?", base)
        if m:
            p = (m.group(2) or "").lower()
            if p:
                return f"cpe:2.3:a:{vendor}:{prod}:{m.group(1)}:{p}:*:*:*:*:*:*"
            return f"cpe:2.3:a:{vendor}:{prod}:{m.group(1)}:*:*:*:*:*:*:*"
    return f"cpe:2.3:a:{vendor}:{prod}:{base}:*:*:*:*:*:*:*"
