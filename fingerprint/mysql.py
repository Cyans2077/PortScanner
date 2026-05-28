import re


def detect(raw, port=None):
    if not raw:
        return None
    if len(raw) >= 5 and raw[4] == 0x0A:
        return "MySQL"
    if raw[4:5] == b"\xff" or b"mysql" in raw.lower():
        return "MySQL"
    return None


def extract_version(raw):
    ver = _parse_handshake_version(raw)
    if ver:
        return ver
    m = re.search(rb"\x0a([\d]+(?:\.[\d]+)*[a-zA-Z]?\d*)\x00", raw)
    if m:
        ver = m.group(1).decode("ascii", errors="ignore")
        if re.match(r"^[\d]+\.[\d]+", ver):
            return ver
    return None


def _parse_handshake_version(raw):
    if len(raw) < 6 or raw[4] != 0x0A:
        return None
    end = raw.find(b"\x00", 5)
    if end <= 5:
        return None
    ver = raw[5:end].decode("ascii", errors="ignore")
    if re.match(r"^[\d]+\.[\d]+", ver):
        return ver
    return None


def _parse_error_message(raw):
    idx = raw.find(b"\xff")
    if idx < 0 or idx + 4 >= len(raw):
        return ""
    start = idx + 4
    if start < len(raw) and raw[start:start + 1] == b"#":
        start += 6
    msg = raw[start:].split(b"\x00")[0]
    return msg.decode("utf-8", errors="replace").strip()


def format_details(raw, text=""):
    parts = []
    ver = _parse_handshake_version(raw)
    if ver:
        parts.append(f"mysql {ver}")
    err = _parse_error_message(raw)
    if err:
        parts.append(err)
    elif text and "not allowed" in text.lower():
        parts.append("连接被拒绝（主机未授权）")
    return " | ".join(p for p in parts if p)[:220]
