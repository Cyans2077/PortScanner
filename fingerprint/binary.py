import re


def fingerprint_from_bytes(raw, port=None):
    if not raw or len(raw) < 2:
        if port == 33060 and raw and raw[0] in (0x04, 0x0A, 0x0B):
            return "MySQL X Protocol"
        return None
    if b"\xfeSMB" in raw or b"\xffSMB" in raw:
        smb_ver = _extract_smb_version(raw)
        return smb_ver if smb_ver else "SMB"
    if b"HY000" in raw or b"mysqlx" in raw.lower() or b"mysql" in raw.lower():
        return "MySQL X Protocol" if port == 33060 or b"mysqlx" in raw.lower() else "MySQL"
    if raw[0] == 0x05 and raw[1] == 0x00:
        return "MS-RPC"
    if raw[0] == 0x83:
        return "NetBIOS Session"
    if raw[:2] == b"\x16\x03":
        return "TLS"
    if len(raw) >= 5 and raw[4] in (0x0A, 0xFF):
        return "MySQL"
    if raw[:4] == b"\x03\x00\x00":
        return "RDP"
    if raw.startswith(b"HTTP/") or b"HTTP/1." in raw[:32]:
        return "HTTP"
    if raw.startswith(b"SSH-"):
        return None
    if raw[:1] in (b"+", b"-", b"$", b":") and b"PONG" in raw.upper():
        return "Redis"
    if raw.startswith(b"-ERR") or (raw.startswith(b"+OK") and b"redis" in raw.lower()):
        return "Redis"
    if raw[0:1] == b"E" and len(raw) > 8 and b"SQL" in raw[:120]:
        return "PostgreSQL"
    if b"PostgreSQL" in raw:
        return "PostgreSQL"
    if raw[0] in (0x04, 0x0A, 0x0B) and (len(raw) < 4 or raw[1:3] == b"\x00\x00"):
        return "MySQL X Protocol"
    smb_ver = _extract_smb_version(raw)
    if smb_ver:
        return smb_ver
    return None


def _extract_smb_version(raw):
    if re.search(rb"Unix\0+Samba ([\d.]+)", raw) or re.search(rb"Samba ([\d.]+)", raw):
        return "Samba"
    if b"Lanman" in raw or b"Windows" in raw:
        return "SMBv1"
    if b"\xffSMB" in raw[:10]:
        return "SMBv1"
    if b"\xfeSMB" in raw[:10]:
        return "SMBv2"
    return None
