import re


def detect(raw):
    if not raw:
        return None
    if b"\xfeSMB" in raw or b"\xffSMB" in raw:
        if re.search(rb"Samba ([\d.]+)", raw):
            return "Samba"
        if b"\xffSMB" in raw[:12]:
            return "SMBv1"
        return "SMBv2"
    if b"Microsoft" in raw or b"Windows" in raw:
        return "Microsoft-DS"
    return None


def extract_version(raw):
    m = re.search(rb"Samba[ _-]+([\d.]+)", raw)
    if m:
        return m.group(1).decode("ascii", errors="ignore")
    m = re.search(rb"Windows (?:for Workgroups )?([\d.]+)", raw)
    if m:
        return m.group(1).decode("ascii", errors="ignore")
    return None


def negotiate_summary(raw):
    if not raw:
        return ""
    parts = []

    if b"\xfeSMB" in raw:
        parts.append("SMB2+")
        if b"\x03\x11" in raw or b"\x02\x02" in raw:
            parts.append("dialect=SMB 3.x/2.1")
        elif b"\x02\x10" in raw:
            parts.append("dialect=SMB 2.0.2")
    elif b"\xffSMB" in raw:
        parts.append("SMB1")

    for pat, label in (
        (rb"Windows (?:for Workgroups )?([\d.]+)", "Windows {}"),
        (rb"Windows NT ([\d.]+)", "Windows NT {}"),
        (rb"Samba[ _-]+([\d.]+)", "Samba {}"),
        (rb"LANMAN([\d.]+)", "LANMAN{}"),
    ):
        m = re.search(pat, raw, re.I)
        if m:
            parts.append(label.format(m.group(1).decode("ascii", errors="ignore")))
            break

    for s in re.findall(rb"[\x20-\x7e]{6,}", raw):
        t = s.decode("ascii", errors="ignore")
        if any(k in t for k in ("Windows", "Samba", "LANMAN", "NT ")) and t not in parts:
            parts.append(t[:64])
            break

    return " | ".join(dict.fromkeys(parts))[:220]
