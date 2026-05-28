import re

from .mysql import format_details as mysql_details
from .netbios import session_summary as netbios_summary
from .smb import negotiate_summary as smb_summary
from .vmware import summary_from_text as vmware_summary


def clean_banner(raw):
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:
        text = str(raw)
    text = re.sub(r"[\r\n]+", " | ", text)
    text = re.sub(r"[^\x20-\x7E\s]", "", text)
    return text[:500]


def _port_enrichment(raw, port, text):
    extras = []
    if port in (3306, 33060):
        d = mysql_details(raw, text)
        if d:
            extras.append(d)
    if port in (445, 139):
        d = smb_summary(raw) if port == 445 else ""
        if d:
            extras.append(d)
    if port == 139:
        d = netbios_summary(raw)
        if d:
            extras.append(d)
    if port in (902, 912) or (text and "vmware" in text.lower()):
        d = vmware_summary(text)
        if d:
            extras.append(d)
    return " | ".join(extras)


def banner_text_from_bytes(raw, port=None):
    if not raw:
        if port in (445, 139, 135):
            defaults = {
                445: "[SMB] 端口开放，未收到协商响应（防火墙/签名策略可能阻止探测）",
                139: "[NetBIOS] 端口开放，未收到会话响应",
                135: "[MS-RPC] 端口开放，未收到绑定应答",
            }
            return defaults.get(port, "")
        return ""
    hints = extract_version_hints(raw, port)
    text = clean_banner(raw)
    enrich = _port_enrichment(raw, port, text)
    parts = []
    if text.strip():
        parts.append(text.strip())
    if enrich:
        parts.append(enrich)
    if hints:
        parts.append(hints)
    if parts:
        return " | ".join(parts)[:500]
    strings = re.findall(rb"[\x20-\x7e]{4,}", raw)
    if strings:
        joined = " | ".join(s.decode("ascii", errors="replace") for s in strings[:10])
        if hints:
            return f"{joined[:400]} | {hints}"[:500]
        return joined[:500]
    label = fingerprint_from_bytes(raw, port=port)
    if label:
        base = f"[{label}]"
        return f"{base} | {hints}" if hints else base
    return hints


from .version_hints import extract_version_hints
from .binary import fingerprint_from_bytes
