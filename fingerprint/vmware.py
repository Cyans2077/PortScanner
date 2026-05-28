import re


def summary_from_text(text):
    if not text:
        return ""
    low = text.lower()
    if "vmware" not in low and "authentication daemon" not in low:
        return ""

    parts = []
    m = re.search(r"[Vv]ersion\s+([\d.]+)", text)
    if m:
        parts.append(f"vmware {m.group(1)}")

    for label, key in (
        ("SSL", "ssl required"),
        ("SOAP", "soap"),
        ("VNC", "vnc"),
        ("NFC", "nfc"),
    ):
        if key in low:
            parts.append(label)

    m = re.search(r"ServerDaemonProtocol:([A-Za-z0-9]+)", text, re.I)
    if m:
        parts.append(f"daemon={m.group(1)}")
    m = re.search(r"MKSDisplayProtocol:([A-Za-z0-9]+)", text, re.I)
    if m:
        parts.append(f"display={m.group(1)}")

    return " | ".join(parts)
