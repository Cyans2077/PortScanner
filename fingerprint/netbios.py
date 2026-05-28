                                                       

def session_summary(raw):
    if not raw:
        return ""
    kind = raw[0]
    if kind == 0x82:
        return "NetBIOS session accepted"
    if kind == 0x83:
        tail = raw[1:].hex()[:24] if len(raw) > 1 else ""
        extra = f" (flags={tail})" if tail else ""
        return f"NetBIOS session rejected{extra}"
    if kind == 0x84:
        return "NetBIOS session retarget"
    return ""
