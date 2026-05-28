import struct

_HTTP_GET = b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"
_SMB2_NEGOTIATE = (
    b"\x00\x00\x00\xc0\xfeSMB@\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x1f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x24\x00\x08\x00\x01\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
)
_SMB_NEGOTIATE = (
    b"\x00\x00\x00\x85\xffSMB\x72\x00\x00\x00\x00\x18\x43\xc8"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff"
    b"\x00\x00\x00\x00\x00\x62\x00\x02\x50\x43\x20\x4e\x45\x54\x57"
    b"\x4f\x52\x4b\x20\x50\x52\x4f\x47\x52\x41\x4d\x20\x31\x2e\x30\x00"
    b"\x02\x4c\x41\x4e\x4d\x41\x4e\x31\x2e\x30\x00\x02\x57\x69\x6e\x64"
    b"\x6f\x77\x73\x20\x66\x6f\x72\x20\x57\x6f\x72\x6b\x67\x72\x6f\x75"
    b"\x70\x73\x20\x33\x2e\x61\x00\x02\x2a\x00"
)
_MSRPC_BIND = (
    b"\x05\x00\x0b\x03\x10\x00\x00\x00\x48\x00\x00\x00\x01\x00\x00\x00"
    b"\xd0\x16\xd0\x16\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\xb8\x10\xb8\x10\x1b\x22\xa2\x12"
    b"\x7f\x4c\x6f\xd9\x11\x18\x4b\x9a\xdd\xb8\x50\x50\x5f\xf1\xe8\x30"
    b"\x00\x00\x00\x00"
)
_NETBIOS_SESSION = (
    b"\x81\x00\x00\x44\x20\x43\x4b\x42\x53\x43\x41\x43\x41\x43\x41"
    b"\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41"
    b"\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x20\x00\x20\x20"
    b"\x2a\x00\x00"
)
_TLS_CLIENT_HELLO = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"
_MYSQLX_CAP = b"\x0e\x00\x00\x01\x00"

def _pg_startup_packet():
                                                 
    params = (
        b"user\x00scanner\x00"
        b"database\x00postgres\x00"
        b"application_name\x00portscanner\x00"
    )
    body = struct.pack("!I", 196608) + params + b"\x00"
    return struct.pack("!I", len(body) + 4) + body


_PG_STARTUP = _pg_startup_packet()

_NO_HTTP_FALLBACK = frozenset({
    21, 22, 23, 25, 110, 135, 139, 143, 445, 993, 995,
    1433, 1521, 3306, 33060, 3389, 5432, 6379, 27017,
})

_SLOW_PORTS = frozenset({
    22, 25, 135, 139, 445, 3306, 5432, 902, 912, 2121, 3632, 6667, 6697, 8180,
})

NO_EARLY_BREAK_PORTS = frozenset({
    135, 139, 445, 3306, 5432, 2121, 3632, 902, 912,
})


def tcp_probes_for_port(port):
    explicit = {
        21: [b""],
        22: [b""],
        23: [b""],
        25: [b"", b"EHLO portscanner\r\n"],
        80: [_HTTP_GET],
        110: [b""],
        143: [b""],
        443: [_HTTP_GET],
        445: [b"", _SMB2_NEGOTIATE, _SMB_NEGOTIATE],
        135: [b"", _MSRPC_BIND],
        139: [_NETBIOS_SESSION],
        993: [b""],
        995: [b""],
        1433: [b""],
        1521: [b""],
        2121: [b"", b"SYST\r\n", b"QUIT\r\n"],
        3306: [b""],
        902: [b""],
        912: [b""],
        3632: [b"", b"VERSION\r\n"],
        5432: [_PG_STARTUP],
        6379: [b"INFO\r\n", b"PING\r\n"],
        8080: [_HTTP_GET],
        8180: [_HTTP_GET],
        8443: [_HTTP_GET],
        27017: [b""],
        33060: [_MYSQLX_CAP],
        3389: [_TLS_CLIENT_HELLO],
    }
    if port in explicit:
        return explicit[port]
    if 6660 <= port <= 6670 or 6697 <= port <= 7000:
        return [b"", b"VERSION\r\n"]
    if port >= 49152:
        return [b"", _MSRPC_BIND]
    if port >= 1024 and port not in _NO_HTTP_FALLBACK:
        return [b"", _HTTP_GET]
    return [b""]


def banner_timeout_for_port(port, base_timeout):
    t = max(0.05, float(base_timeout or 0.5))
    if port in _SLOW_PORTS:
        return t * 2.0
    return t
