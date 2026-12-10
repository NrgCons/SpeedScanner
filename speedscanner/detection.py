"""Basic service identification and heuristic OS fingerprinting."""

import re


TCP_SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql",
    1723: "pptp",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
}

UDP_SERVICES = {
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    69: "tftp",
    123: "ntp",
    137: "netbios-ns",
    138: "netbios-dgm",
    161: "snmp",
    500: "isakmp",
    514: "syslog",
    1900: "ssdp",
    5353: "mdns",
}


def clean_banner(data: bytes | str | None) -> str | None:
    """Turn network data into a short, printable string."""
    if data is None:
        return None

    if isinstance(data, bytes):
        if not data:
            return None
        text = data.decode("utf-8", errors="replace")
        if not any(character.isprintable() for character in text):
            return data[:80].hex()
    else:
        text = data

    cleaned = "".join(
        character
        for character in text
        if character.isprintable() or character in "\r\n\t"
    )
    cleaned = cleaned.strip()

    if not cleaned:
        return None

    return cleaned[:512]


def identify_service(
    port: int,
    protocol: str,
    banner: str | None,
) -> tuple[str | None, str | None]:
    """Guess a service from its port and, when available, its banner."""
    if protocol == "tcp":
        service = TCP_SERVICES.get(port)
    else:
        service = UDP_SERVICES.get(port)

    version = None

    if banner:
        first_line = banner.splitlines()[0].strip()

        if first_line.startswith("SSH-"):
            service = "ssh"
            version = first_line
        elif first_line.upper().startswith("HTTP/"):
            service = "http"
            version = first_line
            server_match = re.search(r"(?im)^server:\s*(.+)$", banner)
            if server_match:
                version = f"{first_line}; Server: {server_match.group(1).strip()}"
        elif port in (21, 25, 110, 143, 587) and first_line.startswith("220"):
            version = first_line
        elif first_line:
            # This is a useful clue, but not necessarily a real product version.
            version = first_line[:160]

    return service, version


def guess_os(
    ttl: int | None,
    tcp_window: int | None,
    open_tcp_ports: set[int],
    banners: list[str],
) -> str:
    """Make a cautious OS guess from common network fingerprints."""
    scores = {"Linux/Unix": 0, "Windows": 0, "Network device/BSD": 0}

    if ttl is not None:
        # TTL is reduced by routers on the way to the scanner, so use the
        # closest common starting TTL rather than requiring an exact match.
        common_ttls = {64: "Linux/Unix", 128: "Windows", 255: "Network device/BSD"}
        closest_ttl = min(common_ttls, key=lambda value: abs(value - ttl))
        scores[common_ttls[closest_ttl]] += 2

    if tcp_window in (5840, 14600, 29200, 64240):
        scores["Linux/Unix"] += 2
    elif tcp_window in (8192, 16384):
        scores["Windows"] += 2
    elif tcp_window == 65535:
        scores["Network device/BSD"] += 1

    if open_tcp_ports & {135, 139, 445, 3389}:
        scores["Windows"] += 2
    if open_tcp_ports & {22, 111, 2049}:
        scores["Linux/Unix"] += 1

    text = " ".join(banners).lower()
    if any(word in text for word in ("windows", "microsoft", "win32")):
        scores["Windows"] += 3
    if any(word in text for word in ("ubuntu", "debian", "centos", "linux")):
        scores["Linux/Unix"] += 3
    if any(word in text for word in ("freebsd", "openbsd", "cisco", "juniper")):
        scores["Network device/BSD"] += 3

    winner = max(scores, key=scores.get)
    if scores[winner] == 0:
        return "Unknown (insufficient fingerprint data)"

    return f"{winner} (heuristic)"