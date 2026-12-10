"""Target parsing: IPs, CIDR networks, IPv4 ranges, hostnames, and files."""

import asyncio
import ipaddress
import socket
from pathlib import Path


def _read_target_file(path: str) -> list[str]:
    """Read one target per line. Blank lines and comments are ignored."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"Could not read target file {path!r}: {exc}") from exc

    return [
        line.strip()
        for line in lines
        if line.strip() and not line.lstrip().startswith("#")
    ]


async def load_targets(
    target_items: list[str],
    input_file: str | None,
    max_targets: int,
) -> list[str]:
    """Expand target inputs and resolve hostnames into IP addresses."""
    raw_items: list[str] = []

    if input_file:
        raw_items.extend(_read_target_file(input_file))

    for item in target_items:
        if item.startswith("@"):
            raw_items.extend(_read_target_file(item[1:]))
        else:
            raw_items.append(item)

    if not raw_items:
        raise ValueError("Provide at least one target or use -iL FILE.")

    addresses: list[str] = []
    seen: set[str] = set()

    def add_address(value: str) -> None:
        normalized = str(ipaddress.ip_address(value))
        if normalized not in seen:
            seen.add(normalized)
            addresses.append(normalized)
            if len(addresses) > max_targets:
                raise ValueError(
                    f"Target list exceeds --max-targets ({max_targets})."
                )

    for raw in raw_items:
        token = raw.strip()
        if not token:
            continue

        # CIDR networks, for example 192.0.2.0/24.
        if "/" in token:
            try:
                network = ipaddress.ip_network(token, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid network target {token!r}.") from exc

            # Check the size before expanding the network into a list.
            if network.version == 4 and network.prefixlen < 31:
                host_count = network.num_addresses - 2
            else:
                host_count = network.num_addresses

            if host_count > max_targets:
                raise ValueError(
                    f"Network {token!r} has too many targets. "
                    f"Increase --max-targets if this is intentional."
                )

            for address in network.hosts():
                add_address(str(address))
            continue

        # Address ranges such as 192.0.2.10-192.0.2.20.
        if "-" in token:
            first, last = token.split("-", 1)
            try:
                start = ipaddress.ip_address(first)
                end = ipaddress.ip_address(last)
            except ValueError:
                # It may instead be a hostname containing a hyphen.
                start = end = None

            if start is not None and end is not None:
                if start.version != end.version or int(start) > int(end):
                    raise ValueError(f"Invalid address range {token!r}.")

                count = int(end) - int(start) + 1
                if count > max_targets:
                    raise ValueError(
                        f"Address range {token!r} exceeds --max-targets."
                    )

                for number in range(int(start), int(end) + 1):
                    add_address(str(ipaddress.ip_address(number)))
                continue

        # A single IP address.
        try:
            add_address(token)
            continue
        except ValueError:
            pass

        # Otherwise, resolve a hostname. It may resolve to multiple IPs.
        try:
            results = await asyncio.get_running_loop().getaddrinfo(
                token,
                None,
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve hostname {token!r}: {exc}") from exc

        for result in results:
            add_address(result[4][0])

    if not addresses:
        raise ValueError("No usable IP addresses were found.")

    return addresses