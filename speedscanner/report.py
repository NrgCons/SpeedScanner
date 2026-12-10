"""JSON, CSV, and readable text report output."""

import csv
import io
import json
from dataclasses import asdict

from .models import HostResult


CSV_FIELDS = [
    "host",
    "alive",
    "os_guess",
    "ttl",
    "tcp_window",
    "port",
    "protocol",
    "state",
    "service",
    "version",
    "banner",
]


def render_text(results: list[HostResult], color: bool = False) -> str:
    """Make a human-readable report."""
    green = yellow = red = reset = ""
    if color:
        try:
            from colorama import Fore, Style

            green = Fore.GREEN
            yellow = Fore.YELLOW
            red = Fore.RED
            reset = Style.RESET_ALL
        except ImportError:
            pass

    alive_count = sum(host.alive for host in results)
    port_count = sum(len(host.ports) for host in results)

    lines = [
        "SpeedScanner report",
        f"Hosts: {len(results)} total, {alive_count} up",
        f"Recorded port results: {port_count}",
        "",
    ]

    for host in results:
        status = "up" if host.alive else "down"
        lines.append(f"{host.address} — {status}")

        if host.os_guess:
            fingerprint = []
            if host.ttl is not None:
                fingerprint.append(f"TTL={host.ttl}")
            if host.tcp_window is not None:
                fingerprint.append(f"window={host.tcp_window}")
            extra = f" ({', '.join(fingerprint)})" if fingerprint else ""
            lines.append(f"  OS guess: {host.os_guess}{extra}")

        for note in host.notes:
            lines.append(f"  Note: {note}")

        if not host.ports:
            lines.append("  No port results recorded.")
        else:
            for port in host.ports:
                state_color = (
                    green if port.state == "open"
                    else yellow if port.state == "open|filtered"
                    else red if port.state == "filtered"
                    else ""
                )
                service = port.service or "-"
                detail = port.version or port.banner or ""
                suffix = f" — {detail}" if detail else ""
                lines.append(
                    f"  {port.port}/{port.protocol:<3} "
                    f"{state_color}{port.state}{reset} "
                    f"{service}{suffix}"
                )

        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_json(results: list[HostResult]) -> str:
    """Serialize all host results as JSON."""
    return json.dumps([asdict(host) for host in results], indent=2) + "\n"


def render_csv(results: list[HostResult]) -> str:
    """Flatten the host and port data into CSV rows."""
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=CSV_FIELDS)
    writer.writeheader()

    for host in results:
        if not host.ports:
            writer.writerow(
                {
                    "host": host.address,
                    "alive": host.alive,
                    "os_guess": host.os_guess or "",
                    "ttl": host.ttl if host.ttl is not None else "",
                    "tcp_window": (
                        host.tcp_window if host.tcp_window is not None else ""
                    ),
                }
            )
            continue

        for port in host.ports:
            writer.writerow(
                {
                    "host": host.address,
                    "alive": host.alive,
                    "os_guess": host.os_guess or "",
                    "ttl": host.ttl if host.ttl is not None else "",
                    "tcp_window": (
                        host.tcp_window if host.tcp_window is not None else ""
                    ),
                    "port": port.port,
                    "protocol": port.protocol,
                    "state": port.state,
                    "service": port.service or "",
                    "version": port.version or "",
                    "banner": port.banner or "",
                }
            )

    return output.getvalue()


def render_report(
    results: list[HostResult],
    output_format: str,
    color: bool = False,
) -> str:
    """Choose the requested report format."""
    if output_format == "json":
        return render_json(results)
    if output_format == "csv":
        return render_csv(results)
    return render_text(results, color=color)