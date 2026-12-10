"""Command-line interface for SpeedScanner."""

import argparse
import asyncio
import importlib.util
import sys
from pathlib import Path

from . import __version__
from .report import render_report, render_text
from .scanner import DEFAULT_TCP_PORTS, DEFAULT_UDP_PORTS, Scanner
from .targets import load_targets


def parse_port_spec(specification: str) -> tuple[set[int], dict[str, set[int]]]:
    """Parse ports such as 22,80,8000-8100,T:443,U:53."""
    untyped: set[int] = set()
    typed: dict[str, set[int]] = {"tcp": set(), "udp": set()}

    def add_range(destination: set[int], value: str) -> None:
        if "-" in value:
            first, last = value.split("-", 1)
            try:
                start, end = int(first), int(last)
            except ValueError as exc:
                raise ValueError(f"Invalid port range {value!r}.") from exc
        else:
            try:
                start = end = int(value)
            except ValueError as exc:
                raise ValueError(f"Invalid port {value!r}.") from exc

        if not (1 <= start <= end <= 65535):
            raise ValueError(f"Port range {value!r} must be between 1 and 65535.")

        destination.update(range(start, end + 1))

    for part in specification.split(","):
        part = part.strip()
        if not part:
            continue

        if ":" in part:
            prefix, value = part.split(":", 1)
            protocol = {"T": "tcp", "U": "udp"}.get(prefix.upper())
            if protocol is None:
                raise ValueError(f"Unknown protocol prefix in {part!r}.")
            add_range(typed[protocol], value)
        else:
            add_range(untyped, part)

    if not untyped and not typed["tcp"] and not typed["udp"]:
        raise ValueError("The -p port list is empty.")

    return untyped, typed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="speedscanner",
        description="An asynchronous, beginner-friendly network scanner.",
        epilog="Only scan networks and devices you are authorized to test.",
    )

    parser.add_argument(
        "targets",
        nargs="*",
        help="IP, CIDR, IPv4 range, hostname, or @FILE",
    )
    parser.add_argument("-iL", "--input-list", help="Read targets from a file")
    parser.add_argument("-p", "--ports", help="Ports, for example 22,80,8000-8100")

    parser.add_argument(
        "-sS",
        dest="syn_scan",
        action="store_true",
        help="TCP SYN scan using Scapy; requires administrator/root privileges",
    )
    parser.add_argument(
        "-sU",
        dest="udp_scan",
        action="store_true",
        help="Scan UDP ports",
    )
    parser.add_argument(
        "-sV",
        dest="version_detection",
        action="store_true",
        help="Try to identify services and read banners",
    )
    parser.add_argument(
        "-O",
        dest="os_detection",
        action="store_true",
        help="Make a heuristic OS guess",
    )
    parser.add_argument(
        "-A",
        dest="aggressive",
        action="store_true",
        help="Enable this tool's service/version and OS detection",
    )
    parser.add_argument(
        "-Pn",
        dest="skip_discovery",
        action="store_true",
        help="Skip host discovery and assume targets are up",
    )
    parser.add_argument(
        "-sn",
        dest="discovery_only",
        action="store_true",
        help="Discover hosts without scanning ports",
    )

    parser.add_argument(
        "--concurrency",
        type=int,
        default=200,
        help="Maximum concurrent network probes (default: 200)",
    )
    parser.add_argument(
        "--rate",
        type=float,
        default=500.0,
        help="Approximate maximum probes per second; 0 disables the rate limit",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Probe timeout in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--max-targets",
        type=int,
        default=65536,
        help="Maximum expanded target count (default: 65536)",
    )
    parser.add_argument(
        "--randomize",
        action="store_true",
        help="Shuffle target order before scanning",
    )

    parser.add_argument(
        "-o",
        "--output",
        help="Save a report to a file; use '-' to write the report to stdout",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "csv"),
        help="Report format; otherwise inferred from the output filename",
    )
    parser.add_argument("--no-color", action="store_true", help="Disable terminal colors")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    return parser


def _choose_format(args: argparse.Namespace) -> str:
    if args.format:
        return args.format

    if args.output and args.output != "-":
        suffix = Path(args.output).suffix.lower()
        if suffix == ".json":
            return "json"
        if suffix == ".csv":
            return "csv"

    return "text"


async def _run(args: argparse.Namespace) -> int:
    if args.concurrency < 1:
        raise ValueError("--concurrency must be at least 1.")
    if args.timeout <= 0:
        raise ValueError("--timeout must be greater than 0.")
    if args.max_targets < 1:
        raise ValueError("--max-targets must be at least 1.")

    if args.aggressive:
        args.version_detection = True
        args.os_detection = True

    # Select scan types. Without a scan flag, a TCP connect scan is used.
    if args.syn_scan or args.udp_scan:
        scan_tcp = args.syn_scan
        scan_udp = args.udp_scan
    elif args.ports:
        scan_tcp = True
        scan_udp = False
    else:
        scan_tcp = True
        scan_udp = False

    untyped_ports: set[int] = set()
    typed_ports: dict[str, set[int]] = {"tcp": set(), "udp": set()}

    if args.ports:
        untyped_ports, typed_ports = parse_port_spec(args.ports)

        # If the user explicitly wrote U: or T: without a scan mode, infer
        # which protocol they meant to scan.
        if not args.syn_scan and not args.udp_scan:
            has_tcp = bool(typed_ports["tcp"] or untyped_ports)
            has_udp = bool(typed_ports["udp"])
            if has_udp:
                scan_udp = True
                scan_tcp = has_tcp

    if args.discovery_only:
        scan_tcp = False
        scan_udp = False

    if scan_tcp and args.syn_scan and importlib.util.find_spec("scapy") is None:
        raise ValueError("SYN scanning needs Scapy. Install it with: pip install scapy")

    if args.ports:
        tcp_ports = sorted(untyped_ports | typed_ports["tcp"]) if scan_tcp else []
        udp_ports = sorted(untyped_ports | typed_ports["udp"]) if scan_udp else []
    else:
        tcp_ports = DEFAULT_TCP_PORTS if scan_tcp else []
        udp_ports = DEFAULT_UDP_PORTS if scan_udp else []

    if not args.discovery_only and not tcp_ports and not udp_ports:
        raise ValueError(
            "No ports were selected for the requested scan mode. "
            "Check -p and the scan flags."
        )

    targets = await load_targets(args.targets, args.input_list, args.max_targets)

    scanner = Scanner(
        concurrency=args.concurrency,
        rate=args.rate,
        timeout=args.timeout,
    )

    results = await scanner.scan(
        targets=targets,
        tcp_ports=tcp_ports,
        udp_ports=udp_ports,
        tcp_mode="syn" if args.syn_scan else "connect",
        version_detection=args.version_detection,
        os_detection=args.os_detection,
        skip_discovery=args.skip_discovery,
        discovery_only=args.discovery_only,
        randomize=args.randomize,
    )

    output_format = _choose_format(args)
    to_stdout = args.output == "-"
    terminal_color = (
        not args.no_color
        and sys.stdout.isatty()
        and not to_stdout
        and args.output is None
    )

    if args.output and not to_stdout:
        report = render_report(results, output_format, color=False)
        try:
            Path(args.output).write_text(report, encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"Could not write report to {args.output!r}: {exc}") from exc

        print(render_text(results, color=terminal_color), end="")
        print(f"Saved {output_format.upper()} report to {args.output}")
    else:
        print(
            render_report(
                results,
                output_format,
                color=terminal_color and output_format == "text",
            ),
            end="",
        )

    return 0


def main() -> None:
    """Parse arguments and start the asynchronous scanner."""
    parser = build_parser()
    args = parser.parse_args()

    try:
        raise SystemExit(asyncio.run(_run(args)))
    except ValueError as exc:
        parser.error(str(exc))
    except RuntimeError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()