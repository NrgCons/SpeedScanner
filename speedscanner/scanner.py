"""Asynchronous host, TCP, UDP, and optional SYN scanning."""

import asyncio
import errno
import ipaddress
import random
import socket
import ssl
from collections.abc import Awaitable, Callable
from typing import TypeVar

from .detection import clean_banner, guess_os, identify_service
from .limiter import RateLimiter
from .models import HostResult, PortResult


DEFAULT_TCP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
]

DEFAULT_UDP_PORTS = [53, 67, 69, 123, 137, 161, 500, 514, 1900, 5353]
DISCOVERY_TCP_PORTS = [22, 53, 80, 443, 445]

WEB_PORTS = {80, 8000, 8080, 8888}
TLS_PORTS = {443, 8443, 9443}


def scapy_syn_probe(host: str, port: int, timeout: float) -> tuple[str, int | None, int | None]:
    """Send one SYN probe with Scapy. This function runs in a worker thread."""
    import ipaddress as ipaddress_module

    from scapy.all import IP, IPv6, RandShort, TCP, send, sr1

    address = ipaddress_module.ip_address(host)
    network_layer = IP(dst=host) if address.version == 4 else IPv6(dst=host)
    source_port = int(RandShort())

    packet = network_layer / TCP(sport=source_port, dport=port, flags="S")
    response = sr1(packet, timeout=timeout, verbose=0)

    if response is None:
        return "filtered", None, None

    if not response.haslayer(TCP):
        return "filtered", None, None

    tcp_layer = response[TCP]
    flags = int(tcp_layer.flags)

    ttl = None
    if response.haslayer(IP):
        ttl = int(response[IP].ttl)
    elif response.haslayer(IPv6):
        ttl = int(response[IPv6].hlim)

    window = int(tcp_layer.window)

    if (flags & 0x12) == 0x12:  # SYN and ACK: the port is open.
        # Close the half-open connection with a reset packet.
        reset = network_layer / TCP(
            sport=source_port,
            dport=port,
            flags="R",
            seq=int(tcp_layer.ack),
        )
        try:
            send(reset, verbose=0)
        except OSError:
            pass
        return "open", ttl, window

    if flags & 0x04:  # RST: the port is closed.
        return "closed", ttl, window

    return "filtered", ttl, window


T = TypeVar("T")
R = TypeVar("R")


async def _bounded_map(
    items: list[T],
    limit: int,
    function: Callable[[T], Awaitable[R]],
) -> list[R]:
    """Run a function over items with a bounded number of worker tasks."""
    if not items:
        return []

    queue: asyncio.Queue[tuple[int, T] | None] = asyncio.Queue()
    results: list[R | None] = [None] * len(items)

    for index, item in enumerate(items):
        queue.put_nowait((index, item))

    worker_count = max(1, min(limit, len(items)))
    for _ in range(worker_count):
        queue.put_nowait(None)

    async def worker() -> None:
        while True:
            job = await queue.get()
            if job is None:
                return

            index, item = job
            results[index] = await function(item)

    tasks = [asyncio.create_task(worker()) for _ in range(worker_count)]
    try:
        await asyncio.gather(*tasks)
    except Exception:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise

    return [value for value in results if value is not None]


class Scanner:
    """Manage a scan with shared concurrency and rate limits."""

    def __init__(
        self,
        concurrency: int = 200,
        rate: float = 500,
        timeout: float = 1.0,
    ) -> None:
        self.concurrency = max(1, concurrency)
        self.timeout = timeout
        self.semaphore = asyncio.Semaphore(self.concurrency)
        self.rate_limiter = RateLimiter(rate)

    async def _guarded(
        self,
        function: Callable[..., Awaitable[R]],
        *args: object,
    ) -> R:
        """Apply the shared concurrency limit and rate limit to one probe."""
        async with self.semaphore:
            await self.rate_limiter.wait()
            return await function(*args)

    async def _open_tcp(
        self,
        host: str,
        port: int,
        use_tls: bool = False,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        kwargs: dict[str, object] = {}
        if use_tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            kwargs["ssl"] = context
            kwargs["server_hostname"] = host

        return await asyncio.wait_for(
            asyncio.open_connection(host, port, **kwargs),
            timeout=self.timeout,
        )

    async def _close_writer(self, writer: asyncio.StreamWriter) -> None:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
        except (asyncio.TimeoutError, OSError):
            pass

    async def _read_banner(
        self,
        host: str,
        port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> str | None:
        """Read a greeting, or make a small HTTP request to get a response."""
        data = b""
        short_timeout = min(0.7, self.timeout)

        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=short_timeout)
        except (asyncio.TimeoutError, OSError):
            pass

        if port in WEB_PORTS | TLS_PORTS:
            request = (
                f"HEAD / HTTP/1.0\r\nHost: {host}\r\n"
                "User-Agent: SpeedScanner/0.1\r\nConnection: close\r\n\r\n"
            ).encode("ascii", errors="ignore")
            try:
                writer.write(request)
                await asyncio.wait_for(writer.drain(), timeout=short_timeout)
                response = await asyncio.wait_for(
                    reader.read(1024),
                    timeout=short_timeout,
                )
                data += response
            except (asyncio.TimeoutError, OSError):
                pass
        elif not data and port in {21, 25, 110, 143, 587}:
            try:
                writer.write(b"\r\n")
                await asyncio.wait_for(writer.drain(), timeout=short_timeout)
                data = await asyncio.wait_for(
                    reader.read(1024),
                    timeout=short_timeout,
                )
            except (asyncio.TimeoutError, OSError):
                pass

        return clean_banner(data)

    async def _grab_banner(self, host: str, port: int) -> str | None:
        """Open a connection just for banner grabbing."""
        use_tls = port in TLS_PORTS

        try:
            reader, writer = await self._open_tcp(host, port, use_tls=use_tls)
        except (asyncio.TimeoutError, OSError, ssl.SSLError):
            if not use_tls:
                return None
            # Some services use a non-TLS protocol on a commonly used TLS port.
            try:
                reader, writer = await self._open_tcp(host, port)
            except (asyncio.TimeoutError, OSError):
                return None

        try:
            return await self._read_banner(host, port, reader, writer)
        finally:
            await self._close_writer(writer)

    async def _tcp_state(self, host: str, port: int) -> str:
        """A short TCP connect probe, used for discovery fallback."""
        try:
            _reader, writer = await self._open_tcp(host, port)
        except asyncio.TimeoutError:
            return "filtered"
        except ConnectionRefusedError:
            return "closed"
        except OSError:
            return "filtered"

        await self._close_writer(writer)
        return "open"

    async def _ping(self, host: str) -> bool:
        """Try the system ping command. TCP probes are used as a fallback."""
        import platform

        if platform.system().lower() == "windows":
            command = ["ping", "-n", "1", "-w", str(int(self.timeout * 1000)), host]
        else:
            command = ["ping", "-n", "-c", "1", "-W", str(max(1, int(self.timeout))), host]

        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            return_code = await asyncio.wait_for(
                process.wait(),
                timeout=self.timeout + 1.0,
            )
            return return_code == 0
        except (FileNotFoundError, OSError, asyncio.TimeoutError):
            try:
                process.kill()
            except (UnboundLocalError, ProcessLookupError, OSError):
                pass
            return False

    async def _discover_host(self, host: str) -> tuple[bool, str | None]:
        """Try ICMP ping first, then common TCP ports."""
        if await self._ping(host):
            return True, "Responded to ICMP ping."

        async def probe(port: int) -> bool:
            state = await self._guarded(self._tcp_state, host, port)
            return state == "open"

        replies = await _bounded_map(
            DISCOVERY_TCP_PORTS,
            min(5, self.concurrency),
            probe,
        )
        if any(replies):
            return True, "ICMP did not reply; a TCP discovery probe succeeded."

        return False, "No ICMP or common TCP response was received."

    async def _syn_probe(
        self,
        host: str,
        port: int,
    ) -> tuple[str, int | None, int | None]:
        """Run a Scapy probe without blocking the asyncio event loop."""
        return await asyncio.to_thread(scapy_syn_probe, host, port, self.timeout)

    async def _scan_tcp_connect(
        self,
        host: str,
        port: int,
        version_detection: bool,
    ) -> PortResult | None:
        try:
            reader, writer = await self._open_tcp(host, port)
        except asyncio.TimeoutError:
            return PortResult(port=port, protocol="tcp", state="filtered")
        except ConnectionRefusedError:
            return None
        except OSError:
            return PortResult(port=port, protocol="tcp", state="filtered")

        banner = None
        try:
            if version_detection:
                if port in TLS_PORTS:
                    await self._close_writer(writer)
                    writer = None  # type: ignore[assignment]
                    banner = await self._grab_banner(host, port)
                else:
                    banner = await self._read_banner(host, port, reader, writer)
        finally:
            if writer is not None:
                await self._close_writer(writer)

        service, version = identify_service(port, "tcp", banner)
        return PortResult(
            port=port,
            protocol="tcp",
            state="open",
            service=service,
            version=version,
            banner=banner,
        )

    async def _scan_tcp_syn(
        self,
        host: str,
        port: int,
        version_detection: bool,
    ) -> PortResult | None:
        try:
            state, ttl, window = await self._guarded(self._syn_probe, host, port)
        except PermissionError as exc:
            raise RuntimeError(
                "SYN scanning needs administrator/root privileges."
            ) from exc
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES):
                raise RuntimeError(
                    "SYN scanning needs administrator/root privileges."
                ) from exc
            raise

        if state == "closed":
            return None

        banner = None
        if state == "open" and version_detection:
            banner = await self._guarded(self._grab_banner, host, port)

        service, version = identify_service(port, "tcp", banner)
        return PortResult(
            port=port,
            protocol="tcp",
            state=state,
            service=service,
            version=version,
            banner=banner,
            ttl=ttl,
            tcp_window=window,
        )

    def _udp_payload(self, port: int) -> bytes:
        """Use small, ordinary requests for a couple of common UDP services."""
        if port == 53:
            # A DNS question for example.com.
            return bytes.fromhex(
                "123401000001000000000000"
                "076578616d706c6503636f6d0000010001"
            )
        if port == 123:
            # A basic NTP client request.
            return b"\x1b" + (47 * b"\x00")
        return b"\x00"

    async def _scan_udp(self, host: str, port: int) -> PortResult:
        """Send one UDP request and classify the result."""
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = ipaddress.ip_address("127.0.0.1")

        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setblocking(False)
        destination: tuple[object, ...]
        if family == socket.AF_INET6:
            destination = (host, port, 0, 0)
        else:
            destination = (host, port)

        state = "open|filtered"
        banner = None

        try:
            sock.connect(destination)  # type: ignore[arg-type]
            loop = asyncio.get_running_loop()
            await loop.sock_sendall(sock, self._udp_payload(port))
            data = await asyncio.wait_for(
                loop.sock_recv(sock, 1024),
                timeout=self.timeout,
            )
            state = "open"
            banner = clean_banner(data)
        except asyncio.TimeoutError:
            # A quiet UDP port may be open, or a firewall may be filtering it.
            state = "open|filtered"
        except ConnectionRefusedError:
            state = "closed"
        except OSError:
            state = "filtered"
        finally:
            sock.close()

        service, version = identify_service(port, "udp", banner)
        return PortResult(
            port=port,
            protocol="udp",
            state=state,
            service=service,
            version=version,
            banner=banner,
        )

    async def _scan_one_port(
        self,
        host: str,
        protocol: str,
        port: int,
        tcp_mode: str,
        version_detection: bool,
    ) -> PortResult | None:
        if protocol == "udp":
            return await self._guarded(self._scan_udp, host, port)

        if tcp_mode == "syn":
            return await self._scan_tcp_syn(host, port, version_detection)

        return await self._guarded(
            self._scan_tcp_connect,
            host,
            port,
            version_detection,
        )

    async def _os_fingerprint(
        self,
        host: str,
        open_tcp_ports: list[int],
    ) -> tuple[int | None, int | None, str | None]:
        """Use Scapy SYN replies to collect TTL and TCP-window clues."""
        candidates = open_tcp_ports[:5] or [80, 443, 22, 445, 3389]

        for port in candidates:
            try:
                _state, ttl, window = await self._guarded(
                    self._syn_probe,
                    host,
                    port,
                )
            except (ImportError, PermissionError, OSError) as exc:
                return None, None, (
                    "Could not collect raw-packet OS clues; "
                    f"using ports and banners only ({exc})."
                )

            if ttl is not None or window is not None:
                return ttl, window, None

        return None, None, (
            "No TCP fingerprint response was received; "
            "the OS guess uses available ports and banners only."
        )

    async def _scan_host(
        self,
        host: str,
        tcp_ports: list[int],
        udp_ports: list[int],
        tcp_mode: str,
        version_detection: bool,
        os_detection: bool,
        skip_discovery: bool,
        discovery_only: bool,
    ) -> HostResult:
        notes: list[str] = []

        if skip_discovery:
            alive = True
            notes.append("Host discovery skipped; host is assumed to be up.")
        else:
            alive, discovery_note = await self._discover_host(host)
            notes.append(discovery_note)

        result = HostResult(address=host, alive=alive, notes=notes)

        if not alive or discovery_only:
            return result

        jobs = [("tcp", port) for port in tcp_ports]
        jobs.extend(("udp", port) for port in udp_ports)

        async def scan_job(job: tuple[str, int]) -> PortResult | None:
            protocol, port = job
            return await self._scan_one_port(
                host,
                protocol,
                port,
                tcp_mode,
                version_detection,
            )

        scanned = await _bounded_map(
            jobs,
            min(64, self.concurrency),
            scan_job,
        )
        result.ports = sorted(
            [item for item in scanned if item is not None],
            key=lambda item: (item.protocol, item.port),
        )

        result.ttl = next(
            (item.ttl for item in result.ports if item.ttl is not None),
            None,
        )
        result.tcp_window = next(
            (
                item.tcp_window
                for item in result.ports
                if item.tcp_window is not None
            ),
            None,
        )

        if os_detection:
            if result.ttl is None or result.tcp_window is None:
                extra_ttl, extra_window, note = await self._os_fingerprint(
                    host,
                    [
                        item.port
                        for item in result.ports
                        if item.protocol == "tcp" and item.state == "open"
                    ],
                )
                result.ttl = result.ttl if result.ttl is not None else extra_ttl
                result.tcp_window = (
                    result.tcp_window
                    if result.tcp_window is not None
                    else extra_window
                )
                if note:
                    result.notes.append(note)

            open_tcp_ports = {
                item.port
                for item in result.ports
                if item.protocol == "tcp" and item.state == "open"
            }
            banners = [
                item.banner
                for item in result.ports
                if item.banner
            ]
            result.os_guess = guess_os(
                result.ttl,
                result.tcp_window,
                open_tcp_ports,
                banners,
            )

        return result

    async def scan(
        self,
        targets: list[str],
        tcp_ports: list[int],
        udp_ports: list[int],
        tcp_mode: str = "connect",
        version_detection: bool = False,
        os_detection: bool = False,
        skip_discovery: bool = False,
        discovery_only: bool = False,
        randomize: bool = False,
    ) -> list[HostResult]:
        """Scan all targets using a bounded number of host workers."""
        work_targets = list(targets)
        if randomize:
            random.shuffle(work_targets)

        async def scan_target(host: str) -> HostResult:
            return await self._scan_host(
                host,
                tcp_ports,
                udp_ports,
                tcp_mode,
                version_detection,
                os_detection,
                skip_discovery,
                discovery_only,
            )

        return await _bounded_map(
            work_targets,
            min(16, self.concurrency),
            scan_target,
        )