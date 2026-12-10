"""Data classes shared by the scanner and report writers."""

from dataclasses import dataclass, field


@dataclass
class PortResult:
    """The result of scanning one port."""

    port: int
    protocol: str
    state: str
    service: str | None = None
    version: str | None = None
    banner: str | None = None
    ttl: int | None = None
    tcp_window: int | None = None


@dataclass
class HostResult:
    """The scan results for one IP address."""

    address: str
    alive: bool
    ports: list[PortResult] = field(default_factory=list)
    os_guess: str | None = None
    ttl: int | None = None
    tcp_window: int | None = None
    notes: list[str] = field(default_factory=list)