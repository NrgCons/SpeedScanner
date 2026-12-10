"""A small asynchronous rate limiter."""

import asyncio


class RateLimiter:
    """Space probe starts out over time to limit their rate."""

    def __init__(self, probes_per_second: float) -> None:
        self.interval = 1.0 / probes_per_second if probes_per_second > 0 else 0.0
        self.next_allowed = 0.0
        self.lock = asyncio.Lock()

    async def wait(self) -> None:
        """Wait until the next probe is allowed to start."""
        if self.interval == 0:
            return

        loop = asyncio.get_running_loop()

        # The lock assigns each waiting task a different time slot.
        async with self.lock:
            now = loop.time()
            slot = max(now, self.next_allowed)
            self.next_allowed = slot + self.interval

        delay = slot - loop.time()
        if delay > 0:
            await asyncio.sleep(delay)