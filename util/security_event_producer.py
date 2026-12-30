"""One simulated log source. It writes events at a random rate, and now and then it
injects a multi-stage attack so the rules have something to find."""
import asyncio
import random
import time
from dataclasses import dataclass
from datetime import datetime

# harmless traffic: none of the sample rules react to these
NORMAL_EVENTS = ("LOGIN_SUCCESS", "FILE_ACCESS", "DNS_QUERY", "USER_LOGOUT")


@dataclass(frozen=True)
class QueuedEvent:
    """One event on its way through the queue (it is not an entity yet)."""
    source_id: int
    event_type: str
    severity: str
    raw_message: str
    occurred_at: datetime
    attack_final: bool = False      # True for the last event of an injected attack


class SecurityEventProducer:

    def __init__(self, source_id, events_per_second, attack_probability=0.0,
                 rng=None, tick_seconds=0.05):
        self.source_id = source_id
        self._rate = events_per_second
        self._attack_probability = attack_probability     # chance per second
        self._rng = rng or random.Random()
        self._tick = tick_seconds
        self._attack_requested = False

    def request_attack(self):
        """Ask this producer to inject an attack on its next tick (safe from any thread)."""
        self._attack_requested = True

    async def run(self, emit, should_stop):
        """Keep producing until should_stop() says stop. `emit` is an async function."""
        # Timers are not exact (on Windows a short sleep can take about 15 ms longer),
        # so we measure the real time that passed and make the events for that time.
        last = time.perf_counter()
        while not should_stop():
            now = time.perf_counter()
            elapsed, last = now - last, now
            if self._attack_requested or self._rng.random() < self._attack_probability * elapsed:
                self._attack_requested = False
                await self._inject_attack(emit)
            expected = self._rate * elapsed
            whole = int(expected)
            count = whole + (1 if self._rng.random() < expected - whole else 0)
            for _ in range(count):
                kind = self._rng.choice(NORMAL_EVENTS)
                await emit(QueuedEvent(self.source_id, kind, "Low",
                                       f"Simulated {kind}", datetime.now()))
            await asyncio.sleep(self._tick)

    async def _inject_attack(self, emit):
        """5 failed logins, then a successful one, then a privilege escalation."""
        steps = ["LOGIN_FAILED"] * 5 + ["LOGIN_SUCCESS", "PRIVILEGE_ESCALATION"]
        for number, kind in enumerate(steps, start=1):
            last = number == len(steps)
            await emit(QueuedEvent(self.source_id, kind, "High" if last else "Medium",
                                   f"Simulated attack step {number}", datetime.now(), last))
            await asyncio.sleep(self._rng.uniform(0.02, 0.1))