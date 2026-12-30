"""Pages the on-call analyst when a Critical incident is raised.
All channels are tried at the same moment (concurrent futures). If nobody
acknowledges in time, the secondary analyst is paged in the same way."""
import logging
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass

log = logging.getLogger(__name__)

CHANNELS = ("SMS", "Email", "Phone call")


@dataclass(frozen=True)
class PageAttempt:
    incident_id: int
    analyst_id: int
    channel: str
    delivered: bool


class OnCallPager:

    def __init__(self, primary, secondary, channels=CHANNELS, ack_timeout=30.0,
                 failure_chance=0.1, ack_plan=None, seed=None, say=None):
        """ack_plan: {analyst_id: seconds until that analyst acknowledges, or None = never}.
        It simulates people. say: a function used to print what is happening."""
        self._levels = (("primary", primary), ("secondary", secondary))
        self._channels = channels
        self._ack_timeout = ack_timeout
        self._failure_chance = failure_chance
        self._ack_plan = ack_plan or {}
        self._rng = random.Random(seed)
        self._say = say or (lambda text: log.info(text))
        self._acks = {}                        # incident_id -> (Event, who acknowledged)
        self._lock = threading.Lock()
        self.attempts = []
        self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="pager")

    def handle_incident(self, incident):
        """Register this with service.add_incident_listener(...)."""
        if incident.severity == "Critical":
            self._executor.submit(self._escalate, incident)

    def acknowledge(self, incident_id, analyst_id):
        """Called when an analyst says 'I have it'."""
        with self._lock:
            event, _ = self._acks.setdefault(incident_id, (threading.Event(), None))
            self._acks[incident_id] = (event, analyst_id)
        event.set()

    def acknowledged_by(self, incident_id):
        with self._lock:
            return self._acks.get(incident_id, (None, None))[1]

    def shutdown(self):
        self._executor.shutdown(wait=True)

    # ---- inside ----
    def _escalate(self, incident):
        with self._lock:
            event, _ = self._acks.setdefault(incident.incident_id, (threading.Event(), None))
        for level, analyst in self._levels:
            self._say(f"   [pager] incident {incident.incident_id}: paging {level} "
                      f"{analyst.full_name()} on {', '.join(self._channels)} at the same time")
            self._send_everywhere(incident, analyst)
            delay = self._ack_plan.get(analyst.analyst_id)
            if delay is not None:                          # a simulated person who will answer
                timer = threading.Timer(delay, self.acknowledge,
                                        args=(incident.incident_id, analyst.analyst_id))
                timer.daemon = True
                timer.start()
            if event.wait(self._ack_timeout):
                self._say(f"   [pager] incident {incident.incident_id}: "
                          f"acknowledged by analyst {self.acknowledged_by(incident.incident_id)}")
                return
            self._say(f"   [pager] incident {incident.incident_id}: no answer from {level}")
        self._say(f"   [pager] incident {incident.incident_id}: NOBODY acknowledged!")

    def _send_everywhere(self, incident, analyst):
        with ThreadPoolExecutor(max_workers=len(self._channels)) as pool:
            futures = [pool.submit(self._send, incident, analyst, ch) for ch in self._channels]
            wait(futures)                                  # all channels finish together
        for future in futures:
            with self._lock:
                self.attempts.append(future.result())

    def _send(self, incident, analyst, channel):
        time.sleep(self._rng.uniform(0.05, 0.2))           # pretend to deliver
        delivered = self._rng.random() >= self._failure_chance
        return PageAttempt(incident.incident_id, analyst.analyst_id, channel, delivered)