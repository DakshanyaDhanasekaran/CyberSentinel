"""Live per-client summary for the dashboard. Every client's numbers are worked out
at the same time (concurrently) with asyncio.gather."""
import asyncio
import threading
import time
from dataclasses import dataclass

from dao.analytics import OPEN_STATUSES


@dataclass(frozen=True)
class ClientSummary:
    client_id: int
    company_name: str
    open_incidents: int
    events_total: int
    events_per_second: float
    error: str = ""          # filled in only if this client's calculation failed


class ClientSummaryAggregator:

    def __init__(self, service):
        self._service = service
        self._previous = {}                    # client_id -> (events so far, time)
        self._lock = threading.Lock()

    def compute(self):
        """Return one ClientSummary per client, worked out concurrently."""
        return asyncio.run(self._compute_all())

    async def _compute_all(self):
        clients = self._service.get_clients()
        incidents = self._service.get_incidents()        # one snapshot shared by everyone
        events = self._service.events_per_client()
        now = time.monotonic()
        jobs = [asyncio.to_thread(self._summarise, c, incidents, events, now) for c in clients]
        results = await asyncio.gather(*jobs, return_exceptions=True)
        summaries = []
        for client, result in zip(clients, results):
            if isinstance(result, Exception):            # one failure must not hide the rest
                result = ClientSummary(client.client_id, client.company_name, 0, 0, 0.0, str(result))
            summaries.append(result)
        return summaries

    def _summarise(self, client, incidents, events, now):
        open_count = sum(1 for i in incidents
                         if i.client_id == client.client_id and i.status in OPEN_STATUSES)
        total = events.get(client.client_id, 0)
        with self._lock:
            before_count, before_time = self._previous.get(client.client_id, (0, now))
            self._previous[client.client_id] = (total, now)
        seconds = now - before_time
        rate = (total - before_count) / seconds if seconds > 0 else 0.0
        return ClientSummary(client.client_id, client.company_name, open_count, total, round(rate, 1))