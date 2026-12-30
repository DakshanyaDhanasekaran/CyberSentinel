"""In-memory analytics: they work on plain Python lists, with no database.

Each function handles the edge cases: an empty list, None instead of a list,
and ties.
"""
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta

from entity.validation import SEVERITIES, SOURCE_STATUSES, check_choice

# An incident counts as "open" while it is not Closed. Change this one line if a
# mentor says only the status 'Open' should count.
OPEN_STATUSES = ("Open", "Assigned")


@dataclass(frozen=True)
class ClientIncidentCount:
    """A small value object: it cannot be changed after it is created."""
    client_id: int
    company_name: str
    open_incidents: int


def get_sources_by_status(sources, status):
    """Return the log sources that have the given status."""
    check_choice(status, "Status", SOURCE_STATUSES)
    return [s for s in (sources or []) if s.status == status]


def get_incident_count_by_severity(incidents):
    """Return {severity: how many incidents}, for severities that occur, low to critical."""
    counts = Counter(i.severity for i in (incidents or []))
    return {severity: counts[severity] for severity in SEVERITIES if counts[severity]}


def get_silent_sources(sources, last_event_time, stale_after, now=None):
    """Return the sources with no event inside the last `stale_after` period.

    last_event_time: dict of SourceID -> datetime of that source's latest event.
    A source that has never sent an event counts as silent. An event exactly
    `stale_after` old is not yet silent; one second older is.
    """
    if not isinstance(stale_after, timedelta):
        raise ValueError("stale_after must be a timedelta, for example timedelta(minutes=5)")
    now = now or datetime.now()
    last_event_time = last_event_time or {}
    silent = []
    for source in (sources or []):
        last = last_event_time.get(source.source_id)
        if last is None or now - last > stale_after:
            silent.append(source)
    return silent


def get_most_affected_clients(clients, incidents, top_n):
    """Count open incidents per client and return the top N, highest first.

    Ties are broken by company name, so the ranking is always the same.
    Clients with no open incidents are left out.
    """
    if isinstance(top_n, bool) or not isinstance(top_n, int) or top_n < 0:
        raise ValueError("top_n must be a whole number, zero or more")
    names = {c.client_id: c.company_name for c in (clients or [])}
    counts = Counter(i.client_id for i in (incidents or []) if i.status in OPEN_STATUSES)
    rows = [ClientIncidentCount(client_id, names.get(client_id, "Unknown client"), n)
            for client_id, n in counts.items()]
    rows.sort(key=lambda r: (-r.open_incidents, r.company_name))
    return rows[:top_n]