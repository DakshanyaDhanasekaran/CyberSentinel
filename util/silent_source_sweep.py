"""A scheduled job: every `interval_seconds` it looks for log sources that have gone
quiet, marks them Offline and raises a lower-severity 'source went silent' incident."""
import logging
import threading
from datetime import datetime, timedelta

from dao.analytics import get_silent_sources, get_sources_by_status

log = logging.getLogger(__name__)


class SilentSourceSweep:

    def __init__(self, service, silent_rule_id, interval_seconds=30,
                 stale_after=timedelta(minutes=5), on_silent=None, started_at=None):
        self._service = service
        self._rule_id = silent_rule_id
        self._interval = interval_seconds
        self._stale_after = stale_after
        self._on_silent = on_silent
        # A source that has not sent anything since we started gets a grace period:
        # we count from the moment the sweep started, not from the beginning of time.
        self._started_at = started_at or datetime.now()
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._loop, name="silent-sweep", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join()

    def _loop(self):
        while not self._stop.wait(self._interval):
            try:
                self.run_once()
            except Exception:
                log.exception("Silent-source sweep failed")

    def run_once(self, now=None):
        """One sweep. Returns the sources it marked Offline."""
        now = now or datetime.now()
        # only Active sources: Offline ones were already reported, Suppressed ones are ignored on purpose
        active = get_sources_by_status(self._service.get_sources(), "Active")
        last_seen = {s.source_id: self._started_at for s in active}
        last_seen.update(self._service.get_last_event_times())
        went_silent = []
        for source in get_silent_sources(active, last_seen, self._stale_after, now):
            self._service.mark_source_offline(source.source_id)
            self._service.raise_incident(source.client_id, self._rule_id, "Low")
            went_silent.append(source)
            if self._on_silent:
                self._on_silent(source)
        return went_silent