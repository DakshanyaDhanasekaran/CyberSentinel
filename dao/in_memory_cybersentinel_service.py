"""The Sprint 3 service: it does all 8 jobs, keeping everything in Python lists and
dictionaries (no database). In Sprint 4 a database version replaces it."""
import logging
import threading
from collections import Counter, deque
from datetime import datetime, timedelta

from dao.i_cybersentinel_service import ICyberSentinelService
from entity.correlation_rule import CorrelationRule
from entity.incident import Incident
from entity.security_event import SecurityEvent
from entity.validation import check_text
from exception.log_source_not_found_error import LogSourceNotFoundError
from exception.log_source_offline_error import LogSourceOfflineError

log = logging.getLogger(__name__)


class InMemoryCyberSentinelService(ICyberSentinelService):

    def __init__(self, clock=datetime.now):
        self._clock = clock                  # a fake clock can be passed in for tests
        self._lock = threading.RLock()       # one lock: many threads share this object
        self._clients = {}
        self._analysts = {}
        self._sources = {}
        self._rules = {}
        self._incidents = {}
        self._events = {}                    # source_id -> recent events (newest at the end)
        self._last_event_time = {}           # source_id -> time of its latest event
        self._last_raised = {}               # (source_id, rule_id) -> when we last raised it
        self._resolution_notes = {}
        self._suppression_reasons = {}
        self._listeners = []                 # functions to call when an incident is raised
        self._counters = Counter()           # id counters per kind
        self._events_ingested = 0
        self._events_per_client = Counter()
        self._retention = timedelta(seconds=300)

    # ---------- helpers that are not part of the 8-method contract ----------
    def _new_id(self, kind, given=0):
        """Hand out the next id, or keep the one given (refusing duplicates)."""
        store = {"client": self._clients, "analyst": self._analysts, "source": self._sources,
                 "rule": self._rules, "incident": self._incidents}.get(kind)
        if given:
            if store is not None and given in store:
                raise ValueError(f"{kind} {given} already exists")
            self._counters[kind] = max(self._counters[kind], given)
            return given
        self._counters[kind] += 1
        return self._counters[kind]

    def add_client(self, client):
        with self._lock:
            client.client_id = self._new_id("client", client.client_id)
            self._clients[client.client_id] = client
            return client

    def add_analyst(self, analyst):
        with self._lock:
            analyst.analyst_id = self._new_id("analyst", analyst.analyst_id)
            self._analysts[analyst.analyst_id] = analyst
            return analyst

    def add_incident_listener(self, function):
        """Register a function that is called with every new Incident (used for paging)."""
        with self._lock:
            self._listeners.append(function)

    def mark_source_offline(self, source_id):
        """Used by the silent-source sweep."""
        with self._lock:
            self._get_source(source_id).status = "Offline"

    def _get_source(self, source_id):
        source = self._sources.get(source_id)
        if source is None:
            raise LogSourceNotFoundError(source_id)
        return source

    def _get_incident(self, incident_id):
        incident = self._incidents.get(incident_id)
        if incident is None:
            raise ValueError(f"Incident {incident_id} does not exist")
        return incident

    # ---------- read-only views (copies, so callers cannot damage the data) ----------
    def get_clients(self):
        with self._lock:
            return list(self._clients.values())

    def get_analysts(self):
        with self._lock:
            return list(self._analysts.values())

    def get_sources(self):
        with self._lock:
            return list(self._sources.values())

    def get_rules(self):
        with self._lock:
            return list(self._rules.values())

    def get_incidents(self):
        with self._lock:
            return list(self._incidents.values())

    def get_events(self, source_id):
        with self._lock:
            return list(self._events.get(source_id, ()))

    def get_last_event_times(self):
        with self._lock:
            return dict(self._last_event_time)

    def get_resolution_notes(self, incident_id):
        with self._lock:
            return self._resolution_notes.get(incident_id)

    def events_per_client(self):
        with self._lock:
            return dict(self._events_per_client)

    @property
    def events_ingested(self):
        with self._lock:
            return self._events_ingested

    # ---------- the 8 jobs of the contract ----------
    def register_log_source(self, source):
        with self._lock:
            if source.client_id not in self._clients:
                raise ValueError(f"Client {source.client_id} does not exist")
            source.source_id = self._new_id("source", source.source_id)
            self._sources[source.source_id] = source
            return source

    def update_correlation_rule(self, rule):
        if not isinstance(rule, CorrelationRule):
            raise ValueError("rule must be a CorrelationRule")
        with self._lock:
            if rule.rule_id == 0:
                rule.rule_id = self._new_id("rule")
            else:
                self._counters["rule"] = max(self._counters["rule"], rule.rule_id)
            self._rules[rule.rule_id] = rule         # adds, or replaces if the id exists
            longest = max(r.window_seconds for r in self._rules.values())
            self._retention = timedelta(seconds=max(300, longest))
            return rule

    def ingest_event(self, source_id, event_type, severity, raw_message, occurred_at):
        with self._lock:
            source = self._get_source(source_id)
            self._counters["event"] += 1
            # building the object checks every value, before anything is stored
            event = SecurityEvent(self._counters["event"], source_id, event_type,
                                  severity, raw_message, occurred_at)
            if source.status == "Offline":
                source.status = "Active"             # it is talking again
            window = self._events.setdefault(source_id, deque())
            window.append(event)
            latest = max(self._last_event_time.get(source_id, occurred_at), occurred_at)
            self._last_event_time[source_id] = latest
            while window and window[0].occurred_at < latest - self._retention:
                window.popleft()                      # forget events older than any rule needs
            self._events_ingested += 1
            self._events_per_client[source.client_id] += 1
            return event

    def evaluate_correlation(self, source_id):
        with self._lock:
            source = self._get_source(source_id)
            if source.status == "Offline":
                raise LogSourceOfflineError(source_id)
            if source.status == "Suppressed":
                return []                             # known noisy source: no new incidents
            events = list(self._events.get(source_id, ()))
            latest = self._last_event_time.get(source_id)
            rules = [r for r in self._rules.values() if r.active]
            now = self._clock()
        if not events:
            return []
        raised = []
        for rule in rules:
            window = timedelta(seconds=rule.window_seconds)
            recent = [e for e in events if e.occurred_at >= latest - window]
            if not rule.evaluate(recent):             # each rule uses its own logic
                continue
            with self._lock:
                key = (source_id, rule.rule_id)
                last = self._last_raised.get(key)
                if last is not None and now - last < window:
                    continue                          # same attack, already reported
                self._last_raised[key] = now
            raised.append(self.raise_incident(source.client_id, rule.rule_id, rule.default_severity))
        return raised

    def raise_incident(self, client_id, rule_id, severity):
        with self._lock:
            if client_id not in self._clients:
                raise ValueError(f"Client {client_id} does not exist")
            if rule_id not in self._rules:
                raise ValueError(f"Rule {rule_id} does not exist")
            incident = Incident(self._new_id("incident"), client_id, rule_id, severity,
                                self._clock(), "Open", None)
            self._incidents[incident.incident_id] = incident
            listeners = list(self._listeners)
        for notify in listeners:                      # route to on-call (outside the lock)
            try:
                notify(incident)
            except Exception:
                log.exception("A listener failed for incident %s", incident.incident_id)
        return incident

    def assign_incident(self, incident_id, analyst_id):
        with self._lock:
            incident = self._get_incident(incident_id)
            if analyst_id not in self._analysts:
                raise ValueError(f"Analyst {analyst_id} does not exist")
            if incident.status == "Closed":
                raise ValueError(f"Incident {incident_id} is already closed")
            incident.assigned_analyst_id = analyst_id
            incident.status = "Assigned"
            return incident

    def close_incident(self, incident_id, resolution_notes):
        notes = check_text(resolution_notes, "Resolution notes", 500)
        with self._lock:
            incident = self._get_incident(incident_id)
            if incident.status == "Closed":
                raise ValueError(f"Incident {incident_id} is already closed")
            incident.status = "Closed"
            self._resolution_notes[incident_id] = notes
            return incident

    def suppress_log_source(self, source_id, reason):
        reason = check_text(reason, "Reason", 200)
        with self._lock:
            source = self._get_source(source_id)
            source.status = "Suppressed"
            self._suppression_reasons[source_id] = reason
            return source