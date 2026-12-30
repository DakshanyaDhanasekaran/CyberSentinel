from abc import ABC, abstractmethod


class ICyberSentinelService(ABC):
    """The contract: the eight things CyberSentinel's service must be able to do.

    This class only lists the jobs. It does no work itself. Real classes (first an
    in-memory one in Sprint 3, then the database one in Sprint 4) must provide every
    method, or Python will not let you create them.
    """

    @abstractmethod
    def register_log_source(self, source):
        """Register a new log source for a client. Returns the saved LogSource."""

    @abstractmethod
    def update_correlation_rule(self, rule):
        """Add a correlation rule, or update it if its RuleID already exists."""

    @abstractmethod
    def ingest_event(self, source_id, event_type, severity, raw_message, occurred_at):
        """Store one incoming event. Called very often.

        Raises LogSourceNotFoundError if source_id does not exist.
        """

    @abstractmethod
    def evaluate_correlation(self, source_id):
        """Check the active rules against this source's recent events.

        Returns the list of Incidents it raised (empty if nothing matched).
        Raises LogSourceNotFoundError if the source does not exist, and
        LogSourceOfflineError if the source is marked Offline.
        """

    @abstractmethod
    def raise_incident(self, client_id, rule_id, severity):
        """Create a new incident and route it to on-call. Returns the Incident."""

    @abstractmethod
    def assign_incident(self, incident_id, analyst_id):
        """Give an incident to an analyst. Returns the updated Incident."""

    @abstractmethod
    def close_incident(self, incident_id, resolution_notes):
        """Close a resolved incident. Returns the updated Incident."""

    @abstractmethod
    def suppress_log_source(self, source_id, reason):
        """Stop a noisy but harmless source from raising new incidents."""