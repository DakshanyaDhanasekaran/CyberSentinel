from entity.validation import (check_id, check_text, check_choice,
                               check_datetime, SEVERITIES)


class SecurityEvent:
    """One log line from one machine (a row of the SecurityEvent table)."""

    def __init__(self, event_id=None, source_id=None, event_type=None,
                 severity=None, raw_message=None, occurred_at=None):
        self._event_id = 0
        self._source_id = 0
        self._event_type = ""
        self._severity = ""
        self._raw_message = ""
        self._occurred_at = None
        if event_id is not None:
            self.event_id = event_id
        if source_id is not None:
            self.source_id = source_id
        if event_type is not None:
            self.event_type = event_type
        if severity is not None:
            self.severity = severity
        if raw_message is not None:
            self.raw_message = raw_message
        if occurred_at is not None:
            self.occurred_at = occurred_at

    @property
    def event_id(self):
        return self._event_id

    @event_id.setter
    def event_id(self, value):
        self._event_id = check_id(value, "EventID")

    @property
    def source_id(self):
        return self._source_id

    @source_id.setter
    def source_id(self, value):
        self._source_id = check_id(value, "SourceID")

    @property
    def event_type(self):
        return self._event_type

    @event_type.setter
    def event_type(self, value):
        self._event_type = check_text(value, "EventType", 50)

    @property
    def severity(self):
        return self._severity

    @severity.setter
    def severity(self, value):
        self._severity = check_choice(value, "Severity", SEVERITIES)

    @property
    def raw_message(self):
        return self._raw_message

    @raw_message.setter
    def raw_message(self, value):
        # the original log text is optional, so empty is allowed
        self._raw_message = check_text(value, "RawMessage", 500, allow_empty=True)

    @property
    def occurred_at(self):
        return self._occurred_at

    @occurred_at.setter
    def occurred_at(self, value):
        self._occurred_at = check_datetime(value, "OccurredAt")

    def __str__(self):
        return (f"SecurityEvent {self._event_id}: {self._event_type} "
                f"[{self._severity}] from source {self._source_id} at {self._occurred_at}")