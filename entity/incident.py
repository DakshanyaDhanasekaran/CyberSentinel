from entity.validation import (check_id, check_choice, check_datetime,
                               SEVERITIES, INCIDENT_STATUSES)


class Incident:
    """One alarm (a row of the Incident table)."""

    def __init__(self, incident_id=None, client_id=None, rule_id=None, severity=None,
                 raised_at=None, status="Open", assigned_analyst_id=None):
        self._incident_id = 0
        self._client_id = 0
        self._rule_id = 0
        self._severity = ""
        self._raised_at = None
        self._status = "Open"             # same default as the database
        self._assigned_analyst_id = None  # empty until someone is assigned
        if incident_id is not None:
            self.incident_id = incident_id
        if client_id is not None:
            self.client_id = client_id
        if rule_id is not None:
            self.rule_id = rule_id
        if severity is not None:
            self.severity = severity
        if raised_at is not None:
            self.raised_at = raised_at
        if status is not None:
            self.status = status
        if assigned_analyst_id is not None:
            self.assigned_analyst_id = assigned_analyst_id

    @property
    def incident_id(self):
        return self._incident_id

    @incident_id.setter
    def incident_id(self, value):
        self._incident_id = check_id(value, "IncidentID")

    @property
    def client_id(self):
        return self._client_id

    @client_id.setter
    def client_id(self, value):
        self._client_id = check_id(value, "ClientID")

    @property
    def rule_id(self):
        return self._rule_id

    @rule_id.setter
    def rule_id(self, value):
        self._rule_id = check_id(value, "RuleID")

    @property
    def severity(self):
        return self._severity

    @severity.setter
    def severity(self, value):
        self._severity = check_choice(value, "Severity", SEVERITIES)

    @property
    def raised_at(self):
        return self._raised_at

    @raised_at.setter
    def raised_at(self, value):
        self._raised_at = check_datetime(value, "RaisedAt")

    @property
    def status(self):
        return self._status

    @status.setter
    def status(self, value):
        self._status = check_choice(value, "Status", INCIDENT_STATUSES)

    @property
    def assigned_analyst_id(self):
        return self._assigned_analyst_id

    @assigned_analyst_id.setter
    def assigned_analyst_id(self, value):
        self._assigned_analyst_id = check_id(value, "AssignedAnalystID", allow_none=True)

    def __str__(self):
        who = self._assigned_analyst_id if self._assigned_analyst_id is not None else "nobody yet"
        return (f"Incident {self._incident_id}: {self._severity}, {self._status}, "
                f"client {self._client_id}, rule {self._rule_id}, assigned to {who}")