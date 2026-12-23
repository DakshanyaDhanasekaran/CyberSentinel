from entity.validation import (check_id, check_text, check_choice,
                               SOURCE_TYPES, SOURCE_STATUSES)


class LogSource:
    """One machine that sends log events (a row of the LogSource table)."""

    def __init__(self, source_id=None, client_id=None, source_name=None,
                 source_type=None, status="Active"):
        self._source_id = 0
        self._client_id = 0
        self._source_name = ""
        self._source_type = ""
        self._status = "Active"          # same default as the database
        if source_id is not None:
            self.source_id = source_id
        if client_id is not None:
            self.client_id = client_id
        if source_name is not None:
            self.source_name = source_name
        if source_type is not None:
            self.source_type = source_type
        if status is not None:
            self.status = status

    @property
    def source_id(self):
        return self._source_id

    @source_id.setter
    def source_id(self, value):
        self._source_id = check_id(value, "SourceID")

    @property
    def client_id(self):
        return self._client_id

    @client_id.setter
    def client_id(self, value):
        self._client_id = check_id(value, "ClientID")

    @property
    def source_name(self):
        return self._source_name

    @source_name.setter
    def source_name(self, value):
        self._source_name = check_text(value, "SourceName", 100)

    @property
    def source_type(self):
        return self._source_type

    @source_type.setter
    def source_type(self, value):
        self._source_type = check_choice(value, "SourceType", SOURCE_TYPES)

    @property
    def status(self):
        return self._status

    @status.setter
    def status(self, value):
        self._status = check_choice(value, "Status", SOURCE_STATUSES)

    def __str__(self):
        return (f"LogSource {self._source_id}: {self._source_name} "
                f"({self._source_type}, {self._status}, client {self._client_id})")