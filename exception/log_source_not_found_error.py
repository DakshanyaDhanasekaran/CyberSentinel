from exception.cybersentinel_error import CyberSentinelError


class LogSourceNotFoundError(CyberSentinelError):
    """Raised when an event or lookup uses a SourceID that does not exist."""

    def __init__(self, source_id):
        self.source_id = source_id
        super().__init__(f"Log source {source_id} does not exist")