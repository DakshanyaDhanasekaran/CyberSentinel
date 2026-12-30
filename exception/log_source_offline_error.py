from exception.cybersentinel_error import CyberSentinelError


class LogSourceOfflineError(CyberSentinelError):
    """Raised when correlation is evaluated for a source marked Offline."""

    def __init__(self, source_id):
        self.source_id = source_id
        super().__init__(f"Log source {source_id} is offline, so correlation was not evaluated")