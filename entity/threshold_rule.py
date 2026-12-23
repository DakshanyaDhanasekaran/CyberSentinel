from datetime import timedelta

from entity.correlation_rule import CorrelationRule
from entity.validation import check_text, check_positive_int


class ThresholdRule(CorrelationRule):
    """Matches when N events of one type happen inside the time window.

    Example: 5 LOGIN_FAILED events within 60 seconds (someone guessing passwords).
    """

    def __init__(self, rule_id=None, rule_name=None, pattern_description=None,
                 window_seconds=None, active=True, event_type=None, threshold=None):
        super().__init__(rule_id, rule_name, pattern_description, window_seconds, active)
        self._event_type = ""
        self._threshold = 1
        if event_type is not None:
            self.event_type = event_type
        if threshold is not None:
            self.threshold = threshold

    @property
    def event_type(self):
        return self._event_type

    @event_type.setter
    def event_type(self, value):
        self._event_type = check_text(value, "EventType", 50)

    @property
    def threshold(self):
        return self._threshold

    @threshold.setter
    def threshold(self, value):
        self._threshold = check_positive_int(value, "Threshold")

    def _matches(self, ordered_events):
        times = [e.occurred_at for e in ordered_events if e.event_type == self._event_type]
        window = timedelta(seconds=self._window_seconds)
        start = 0
        for end in range(len(times)):
            # slide the left edge forward until everything fits inside the window
            while times[end] - times[start] > window:
                start += 1
            if end - start + 1 >= self._threshold:
                return True
        return False