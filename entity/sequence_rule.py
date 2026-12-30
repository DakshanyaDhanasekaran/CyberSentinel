from datetime import timedelta

from entity.correlation_rule import CorrelationRule


class SequenceRule(CorrelationRule):
    """Matches when events of given types happen in a set order inside the window.

    Example: LOGIN_FAILED, then LOGIN_SUCCESS, then PRIVILEGE_ESCALATION within
    300 seconds (someone guessed a password, got in, and made themselves admin).
    """

    def __init__(self, rule_id=None, rule_name=None, pattern_description=None,
                 window_seconds=None, active=True, steps=None):
        super().__init__(rule_id, rule_name, pattern_description, window_seconds, active)
        self._steps = ()
        if steps is not None:
            self.steps = steps

    @property
    def steps(self):
        return self._steps

    @steps.setter
    def steps(self, value):
        if (not isinstance(value, (list, tuple)) or len(value) < 2
                or not all(isinstance(s, str) and s.strip() for s in value)):
            raise ValueError("Steps must be a list of at least two event types")
        self._steps = tuple(s.strip() for s in value)

    @property
    def default_severity(self):
        # a full attack sequence (guess, get in, escalate) is more serious
        return "Critical"

    def _matches(self, ordered_events):
        steps = self._steps
        window = timedelta(seconds=self._window_seconds)
        for i, first in enumerate(ordered_events):
            if first.event_type != steps[0]:
                continue                      # a sequence has to start with step 1
            done = 1                          # steps found so far
            for later in ordered_events[i + 1:]:
                if done == len(steps):
                    break
                if later.occurred_at - first.occurred_at > window:
                    break                     # too late, this start cannot work
                if later.event_type == steps[done]:
                    done += 1
            if done == len(steps):
                return True
        return False