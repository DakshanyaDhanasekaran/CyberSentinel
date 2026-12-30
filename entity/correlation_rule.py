from abc import ABC, abstractmethod

from entity.validation import check_id, check_text, check_positive_int, check_bool


class CorrelationRule(ABC):
    """An attack-pattern rule. This is the parent of ThresholdRule and SequenceRule.

    It is abstract: you cannot create a plain CorrelationRule, only one of its
    children. The parent holds what every rule shares (id, name, window, active
    switch). Each child decides for itself how to recognise its pattern.
    """

    def __init__(self, rule_id=None, rule_name=None, pattern_description=None,
                 window_seconds=None, active=True):
        self._rule_id = 0
        self._rule_name = ""
        self._pattern_description = ""
        self._window_seconds = 1
        self._active = True
        if rule_id is not None:
            self.rule_id = rule_id
        if rule_name is not None:
            self.rule_name = rule_name
        if pattern_description is not None:
            self.pattern_description = pattern_description
        if window_seconds is not None:
            self.window_seconds = window_seconds
        if active is not None:
            self.active = active

    @property
    def rule_id(self):
        return self._rule_id

    @rule_id.setter
    def rule_id(self, value):
        self._rule_id = check_id(value, "RuleID")

    @property
    def rule_name(self):
        return self._rule_name

    @rule_name.setter
    def rule_name(self, value):
        self._rule_name = check_text(value, "RuleName", 100)

    @property
    def pattern_description(self):
        return self._pattern_description

    @pattern_description.setter
    def pattern_description(self, value):
        self._pattern_description = check_text(value, "PatternDescription", 300)

    @property
    def window_seconds(self):
        return self._window_seconds

    @window_seconds.setter
    def window_seconds(self, value):
        self._window_seconds = check_positive_int(value, "WindowSeconds")

    @property
    def active(self):
        return self._active

    @active.setter
    def active(self, value):
        self._active = check_bool(value, "Active")

    @property
    def default_severity(self):
        """How serious an incident from this rule is. A child class can override it."""
        return "High"

    def evaluate(self, events):
        """Does this stream of SecurityEvents match the rule? Returns True or False.

        The shared steps are done here once: skip switched-off rules, make sure
        every event has a time, and put the events in time order. Then the child
        class does the part that is different.
        """
        if not self._active:
            return False
        if any(e.occurred_at is None for e in events):
            raise ValueError("Every event needs an OccurredAt time")
        ordered = sorted(events, key=lambda e: e.occurred_at)
        return self._matches(ordered)

    @abstractmethod
    def _matches(self, ordered_events):
        """Each child class writes its own version of this."""

    def __str__(self):
        state = "on" if self._active else "off"
        return f"{type(self).__name__} {self._rule_id}: {self._rule_name} ({self._window_seconds}s window, {state})"