from entity.correlation_rule import CorrelationRule


class SilentSourceRule(CorrelationRule):
    """The 'Source Went Silent' rule. It is a system rule: it never matches events.
    The silent-source sweep raises incidents under it when a source stops talking."""

    @property
    def default_severity(self):
        return "Low"                     # lower than a real attack

    def evaluate(self, events):
        return False                     # nothing to look for in the events themselves

    def _matches(self, ordered_events):
        return False