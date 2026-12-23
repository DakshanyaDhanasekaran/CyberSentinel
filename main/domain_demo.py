"""Sprint 2 console demo: the domain model working with no database.

Run from the project folder with:   python -m main.domain_demo
"""
from datetime import datetime, timedelta

from entity.security_event import SecurityEvent
from entity.threshold_rule import ThresholdRule
from entity.sequence_rule import SequenceRule
from entity.correlation_rule import CorrelationRule

START = datetime(2026, 12, 23, 10, 0, 0)


def make_stream(items):
    """items = list of (seconds after START, event type). Returns SecurityEvents."""
    return [SecurityEvent(n, 1, event_type, "High", "demo", START + timedelta(seconds=sec))
            for n, (sec, event_type) in enumerate(items, start=1)]


def show(title):
    print()
    print("=" * 60)
    print(title)
    print("=" * 60)


# ---- 1. One mixed list of rules (two different child classes) ----
rules = [
    ThresholdRule(1, "Brute Force Login", "THRESHOLD: 5 LOGIN_FAILED events", 60,
                  event_type="LOGIN_FAILED", threshold=5),
    ThresholdRule(2, "Port Scan Burst", "THRESHOLD: 10 PORT_SCAN events", 30,
                  event_type="PORT_SCAN", threshold=10),
    SequenceRule(3, "Account Takeover", "SEQUENCE: failed login, success, privilege escalation", 300,
                 steps=["LOGIN_FAILED", "LOGIN_SUCCESS", "PRIVILEGE_ESCALATION"]),
]

# ---- 2. Three event streams ----
streams = {
    "Attack inside the window": make_stream(
        [(0, "LOGIN_FAILED"), (10, "LOGIN_FAILED"), (20, "LOGIN_FAILED"),
         (30, "LOGIN_FAILED"), (40, "LOGIN_FAILED"),
         (60, "LOGIN_SUCCESS"), (90, "PRIVILEGE_ESCALATION")]),
    "Normal traffic": make_stream([(0, "LOGIN_SUCCESS"), (500, "FILE_ACCESS")]),
    "Same attack spread out": make_stream(
        [(0, "LOGIN_FAILED"), (100, "LOGIN_FAILED"), (200, "LOGIN_FAILED"),
         (300, "LOGIN_FAILED"), (400, "LOGIN_FAILED"),
         (500, "LOGIN_SUCCESS"), (900, "PRIVILEGE_ESCALATION")]),
}

show("1. Polymorphism: one loop, every rule uses its own logic")
for stream_name, stream in streams.items():
    print(f"\nStream: {stream_name}")
    for rule in rules:                       # no type checking anywhere
        verdict = "MATCH" if rule.evaluate(stream) else "no match"
        print(f"   {rule.rule_name:<20} -> {verdict}")

show("2. Window boundary: exactly on the edge counts, one second later does not")
edge = ThresholdRule(9, "Edge test", "3 failures in 60s", 60, event_type="LOGIN_FAILED", threshold=3)
print("Events at 0s, 30s, 60s  ->", edge.evaluate(make_stream([(0, "LOGIN_FAILED"), (30, "LOGIN_FAILED"), (60, "LOGIN_FAILED")])))
print("Events at 0s, 30s, 61s  ->", edge.evaluate(make_stream([(0, "LOGIN_FAILED"), (30, "LOGIN_FAILED"), (61, "LOGIN_FAILED")])))

show("3. A switched-off rule never matches")
rules[0].active = False
print(rules[0])
print("Attack stream ->", rules[0].evaluate(streams["Attack inside the window"]))
rules[0].active = True

show("4. Rule violations are refused")
attempts = [
    ("A rule with a window of 0 seconds", lambda: ThresholdRule(1, "x", "y", 0, event_type="A", threshold=1)),
    ("A sequence with only one step", lambda: SequenceRule(1, "x", "y", 60, steps=["ONLY_ONE"])),
    ("An empty rule name", lambda: ThresholdRule(1, "", "y", 60, event_type="A", threshold=1)),
    ("Creating the abstract parent directly", lambda: CorrelationRule(1, "x", "y", 60)),
]
for label, attempt in attempts:
    try:
        attempt()
        print(f"{label}: NOT refused")
    except (ValueError, TypeError) as error:
        print(f"{label}: refused -> {error}")