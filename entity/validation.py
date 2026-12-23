"""Small checking helpers shared by all entity classes (so the rules are written once)."""
from datetime import datetime

SEVERITIES = ("Low", "Medium", "High", "Critical")
SOURCE_TYPES = ("Firewall", "Server", "Endpoint")
SOURCE_STATUSES = ("Active", "Offline", "Suppressed")
INCIDENT_STATUSES = ("Open", "Assigned", "Closed")


def check_id(value, label, allow_none=False):
    """An ID must be a whole number, zero or more (None allowed only if asked)."""
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a whole number, zero or more")
    return value


def check_text(value, label, max_len, allow_empty=False):
    """Text must be a string, not empty (unless allowed) and not too long."""
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    value = value.strip()
    if not value and not allow_empty:
        raise ValueError(f"{label} cannot be empty")
    if len(value) > max_len:
        raise ValueError(f"{label} cannot be longer than {max_len} characters")
    return value


def check_positive_int(value, label):
    """A whole number that is at least 1 (for example a time window in seconds)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a whole number of 1 or more")
    return value


def check_bool(value, label):
    """Must be exactly True or False."""
    if not isinstance(value, bool):
        raise ValueError(f"{label} must be True or False")
    return value


def check_choice(value, label, allowed):
    """The value must be one of the allowed words."""
    if value not in allowed:
        raise ValueError(f"{label} must be one of: {', '.join(allowed)}")
    return value


def check_datetime(value, label):
    """The value must be a real date and time."""
    if not isinstance(value, datetime):
        raise ValueError(f"{label} must be a date and time")
    return value