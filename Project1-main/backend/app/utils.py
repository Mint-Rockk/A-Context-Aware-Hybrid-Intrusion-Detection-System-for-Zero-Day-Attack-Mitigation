from datetime import datetime, timezone

def ensure_tz_compatible(dt1: datetime, dt2: datetime) -> tuple[datetime, datetime]:
    """Ensures two datetime objects are compatible for comparison (both naive or both aware)."""
    if dt1.tzinfo is None and dt2.tzinfo is not None:
        return dt1, dt2.replace(tzinfo=None)
    elif dt1.tzinfo is not None and dt2.tzinfo is None:
        return dt1.replace(tzinfo=None), dt2
    return dt1, dt2

def now_utc() -> datetime:
    """Returns the current UTC time as an aware datetime."""
    return datetime.now(timezone.utc)
