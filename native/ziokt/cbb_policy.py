"""Mirrors the standalone Corium CBB local policy; no protocol TTL limit."""
def cbb_retention(directory):
    """Local retention, not a signed expiry or consensus parameter."""
    from pathlib import Path
    path = Path(directory) / 'cbb-retention-hours'
    try:
        raw = path.read_text(encoding='ascii').strip()
    except FileNotFoundError:
        raw = '168'
    return cbb_parse_hours(raw)


def cbb_parse_hours(raw):
    if not isinstance(raw, str) or not raw.isascii() or not raw.isdecimal():
        raise ValueError('CBB retention requires integer hours >= 24')
    raw = raw.lstrip('0') or '0'
    if len(raw) < 2 or (len(raw) == 2 and raw < '24'):
        raise ValueError('CBB retention requires integer hours >= 24')
    # No policy maximum. Saturate only at SQLite's signed integer representation.
    seconds = min(int(raw) * 3600, 9223372036854775807) if len(raw) <= 19 else 9223372036854775807
    return raw, seconds


def cbb_expiry(timestamp, seconds):
    return min(timestamp + seconds, 9223372036854775807)
