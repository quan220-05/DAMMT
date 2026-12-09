from datetime import datetime, timezone


def event_time(event, fallback):
    timestamp = event.get("timestamp")
    if isinstance(timestamp, str):
        try:
            parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
        except ValueError:
            pass
    return fallback()


def record_in_window(history, timestamp, window_seconds, limit):
    newest_time = max(timestamp, history[-1]) if history else timestamp
    threshold_time = newest_time - window_seconds
    while history and history[0] < threshold_time:
        history.popleft()
    if timestamp < threshold_time:
        return False

    below_threshold = len(history) < limit
    history.append(timestamp)
    # Logstash workers can deliver access logs out of order.
    if len(history) > 1 and history[-2] > timestamp:
        ordered = sorted(history)
        history.clear()
        history.extend(ordered)
    if len(history) > limit:
        history.popleft()
    return below_threshold and len(history) == limit
