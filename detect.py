"""Analyze a local CSV export of authentication events."""
import argparse
import csv
import ipaddress
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

FIELDS = {"event_id", "timestamp", "user", "source_ip", "outcome"}


def read_events(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or not FIELDS.issubset(reader.fieldnames):
            raise ValueError("CSV missing required fields")
        events = []
        seen = set()
        for line, row in enumerate(reader, start=2):
            try:
                event_id = row["event_id"].strip()
                user = row["user"].strip()
                timestamp = datetime.fromisoformat(row["timestamp"])
                ip = str(ipaddress.ip_address(row["source_ip"]))
                outcome = row["outcome"]
                if (not event_id or not user or event_id in seen
                        or timestamp.utcoffset() is None
                        or outcome not in {"failure", "success"}):
                    raise ValueError("invalid or duplicate event")
            except (AttributeError, TypeError, ValueError) as error:
                raise ValueError(f"CSV line {line}: {error}") from error
            seen.add(event_id)
            events.append((timestamp, event_id, user, ip, outcome))
    return sorted(events, key=lambda event: event[0])


def detect(events, threshold, window):
    failures = defaultdict(deque)
    alerts = []
    for timestamp, event_id, user, ip, outcome in events:
        recent = failures[user, ip]
        while recent and timestamp - recent[0][0] > window:
            recent.popleft()
        if outcome == "failure":
            recent.append((timestamp, event_id))
            if len(recent) != threshold:
                continue
            rule, severity = "AUTH-01", "medium"
            evidence = [item[1] for item in recent]
        else:
            if len(recent) < threshold:
                recent.clear()
                continue
            rule, severity = "AUTH-02", "high"
            evidence = [item[1] for item in recent] + [event_id]
            recent.clear()
        alerts.append({
            "rule": rule, "severity": severity, "timestamp": timestamp.isoformat(),
            "user": user, "source_ip": ip, "evidence": evidence,
        })
    return alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--minutes", type=int, default=5)
    args = parser.parse_args()
    if args.threshold < 1 or args.minutes < 1:
        parser.error("threshold and minutes must be positive")
    try:
        events = read_events(args.input)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    alerts = detect(events, args.threshold, timedelta(minutes=args.minutes))
    print(json.dumps({"events_read": len(events), "alerts": alerts}, indent=2))


if __name__ == "__main__":
    main()
