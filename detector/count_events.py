import re
import sys
from collections import Counter

from Evtx.Evtx import Evtx

if len(sys.argv) != 2:
    print("Usage: py count_events.py <path to .evtx file>")
    sys.exit(1)

path = sys.argv[1]
counts = Counter()
first_time = None
last_time = None

with Evtx(path) as log:
    for record in log.records():
        xml = record.xml()
        id_match = re.search(r"<EventID[^>]*>(\d+)</EventID>", xml)
        if id_match:
            counts[id_match.group(1)] += 1
        time_match = re.search(r'<TimeCreated SystemTime="([^"]+)"', xml)
        if time_match:
            t = time_match.group(1)
            if first_time is None or t < first_time:
                first_time = t
            if last_time is None or t > last_time:
                last_time = t

for event_id in ("4624", "4625", "4720", "1102"):
    print(event_id, counts[event_id])
print("total events:", sum(counts.values()))
print("oldest event (UTC):", first_time)
print("newest event (UTC):", last_time)
print("most common IDs:", counts.most_common(5))