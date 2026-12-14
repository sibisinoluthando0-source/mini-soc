import csv
import sys
from collections import defaultdict
from datetime import datetime, timedelta

# Rule settings (we can change these later)
FAIL_LIMIT = 10                          # this many failures...
WINDOW = timedelta(minutes=5)            # ...inside this much time = alert
SUCCESS_WITHIN = timedelta(minutes=10)   # a success this soon after = HIGH

if len(sys.argv) != 2:
    print("Usage: py brute_force.py <path to events csv>")
    sys.exit(1)

failures = defaultdict(list)    # ip -> list of failed-login times
successes = defaultdict(list)   # ip -> list of (time, account)
total = 0

with open(sys.argv[1], newline="") as f:
    for row in csv.DictReader(f):
        total += 1
        t = datetime.fromisoformat(row["time"])
        ip = row["ip"]
        if row["event_id"] == "4625":
            failures[ip].append(t)
        elif row["event_id"] == "4624":
            successes[ip].append((t, row["account"]))

alerts = 0

for ip, times in failures.items():
    times.sort()
    for start in times:
        in_window = [t for t in times if start <= t <= start + WINDOW]
        if len(in_window) >= FAIL_LIMIT:
            alerts += 1
            last_fail = max(in_window)
            hit = None
            for t, account in successes[ip]:
                if last_fail <= t <= last_fail + SUCCESS_WITHIN:
                    hit = (t, account)
            if hit:
                print(f"[HIGH] Brute force then successful login (T1110.001) "
                      f"ip={ip} failures={len(in_window)} "
                      f"success_as={hit[1]} at {hit[0]}")
            else:
                print(f"[MEDIUM] Possible brute force (T1110.001) "
                      f"ip={ip} failures={len(in_window)}")
            break

print(f"Checked {total} events. Alerts raised: {alerts}")