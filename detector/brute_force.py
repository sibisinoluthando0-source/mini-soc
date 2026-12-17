import csv
import sys
from collections import defaultdict
from datetime import datetime, timedelta

# Rule 1 settings: brute force from one IP (T1110.001)
FAIL_LIMIT = 10
WINDOW = timedelta(minutes=5)
SUCCESS_WITHIN = timedelta(minutes=10)

# Rule 2 settings: password spraying from one IP (T1110.003)
SPRAY_ACCOUNTS = 10
SPRAY_WINDOW = timedelta(minutes=10)

if len(sys.argv) != 2:
    print("Usage: py brute_force.py <path to events csv>")
    sys.exit(1)

failures = defaultdict(list)       # ip -> list of failed-login times
spray_events = defaultdict(list)   # ip -> list of (time, account) for failures
successes = defaultdict(list)      # ip -> list of (time, account)
total = 0

with open(sys.argv[1], newline="") as f:
    for row in csv.DictReader(f):
        total += 1
        t = datetime.fromisoformat(row["time"])
        ip = row["ip"]
        if row["event_id"] == "4625":
            failures[ip].append(t)
            spray_events[ip].append((t, row["account"]))
        elif row["event_id"] == "4624":
            successes[ip].append((t, row["account"]))

alerts = 0

# Rule 1: many failures from one IP in a short time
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

# Rule 2: many different accounts failing from one IP in a short time
for ip, items in spray_events.items():
    items.sort()
    for item in items:
        start = item[0]
        accounts = {acc for t, acc in items if start <= t <= start + SPRAY_WINDOW}
        if len(accounts) >= SPRAY_ACCOUNTS:
            alerts += 1
            print(f"[MEDIUM] Possible password spraying (T1110.003) "
                  f"ip={ip} accounts={len(accounts)}")
            break

print(f"Checked {total} events. Alerts raised: {alerts}")