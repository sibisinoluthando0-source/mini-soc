# Week 2 Notes

## Windows Event Logs
- 4624 means a successful login and 4625 means a failed login.
- Logon Type 5 with the account SYSTEM is Windows starting a background service, which is normal.
- A single 4625 is usually a typo. Many 4625s from one IP in a short time could be brute force.
- Status 0xC000006E means bad username or password, and the log doesn't say which.
- For local sign-ins, Source Network Address is `-`, so my detector must handle missing IPs.

## Brute force scenario
- 15 failed logins (4625) at 02:00 from one IP, then a success (4624) at 02:04 is likely brute force.
- To confirm, I check whether the success came from the same IP and what the account did next.
- My detector will count 4625 events per IP inside a time window.

## MITRE ATT&CK T1110 Brute Force
- Tactic: Credential Access.
- T1110.001 Password Guessing, T1110.002 Password Cracking, T1110.003 Password Spraying, T1110.004 Credential Stuffing.
- My rule "10 or more 4625 from one IP in 5 minutes" maps to T1110.001.
- MITRE says to watch for many failed logins followed by a success from the same IP or user.
- MITRE also says to watch for the same few passwords being tried on many accounts quickly (spraying).
- Two of the listed rules are for Linux/Mac and cloud apps, so I'm not using them in this Windows project.
- Password spraying (T1110.003): one common password tried on many accounts, so no single account gets locked out.
- To detect it, my detector will count different usernames failing from one IP in a short time, not just total failures.


## Day 3: Event IDs 4720 and 1102
- Event 4720 means a user account was created. After a suspicious login it could be a backdoor account that lets the attacker come back (MITRE T1136.001).
- Event 1102 means the Security log was cleared. This is rarely normal and could mean an attacker is hiding their tracks (MITRE T1070.001).
- On my laptop, filtering for 4720 and 1102 returned 0 events, so no accounts were created and the log was not cleared.
- Scenario I analysed: a login (4624), then a new account (4720), then a cleared log (1102). My conclusion is that an attacker got in, created a backdoor account and then hid the evidence. I would confirm it by checking the source IP and what the new account did.
- Clearing the Security log deletes the earlier events, so SOCs use a SIEM. An agent on each computer, such as Winlogbeat, sends a copy of every new event to the SIEM within seconds, so the copy survives even if the local log is wiped.
- A computer that suddenly stops sending logs to the SIEM is also suspicious.
- My Security log is capped at 20 MB and overwrites the oldest events when it is full, so old logins disappear. I saved a copy of my log with "Save All Events As" into my Documents folder and kept it out of GitHub because it contains my username and computer name.

## Day 4: My first script (count_events.py)
- I set up the project: a `detector` folder for code and a `.gitignore` file containing `*.evtx` so log files can never be pushed to GitHub.
- I installed the python-evtx library. The first attempts failed with "Failed to resolve pypi.org" because my laptop had no internet at that moment. It worked after I reconnected.
- On my laptop `python` did not work because of a Microsoft Store shortcut, so I used `py` instead.
- I moved the `detector` folder and `.gitignore` out of `notes` using the PowerShell command `Move-Item`.
- How the script works: it opens a saved .evtx file, reads each event as XML, uses a regular expression to pull out the Event ID and the time, and keeps a tally of each ID with Python's Counter. It prints counts for 4624, 4625, 4720 and 1102, the total, the oldest and newest event times, and the 5 most common IDs.
- It is a counter, not a detector yet. My next step is to build the brute-force rule.

## Day 4 findings
- My saved log held 21,966 events but covered only 28 minutes (11 Dec 22:14 to 22:42 UTC).
- 21,483 of them (about 98%) were event 4907, "auditing settings on an object were changed". This probably came from a Windows update, judging by the C:\$WINDOWS.~BT paths I saw in the events.
- Only 10 were successful logins (4624) and none were failed logins (4625). On 8 Dec Event Viewer had shown 1,482 logon events, so the full 20 MB log overwrote the older ones.
- Other common IDs were 5379 (Credential Manager read, 257), 4798 (user group membership listed, 126) and 4799 (group membership listed, 78). These are usually normal background events, so context matters.
- Lessons: real logs are mostly noise, so my detector must count only the event IDs it needs. Small log sizes lose evidence, which is another reason SOCs forward logs to a SIEM.