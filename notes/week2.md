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

## Other event IDs
- 4720 means a user account was created. After a suspicious login it could be a backdoor account so the attacker can return (MITRE T1136.001).
- 1102 means the Security log was cleared. This is rarely normal and could be an attacker hiding their tracks (MITRE T1070.001).
- Story: login (4624), then new account (4720), then log cleared (1102) points to an attacker getting in, staying in and hiding.
- Clearing the log deletes earlier events, so SOCs forward logs to a SIEM to keep a copy.
- My own Security log is capped at 20 MB and overwrites the oldest events when full. My laptop showed no 4720 or 1102 events.

