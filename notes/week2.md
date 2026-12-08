# Week 2 Notes

## Windows Event Logs
- 4624 means a successful login and 4625 means a failed login.
- Logon Type 5 with the account SYSTEM is Windows starting a background service, which is normal.
- A single 4625 is usually a typo. Many 4625s from one IP in a short time could be brute force.
- Fields to check: Account Name, Logon Type, Source Network Address and Failure Reason.
- A single 4625 on my own laptop is usually a typo. The pattern matters: many failures from one source in a short time.
- Status 0xC000006E means bad username or password, and the log doesn't say which.
- For local sign-ins, Source Network Address is `-`, so my detector must handle missing IPs.


## Brute force scenario
- 15 failed logins (4625) at 02:00 from one IP, then a success (4624) at 02:04 is likely brute force (T1110).
- To confirm, I check whether the success came from the same IP and what the account did next.
- My detector will count 4625 events per IP inside a time window.