## Week 1 Notes

## Defensive Security Intro
- A defender is the person who notices hackers, investigates them and stops them.
- The workflow is Alert, then Investigate, then Respond.
- Alerts are warnings on a security dashboard. A good defender spots the important alert among the noisy ones.
- In the practical, I found the critical alert, identified the attacker's IP address, and reviewed the web pages they tried to open.
- To stop the attack, I deployed three protections: blocking the attacker's IP, slowing down their requests, and turning on filtering for this kind of probing.
- The room tagged the alert T1595.001 (Scanning IP Blocks), but MITRE defines guessing hidden web pages as T1595.003 (Wordlist Scanning), under the Reconnaissance tactic.


## Search Skills
- Shodan-style search: I searched "apache" and saw IP addresses, locations, ISPs, open ports and server software. Filters like `org` and `hostname` narrow the results.
- VirusTotal-style check: I looked up a file and saw how many security vendors flagged it as malicious. More detections means more likely malware.
- CVE: every known vulnerability gets an ID in the format CVE-YEAR-NUMBER. A CVSS score rates how serious it is, based on impact, complexity and availability.
- Man pages: `man <command>` shows the manual for a Linux command.
- GitHub: searching for a CVE can find proof-of-concept (PoC) code, but some are flawed or even malicious, so I must check before running anything.

## Linux Fundamentals
- `whoami` shows which user I am. `echo` prints text.
- `ls` lists files, `cd` changes folder, `cat` shows a file's contents and `pwd` shows where I am.
- `find -name` searches for a file by name. `grep "word" file` searches inside a file for a word.
- I used `grep` on a web server log file (`access.log`) to find a specific line quickly instead of reading hundreds of lines.
- `>` writes output to a file and overwrites it. `>>` adds to the end of the file.
- `&` runs a command in the background. `&&` runs the second command only after the first finishes.
- Lab machines run in the browser and I should terminate them when I'm done.

## Inside a Computer
- The PSU (power supply unit) converts mains electricity into the voltages each component needs.
- The motherboard connects all the components and lets them communicate. The GPU handles graphics.

## 10 things I learned
1. Defenders follow the steps Alert, Investigate, Respond.
2. Most alerts are noise, so the skill is spotting the important one.
3. An IP address can be looked up to see who owns it, where it is and which ports are open.
4. Many antivirus vendors can flag the same file, and more flags means more likely malicious.
5. CVE IDs follow the format CVE-YEAR-NUMBER.
6. CVSS scores help organisations fix the most serious vulnerabilities first.
7. GitHub proof-of-concept code can be unsafe, so verify it before running it.
8. `grep` is a fast way to search through log files.
9. `>` overwrites a file but `>>` adds to it.
10. Official documentation, like man pages, should be my first stop when I don't know a tool.