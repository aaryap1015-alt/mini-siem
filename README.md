# Mini SIEM and Threat Detection Dashboard

Built by Aarya Patil, Aspiring SOC Analyst and B.Tech Data Science student.

A mini Security Information and Event Management (SIEM) tool that analyses real
Linux SSH authentication logs, detects brute-force attacks, scores risk per
attacker IP, maps alerts to MITRE ATT&CK, and presents the investigation on a
FastAPI web dashboard.

## Dataset

This project uses real data, not sample logs: the Loghub OpenSSH dataset,
covering 28.4 days of logs from a real SSH server.

- Log lines analysed: 655,146
- Source: Loghub, https://github.com/logpai/loghub
- Archive: Zenodo 8196385
- The raw log file is kept local and is not included in this repository.

## Key findings

| Finding | Result |
| --- | ---: |
| Failed login attempts | 197,587 |
| Successful logins | 182 |
| Unique attacker IPs | 1,008 |
| Top attacker | 59.63.188.30 with 28,766 failed attempts |
| Attempts targeting root | 176,784 |
| Attempts targeting admin | 8,073 |
| Peak attack hour | 4:00 AM with 15,357 failures |
| Alerts generated | 46 |

## Detection rules

| Severity | Rule | Trigger | MITRE ATT&CK |
| --- | --- | --- | --- |
| CRITICAL | SSH Brute Force | One IP with 1,000 or more failed logins | T1110 Brute Force |
| HIGH | Password Spraying / User Enumeration | One IP trying 50 or more usernames | T1110.003 Password Spraying |
| HIGH | Root Account Targeting | Failed attempts targeting the root account | T1078 Valid Accounts |
| MEDIUM | Success After Failures | Successful login from an IP after 5 or more failures | T1078 Valid Accounts |

Each attacker IP also receives a risk score out of 100 based on its failed
login volume.

## How to run

Install the dependencies:

    pip install -r requirements.txt

Place the OpenSSH log file at data/SSH.log, then run the detector:

    python3 detector.py

Run the dashboard:

    python3 -m uvicorn app:app --reload --port 8001

Open http://127.0.0.1:8001 in your browser.

## Tech stack

Python, FastAPI, Uvicorn, Linux, Ubuntu, regex log parsing, MITRE ATT&CK.

## What I learned

How raw authentication logs become a SOC investigation: parsing events at
scale, writing detection rules, separating brute force from password spraying,
risk scoring attacker IPs, mapping alerts to MITRE ATT&CK, and presenting the
evidence clearly on a dashboard.

## Author

Aarya Patil

- GitHub: https://github.com/aaryap1015-alt
- LinkedIn: https://www.linkedin.com/in/aarya-patil-930080380/
