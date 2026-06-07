# Blue Team Incident Response Log Analyzer

## Project Overview
This project is a defense security automation program in Python. It simulates the essential elements of a SIEM (Security Information and Event Management) platform, ingestively parsing the raw server access logs, monitoring security event signatures, and dynamically computing the threshold failures. The script is designed to detect and isolate automated brute force password guesses to system infrastructure.

The following are some of the key cybersecurity skills that were showcased:
Log Analysis & Threat Hunting: reading, tokenizing and assessing raw system event log for indicators of compromise (IoCs).
Defensive Automation: Automating manual SOC (Security Operations Center) log-review playbooks with Python scripts.
Incident Response Logic: The recognition of unauthorized authentication bursts, and the creation of high priority alerts including actionable defense remediation steps.

## Defensive Logic & Thresholding
It is dynamically monitoring incoming authentication streams in the script. It reads the contents of the log, adds a failure instance to a hash map of unique IP addresses to trigger a critical security event flag, and counts failures per unique IP address up to a pre-configured metric threshold (e.g., failures `>= 3`).

## How to Test and Deploy
Make sure that target server log file is in the root execution directory (server_access.log). Run the program using:

```bash
python3 detector.py
