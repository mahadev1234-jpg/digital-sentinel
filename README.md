# Digital Sentinel

A local network monitoring and response tool for a Windows laptop. It reads the Windows Defender Firewall log, detects port scanning, explains each alert and lets you block an address for a limited time.

![Overview page with a live radar view, alerts to review and recent contacts](docs/overview.png)

The screenshots come from a real laptop, with the built-in "Hide private details" option turned on. It is a learning project for one laptop, not a replacement for antivirus or a company security platform.

## Features

- Shows every address that contacted the laptop on a live radar view, built only from real events
- Collects firewall events, keeping identical packets and avoiding duplicates after restarts
- Detects port scans and shows why each alert was raised
- Detects repeated failed Windows logons (event 4625) and compares them with port scans
- Shows interfaces, public IP, gateway and DNS, and records address changes
- Signs you in with an Argon2 password hash, expiring sessions and a lockout after 5 wrong passwords
- Blocks an IP temporarily, in both directions, after confirmation, and verifies the Windows rule
- Lists listening programs and flags risky ports (report only)
- Creates Markdown incident reports with timeline, MITRE ATT&CK and NIST CSF mapping
- Follows a written [security policy](SECURITY_POLICY.md): deletes events after 90 days and records weekly reviews
- Watches for break-in signs: sign-ins after failures, remote sign-ins, new accounts, administrators and services, cleared logs, and Defender changes
- Lists programs that contact the internet and can check the addresses with AbuseIPDB (off until you turn it on)
- Builds a full profile for any address, and lists devices on your network with an alert for new ones
- Starts with Windows and shows a notification for new alerts
- Backs up its database, tests the restore and has a written [recovery plan](RECOVERY_PLAN.md)
- Assesses 17 selected NIST CSF 2.0 outcomes from stored evidence, including the gaps
- Checks a public IP's reputation with AbuseIPDB
- Shows what Shodan InternetDB records about your public IP

## Screenshots

An incident report explains why an alert was raised, what Windows recorded and what to do next:

![Incident report for a new account, with evidence, recommended actions and framework mapping](docs/report.png)

The self-assessment shows gaps and missing evidence as well as strengths:

![NIST CSF 2.0 self-assessment with a coverage chart](docs/govern.png)

## How it works

```
Windows Firewall log --> collector (Windows system account) --> SQLite <-- dashboard and notifications (normal user)
Windows Security log -->        |
                          firewall rules
```

The dashboard only requests a block. The collector validates it again, applies it, reads it back and removes it when it expires.

## Install

Needs Windows 11 and `winget`. In an Administrator PowerShell, from this folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The installer puts a separate Python and the program in Program Files, moves the data to `C:\ProgramData\DigitalSentinel`, returns the firewall log to its default Windows location, and starts everything with Windows. Run it again to update.

Create your dashboard account, or reset the password, in an Administrator PowerShell:

```powershell
& "$env:ProgramFiles\DigitalSentinel\.venv\Scripts\python.exe" -I -m sentinel.auth
```

Then open the Digital Sentinel shortcut on the desktop. `uninstall.ps1` removes the program and keeps your data.

Optional reputation lookups need a free AbuseIPDB key. Save it encrypted for your Windows account in a normal PowerShell, then restart the dashboard task:

```powershell
Read-Host "Paste key" -AsSecureString | ConvertFrom-SecureString | Set-Content "$HOME\.sentinel-key"
```

## Why it is installed this way

The first version ran as administrator from a folder on the Desktop. Any malware running as the normal user could have edited that code, or the Python it used, and gained administrator rights. Now both are in Program Files, where only administrators can change them.

## Develop

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest
```

## Detection

Scored per source over 60 seconds. An alert needs 35 points.

| Evidence | Points |
|---|---|
| 10 or more ports | 35 |
| 4 to 9 ports | 25 |
| 20 or more attempts | 15 |
| Sensitive port (22, 445, 3389, 5985) | 10 |
| Some traffic allowed | 10 |
| Stored AbuseIPDB score of 50 or more | 20 |

Medium is 35 to 59, High 60 to 79 and Critical 80 or more. Confidence is shown separately.

Failed logons are scored per source over 10 minutes:

| Evidence | Points |
|---|---|
| 5 to 9 failures | 35 |
| 10 to 19 failures | 45 |
| 20 or more failures | 60 |
| 3 or more known accounts | 15 |
| From another device | 10 |
| Same address also triggered a scan alert within 24 hours | 20 |

Unrecognised account names are not stored, because people sometimes type a password there.

## A real test finding

An Nmap scan of 1,000 ports from a phone produced log entries for only six, most likely those with a program listening. The original 10-port rule raised no alert, so a 4-port rule was added.

## A real performance finding

The dashboard sometimes ignored clicks. Lists and buttons were being replaced every few seconds, so a refresh that arrived between pressing and releasing the mouse lost the click: 12 of 30 clicks failed in a test that forced this. Elements are now updated in place, and none of 30 failed. The same work made scan analysis of a 6,000-packet flood faster, from about 1.2 seconds to 0.02, with identical results in 1,500 random comparisons.

## Data sent to other services

| Service | What is sent | When |
|---|---|---|
| api.ipify.org, checkip.amazonaws.com | Your request (reveals your public IP) | While the My exposure page is open, or on an exposure check |
| AbuseIPDB | The public IP you enter | When you click Check |
| AbuseIPDB | Addresses contacted by programs other than web browsers, at most 200 a day | Only if you turn on automatic checks |
| Shodan InternetDB (non-commercial use) | Your public IP | When you click the exposure button |

## Safety and limitations

- Only scan devices and networks you own or have permission to test.
- Blocking refuses your own addresses, gateway and DNS servers.
- Blocks expire only while the collector is running. Remove all of them with `Get-NetFirewallRule -Group DigitalSentinel | Remove-NetFirewallRule`.
- Malware running as your user cannot change the program, but it could still read or change the stored data.
- A source IP does not identify a person.
- Ports 49152 and above are not included in scan detection.
- Behind a home router, most internet scans never reach the laptop.
- The login uses plain HTTP on localhost, so it needs HTTPS before any network access.
- The dashboard is for local use only. Do not expose it to a network.

## Roadmap

Web attack detection, domain exposure checks and a photo watch.
