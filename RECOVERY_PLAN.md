# Digital Sentinel recovery plan

Version: 1.1
Owner: Mahadev Liby

**Goal:** be running again within one hour, losing at most 7 days of data.

**Where things are**

- Backups: the `DigitalSentinelBackups` folder inside your Windows user folder. Each backup is a `.db` file with a matching `.sha256` file. Keep both together.
- Second copy: a USB drive that is normally unplugged. Update it at each weekly review.
- Code: the Git repository.

## A. The database is damaged or data is missing

In an Administrator PowerShell:

1. Stop the program: `Get-ScheduledTask "Digital Sentinel*" | Stop-ScheduledTask`
2. List the backups: `Get-ChildItem "$HOME\DigitalSentinelBackups\*.db"`
3. Restore the newest good one, using its full path:
   `& "$env:ProgramFiles\DigitalSentinel\.venv\Scripts\python.exe" -I -m sentinel.backup restore "FULL PATH"`
4. Start the program: `Get-ScheduledTask "Digital Sentinel*" | Start-ScheduledTask`
5. Sign in and check the events, reviews and incidents.

The current data is backed up or set aside first. It is not deleted.

## B. The laptop is lost, stolen or broken

1. If it was lost or stolen, change your Windows and email passwords from another device, and delete the AbuseIPDB key on their website.
2. Get the code from Git and run `install.ps1`, as described in `README.md`.
3. Copy the backup files from the USB drive, then follow plan A.
4. Reset the dashboard password, as described in `README.md`.

## C. The laptop may be hacked

1. Disconnect it from the network. Do not plug in the backup USB drive.
2. Write down what you saw and when, and save photos of the screen.
3. Scan with Microsoft Defender Offline. If in doubt, reinstall Windows.
4. Follow plan B, using a backup from before the problem started.

## Afterwards

Record what happened, what worked and what to improve in the next weekly review note. Run a restore test once a month.
