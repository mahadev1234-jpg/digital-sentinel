# Digital Sentinel security policy

Version: 1.3
Owner: Mahadev Liby
Next full review: December 2027, or sooner after a serious incident

## Purpose and scope

This policy sets out how one personal Windows laptop is monitored and how security alerts are handled. It covers the laptop, the Digital Sentinel tool and the data it stores. Other people's devices are not monitored. Only their network addresses are listed, to notice unknown devices at home.

## Roles

The owner does every job: monitoring, reviewing alerts, responding to them and keeping this policy up to date.

## Rules

1. **Monitoring.** Windows Firewall stays on, with logging of allowed and dropped traffic. The collector runs while the laptop is in use.
2. **Weekly review.** The owner reviews all alerts at least once every 7 days and records the review in the dashboard.
3. **Incidents.** High and Critical alerts are checked as soon as they are seen. Medium alerts are checked by the next weekly review. The owner writes a conclusion in the incident report.
4. **Blocking.** An address is blocked only after the owner has checked the alert. Blocks are temporary and are never automatic. The laptop's own addresses, gateway and DNS servers are never blocked.
5. **Data retention.** Firewall events, sign-in and system events, and outgoing connection records are deleted after 90 days. A device is removed from the list 90 days after it was last seen. Block, review and approval records are kept as proof of decisions. Backups are removed after 30 days, except the newest 3, so older events can remain in a backup for a while.
6. **Privacy.** Unrecognised account names are not stored. Automatic reputation checks leave out web browsers and can be turned off at any time. IP addresses are removed or blurred before anything is shared.
7. **Access.** The dashboard is used only on this laptop, with a password of at least 12 characters. Passwords and API keys are never committed to Git or shared.
8. **Authorised testing.** Scans and logon tests are run only against devices the owner owns or has permission to test.
9. **Backup and recovery.** The database is backed up at least once every 7 days, with a second copy on a USB drive. A restore test is run once a month. `RECOVERY_PLAN.md` says what to do after a loss.

## Exceptions

Any exception is written in the weekly review note, with the reason.
