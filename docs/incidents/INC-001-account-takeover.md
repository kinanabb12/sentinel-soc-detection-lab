# INC-001: Account takeover and privilege escalation

*Synthetic training incident. All people, addresses and events are invented.*

| | |
|---|---|
| Severity | High |
| Classification | True positive |
| Account | maya.patel@contoso.example |
| Source | 203.0.113.45 (Brazil) |
| Period | 4 November 2026, 11:41 to 11:58 UTC |

## Summary

An attacker guessed the password for `maya.patel` after 36 failures, signed in, opened the Azure Portal and granted the account Global Administrator. This took 17 minutes. Treat the whole tenant as at risk until the role is removed and later activity is reviewed.

## Timeline (UTC)

| Time | Event |
|---|---|
| 10:08:35 | Normal sign-in from the Dubai office, 192.0.2.10 |
| 11:41:00 | First failed sign-in from 203.0.113.45 |
| 11:49:10 | 36th and last failure |
| 11:49:24 | Successful sign-in from 203.0.113.45 |
| 11:53:24 | Azure Portal opened from the same address |
| 11:58:24 | Global Administrator granted to `maya.patel`, by `maya.patel` |

## Analysis

- **Automated attempts:** failures arrive every 14 seconds with the user agent `python-requests/2.32`.
- **Not the user:** the last normal sign-in was from Dubai 1.7 hours earlier. The addresses are about 12,200 km apart.
- **Single source, single target:** 203.0.113.45 touched no other account in the data.
- **Privilege question:** the account granted itself the role, so it already had some role-management rights. How it had them must be found out.

Four rules fired: brute force, success after failures, impossible travel and privileged role.

## Recommended response

1. **Contain:** disable the account, revoke its sessions and remove the Global Administrator role.
2. **Investigate:** review all changes made from 11:49 onwards, including new accounts, app registrations, credentials and mail rules.
3. **Recover:** reset the password, re-register multi-factor authentication and contact the user through a separate channel.
4. **Prevent:** require phishing-resistant multi-factor authentication, use time-limited approval for admin roles, and remove standing role-management rights.

## Evidence gaps

The data has no multi-factor results, device details or Azure activity after 11:58, so later attacker actions cannot be ruled out.
