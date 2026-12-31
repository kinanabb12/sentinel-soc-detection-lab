# INC-002: Password spray

*Synthetic training incident. All people, addresses and events are invented.*

| | |
|---|---|
| Severity | Medium |
| Classification | True positive, no compromise found |
| Source | 198.51.100.23 (United Kingdom) |
| Period | 5 November 2026, 08:05 to 08:31 UTC |

## Summary

One address tried 14 accounts once each over 26 minutes. Every attempt failed, and no successful sign-in from that address appears in the data.

## Analysis

- **Pattern:** one attempt per account, two minutes apart. This avoids account lockout.
- **Accurate usernames:** every targeted account exists, so the attacker probably had a staff list.
- **Did it work?** All 14 records for the address are error `50126`. The [follow-up query](../../hunting/success-from-spray-address.kql) checks for successes.
- **Related activity:** `maya.patel` was among the targets, one day after [INC-001](INC-001-account-takeover.md). The data does not show whether the same attacker was involved.

## A second spray the rule missed

Checking a full day at a time shows 198.51.100.77 tried 12 accounts on 7 November, one every 40 minutes. This stays far below the rule's 8 accounts an hour. It also failed every time. The [hunting query](../../hunting/low-and-slow-spray.kql) is designed to find it, although it also picks up the shared office address on one day.

## Recommended response

1. Block both addresses, knowing that attackers change them easily.
2. Confirm that all targeted accounts use multi-factor authentication.
3. Block legacy authentication and ban common passwords.
4. Run the low-and-slow hunt daily, excluding known office addresses, until its noise level is known.

## Evidence gaps

Attempted passwords are not logged, so it is unknown whether any were close to correct.
