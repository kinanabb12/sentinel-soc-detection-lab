# Method

1. Write down the attacker behaviour and its ATT&CK technique.
2. Decide which log records it.
3. Write the query, with thresholds as named values at the top.
4. Test just below and at each threshold.
5. Run it on a week of mixed activity and classify every alert.
6. Record what was missed and what was noise.

## Classification

| Label | Meaning | Example here |
|---|---|---|
| True positive | Malicious activity | Sign-in after 36 failures |
| Benign positive | The rule was right, but the activity was approved | IT admin grants a role |
| False positive | The rule was wrong | VPN looks like impossible travel |

## Tuning

**Impossible travel and the VPN.** Keep known company exit addresses in a Sentinel watchlist and exclude them. The cost is that an attacker using the VPN would be hidden from this rule, so the others still need to cover those addresses.

**Slow password spray.** Lowering the hourly threshold would flag shared office addresses. The [hunting query](../hunting/low-and-slow-spray.kql) looks across a full day for many accounts with very few failures each. Applying the same conditions to the sample data finds both sprays, plus the shared office address on 5 November, when 8 staff each mistyped a password once. That is why it is a query for an analyst to review, not an automatic alert.

## Known weaknesses

- `bin()` uses fixed blocks, so an attack across a boundary can be split and missed. A test demonstrates this.
- Impossible travel looks back one day every hour, so the same event can alert repeatedly. Group alerts by account in the incident settings.
- Error `50126` covers wrong passwords only. Lockouts and blocked sign-ins have other codes.
- Addresses are located by geolocation, which is often wrong for mobile and VPN users.
