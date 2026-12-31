# Sentinel SOC Detection Lab

Five Microsoft Sentinel detection rules, tested against a week of synthetic sign-in logs with hidden attacks, and two full incident investigations.

![Rule results on the synthetic data](screenshots/evaluation.svg)

## Why I built it

Writing a KQL query is only part of a SOC analyst's work. You also need to know what the rule misses, how much noise it makes, and what to do when it fires. This lab measures all three.

## Results

| Measure | Result |
|---|---|
| Expected attack detections made | 5 of 6 |
| Alerts raised | 8: 5 true positives, 1 benign positive, 2 false positives |
| Missed | A slow password spray, one account every 40 minutes |
| Noise | The company VPN looks like impossible travel |

The miss and the noise are deliberate parts of the lab. [Full results](docs/findings.md) and [how I would tune them](docs/methodology.md#tuning).

## What is inside

| Folder | Contents |
|---|---|
| [`detections/`](detections) | Five scheduled analytics rules in Sentinel YAML format |
| [`hunting/`](hunting) | Two hunting queries, including one for the slow spray |
| [`docs/incidents/`](docs/incidents) | Investigation reports for an account takeover and a password spray |
| [`samples/`](samples) | Synthetic `SigninLogs` and `AuditLogs`, plus the ground truth |
| [`src/soclab/`](src/soclab) | Log generator, local test harness and scoring |
| [`tools/`](tools) | Validates the queries with Microsoft's KQL parser |

| Rule | Severity | ATT&CK |
|---|---|---|
| Brute force against a single account | Medium | T1110 |
| Successful sign-in after repeated failures | High | T1110, T1078 |
| Password spray from a single address | Medium | T1110.003 |
| Impossible travel between successful sign-ins | Medium | T1078 |
| Privileged directory role assigned | High | T1098.003 |

## Run it

You need Python 3.11 or newer.

```
python -m pip install .
python -m soclab evaluate
python -m soclab timeline maya.patel@contoso.example
```

To run the KQL itself, follow [running the queries](docs/running-the-queries.md).

## Tests

```
python -m unittest
cd tools && npm install --ignore-scripts && npm run validate
```

16 Python tests pass, and all 7 queries pass Microsoft's KQL parser and type checker.

## What has and has not been verified

- **Verified:** the detection logic, using a Python equivalent of each query that reads its thresholds from the KQL.
- **Verified:** every query is valid KQL for the lab's column names and types.
- **Not yet verified:** the queries have not been executed in Sentinel or Azure Data Explorer.

## Limits and ethics

All users, addresses and events are invented. The results describe this small dataset, not performance on a real tenant.

Licensed under [MIT](LICENSE).
