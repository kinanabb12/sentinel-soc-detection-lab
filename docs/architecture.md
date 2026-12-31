# Architecture

```mermaid
flowchart LR
    G[generate.py] --> L[Synthetic logs]
    G --> T[Ground truth]
    Y[Sentinel YAML rules] -->|thresholds| H[Python test harness]
    L --> H --> A[Alerts]
    A --> V[evaluate.py]
    T --> V --> F[findings.md]
    Y -->|query text| K[Microsoft KQL parser]
```

## Decisions

**A Python equivalent for each query.** Sentinel needs a cloud workspace, which cannot run in a simple automated test. The harness reads thresholds from the KQL, so values cannot drift, but the logic exists twice and must be kept in step by hand.

**Ground truth in its own file.** The rules never see which events are malicious. Scoring happens afterwards.

**Results are generated.** `docs/findings.md` comes from a command, and a test fails if it no longer matches the rules.

**Realistic noise.** Forgotten passwords, a VPN and genuine travel are included, because a detection tested only on attacks says nothing about false alarms.
