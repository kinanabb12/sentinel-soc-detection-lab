# Running the queries

## Azure Data Explorer free cluster

This needs a Microsoft account and no Azure subscription.

1. Create a cluster and database at <https://dataexplorer.azure.com/freecluster>.
2. Create the tables:

```kusto
.create table SigninLogs (TimeGenerated:datetime, UserPrincipalName:string, IPAddress:string, Location:string, LocationDetails:dynamic, ResultType:string, ResultDescription:string, AppDisplayName:string, UserAgent:string)

.create table AuditLogs (TimeGenerated:datetime, OperationName:string, Category:string, Result:string, InitiatedBy:dynamic, TargetResources:dynamic)
```

3. Use **Get data > Local file** to load `samples/SigninLogs.json` and `samples/AuditLogs.json` into the matching tables. Choose JSON as the format.
4. Check that `SigninLogs | count` returns 253 and `AuditLogs | count` returns 2.
5. Paste the `query` from each file in `detections/` and compare with [findings.md](findings.md).
6. Save screenshots in `screenshots/`, then update the verification section of the README.

## Microsoft Sentinel

In a workspace you are authorised to use, create a scheduled query rule and copy the query, frequency, period and entity mapping from the YAML file. Your own `SigninLogs` needs the Microsoft Entra ID connector. Check costs before connecting data.
