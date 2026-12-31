// Parse and type-check every query with Microsoft's KQL language library.
// This proves the queries are valid KQL against the lab's column names and types.
// It does not execute them: only Sentinel or Azure Data Explorer can do that.
const fs = require("fs");
const path = require("path");
require("@kusto/language-service-next/bridge.js");
require("@kusto/language-service-next/Kusto.Language.Bridge.js");

const root = path.join(__dirname, "..");
const SCHEMA = [
  "let SigninLogs = datatable(TimeGenerated:datetime, UserPrincipalName:string, IPAddress:string, Location:string, "
    + "LocationDetails:dynamic, ResultType:string, ResultDescription:string, AppDisplayName:string, UserAgent:string)[];",
  "let AuditLogs = datatable(TimeGenerated:datetime, OperationName:string, Category:string, Result:string, "
    + "InitiatedBy:dynamic, TargetResources:dynamic)[];",
  "",
].join("\n");

function errors(query) {
  const code = Kusto.Language.KustoCode.ParseAndAnalyze(SCHEMA + query);
  const found = code.GetDiagnostics();
  const messages = [];
  for (let i = 0; i < found.Count; i++) {
    const item = found.getItem(i);
    if (item.Severity === "Error") messages.push(item.Message);
  }
  return messages;
}

function ruleQuery(file) {
  const match = /^query: \|\r?\n((?:  .*\r?\n)+)/m.exec(fs.readFileSync(file, "utf8"));
  if (!match) throw new Error(`no query found in ${file}`);
  return match[1].replace(/^  /gm, "");
}

// Make sure the checker can fail before trusting it when it passes.
for (const bad of ["SigninLogs | where NoSuchColumn == 1", "SigninLogs | summarise count()"]) {
  if (errors(bad).length === 0) throw new Error(`checker accepted an invalid query: ${bad}`);
}

let failed = 0;
for (const [folder, extension, read] of [["detections", ".yaml", ruleQuery],
                                         ["hunting", ".kql", (f) => fs.readFileSync(f, "utf8")]]) {
  for (const name of fs.readdirSync(path.join(root, folder)).filter((n) => n.endsWith(extension)).sort()) {
    const messages = errors(read(path.join(root, folder, name)));
    console.log(`${messages.length ? "FAIL" : "ok  "} ${folder}/${name}`);
    messages.forEach((m) => console.log(`       ${m}`));
    failed += messages.length ? 1 : 0;
  }
}
process.exit(failed ? 1 : 0);
