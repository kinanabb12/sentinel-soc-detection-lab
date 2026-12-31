# Study guide

Be able to answer these without notes.

1. **What does `summarize ... by bin(TimeGenerated, 10m)` do?** Groups rows into fixed 10-minute blocks.
2. **What are result types `0` and `50126`?** A successful sign-in, and an invalid username or password.
3. **What is the difference between precision and recall?** Precision is the share of alerts that were real attacks (5 of 8 here). Recall is the share of expected detections that were made (5 of 6 here).
4. **What is the difference between a false positive and a benign positive?** A false positive means the rule was wrong. A benign positive means it was right, but the activity was approved.
5. **Why does the VPN trigger impossible travel?** The sign-in appears to come from the VPN exit, not from the user.
6. **Why not just lower the spray threshold?** Shared office addresses would start to alert.
7. **What does `prev()` need?** Sorted rows. Without `sort by`, the previous row is meaningless.
8. **What would you do first in INC-001?** Disable the account and revoke its sessions. Resetting the password alone can leave existing sessions active.

## Try it yourself

- Run all five queries in Azure Data Explorer and add screenshots.
- Add a watchlist exclusion for the VPN and measure the new precision.
- Write a rule for a new inbox forwarding rule after a risky sign-in.
