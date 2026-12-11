# Threat hunts for 1Password Events API v3

These hunts are migrated from the `epm/hunting/` rules in the
[1Password SecOps detection rules](https://github.com/1Password/1password-secops-detections).
Those Sigma rules match every event, because Sigma can't express first-seen or baseline logic.
Each hunt here adds that logic in Scanner's query language with `let` subqueries and `lookup`.

## How to run a hunt

1. Open the hunt and copy its query.
2. Replace `@index=1password_v3` with the index that holds your Events API v3 data.
3. Run it in Scanner Search over the window you want to check, for example the last 24 hours. The
   baseline subquery reads the days before that window, so you don't need to widen the search.

`let` and `lookup` are a Scanner preview feature. They run in Search and through the API and MCP, not
in detection rules, which is why these are hunts and not rules in `rules/`.

## Hunts

| Hunt | What it returns |
| --- | --- |
| [apiv3-1Password Account Report Exported](apiv3-account_report_exported.md) | Returns each actor who exported an account report in the search window and had not exported one in the 28 days before it. |
| [apiv3-1Password Credential Broker Grant or Configuration Created](apiv3-credential_broker_access_set_up.md) | Returns each actor who created a Credential Broker grant or configuration, a machine identity workload or a machine identity delegation in the search window, and had not done any of these in the 28 days before it. |
| [apiv3-1Password Credential Broker Issued Credentials to Workload](apiv3-credential_broker_issued_credentials_to_workload.md) | Returns each workload (`actor.id`) and vault pair that the credential broker issued credentials for in the search window, when that pair had no broker issuance in the 28 days before it. |
| [apiv3-1Password Excessive Reveals or Exports from One IP Address](apiv3-excessive_reveals_or_exports_from_one_ip.md) | Counts the distinct items each IP address revealed or exported in each 30-minute bucket, and compares it with that IP's own 28-day baseline. Returns buckets with 50 or more distinct items (the Sigma rule's fixed threshold), or 10 or more distinct items above the IP's baseline average plus 3 standard deviations. An IP with no baseline has a baseline of 0, so a new IP with 10 or more items is returned. |
| [apiv3-1Password Item Shared to Recipient Outside the Organization](apiv3-item_shared_to_outside_recipient.md) | Returns each email recipient outside your organization's domains who received an item share link in the search window, when nobody had shared an item with that recipient in the 28 days before it. |
| [apiv3-1Password OAuth Integration Authorized](apiv3-oauth_integration_authorized.md) | Returns each OAuth client a user authorized in the search window, when that client had not been authorized in the same 1Password account in the 90 days before it. |
| [apiv3-1Password Item Created, Updated or Shared by Service Account](apiv3-service_account_item_created_updated_or_shared.md) | Counts item creates, updates and shares by each service account per hour, and compares each hour with that service account's 28-day hourly baseline. Returns hours with 5 or more actions above the baseline average plus 3 standard deviations. A service account with no baseline has a baseline of 0, so one that starts writing items is returned. |
