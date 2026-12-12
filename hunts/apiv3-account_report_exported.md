# apiv3-1Password Account Report Exported

Detects an account report being exported. Reports list users, vaults and access, which helps an attacker plan their next step.

## What this hunt returns

Returns each actor who exported an account report in the search window and had not exported one in the 28 days before it.

## How to run it

1. Replace `@index=1password_v3` with the index that holds your 1Password Events API v3 data (every occurrence in the query).
2. Run it in Scanner Search over the window you want to check, for example the last 24 hours. The baseline subquery reads the days before that window.
3. The query uses `let` subqueries and `lookup`, a Scanner preview feature that runs in Search and through the API and MCP, not in detection rules.

```scanner
let seconds_per_day = 60 * 60 * 24;
let start = timerange.start(@@timerange);

let prior_exporters = {{
  from(timerange=[datetime.add(start, timedelta.seconds(-28 * seconds_per_day)), start])
  @index=1password_v3
  @scnr.source_type:'1password'
  context.account.id:*
  action='report.export'
  | stats count() as priorEvents by actor.id
}};

@index=1password_v3
@scnr.source_type:'1password'
context.account.id:*
action='report.export'
| stats
    min(@scnr.datetime) as firstTime,
    max(@scnr.datetime) as lastTime,
    count() as eventCount
    by actor.id, actor.email, context.location.ip_address, context.account.id
| lookup(prior_exporters, actor.id, actor.id, "baseline" as right)
| where not baseline.actor.id: *
```

## Tuning

- Change `-28` to set the lookback in days.

## False positives

- Security or IT staff exporting reports for audits or reviews

## MITRE ATT&CK

- `tactics.ta0007.discovery`
- `techniques.t1087.account_discovery`

## Source

Migrated from 1Password SecOps Sigma hunting rule `b25122cf-e07b-4bdf-9975-b7b5c74a41d3` (1Password Account Report Exported). The Sigma version matches every event, because Sigma can't express first-seen or baseline logic. This version adds that logic in Scanner.

- https://github.com/1Password/1password-secops-detections/blob/main/epm/hunting/reports/account_report_exported.yml
- https://www.1password.dev/events-api/v3/audit-events
