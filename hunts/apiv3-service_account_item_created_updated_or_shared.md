# apiv3-1Password Item Created, Updated or Shared by Service Account

Detects a service account creating, updating or sharing an item, which can mean a stolen service account token is being used to plant or move credentials.

## What this hunt returns

Counts item creates, updates and shares by each service account per hour, and compares each hour with that service account's 28-day hourly baseline. Returns hours with 5 or more actions above the baseline average plus 3 standard deviations. A service account with no baseline has a baseline of 0, so one that starts writing items is returned.

## How to run it

1. Replace `@index=1password_v3` with the index that holds your 1Password Events API v3 data (every occurrence in the query).
2. Run it in Scanner Search over the window you want to check, for example the last 24 hours. The baseline subquery reads the days before that window.
3. The query uses `let` subqueries and `lookup`, a Scanner preview feature that runs in Search and through the API and MCP, not in detection rules.

```scanner
let seconds_per_day = 60 * 60 * 24;
let start = timerange.start(@@timerange);
let hour_ns = 60 * 60 * 1000 * 1000 * 1000;

let sa_baseline = {{
  from(timerange=[datetime.add(start, timedelta.seconds(-28 * seconds_per_day)), start])
  @index=1password_v3
  @scnr.source_type:'1password'
  context.account.id:*
  actor.type='service-account'
  action=('vault-item.create' 'vault-item.update' 'vault-item.share')
  | eval hour = math.floor(@scnr.time_ns / hour_ns)
  | stats count() as actions by actor.id, hour
  | stats
      avg(actions) as avgActions,
      stdev(actions) as sdActions,
      max(actions) as maxActions
      by actor.id
}};

@index=1password_v3
@scnr.source_type:'1password'
context.account.id:*
actor.type='service-account'
action=('vault-item.create' 'vault-item.update' 'vault-item.share')
| eval
    hour = math.floor(@scnr.time_ns / hour_ns),
    is_share = if(action == "vault-item.share", 1, 0)
| stats
    min(@scnr.datetime) as firstTime,
    max(@scnr.datetime) as lastTime,
    count() as actions,
    sum(is_share) as shares,
    countdistinct(context.location.ip_address) as sourceIps
    by actor.id, actor.email, hour
| lookup(sa_baseline, actor.id, actor.id, "baseline" as right)
| eval upperBound = coalesce(baseline.avgActions, 0) + 3 * coalesce(baseline.sdActions, 0)
| eval spike = if(coalesce(actions >= 5 and actions > upperBound, false), 1, 0)
| where spike = 1
| table(firstTime, lastTime, actor.email, actor.id, actions, shares, sourceIps, baseline.avgActions, baseline.maxActions, upperBound)
```

## Tuning

- `5` is the minimum hourly count for a spike. `3 * ... sdActions` sets how far above normal counts as a spike.
- Shares by a service account are rarer than creates and updates. The `shares` column shows them separately.

## False positives

- A deployment or migration that writes items through a service account
- A newly onboarded automation

## MITRE ATT&CK

- `tactics.ta0003.persistence`
- `tactics.ta0006.credential_access`
- `techniques.t1098.account_manipulation`
- `techniques.t1552.unsecured_credentials`

## Source

Migrated from 1Password SecOps Sigma hunting rule `a45e1198-bba8-4447-8ad4-804d4aa1e7da` (1Password Item Created, Updated or Shared by Service Account). The Sigma version matches every event, because Sigma can't express first-seen or baseline logic. This version adds that logic in Scanner.

- https://github.com/1Password/1password-secops-detections/blob/main/epm/hunting/vault_item_usage/service_account_item_created_updated_or_shared.yml
- https://www.1password.dev/events-api/v3/audit-events
