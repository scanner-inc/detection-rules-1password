# apiv3-1Password Excessive Reveals or Exports from One IP Address

Detects one IP address revealing or exporting 50 or more distinct items within 30 minutes, which can mean someone is harvesting credentials.

## What this hunt returns

Counts the distinct items each IP address revealed or exported in each 30-minute bucket, and compares it with that IP's own 28-day baseline. Returns buckets with 50 or more distinct items (the Sigma rule's fixed threshold), or 10 or more distinct items above the IP's baseline average plus 3 standard deviations. An IP with no baseline has a baseline of 0, so a new IP with 10 or more items is returned.

## How to run it

1. Replace `@index=1password_v3` with the index that holds your 1Password Events API v3 data (every occurrence in the query).
2. Run it in Scanner Search over the window you want to check, for example the last 24 hours. The baseline subquery reads the days before that window.
3. The query uses `let` subqueries and `lookup`, a Scanner preview feature that runs in Search and through the API and MCP, not in detection rules.

```scanner
let seconds_per_day = 60 * 60 * 24;
let start = timerange.start(@@timerange);
let bucket_ns = 30 * 60 * 1000 * 1000 * 1000;

let ip_baseline = {{
  from(timerange=[datetime.add(start, timedelta.seconds(-28 * seconds_per_day)), start])
  @index=1password_v3
  @scnr.source_type:'1password'
  context.account.id:*
  action=('vault-item.concealed-field.reveal' 'vault-item.export')
  | eval
      item_id = coalesce(`targets[0].vault_item.id`, `targets[1].vault_item.id`, `targets[2].vault_item.id`, `targets[3].vault_item.id`, `targets[4].vault_item.id`, `targets[5].vault_item.id`),
      bucket = math.floor(@scnr.time_ns / bucket_ns)
  | stats countdistinct(item_id) as items by context.location.ip_address, bucket
  | stats
      avg(items) as avgItems,
      stdev(items) as sdItems,
      max(items) as maxItems,
      count() as activeBuckets
      by context.location.ip_address
}};

@index=1password_v3
@scnr.source_type:'1password'
context.account.id:*
action=('vault-item.concealed-field.reveal' 'vault-item.export')
| eval
    item_id = coalesce(`targets[0].vault_item.id`, `targets[1].vault_item.id`, `targets[2].vault_item.id`, `targets[3].vault_item.id`, `targets[4].vault_item.id`, `targets[5].vault_item.id`),
    bucket = math.floor(@scnr.time_ns / bucket_ns)
| stats
    min(@scnr.datetime) as firstTime,
    max(@scnr.datetime) as lastTime,
    countdistinct(item_id) as distinctItems,
    countdistinct(actor.email) as distinctUsers,
    count() as eventCount
    by context.location.ip_address, bucket
| lookup(ip_baseline, context.location.ip_address, context.location.ip_address, "baseline" as right)
| eval upperBound = coalesce(baseline.avgItems, 0) + 3 * coalesce(baseline.sdItems, 0)
| eval anomalous = if(coalesce(distinctItems >= 50, false) or coalesce(distinctItems >= 10 and distinctItems > upperBound, false), 1, 0)
| where anomalous = 1
| table(firstTime, lastTime, context.location.ip_address, distinctItems, distinctUsers, eventCount, baseline.avgItems, baseline.maxItems, upperBound)
```

## Tuning

- `50` is the fixed threshold from the Sigma rule. `10` is the minimum number of items for a baseline breach, so quiet IPs don't trip on small numbers. `3 * ... sdItems` sets how far above normal counts as a spike.
- Shared office or VPN addresses have high baselines, which this handles. Their `distinctUsers` column helps triage.

## False positives

- Many users behind one shared office or VPN address
- A user reviewing or migrating a large number of items at once

## MITRE ATT&CK

- `tactics.ta0006.credential_access`
- `techniques.t1555.credentials_from_password_stores`

## Source

Migrated from 1Password SecOps Sigma hunting rule `b11ed5eb-7b94-47e5-b023-d1fd3546a445` (1Password Excessive Reveals or Exports from One IP Address). The Sigma version matches every event, because Sigma can't express first-seen or baseline logic. This version adds that logic in Scanner.

- https://github.com/1Password/1password-secops-detections/blob/main/epm/hunting/vault_item_usage/excessive_reveals_or_exports_from_one_ip.yml
- https://www.1password.dev/events-api/v3/audit-events
