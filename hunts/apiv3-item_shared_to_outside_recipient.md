# apiv3-1Password Item Shared to Recipient Outside the Organization

Detects an item share link created for an email recipient outside your organization's domains.

## What this hunt returns

Returns each email recipient outside your organization's domains who received an item share link in the search window, when nobody had shared an item with that recipient in the 28 days before it.

## How to run it

1. Replace `@index=1password_v3` with the index that holds your 1Password Events API v3 data (every occurrence in the query).
2. Run it in Scanner Search over the window you want to check, for example the last 24 hours. The baseline subquery reads the days before that window.
3. The query uses `let` subqueries and `lookup`, a Scanner preview feature that runs in Search and through the API and MCP, not in detection rules.

```scanner
let seconds_per_day = 60 * 60 * 24;
let start = timerange.start(@@timerange);

let prior_recipients = {{
  from(timerange=[datetime.add(start, timedelta.seconds(-28 * seconds_per_day)), start])
  @index=1password_v3
  @scnr.source_type:'1password'
  context.account.id:*
  action='vault-item.share.create'
  targets[*].item_share.recipient_type='email'
  not targets[*].item_share.recipient=('*@example.com' '*@example.org')
  | eval recipient = coalesce(`targets[0].item_share.recipient`, `targets[1].item_share.recipient`, `targets[2].item_share.recipient`, `targets[3].item_share.recipient`, `targets[4].item_share.recipient`, `targets[5].item_share.recipient`)
  | stats count() as priorEvents by recipient
}};

@index=1password_v3
@scnr.source_type:'1password'
context.account.id:*
action='vault-item.share.create'
targets[*].item_share.recipient_type='email'
not targets[*].item_share.recipient=('*@example.com' '*@example.org')
| eval recipient = coalesce(`targets[0].item_share.recipient`, `targets[1].item_share.recipient`, `targets[2].item_share.recipient`, `targets[3].item_share.recipient`, `targets[4].item_share.recipient`, `targets[5].item_share.recipient`)
| stats
    min(@scnr.datetime) as firstTime,
    max(@scnr.datetime) as lastTime,
    count() as eventCount
    by recipient, actor.email, context.account.id
| lookup(prior_recipients, recipient, recipient, "baseline" as right)
| where not baseline.recipient: *
```

## Tuning

- Replace `'*@example.com' '*@example.org'` (in both places) with your own domains as wildcard patterns.
- Sharing with vendors, contractors and family is common. Use this as a hunt, or add known partner domains to the list.

## False positives

- Legitimate sharing with vendors, contractors and family, which is common

## MITRE ATT&CK

- `tactics.ta0010.exfiltration`
- `techniques.t1567.exfiltration_over_web_service`

## Source

Migrated from 1Password SecOps Sigma hunting rule `24267feb-9fd5-4784-8712-78fe0ad24b79` (1Password Item Shared to Recipient Outside the Organization). The Sigma version matches every event, because Sigma can't express first-seen or baseline logic. This version adds that logic in Scanner.

- https://github.com/1Password/1password-secops-detections/blob/main/epm/hunting/vault_items/item_shared_to_outside_recipient.yml
- https://www.1password.dev/events-api/v3/audit-events
