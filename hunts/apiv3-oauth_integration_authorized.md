# apiv3-1Password OAuth Integration Authorized

Detects a user authorizing an OAuth integration. An attacker can trick a user into authorizing an integration they control, which then gets a token to act for that user.

## What this hunt returns

Returns each OAuth client a user authorized in the search window, when that client had not been authorized in the same 1Password account in the 90 days before it.

## How to run it

1. Replace `@index=1password_v3` with the index that holds your 1Password Events API v3 data (every occurrence in the query).
2. Run it in Scanner Search over the window you want to check, for example the last 24 hours. The baseline subquery reads the days before that window.
3. The query uses `let` subqueries and `lookup`, a Scanner preview feature that runs in Search and through the API and MCP, not in detection rules.

```scanner
let seconds_per_day = 60 * 60 * 24;
let start = timerange.start(@@timerange);

let prior_clients = {{
  from(timerange=[datetime.add(start, timedelta.seconds(-90 * seconds_per_day)), start])
  @index=1password_v3
  @scnr.source_type:'1password'
  context.account.id:*
  action='oauth-grant.create'
  | eval client_id = coalesce(`targets[0].oauth_grant.client_id`, `targets[1].oauth_grant.client_id`, `targets[2].oauth_grant.client_id`, `targets[3].oauth_grant.client_id`, `targets[4].oauth_grant.client_id`, `targets[5].oauth_grant.client_id`)
  | eval account_client = str.concat(str.concat(coalesce(context.account.id, ""), "|"), coalesce(client_id, ""))
  | stats count() as priorEvents by account_client
}};

@index=1password_v3
@scnr.source_type:'1password'
context.account.id:*
action='oauth-grant.create'
| eval client_id = coalesce(`targets[0].oauth_grant.client_id`, `targets[1].oauth_grant.client_id`, `targets[2].oauth_grant.client_id`, `targets[3].oauth_grant.client_id`, `targets[4].oauth_grant.client_id`, `targets[5].oauth_grant.client_id`)
| eval account_client = str.concat(str.concat(coalesce(context.account.id, ""), "|"), coalesce(client_id, ""))
| stats
    min(@scnr.datetime) as firstTime,
    max(@scnr.datetime) as lastTime,
    count() as eventCount
    by account_client, client_id, actor.email, context.account.id
| lookup(prior_clients, account_client, account_client, "baseline" as right)
| where not baseline.account_client: *
```

## Tuning

- The account and client IDs are joined into one `account_client` key, so a client is new per account.
- A 90-day lookback scans more data. Run it over a short search window, such as the last day.

## False positives

- Users connecting approved integrations

## MITRE ATT&CK

- `tactics.ta0006.credential_access`
- `techniques.t1528.steal_application_access_token`

## Source

Migrated from 1Password SecOps Sigma hunting rule `614d16fa-8adf-4cc1-a908-f9f592fac7b8` (1Password OAuth Integration Authorized). The Sigma version matches every event, because Sigma can't express first-seen or baseline logic. This version adds that logic in Scanner.

- https://github.com/1Password/1password-secops-detections/blob/main/epm/hunting/oauth_grants/oauth_integration_authorized.yml
- https://www.1password.dev/events-api/v3/audit-events
