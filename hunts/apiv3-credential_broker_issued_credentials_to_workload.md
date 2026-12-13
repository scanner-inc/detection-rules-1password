# apiv3-1Password Credential Broker Issued Credentials to Workload

Detects the credential broker issuing credentials to an authenticated workload. A workload that starts pulling secrets from a vault it has never used before can mean a compromised workload or a broker grant that is wider than intended.

## What this hunt returns

Returns each workload (`actor.id`) and vault pair that the credential broker issued credentials for in the search window, when that pair had no broker issuance in the 28 days before it.

## How to run it

1. Replace `@index=1password_v3` with the index that holds your 1Password Events API v3 data (every occurrence in the query).
2. Run it in Scanner Search over the window you want to check, for example the last 24 hours. The baseline subquery reads the days before that window.
3. The query uses `let` subqueries and `lookup`, a Scanner preview feature that runs in Search and through the API and MCP, not in detection rules.

```scanner
let seconds_per_day = 60 * 60 * 24;
let start = timerange.start(@@timerange);

let prior_pairs = {{
  from(timerange=[datetime.add(start, timedelta.seconds(-28 * seconds_per_day)), start])
  @index=1password_v3
  @scnr.source_type:'1password'
  context.account.id:*
  action='vault-item.broker'
  | eval vault_id = coalesce(`targets[0].vault.id`, `targets[1].vault.id`, `targets[2].vault.id`, `targets[3].vault.id`, `targets[4].vault.id`, `targets[5].vault.id`)
  | eval workload_vault = str.concat(str.concat(coalesce(actor.id, ""), "|"), coalesce(vault_id, ""))
  | stats count() as priorEvents by workload_vault
}};

@index=1password_v3
@scnr.source_type:'1password'
context.account.id:*
action='vault-item.broker'
| eval vault_id = coalesce(`targets[0].vault.id`, `targets[1].vault.id`, `targets[2].vault.id`, `targets[3].vault.id`, `targets[4].vault.id`, `targets[5].vault.id`)
| eval workload_vault = str.concat(str.concat(coalesce(actor.id, ""), "|"), coalesce(vault_id, ""))
| stats
    min(@scnr.datetime) as firstTime,
    max(@scnr.datetime) as lastTime,
    count() as eventCount
    by workload_vault, actor.id, vault_id, context.account.id
| lookup(prior_pairs, workload_vault, workload_vault, "baseline" as right)
| where not baseline.workload_vault: *
```

## Tuning

- `lookup` joins on one key, so the workload and vault IDs are joined into one `workload_vault` key with `str.concat`.
- Change `-28` to set the lookback in days.

## False positives

- A workload newly onboarded to the credential broker

## MITRE ATT&CK

- `tactics.ta0006.credential_access`
- `techniques.t1528.steal_application_access_token`

## Source

Migrated from 1Password SecOps Sigma hunting rule `0d46d018-3af3-4455-9b69-51ae6f5254d1` (1Password Credential Broker Issued Credentials to Workload). The Sigma version matches every event, because Sigma can't express first-seen or baseline logic. This version adds that logic in Scanner.

- https://github.com/1Password/1password-secops-detections/blob/main/epm/hunting/credential_broker/credential_broker_issued_credentials_to_workload.yml
- https://www.1password.dev/events-api/v3/audit-events
