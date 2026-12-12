# apiv3-1Password Credential Broker Grant or Configuration Created

Detects a Credential Broker grant or configuration, a machine identity workload, or a machine identity delegation being created. These give a workload a path to secrets.

## What this hunt returns

Returns each actor who created a Credential Broker grant or configuration, a machine identity workload or a machine identity delegation in the search window, and had not done any of these in the 28 days before it.

## How to run it

1. Replace `@index=1password_v3` with the index that holds your 1Password Events API v3 data (every occurrence in the query).
2. Run it in Scanner Search over the window you want to check, for example the last 24 hours. The baseline subquery reads the days before that window.
3. The query uses `let` subqueries and `lookup`, a Scanner preview feature that runs in Search and through the API and MCP, not in detection rules.

```scanner
let seconds_per_day = 60 * 60 * 24;
let start = timerange.start(@@timerange);

let prior_actors = {{
  from(timerange=[datetime.add(start, timedelta.seconds(-28 * seconds_per_day)), start])
  @index=1password_v3
  @scnr.source_type:'1password'
  context.account.id:*
  action=('credential-broker.grant.create' 'credential-broker.configuration.create' 'machine-identity.workload.create' 'machine-identity.delegation.create')
  | stats count() as priorEvents by actor.id
}};

@index=1password_v3
@scnr.source_type:'1password'
context.account.id:*
action=('credential-broker.grant.create' 'credential-broker.configuration.create' 'machine-identity.workload.create' 'machine-identity.delegation.create')
| stats
    min(@scnr.datetime) as firstTime,
    max(@scnr.datetime) as lastTime,
    count() as eventCount
    by actor.id, actor.email, action, context.account.id
| lookup(prior_actors, actor.id, actor.id, "baseline" as right)
| where not baseline.actor.id: *
```

## Tuning

- To treat any 1Password activity by the actor as "seen", remove the `action=(...)` line from the `prior_actors` subquery.
- Change `-28` to set the lookback in days.

## False positives

- A team onboarding to Credential Broker

## MITRE ATT&CK

- `tactics.ta0003.persistence`
- `techniques.t1098.account_manipulation`

## Source

Migrated from 1Password SecOps Sigma hunting rule `3c7113c0-f9be-4e01-bd9d-febc736b57a3` (1Password Credential Broker Grant or Configuration Created). The Sigma version matches every event, because Sigma can't express first-seen or baseline logic. This version adds that logic in Scanner.

- https://github.com/1Password/1password-secops-detections/blob/main/epm/hunting/credential_broker/credential_broker_access_set_up.yml
- https://www.1password.dev/events-api/v3/audit-events
