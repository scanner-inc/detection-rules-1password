# Scanner Detection Rules - 1Password

This repository contains Scanner detection rules for 1Password logs.

### Examples

Here are a few examples of the detections that are included in this repository:
- Firewall Rules Changed
- MFA Disabled For All Users
- SSO Configuration Changed

### Event Sinks

When these detection rules are triggered, alerts are sent to the [event
sinks](https://docs.scanner.dev/scanner/using-scanner/detection-rules/event-sinks)
you have configured in Scanner. Depending on the alert's severity level, it
will be sent to one of these event sink keys:
- `informational_severity_alerts`
- `low_severity_alerts`
- `medium_severity_alerts`
- `high_severity_alerts`
- `critical_severity_alerts`
- `fatal_severity_alerts`

### Deployment

To deploy these rules into your Scanner instance, you can follow the
instructions in the [Scanner documentation](https://docs.scanner.dev) under
**Detection Rules as Code**.

## Events API v3 rules (`apiv3-`)

The `rules/apiv3-*.yml` rules read 1Password Events API v3 audit events (the unified audit log). They
are migrated from the [1Password SecOps detection rules](https://github.com/1Password/1password-secops-detections),
which 1Password's Security Operations team publishes in Sigma. Every rule and file name starts with
`apiv3-` so it is easy to tell apart from the rules above, which read the v1/v2 Events API
(`@scnr.source_type="1password:audit"`).

- **45 detection rules** in `rules/`. Like the rules above, they set no `enabled` state, so
  each starts in the state you choose when you add them. Start them in Staging, watch `_detections`
  for a few days, then make each rule Active.
- **7 threat hunts** in [`hunts/`](hunts/README.md), written in Scanner's query language. They
  add the first-seen and baseline logic that Sigma can't express.

### Scoping to v3 data

Every `apiv3-` rule starts with two lines:

- `@scnr.source_type:'1password'` limits the rule to 1Password logs, so it doesn't scan every index. The `:` is
  a token match, so it covers every `1password:*` source type: `1password:audit` today, and a v3 source type
  once Scanner adds one.
- `context.account.id:*` keeps only Events API v3 events. v3 events carry this field, and the v1/v2 events
  that the rules above read don't.

Set the timestamp field of the index rule that holds v3 data to `create_time`, the time the event happened.
Scanner's 1Password index rule defaults to `.timestamp`, a v1/v2 field that v3 events don't have, and the
rules' time windows depend on the event time.

Like Sigma, the rules match values without regard to letter case (`field='value'`), so `Admin@Example.com`
matches `admin@example.com` and GitHub organization names match in any case.

v3 events list affected objects in a `targets` array. The rules match any element of it with
`targets[*].<type>.<field>`, for example `targets[*].vault.id`.

### Rules that need your values

16 rules match on values only you know, such as your most sensitive vaults or
your owners' email addresses. They ship with example values that never match real data, and each rule's
description lists what to replace. To set them, fork this repository and replace the example values
everywhere in each rule file, in `query_text` and in the tests, for example with find-and-replace. The tests use
the same example values, and a test that no longer matches its query fails validation, which blocks the whole
repository from syncing. If you have fewer values than the examples, point any test that used a removed value
at one of yours. For email domains, replace `example.com` and `example.org` throughout the file.

| Example value | Replace with |
| --- | --- |
| `example-sensitive-vault-id-1`, `example-sensitive-vault-id-2` | IDs of the vaults that hold your most sensitive secrets |
| `example-break-glass-item-id-1` | IDs of the items that hold break-glass credentials |
| `owner@example.com`, `admin@example.com` | Email addresses of your owners and administrators |
| `example-administrators-group-id` | The ID of the Administrators group in each account |
| `example-owners-group-id` | The ID of the Owners group in each account |
| `example.com`, `example.org` (matched as `*@example.com`, `*@example.org`) | Your email domains |
| `example-github-org` | Your GitHub organization names |
| `example-service-account-id` | Actor IDs of service accounts that should only run from known hosts |
| `192.0.2.10`, `192.0.2.11` | IP addresses of those hosts |

Until you set your domains, **apiv3-1Password Invitation to External Email Address** treats every
invitation as external.

### Thresholds and windows

Rules that count events, such as bulk deletions or sign-in failure bursts, keep the thresholds and windows
of the Sigma rules. Set the threshold in the rule's final `where` clause and the window with
`time_range_s`. These rules use `dedup_window_s` so one burst raises one alert.

Two Sigma correlation rules depend on the order of events. In Scanner, each is one query:

- **Successful Sign-In After Credential Failure Burst** requires the success to come after the failures,
  which Sigma's temporal correlation can't enforce.
- **Account Takeover Sequence After Recovery or Email Change** requires a device step after the account
  change and an export after the device step.

### Data availability

Some rules read events that exist only in accounts that use the feature: Credential Broker, managed
credentials, machine identities, MSP integrations, OAuth applications and agentic autofill. Events API v3
keeps 120 days of events. See [Events API v3 data availability](https://www.1password.dev/events-api/v3/data-availability).

### Rule list

| Rule | Severity | What it detects | Needs your values |
| --- | --- | --- | --- |
| [apiv3-1Password Break-Glass Item Exported or Shared](rules/apiv3-break_glass_item_exported_or_shared.yml) | Critical | Detects export or sharing of an item that holds a break-glass credential, meaning the credential may now exist outside 1Password. | Yes |
| [apiv3-1Password Pinned Service Account Used from Unexpected IP Address](rules/apiv3-service_account_used_from_unexpected_ip.yml) | Critical | Detects a service account that should only run from known hosts, such as a Connect server, being used successfully from any other IP address. | Yes |
| [apiv3-1Password User Added to Owners Group](rules/apiv3-user_added_to_owners_group.yml) | Critical | Detects a user being added to the Owners group, which grants full control of the 1Password account. | Yes |
| [apiv3-1Password Account MFA Disabled](rules/apiv3-account_mfa_disabled.yml) | High | Detects two-factor authentication being disabled for the whole 1Password account, through the account MFA setting, the Duo integration, or the MFA enforcement policy. |  |
| [apiv3-1Password Account Recovery for Privileged User](rules/apiv3-privileged_user_account_recovery.yml) | High | Detects account recovery being started or completed for a member of the Owners or Administrators group. | Yes |
| [apiv3-1Password Account Takeover Sequence After Recovery or Email Change](rules/apiv3-account_takeover_sequence_after_recovery_or_email_change.yml) | High | Detects an account recovery, email change or Secret Key change, then a new device, then an export, all for the same user within 4 hours. |  |
| [apiv3-1Password Agentic Autofill Grant from Sensitive Vault](rules/apiv3-agentic_autofill_grant_from_sensitive_vault.yml) | High | Detects an item from a vault that holds your most sensitive secrets being granted to an AI agent through agentic autofill. | Yes |
| [apiv3-1Password Automated Provisioning Disabled or Invite Secret Granted](rules/apiv3-automated_provisioning_disabled_or_invite_secret_granted.yml) | High | Detects automated provisioning being disabled or deleted, or access to the provisioning invites secret being granted. |  |
| [apiv3-1Password Break-Glass Item Accessed or Modified](rules/apiv3-break_glass_item_accessed_or_modified.yml) | High | Detects a break-glass credential being revealed, copied, filled, edited, updated, deleted or purged. | Yes |
| [apiv3-1Password Elevated Permission Granted on Sensitive Vault](rules/apiv3-sensitive_vault_elevated_permission_granted.yml) | High | Detects a user or group gaining the manage, export or reveal-password permission on a vault that holds your most sensitive secrets. | Yes |
| [apiv3-1Password Email Notification Recipient Removed](rules/apiv3-email_notification_recipient_removed.yml) | High | Detects a recipient being removed from the account's email notification settings. |  |
| [apiv3-1Password Excessive Item Sharing by User](rules/apiv3-excessive_item_sharing_by_user.yml) | High | Detects one user sharing more than 10 items within an hour. |  |
| [apiv3-1Password Invitation to External Email Address](rules/apiv3-invitation_to_external_email_address.yml) | High | Detects an invitation to join the 1Password account sent to an email address outside your organization's domains. | Yes |
| [apiv3-1Password Item Shared or Exported from Sensitive Vault](rules/apiv3-sensitive_vault_item_shared_or_exported.yml) | High | Detects an item being shared or exported, or a whole vault exported, from a vault that holds your most sensitive secrets. | Yes |
| [apiv3-1Password MSP Link or Federated Session into Account](rules/apiv3-msp_link_or_federated_session_into_account.yml) | High | Detects a managed service provider (MSP) link or integration being set up, a federated session being launched, or managed account permissions being changed. |  |
| [apiv3-1Password Managed Credential Exported or Shared](rules/apiv3-managed_credential_exported_or_shared.yml) | High | Detects a managed credential being exported or shared, which puts a credential meant to be filled, not seen, outside 1Password. |  |
| [apiv3-1Password Pinned Service Account Failed Sign-In from Unexpected IP Address](rules/apiv3-service_account_failed_sign_in_from_unexpected_ip.yml) | High | Detects a failed action by a service account that should only run from known hosts, such as a Connect server, from any other IP address. | Yes |
| [apiv3-1Password SSO Configuration Changed](rules/apiv3-sso_configuration_changed.yml) | High | Detects Unlock with SSO being enabled, disabled or updated. |  |
| [apiv3-1Password Service Account Failed Sign-In Burst](rules/apiv3-service_account_failed_sign_in_burst.yml) | High | Detects more than 5 failed service account sign-ins across the account within 10 minutes, which can mean someone is trying stolen or guessed service account tokens. |  |
| [apiv3-1Password Successful Sign-In After Credential Failure Burst](rules/apiv3-successful_sign_in_after_credential_failure_burst.yml) | High | Detects a successful sign-in after a burst of 5 or more failed password attempts for the same user within 30 minutes, which can mean a password was guessed. |  |
| [apiv3-1Password User Added to Administrators Group](rules/apiv3-user_added_to_administrators_group.yml) | High | Detects a user being added to the Administrators group, which grants control over users, groups and account settings. | Yes |
| [apiv3-1Password User Removed from Administrators or Owners Group](rules/apiv3-user_removed_from_administrators_or_owners_group.yml) | High | Detects a user being removed from the Administrators or Owners group. | Yes |
| [apiv3-1Password Vault Purged](rules/apiv3-vault_purged.yml) | High | Detects an irreversible purge of a vault. |  |
| [apiv3-1Password Verified Domain Modified](rules/apiv3-verified_domain_modified.yml) | High | Detects a verified domain being added, updated or removed. |  |
| [apiv3-1Password Workload Identity Provider or OIDC Issuer Changed](rules/apiv3-workload_identity_provider_or_oidc_issuer_changed.yml) | High | Detects a workload identity provider or OIDC issuer being registered, modified or deleted. |  |
| [apiv3-1Password Workload Token Minted from Outside GitHub Organization](rules/apiv3-workload_token_minted_from_outside_github_organization.yml) | High | Detects a workload identity minting an API access token for a GitHub Actions run in a repository outside your GitHub organizations. | Yes |
| [apiv3-1Password Access Granted or Changed on Sensitive Vault](rules/apiv3-sensitive_vault_access_granted_or_changed.yml) | Medium | Detects a user or group being granted access, or having its access changed, on a vault that holds your most sensitive secrets. | Yes |
| [apiv3-1Password Account Firewall Rules Changed](rules/apiv3-account_firewall_rules_changed.yml) | Medium | Detects the account's firewall rules being changed. |  |
| [apiv3-1Password Account Security Policy Weakened](rules/apiv3-account_security_policy_weakened.yml) | Medium | Detects an account policy being weakened: failed sign-in restrictions turned off, the account password policy lowered to minimum, phishing detection turned off, item sharing opened to anyone, enforced vault default permissions turned off, or a security settings preset turned off. |  |
| [apiv3-1Password Bulk Destructive Vault Activity](rules/apiv3-bulk_destructive_vault_activity.yml) | Medium | Detects one actor performing 10 or more destructive actions on vaults, items or groups within an hour. |  |
| [apiv3-1Password Bulk User Suspension or Deletion](rules/apiv3-bulk_user_suspension_or_deletion.yml) | Medium | Detects one actor suspending or deleting 10 or more users within an hour. |  |
| [apiv3-1Password Device Authorization for Privileged User](rules/apiv3-privileged_user_device_authorization.yml) | Medium | Detects a device being added, updated, reauthorized, or enrolled as a trusted device for a member of the Owners or Administrators group. | Yes |
| [apiv3-1Password Managed Credential Policy Weakened](rules/apiv3-managed_credential_policy_weakened.yml) | Medium | Detects a managed credential policy being unenforced, disabled or deleted, an accessor being deleted, or someone being given manage rights over a managed credential. |  |
| [apiv3-1Password Managed Credential Revealed or Copied](rules/apiv3-managed_credential_revealed_or_copied.yml) | Medium | Detects a managed credential being revealed or copied instead of filled. |  |
| [apiv3-1Password OAuth Application Created or Changed](rules/apiv3-oauth_application_created_or_changed.yml) | Medium | Detects an OAuth application connected to the account being created or updated, or its client credentials being changed. |  |
| [apiv3-1Password Policy Template Weakened or Removed](rules/apiv3-policy_template_weakened_or_removed.yml) | Medium | Detects a policy template being made overridable, a policy being removed from a template, a template being removed from a child account, or a template being deleted. |  |
| [apiv3-1Password SSO Group Added or Removed](rules/apiv3-sso_group_changed.yml) | Medium | Detects a group being added to or removed from Unlock with SSO, which changes who signs in through the identity provider and who falls back to a password. |  |
| [apiv3-1Password Service Account Created or Updated](rules/apiv3-service_account_created_or_updated.yml) | Medium | Detects a service account being created or updated. |  |
| [apiv3-1Password Service Account Token Created](rules/apiv3-service_account_token_created.yml) | Medium | Detects a new token being created for a service account. |  |
| [apiv3-1Password Sign-In Firewall Block Burst](rules/apiv3-sign_in_firewall_block_burst.yml) | Medium | Detects 5 or more sign-ins for the same user blocked or reported by a firewall rule within an hour, which can mean someone with the user's credentials is signing in from a location you do not allow. |  |
| [apiv3-1Password Sign-In MFA Failure Burst](rules/apiv3-sign_in_mfa_rejection_burst.yml) | Medium | Detects 3 or more MFA rejections, timeouts, or invalid codes on sign-ins for the same user within an hour, which can mean an attacker with the password is pushing MFA prompts hoping the user accepts one, or guessing one-time codes. |  |
| [apiv3-1Password User MFA or Passkey Removed](rules/apiv3-user_mfa_or_passkey_removed.yml) | Medium | Detects a user's two-factor authentication being disabled or a passkey being deleted. |  |
| [apiv3-1Password Credential Broker Access Request Denied Burst](rules/apiv3-credential_broker_access_request_denied_burst.yml) | Low | Detects a workload whose credential broker access requests are denied 3 or more times within an hour, which can mean a compromised agent or workload is probing for credentials it is not allowed to have. |  |
| [apiv3-1Password Secret Revealed, Copied or Filled from Sensitive Vault](rules/apiv3-sensitive_vault_secret_revealed_copied_or_filled.yml) | Low | Detects a concealed field being revealed or copied, or an item being filled, from a vault that holds your most sensitive secrets, such as cloud root credentials. | Yes |
| [apiv3-1Password Suspended User Reactivated](rules/apiv3-suspended_user_reactivated.yml) | Low | Detects a suspended user being reactivated. |  |

### Overlap with the v1/v2 rules

The two rule sets read different log formats, so an `apiv3-` rule and a v1/v2 rule never fire on the same
event. If you ingest both APIs, the pairs marked **Same behavior** alert twice on one action: enable one
rule of each pair.

| v1/v2 rule | `apiv3-` rule | Relationship |
| --- | --- | --- |
| 1Password Firewall Rules Changed | apiv3-1Password Account Firewall Rules Changed | Same behavior |
| 1Password MFA Disabled for All Users | apiv3-1Password Account MFA Disabled | Same behavior. The v3 rule also covers the Duo integration and the MFA enforcement policy |
| 1Password SSO Configuration Changed | apiv3-1Password SSO Configuration Changed, apiv3-1Password SSO Group Added or Removed | Same behavior, split into two rules in v3 |
| 1Password New Service Account Integration | apiv3-1Password Service Account Created or Updated | Same behavior. The v3 rule also covers updates |
| 1Password Service Account Token Adjustment | apiv3-1Password Service Account Token Created | Partial. The v1 rule also covers token rename, verify and revoke |
| 1Password User MFA Settings Changed | apiv3-1Password User MFA or Passkey Removed | Partial. The v1 rule also fires on MFA enable and update. The v3 rule adds passkey deletion |
| 1Password Vault Export | apiv3-1Password Item Shared or Exported from Sensitive Vault | Partial. The v1 rule covers every vault, the v3 rule only your sensitive vaults |
| 1Password Group Privilege Escalation | apiv3-1Password User Added to Administrators Group, apiv3-1Password User Added to Owners Group | Different. The v1 rule catches a user adding themselves to any group. The v3 rules catch anyone added to the Administrators or Owners group |
| 1Password Vault Privilege Escalation | apiv3-1Password Elevated Permission Granted on Sensitive Vault | Different. The v1 rule catches a user granting themselves vault access. The v3 rule catches anyone gaining manage, export or reveal rights on a sensitive vault |
| 1Password Manual Account Creation | apiv3-1Password Invitation to External Email Address | Different. The v1 rule catches invitations not made by SCIM. The v3 rule catches invitations to outside domains |
| 1Password Unusual Client Detected | None | No v3 equivalent |

The other 33 `apiv3-` rules have no v1/v2 counterpart.
