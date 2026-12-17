# Identity & Access Security: Keycloak events (W2.3)

Keycloak sign-ins, credential changes and role grants flow into SENTINEL AI like SSH logins:
`Keycloak → tools/collector/keycloak_collector.py → signed ingestion → detection → alerts → Identity page`.

## One-time setup on the VM

1. Turn on event recording and create the read-only reader (idempotent; `--dry-run` first):
   `python3 tools/ops/keycloak_events_setup.py --dry-run` then without `--dry-run`.
   The client `sentinel-events-reader` has only the realm-management role `view-events`, no full scope,
   and the `kc-admin-api` + `basic` scopes Keycloak 26.8 requires for admin-API tokens. Its secret is
   written to `~/.config/sentinel-ai/keycloak-events.secret` (mode 600).
2. Register a collector key (same as the SSH collector, as the tenant administrator):
   `backend/.venv/bin/python -m backend.events.workloads --env-file .env create --tenant tenant_default --as-user <ADMIN_USER_ID> --source-id keycloak --source-instance-id sentinel-idp --connector-id keycloak-events --product keycloak --private-key-file ~/.config/sentinel-ai/keycloak-collector.key`
3. Test once: `backend/.venv/bin/python tools/collector/keycloak_collector.py --tenant tenant_default --key-id <wlk_...> --private-key-file ~/.config/sentinel-ai/keycloak-collector.key`
4. Run continuously: `bash tools/ops/install_keycloak_collector.sh --key-id <wlk_...>`

## What is detected

| Rule | Severity | Fires when |
|---|---|---|
| `drl_sentinel_iam_privileged_role_granted` | high | an admin role (realm-admin, manage-*, impersonation, any *admin*) is granted |
| `drl_sentinel_auth_account_multi_source` | high | one account reaches 5 failures in 10 min from 2+ source IPs |
| `drl_sentinel_iam_mfa_removed` | medium | OTP or another credential is removed |
| existing brute-force / success-after-failures / new-source rules | high / critical / low | also apply to Keycloak sign-ins |

The collector skips its own sign-ins, keeps a cursor (event time + ids) in
`~/.local/state/sentinel-ai/keycloak-collector.json`, and the API de-duplicates by Keycloak event id.
Keycloak keeps user events for 7 days, so the collector can be offline for up to a week without loss.
