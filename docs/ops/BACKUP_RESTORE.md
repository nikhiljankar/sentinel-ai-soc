# Backup and restore (S11)

## Drill: prove the backup restores (run monthly and before risky changes)

```bash
tools/ops/test_postgres.sh up
backend/.venv/bin/python tools/ops/backup_restore_drill.py
tools/ops/test_postgres.sh down
```

What it does:

1. Opens a read-only snapshot of the live database (`sentinel-batch9-postgres/sentinel_dev`); live data is not changed.
2. `pg_dump` of that exact snapshot to `~/sentinel-ai/backups/pg_drill_<UTC>.dump` (mode 600, kept as a real backup).
3. Fingerprints every `public` table in the same snapshot: row count and md5 of all rows (byte order, `COLLATE "C"`).
4. Restores the dump into the disposable `sentinel-test-postgres` container as `restore_drill_<UTC>`.
5. Compares schema version, RLS policy count, forced-RLS table count, function count and every table.
6. Prints backup time and restore time (RTO), drops the restored copy, and exits 0 only on PASS.

The dump contains no signing keys: `tenant_context_keys` rows are excluded by both backup tools and the drill checks that the restored copy has 0 key rows. It still contains tenant data and hashed credentials, so keep it private. `backups/` and `*.dump` are git-ignored; never copy a dump anywhere public. The restored copy lives only in the RAM-backed test container and is dropped at the end (`--keep` keeps it for inspection).

## Real recovery (live database lost)

1. Stop writers: `systemctl --user stop sentinel-api.service sentinel-ssh-collector.service`.
2. Choose the newest drill-verified dump in `~/sentinel-ai/backups/`.
3. Restore as the container superuser into an empty database:

   ```bash
   podman exec sentinel-batch9-postgres createdb -U sentinel_dev sentinel_restore
   podman exec -i sentinel-batch9-postgres pg_restore -U sentinel_dev --exit-on-error -d sentinel_restore < ~/sentinel-ai/backups/<file>.dump
   ```

4. Swap names as the superuser (`podman exec -it sentinel-batch9-postgres psql -U sentinel_dev -d postgres`):
   `ALTER DATABASE sentinel_dev RENAME TO sentinel_broken; ALTER DATABASE sentinel_restore RENAME TO sentinel_dev;`
5. **Issue a new signing key** (backups never contain `tenant_context_keys` rows, audit F3):
   `python3 tools/rotate_tenant_context_key.py --dry-run`, then without `--dry-run`. The API cannot
   bind tenant context until this is done, which fails closed.
6. Verify, then start: `python3 tools/ops/privilege_drift.py` (no drift), start the two services, check `/health/ready`.

Roles (`sentinel_owner`, `sentinel_app`) are cluster-wide and not in the dump; on a brand-new server create them first with `infra/postgres/init/00-sentinel-roles.sh`.
