# Undangle DNS Guard

Compare DNS records you manage against a read-only export of the resources you own. The checker runs locally with Python 3.9 or later, using only the standard library. It reads two JSON files and makes no network requests. It reports inventory mismatches for review and makes no DNS changes.

## Run the demo

From the repository root, use the bundled synthetic snapshots.

```sh
python3 -m dns_guard tests/fixtures/zone.json tests/fixtures/inventory.json
python3 -m dns_guard tests/fixtures/zone.json tests/fixtures/inventory.json --format sarif
python3 -m unittest discover -s tests -v
```

The JSON report lists every record and carries both observation times. SARIF 2.1.0 contains warnings for inventory mismatches. Add `--fail-on-mismatch` to return exit code `1` when a mismatch appears. The default report-only run returns `0`, and invalid input returns `2` with a diagnostic on stderr.

## Snapshot contract

Use UTF-8 JSON. Both files have `schema_version` set to `1` and an `observed_at` timestamp with a UTC offset. See the [zone snapshot](tests/fixtures/zone.json) and [inventory snapshot](tests/fixtures/inventory.json) for complete examples.

- **Zone snapshot.** Set `zone` to the name of an authorized zone. Under `records`, supply the absolute owner `name` or `@` for the apex, the record `type`, and its `target`. Each record can identify the expected `inventory_scope` or declare `external: true` for an intentional external dependency. Names can have a trailing dot, international names use ASCII A-labels, and a wildcard owner is treated as a literal DNS record.
- **Inventory snapshot.** Supply a `scopes` array. Each scope has a unique `id`, a boolean `complete` field, and `targets` as an array of `{ "type": "...", "target": "..." }` objects. Scope IDs can contain letters, digits, periods, underscores, colons, slashes, and hyphens. Set `complete: true` only when the export covers all expected targets and relevant accounts for the mapped records. A target in another scope does not satisfy the mapping.
- **Supported records.** Supply IPv4 strings for `A`, IPv6 strings for `AAAA`, and hostname strings for `CNAME`, `MX`, and `NS`. Project an `MX` record to its exchange target, omitting preference. The null exchange `.` is handled as an intentional configuration. Project cloud resource exports to the DNS-facing values you expect the zone to reference.
- **Comparable snapshots.** The default maximum difference between observation timestamps is 24 hours. Set `--max-skew-hours` to tighten or widen that window. The comparison does not use the current time, so an old pair is useful as a historical check. Use current exports when auditing current state.

| Status | Meaning |
| --- | --- |
| `matched` | The mapped scope contains the target. |
| `inventory_mismatch` | The mapped, complete scope lacks the target and the snapshots are comparable. Follow the evidence back to the owner before changing DNS. |
| `insufficient_inventory` | The mapped scope is unspecified, missing, or incomplete, or the observation timestamps are too far apart. |
| `intentional_external` | The owner marked an intentional dependency, or the record is a null MX. |

An inventory mismatch means a target is absent from the supplied scope. Review the inventory coverage, the DNS change history, and the intended service owner before remediation.

## GitHub Action

This repository contains a composite action that requires Python 3.9 or later on the runner and materialized JSON snapshots in the workflow workspace. A private workflow can consume the local report path without copying DNS data outside the runner.

```yaml
- uses: ./
  id: dns_guard
  with:
    zone: snapshots/zone.json
    inventory: snapshots/inventory.json
    format: sarif
    fail-on-mismatch: 'true'
- name: Validate the local report
  if: ${{ !cancelled() && steps.dns_guard.outputs.report != '' }}
  shell: bash
  env:
    REPORT_PATH: ${{ steps.dns_guard.outputs.report }}
  run: python3 -m json.tool "$REPORT_PATH" > /dev/null
```

This example uses the action from the checked-out repository. In your own workflow, use `Science-Prof-Robot/undangle@<reviewed-commit-sha>`. The validation step runs even when a detected mismatch fails the action. The report stays in the runner's temporary directory. Treat input snapshots and generated findings as sensitive infrastructure data.

## License

GNU Affero General Public License v3.0 only. See [LICENSE](LICENSE).
