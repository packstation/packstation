# Monitoring

Packstation shows its state and its numbers on a page, and exposes metrics for Prometheus.

## Statistics

**Administration > Statistics** shows:

- what is scanned, waits or is transferred now
- the state of the workers and the storage
- when the certificates expire: the one of the address of Packstation, the internal CA, and those of the workers
- the traffic, the scans and their results in the last 24 hours, 7 days or 30 days

Failed scans have no result. The table of the workers shows them.

The page needs the `admin` role, or a [custom role](roles.md#custom-roles) with the permission `statistics:read`. It shows no names of users or files.

With the API, `period` is `24h`, `7d` or `30d`:

```bash
curl -s -H "Authorization: Bearer $token" \
  'https://packstation.example.org/api/v1/statistics?period=30d' | jq
```

## Turn on metrics

Packstation and its workers expose metrics on a separate port. It is off by default.

1. **Set the address** in the configuration of Packstation, and of each worker:

    ```yaml
    metrics:
      listen: 10.0.0.5:9090
    ```

    In a container, use `:9090`.

2. **Add the addresses to Prometheus,** in `prometheus.yml`:

    ```yaml
    scrape_configs:
      - job_name: packstation
        static_configs:
          - targets: [10.0.0.5:9090]
      - job_name: packstation-worker
        static_configs:
          - targets: [10.0.0.6:9090]
    ```

3. **Check the result:**

    ```bash
    curl -s http://10.0.0.5:9090/metrics
    ```

> [!WARNING]
> The port has no sign-in and no TLS. Open it only to Prometheus, on an internal network.

The metrics contain no names of users, files, groups or workers, no IDs and no addresses. Packstation reads the values at most once every 10 seconds.

## Packstation

| Metric | Labels | Description |
|---|---|---|
| `packstation_dependency_up` | `dependency`: `database`, `quarantine`, `release` | `1`, or `0` if it did not respond within 5 seconds. Without the database, the metrics that are read from it are missing. The log shows the reason. |
| `packstation_identity_provider_up` | `provider`: `default` for `auth.oidc`, otherwise the `id` | `0` if users of the identity provider can't sign in because its issuer or its group prefix doesn't match the database. The log shows the reason. Doesn't check the connection. |
| `packstation_directory_users_outdated` | `source` | Active users whose data from the LDAP directory is older than 5 minutes. `0` if the directory works. |
| `packstation_directory_lookup_errors_total` | `source`, `reason`: `no_answer`, `search_account`, `other_directory`, `no_groups`, `attribute`, `group_of_other_directory`, `database` | Failed lookups of users in the LDAP directory since the start |
| `packstation_directory_password_errors_total` | `source`, `reason`: `not_sent`, `no_answer` | Sign-ins that failed because the LDAP directory didn't check the password. Wrong passwords aren't included. |
| `packstation_jobs` | `kind`, `scanner`, `status`: `waiting`, `running` | Length of the queue. `kind` is `scan` or `release`. |
| `packstation_job_oldest_waiting_seconds` | `kind`, `scanner` | Age of the oldest waiting job |
| `packstation_job_failed_attempts_total` | `kind`, `scanner` | Failed attempts since the start, also those that were repeated |
| `packstation_submissions` | `state` | Open submissions. See [My Parcels](my-parcels.md#states) for the states. |
| `packstation_workers` | `state`: `waiting`, `expired`, `no_contact`, `not_ready`, `signatures_undated`, `signatures_too_old`, `ready` | Registered workers. Each worker counts once, with the first of these states that applies. `ready` means that it can scan files with all its scanners. A new worker is `not_ready` until it asks for its first scan. See [Workers](workers.md#states). |
| `packstation_certificate_remaining_seconds` | `certificate`: `tls`, `public`, `ca`, `worker` | Time until the certificate expires. `public` is the certificate at [`ui.publicUrl`](configuration.md#browser), for example of a reverse proxy. Packstation connects to this address once an hour to read it. The value is missing if it can't connect. `ca` is the CA for workers, and `worker` is the worker certificate that expires first. |
| `packstation_audit_export_oldest_seconds` | | Age of the oldest [audit event](audit-events.md#export-events) that is not exported yet |
| `packstation_self_release_grants` | | Grants of [custom roles](roles.md#own-uploads) with `submissions:release-own`. These users can release their own uploads. |
| `packstation_automatic_release_grants` | | Grants of [custom roles](roles.md#automatic-releases) with `policy:automatic-release`. These users can save a policy that releases files automatically. Admins can too, but are not counted. |
| `packstation_stored_files`, `packstation_stored_bytes` | `store`: `quarantine`, `release` | Number and size of the stored files, counted at most once a minute |
| `packstation_database_bytes` | | Size of the database |
| `packstation_running_transfers` | `direction`: `upload`, `download` | Uploads and downloads that are running |
| `packstation_transferred_bytes_total` | `direction`: `upload`, `download` | Size of the complete uploads and downloads since the start |
| `packstation_cleanup_age_seconds` | `store`: `quarantine`, `release` | Time since the last successful cleanup, or since the start. The cleanup runs every hour and deletes files whose time is over. |

If Packstation serves HTTPS itself with a certificate from a private CA, reading `public` also logs `TLS handshake error` with `bad certificate` once an hour. This does not affect users. To avoid it, [trust the CA](reverse-proxy.md#trust-a-private-ca).

If a reverse proxy terminates TLS, there is no `tls` certificate. `public` is then the certificate of the proxy.

## Worker

| Metric | Labels | Description |
|---|---|---|
| `packstation_scanner_up` | `scanner` | `1` if the scanner works, otherwise `0`. The log shows the reason. |
| `packstation_signature_age_seconds` | `scanner` | Age of the signatures |
| `packstation_scans_total` | `scanner`, `verdict` | Scanned files since the start |
| `packstation_scan_duration_seconds` | `scanner` | Histogram of the scan times |
| `packstation_certificate_remaining_seconds` | `certificate`: `worker` | Time until the certificate of this worker expires |

### Worker in a container

The worker from [deploy](../deploy) has only internal networks, so it cannot publish a port. Prometheus must run in a container on the same host:

1. **Turn on the metrics.** With Compose, add this to `site/compose.yaml`. With `podman kube play`, set the same variable in [your copy of worker.yaml](podman.md).

    ```yaml
    services:
      worker:
        environment: {PACKSTATION_METRICS_LISTEN: ":9090"}
    ```

2. **Add the Prometheus container** to the network of the gate, next to its own network. Do not add the worker to another network, because that can give it a way to the internet.

| | Network | Target |
|---|---|---|
| Compose | `packstation_gate` | `worker:9090` |
| `podman kube play` | `packstation-gate` | `packstation-worker:9090` |

> [!WARNING]
> An attacker who controls the worker can then reach every open port of the Prometheus container. Open only the port of Prometheus there.

## Alerts

Use these rules as a starting point. Save them as a file, and add it to `rule_files` in `prometheus.yml`:

```yaml
groups:
  - name: packstation
    rules:
      - alert: PackstationDown
        expr: up{job=~"packstation|packstation-worker"} == 0
        for: 5m
        annotations: {summary: "Packstation or a worker does not run"}
      - alert: PackstationDependencyDown
        expr: packstation_dependency_up == 0
        for: 5m
        annotations: {summary: "Packstation cannot reach {{ $labels.dependency }}"}
      - alert: PackstationDirectoryDown
        expr: packstation_directory_users_outdated > 0
        for: 10m
        annotations: {summary: "Packstation can't read users from the LDAP directory"}
      - alert: PackstationJobsWait
        expr: packstation_job_oldest_waiting_seconds > 3600
        annotations: {summary: "A {{ $labels.kind }} job has waited for more than an hour"}
      - alert: PackstationAttemptsFail
        expr: increase(packstation_job_failed_attempts_total[1h]) > 10
        annotations: {summary: "Many {{ $labels.kind }} jobs fail"}
      - alert: PackstationWorkerNoContact
        expr: packstation_workers{state=~"no_contact|expired"} > 0
        annotations: {summary: "A worker is down or cannot reach Packstation"}
      - alert: PackstationScannerNotReady
        expr: packstation_workers{state=~"not_ready|signatures_.*"} > 0
        for: 15m
        annotations: {summary: "A scanner of a worker gets no scans, because it does not work or its signatures are too old"}
      - alert: PackstationSignaturesOld
        expr: packstation_signature_age_seconds > 36 * 3600
        annotations: {summary: "The signatures of {{ $labels.scanner }} are not updated"}
      - alert: PackstationCertificateExpires
        expr: packstation_certificate_remaining_seconds < 7 * 86400
        annotations: {summary: "The certificate {{ $labels.certificate }} expires in less than 7 days"}
      - alert: PackstationCAEndsSoon
        expr: packstation_certificate_remaining_seconds{certificate="ca"} < 90 * 86400
        annotations: {summary: "The CA for workers ends in less than 90 days"}
      - alert: PackstationCleanupFails
        expr: packstation_cleanup_age_seconds > 3 * 3600
        annotations: {summary: "Old files in the store {{ $labels.store }} are not deleted"}
      - alert: PackstationAuditNotExported
        expr: packstation_audit_export_oldest_seconds > 600
        annotations: {summary: "Audit events are not exported"}
```

- **Signatures:** the default policy does not accept a scan with signatures older than 48 hours. With older ones, files wait. If you change `scanners.clamav.maxSignatureAge`, change the alert too.
- **Certificates:** a worker renews its certificate 10 days before the end, so an alert means that the renewal fails. Renew the CA before it ends, see [CA for workers](ca.md). Otherwise, every worker has to join again.
- **Cleanup:** if it keeps failing, old files are not deleted and the storage fills up. The log shows the reason. In [restore mode](backup.md#restore), nothing is deleted, so this alert fires too.
- **Own uploads:** if users must never be able to release their own uploads, also alert on `packstation_self_release_grants > 0`.
- **Automatic releases:** if only admins may allow them, also alert on `packstation_automatic_release_grants > 0`.
