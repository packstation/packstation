# Workers

A worker scans the files in quarantine with ClamAV. Without a worker, files stay in quarantine. For another scanner, see [Custom scanners](custom-scanners.md).

```text
Packstation  <-- mTLS --  worker  -- HTTP -->  scanner-clamav with ClamAV
```

| Part | Image | Where it runs |
|---|---|---|
| Packstation | `packstation` | Your server |
| Worker | `packstation`, with the command `worker` | The same host or another one. It opens the connection, so it needs no open port. |
| ClamAV | The official ClamAV image. It runs [scanner-clamav](https://github.com/packstation/scanner-clamav), a small service that receives the files over HTTP. | Next to the worker, in a private network |
| Your own scanner, instead of ClamAV | Your image | Next to the worker, in a private network |

The worker downloads a file from Packstation, sends it to the scanner and reports the result. The scanner needs no access to Packstation.

With Compose and the Helm chart, there is also a `gate` container between the worker and Packstation. It uses the same image and forwards the connection. See [Why there is a gate](#why-there-is-a-gate). The Compose guide has diagrams for [one host](compose.md#choose-a-layout) and [several hosts](compose.md#worker-on-another-host).

You need the `admin` role, the [internal port](configuration.md#internal-port) and ClamAV with scanner-clamav. Compose, `podman kube play` and the Helm chart start both.

## Register a worker

**In the browser,** open **Administration > Workers** and select **Add a worker**. Enter a name and choose the scanner. For another scanner than ClamAV, choose **Custom** and enter its name as in the policy. Then copy the join token and [start the worker](#start-a-worker) with it. Packstation does not show it again.

**With the API,** copy `value` of `join_token` from the response:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/components \
  -d '{"kind": "worker", "name": "scanner-2", "scanners": ["clamav"]}' | jq
```

**With the first admin,** add `--worker` to `packstation init`. It registers a worker with the scanners that the policy requires, and prints the join token. With `--join-token-file`, it writes the token to a new file instead:

```bash
packstation init --admin-user ada --worker scanner-1
```

- The names of the scanners must match the policy. A worker only gets jobs for its own scanners.
- The name and the scanners cannot be changed. Remove the worker and register it again.
- If your policy requires two scanners for independent results, register one worker for each scanner, each on its own host. A worker with both scanners reports both results, so a fault or an attacker on that host affects both.
- A join token works once and for one hour.

## Why there is a gate

A worker handles files from users you may not trust. With Compose and Podman, its network has no way out, and the gate is the only door. It connects to one address: Packstation. An attacker who takes over the worker can't reach the internet or other hosts in your network.

The gate has no key and can't read what it forwards. The worker still checks the certificate of Packstation.

It is the Packstation image with the command `gate`, so there is no other image to download and update. It only forwards connections and has one setting, the address of Packstation, so there is little to misconfigure.

You can use another TCP proxy instead, for example nginx with `stream`. Make sure that:

- It only forwards to Packstation.
- It doesn't end the TLS connection. An HTTP proxy does, so it doesn't work.
- The worker has no other way out of its network.

A worker without containers needs no gate. Let your firewall allow only the connection to Packstation.

## Start a worker with Compose

[deploy/compose/compose.worker.yaml](../deploy/compose/compose.worker.yaml) runs a worker, ClamAV and the updates of its signatures. See [Compose](compose.md#add-a-worker) for the steps.

The rest of this page is for a worker without Compose.

## Set up ClamAV

Follow [Run it without containers](https://github.com/packstation/scanner-clamav#run-it-without-containers) of scanner-clamav. It contains the settings for ClamAV, and rules for [archives that ClamAV can't open](#archives-that-clamav-cannot-open). With other settings, ClamAV reports some files as clean although it has not scanned them completely.

- **Memory:** 2 GB, and 4 GB for each file that is scanned at the same time, so 6 GB for one file. The size after unpacking counts, not the size of the upload. With less, a single small archive can stop ClamAV.
- **Disk:** 6 GB for each file that is scanned at the same time, because a file that waits for ClamAV is already on this disk. When the temporary directory is full, ClamAV can report a RAR archive as clean although it could not unpack it. Put this directory on a disk, not in memory. Set `TMPDIR` to change it.
- **Signatures:** run `freshclam` at least once a day. The default policy does not accept a scan with signatures older than 48 hours. While they are older, files wait for their scan.
- **Network:** ClamAV and the worker process files from users you may not trust. Allow them to reach only each other and the internal port of Packstation, and `freshclam` also the servers with the signatures. scanner-clamav has no password, so do not open its port to other hosts. `clamd` has no port, only a socket for scanner-clamav.

## Files at the same time

A worker scans one file at a time. A large file can take 20 minutes, and the others wait for it.

If your users send many or large files, [add another worker](compose.md#more-workers) with its own ClamAV. Scans then also continue while one worker is updated or fails. For a larger company, use at least two.

To scan more files with one worker instead, set `PACKSTATION_WORKER_PARALLEL` in `site/.env`:

```bash
PACKSTATION_WORKER_PARALLEL=2
```

Each additional file needs 4 GB more memory and 6 GB more disk for ClamAV:

| Files | Memory for ClamAV | Disk for ClamAV |
|---|---|---|
| 1 | 6 GB | 6 GB |
| 2 | 10 GB | 12 GB |
| 4 | 18 GB | 24 GB |

With `podman kube play`, the limits change automatically. With Compose, set them in `site/compose.yaml`:

```yaml
services:
  clamav:
    mem_limit: 10g
    cpus: 2
```

ClamAV loads new signatures only when no scan runs. With more than one file at the same time, the worker may have to wait for a long scan before it can start the next one. Its scanner is shown as **Scanner not ready** meanwhile.

Without containers, set [`worker.parallel`](configuration.md#worker) and `MaxThreads` in `clamd.conf` to the same number. With a higher `MaxThreads`, ClamAV can run out of memory after a restart of the worker, because the interrupted scan continues in ClamAV.

## Start a worker

[Register the worker](#register-a-worker) first. Then start it with the join token:

```bash
export PACKSTATION_WORKER_URL=https://packstation.internal:9443
export PACKSTATION_WORKER_DIR=/var/lib/packstation-worker
export PACKSTATION_WORKER_SCANNERS=clamav=http://127.0.0.1:8000 # the address of scanner-clamav
export PACKSTATION_WORKER_JOIN_TOKEN_FILE=/etc/packstation/join-token # a file with the join token
packstation worker
```

The worker joins and stores its certificate in the directory. Every worker needs a directory of its own. The join token is not needed after that, but it can stay in the settings.

Before the worker takes files, scanner-clamav tests the settings and rules of ClamAV, and the worker tests the scanner with a few files of its own. The log of the worker shows `the scanner works`, or the reason why it does not, for example a wrong setting of ClamAV. Both repeat their tests when ClamAV was not reachable, had an error or has new signatures, and the part with small files every hour. Until the scanner works, the worker takes no files. They wait, and this does not count as a failed attempt. The [state](#states) of the scanner is `not_ready`, and the reason is in the log of the worker.

If the storage fails during a scan, or ClamAV returns an error, the worker waits before it takes the next file: first 5 seconds, then longer each time, up to 5 minutes. A successful scan ends this. During a pause of more than a minute, the scanner is `not_ready`. If the connection to the scanner breaks, the worker takes no files until the scanner passes its test again.

Uploaders take turns: the next scan goes to the uploader with the fewest running scans, and then to the one whose last scan started longest ago.

You can restart a worker at any time. The worker returns its files, and the interrupted scans do not count as failed attempts. After 10 interruptions of the same file, they count. If ClamAV restarts, a file that it was scanning is repeated only twice, see below.

If you restart the worker during a long scan, ClamAV finishes that scan first. Until then, for up to 20 minutes, the scanner is `not_ready` and the log of the worker shows an error. The alert [`PackstationScannerNotReady`](monitoring.md#alerts) can fire.

If ClamAV stops during a scan, for example because of too little memory, the reason can be any of the files it had. So each of them is scanned again alone: the worker finishes its other scans first and takes no other file meanwhile. A file that has waited for this for 5 minutes comes before all other files. If ClamAV also stops then, the file is tried once more after about 5 minutes. After that, the scan has failed, and a releaser can [scan the file again](files.md#scan-a-file-again) 20 minutes later.

If ClamAV stopped during the scan of 3 files of one uploader within a day while each of them was alone, scans of their other files start only when no other file is waiting. From the third file on, each stop also pauses all their scans for 15 minutes, including those of new files. A file also counts if it was withdrawn after ClamAV had stopped.

Other files wait while ClamAV restarts. A second worker with its own ClamAV helps most: it goes on with them.

See [Configuration](configuration.md#worker) for all settings.

## Results

| ClamAV | Result |
|---|---|
| Nothing found | `CLEAN` |
| A virus or other malware | `MALICIOUS` |
| Something that only looks dangerous, for example a link that hides its real address | `SUSPICIOUS` |
| Encrypted content, more than ClamAV can read, or an archive that it cannot open | `UNKNOWN`, with the part that was not scanned |
| An error, or the scan took too long | None. The scan is repeated, see [Jobs](configuration.md#jobs). |

ClamAV reads at most 2 GB of an archive after unpacking it. A larger one is `UNKNOWN`. The policy decides what happens to each result, see [My Parcels](files.md#states).

Scanning 2 GB takes 5 to 10 minutes, and some installers of 30 MB take as long. On a slow computer, increase both times: the limit of ClamAV, and `jobs.maxScanTime` of Central Packstation. Keep `jobs.maxScanTime` more than twice as long, for example 90 minutes for a limit of 40 minutes. It also covers the time to send the file to the worker, and to wait for an interrupted scan after a restart of the worker.

Set the limit of ClamAV in `site/.env`, in milliseconds:

```bash
CLAMAV_MAX_SCAN_TIME=2400000
```

Without containers, set `MaxScanTime` in `clamd.conf` instead.

### Archives that ClamAV cannot open

ClamAV reports these files as clean without checking their content. The rules of scanner-clamav make them `UNKNOWN`, also inside other archives. If ClamAV finds a virus in the same file, the result is `MALICIOUS` or `UNKNOWN`, because ClamAV can stop at the first match.

Examples are 7z, `.deb`, `.rpm`, zstd, ZIP files with newer compression methods, and disk images. Some normal files are `UNKNOWN` because of this too, for example bootable ISO images. A few formats without a marker, such as Brotli, are still `CLEAN`. See [Formats](https://github.com/packstation/scanner-clamav/blob/main/FORMATS.md) for all of them.

In HTML and script files above 500 MB, ClamAV does not detect obfuscated code.

## States

| Browser | `state` in the API | Meaning |
|---|---|---|
| Waiting to join | `waiting` | The join token has not been used yet |
| Join token expired | `waiting`, `join_token_expires_at` is `null` | Create a new join token |
| Joined | `joined` | The worker has a valid certificate, is in contact, and gets scans |
| No contact | `joined`, `in_contact` is `false` | The last request is more than 3 minutes old. The worker is down or cannot reach Packstation. |
| Certificate not renewed | `joined` | The certificate ends in less than 7 days. A worker renews it 10 days before the end. |
| Certificate expired | `expired` | Create a new join token |

**Administration > Workers** also shows the date of the signatures, and why a scanner gets no scans. In the API, this is in `scanner_states`:

| Browser | `state` of the scanner | Meaning |
|---|---|---|
| Joined | `ready` | The scanner gets scans |
| Scanner not ready | `not_ready` | ClamAV is loading, down or failed its test, or the worker pauses because its last scans failed. The log of the worker has the reason. |
| Signatures too old | `signatures_too_old` | The signatures are older than `maxSignatureAge` in the [policy](policy.md). Files wait until they are updated. |
| Signatures without a date | `signatures_undated` | The scanner does not report the age of its signatures. It only gets scans if its `maxSignatureAge` is `any`. |

## Replace a join token

Select **New join token** and confirm, or send `POST /api/v1/components/{id}/join-token`. The old token stops working. A worker that has joined keeps its certificate until it joins again.

Also use this if a worker lost its certificate, for example after a new installation of the host.

To join again, set the new token and restart the worker.

## Replace the CA

If `ca.pem` was stolen or lost, create a new CA. Run this [on the host](backup.md#commands) as the user that runs Packstation:

```bash
packstation ca replace
```

1. Restart `packstation serve`. Until then, it uses the old CA.
2. Create a new join token for each worker. The command prints their names.
3. Set the token and restart the worker.

All previous certificates and join tokens stop working. If you still have `ca.pem` in a backup and it was not stolen, restore it instead.

## Remove a worker

Select **Remove**, or send `DELETE /api/v1/components/{id}`. Packstation rejects the next request of the worker. If no other worker in contact has one of its scanners, the browser shows a warning.

### If a worker was compromised

Removing a worker doesn't invalidate its earlier results. Files that it scanned can still be released. **Scan again** adds a new result, but the earlier ones still count.

1. **Remove the worker.**

   To see its files in the browser, open **Administration > Audit** and filter by the action **Worker removed**. Open the event and select **All events of this worker**. Then set **Action** to **Scan result** and **From** to the day since which you no longer trust it. Continue with step 4.

2. **Get its ID** from the audit log:

   ```bash
   curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/events?action=component.delete' \
     | jq '.items[] | {time, details}'
   ```

3. **List the files that it scanned** since the time you no longer trust it. If `next_cursor` isn't `null`, repeat the request with it as `cursor`:

   ```bash
   curl -s -H "Authorization: Bearer $token" \
     "https://packstation.example.org/api/v1/events?actor_id=$worker&action=submission.scan&since=2026-12-01T00:00:00Z&limit=200" \
     | jq -r '.next_cursor, (.items[] | [.submission_id, .filename] | @tsv)'
   ```

4. **[Revoke](release-queue.md#revoke-a-release) the files that are released, and [reject](release-queue.md#reject-a-file) all others,** including [expired files that can be released again](release-queue.md#release-an-expired-file-again). Both are final, so ask the uploaders to upload the files again.

The worker also had access to the content of these files. An option to distrust the results of a worker is planned.
