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

**In the browser,** open **Administration > Workers** and select **Add a worker**. Enter a name and choose the scanner. For another scanner than ClamAV, choose **Custom** and enter its name as in the policy. Then copy the join token and [start the worker](#start-a-worker-without-compose) with it. Packstation does not show it again.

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
- Releasers can see the name in the scan results, so don't put anything confidential in it.
- If your policy requires two scanners for independent results, run each worker on its own host. Otherwise, a fault or an attacker on that host affects both results.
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

## Start a worker without Compose

[Set up ClamAV](clamav.md#set-up-clamav) and [register the worker](#register-a-worker) first. Then start it with the join token:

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

You can restart a worker at any time. The worker returns its files, and the interrupted scans do not count as failed attempts. After 10 interruptions of the same file, further ones do. If ClamAV restarts, a file that it was scanning is repeated only twice, see below.

If you restart the worker during a long scan, ClamAV finishes that scan first. Until then, for up to 20 minutes, the scanner is `not_ready` and the log of the worker shows an error. The alert [`PackstationScannerNotReady`](monitoring.md#alerts) can fire.

If ClamAV stops during a scan, for example because of too little memory, the reason can be any of the files it had. So each of them is scanned again alone: the worker finishes its other scans first and takes no other file meanwhile. A file that has waited for this for 5 minutes comes before all other files. If ClamAV also stops then, the file is tried once more after about 5 minutes. After that, the scan has failed, and a releaser can [scan the file again](my-parcels.md#scan-a-file-again) 20 minutes later.

If ClamAV stopped during the scan of 3 files of one uploader within a day while each of them was alone, scans of their other files start only when no other file is waiting. From the third file on, each stop also pauses all their scans for 15 minutes, including those of new files. Files that were withdrawn after ClamAV had stopped are included in these numbers.

Other files wait while ClamAV restarts. A second worker with its own ClamAV helps most: it goes on with them.

See [Configuration](configuration.md#worker) for all settings.

## States

| Browser | `state` in the API | Meaning |
|---|---|---|
| Waiting to join | `waiting` | The join token has not been used yet |
| Join token expired | `waiting`, `join_token_expires_at` is `null` | Create a new join token |
| Joined | `joined` | The worker has a valid certificate, is in contact, and gets scans |
| No contact | `joined`, `in_contact` is `false` | The last request is more than 3 minutes old. The worker is down or cannot reach Packstation. |
| Certificate not renewed | `joined` | The certificate expires in less than 7 days. A worker renews it 10 days before the end. |
| Certificate expired | `expired` | Create a new join token |

**Administration > Workers** also shows the age of the signatures, the running scans, the failed scans of the last 24 hours, and why a scanner gets no scans. In the API, this is in `scanner_states`:

| Browser | `state` of the scanner | Meaning |
|---|---|---|
| Joined | `ready` | The scanner gets scans |
| Scanner not ready | `not_ready` | ClamAV is loading, down or failed its test, or the worker pauses because its last scans failed. The log of the worker has the reason. |
| Signatures too old | `signatures_too_old` | The signatures are older than `maxSignatureAge` in the [policy](policy.md). Files wait until they are updated. |
| Signatures without a date | `signatures_undated` | The scanner does not report the age of its signatures. It only gets scans if its `maxSignatureAge` is `any`. |

## Scans of a worker

Open **Administration > Workers** and select a worker. Its page lists the running scans and the last ones, and **Failed** shows only those that failed, with the reason.

| Result | Meaning |
|---|---|
| Failed | The scanner returned an error, or the worker stopped responding. Packstation tries again until [`jobs.attempts`](configuration.md#jobs) is reached. |
| Interrupted | The worker or the scanner was restarted, and Packstation repeats the scan. Or the result was no longer needed, for example because the file was withdrawn. |
| Finished | The scan has a result, but you have no access to the file |

Each attempt at a scan is one entry, so a file can be in the list several times. Packstation deletes an entry [30 days](configuration.md#jobs) after its end, but keeps the scan results. You only see the name of a file, its uploader and its result if you have access to it. The ID below the name, for example `job_9Zp4sK7tGy2C`, is `job_id` in the log of the worker.

With the API, `state` is `running`, `ended` or `failed`:

```bash
curl -s -H "Authorization: Bearer $token" \
  "https://packstation.example.org/api/v1/components/$id/scans?state=failed" | jq
```

The list of workers contains the number of running scans, and of attempts that failed in the last 24 hours.

## Replace a join token

Open **Administration > Workers**, select the worker, then **New join token**, and confirm, or send `POST /api/v1/components/{id}/join-token`. The old token stops working. A worker that has joined keeps its certificate until it joins again.

Also use this if a worker lost its certificate, for example after a new installation of the host.

To join again, set the new token and restart the worker.

## Remove a worker

Open **Administration > Workers**, select the worker, then **Remove**, or send `DELETE /api/v1/components/{id}`. Packstation rejects the next request of the worker. If no other worker in contact has one of its scanners, the browser shows a warning.
