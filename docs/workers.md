# Workers

A worker scans the files in quarantine. Register each worker before it joins. Requires the `admin` role and the [internal port](configuration.md#internal-port).

> [!NOTE]
> The worker is not available yet. You can register workers and create join tokens, but nothing can use them.

## Register a worker

**In the browser,** open **Administration > Workers** and select **Add a worker**. Enter a name and the scanners of the worker, separated by commas. Then copy the join token. Packstation does not show it again.

**With the API,** copy `value` of `join_token` from the response:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  http://127.0.0.1:8080/api/v1/components \
  -d '{"kind": "worker", "name": "scanner-1", "scanners": ["clamav"]}' | jq
```

- The names of the scanners must match the policy. A worker only gets jobs for its own scanners.
- The name and the scanners cannot be changed. Remove the worker and register it again.
- A join token works once and for one hour.

## States

| Browser | `state` in the API | Meaning |
|---|---|---|
| Waiting to join | `waiting` | The join token has not been used yet |
| Join token expired | `waiting`, `join_token_expires_at` is `null` | Create a new join token |
| Joined | `joined` | The worker has a valid certificate and is in contact |
| No contact | `joined` | The last request is more than 10 minutes old. The worker is down or cannot reach Packstation. |
| Certificate not renewed | `joined` | The certificate ends in less than 7 days. A worker renews it 10 days before the end. |
| Certificate expired | `expired` | Create a new join token |

## Replace a join token

Select **New join token**, or send `POST /api/v1/components/{id}/join-token`. The old token stops working. A worker that has joined keeps its certificate until it joins again.

Use this also if a worker lost its certificate, for example after a new installation of the host.

To join again, set the new token and restart the worker.

## Replace the CA

If `ca.pem` was stolen or lost, create a new CA. Run this on the host as the user that runs Packstation:

```bash
packstation ca replace
```

1. Restart `packstation serve`. Until then, it uses the old CA.
2. Create a new join token for each worker. The command prints their names.
3. Set the token and restart the worker.

All certificates and join tokens from before stop working. If you still have `ca.pem` in a backup and it was not stolen, restore it instead.

## Remove a worker

Select **Remove**, or send `DELETE /api/v1/components/{id}`. Packstation refuses the next request of the worker. If no other worker in contact has one of its scanners, the browser shows a warning.
