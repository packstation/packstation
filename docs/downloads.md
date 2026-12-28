# Downloads

Downloads do not need a role. Each download checks the audience of the release: the users and groups it was [released to](release-queue.md#release-a-file), and the uploader if they are included. The roles `releaser` and `admin` show a release, but do not allow the download.

The pages for downloads are not implemented yet. Use the API.

## Download a file

Set `$token` to an access token of your identity provider or to the token of a service account.

1. **List the files** you can download, newest first:

    ```bash
    curl -sf -H "Authorization: Bearer $token" \
      'https://packstation.example.org/api/v1/releases?downloadable=true' | jq
    ```

2. **Download one.** `$id` is the `id` of the release:

    ```bash
    curl -f -OJ -H "Authorization: Bearer $token" \
      https://packstation.example.org/api/v1/releases/$id/content
    ```

3. **Check the exit code** of `curl`. If it is not `0`, delete the file and download it again.

Packstation compares the file with its SHA-256 while it sends it. If the stored file is damaged, the connection closes before the last part, and `curl` ends with the error `18` or `92`. The header `X-Checksum-Sha256` contains the SHA-256 of the file.

In filenames, `/`, `\`, `"`, invisible characters and a dot at the start are replaced with `_`. `curl` also replaces letters such as `ü`. If the client reads nothing for one minute, Packstation closes the connection.

Packstation checks each running download every minute. If you are blocked, are no longer in the audience, or the release has ended, the connection closes. The groups of the identity provider are those of your last sign-in. The end of a session or an access token does not stop a download. The end of a service account token does.

The connection also closes if the database does not answer for 5 minutes, or if [restore mode](deployment.md#restore) begins. One download can take up to 12 hours.

An interrupted download starts again from the beginning: range requests are not supported.

A `HEAD` request returns the same headers without the file, and does not count as a download.

## If a download fails

| Response | Cause |
|---|---|
| `403 forbidden` | You can read the release, but are not in its audience |
| `404 not_found` | The release does not exist, or you are not in its audience |
| `410 release_inactive` | The release was revoked or has expired |
| `429 limit_reached` | You already run 100 downloads |
| `503 unavailable` | 200 downloads are already running, or the storage or the database is down. Retry later. |

If the server log says `a released file is damaged`, the file in the release store is not the one that was released. Check the [storage](configuration.md#storage). The release stays active, but no download of it completes.

## Audit events

Each download writes two events with the action `release.download`. `details.step` is `start` before the first byte is sent, and `end` afterwards, with the number of bytes that Packstation sent. The network and a reverse proxy buffer several MB, so a client that left early can have less, and a small file can count as complete. The result of the second event is `failed` if the download was not complete, and `reason` says why. Requests from users outside the audience are recorded as `refused`.
