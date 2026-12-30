# Downloads

Open **My Parcels > Received** to see the files that were released to you or to one of your groups. Files that you can download come first. Requires [sign-in with a browser](sign-in.md#sign-in-with-a-browser), but no role.

- **Until** is the last day for the download. After that, or if the release is revoked, the file stays in the list as **Expired** or **Revoked**. After 30 days, it moves to **Older files**.
- **Filename** opens the details. For a revoked file, they include the reason.
- **SHA-256** identifies the content. Select it to see and copy the whole value.

If a file is missing, ask the releaser whether your group is in the audience. Your groups are in the menu under your name.

Packstation checks the audience of the release for each download: the users and groups it was [released to](release-queue.md#release-a-file), and the uploader if they are included. The roles `releaser` and `admin` let you view a release, but not download it.

## Check a download

Compare the SHA-256 of your copy with the one on the page:

| System | Command |
|---|---|
| Linux | `sha256sum FILE` |
| macOS | `shasum -a 256 FILE` |
| Windows | `Get-FileHash FILE` |

If a download is interrupted, delete the file and start again.

## Download a file with the API

Set `$token` to an access token of your identity provider or to the token of a service account.

1. **List the files** you can download, newest first:

    ```bash
    curl -sf -H "Authorization: Bearer $token" \
      'https://packstation.example.org/api/v1/releases?downloadable=true' | jq
    ```

    To search, add `filename` with a part of the filename.

    To list paused, expired and revoked releases too, use `received=true` instead of `downloadable=true`. Add `current=true` to leave out those that ended more than 30 days ago, or `current=false` to list only those. For a revoked release, `GET /api/v1/releases/{id}` returns the reason as `revocation_reason`.

    `scan_warning` is `suspicious` or `unknown` if the file was released although a scanner found it suspicious or didn't scan all of it. For other files it is `null`.

2. **Download one.** `$id` is the `id` of the release:

    ```bash
    curl -f -OJ -H "Authorization: Bearer $token" \
      https://packstation.example.org/api/v1/releases/$id/content
    ```

3. **Check the exit code** of `curl`. If it is not `0`, delete the file and download it again.

Packstation compares the file with its SHA-256 while it sends it. If the stored file is damaged, the connection closes before the last part, and `curl` fails with error `18` or `92`. The header `X-Checksum-Sha256` contains the SHA-256 of the file.

In filenames, `/`, `\`, `"`, invisible characters and a dot at the start are replaced with `_`. `curl` also replaces letters such as `ü`. If the client reads nothing for one minute, Packstation closes the connection.

Packstation checks each running download every minute. If you are blocked, are no longer in the audience, or the release has ended, the connection closes. Packstation uses the identity provider groups from your last sign-in. A download continues after a session or an access token ends. It stops when a service account token expires or is revoked.

The connection also closes if the database does not respond for 5 minutes, or if [restore mode](backup.md#restore) begins. One download can take up to 12 hours.

An interrupted download starts again from the beginning: range requests are not supported.

A `HEAD` request returns the same headers without the file, and does not count as a download.

## If a download fails

| Response | Cause |
|---|---|
| `403 forbidden` | You can read the release, but are not in its audience |
| `404 not_found` | The release does not exist, or you are not in its audience |
| `409 release_paused` | Packstation was restored from a backup, and a releaser has to [confirm the release](release-queue.md#confirm-releases-after-a-restore) first. Try again later. |
| `410 release_inactive` | The release was revoked or has expired |
| `429 limit_reached` | You already have 100 downloads running |
| `503 unavailable` | 200 downloads are already running, or the storage or the database is down. Wait for the time in `Retry-After`, then try again. |

If the server log shows `a released file is damaged`, the file in the release store is not the one that was released. Check the [storage](configuration.md#storage). The release stays active, but no download of it completes.

## Audit events

Each download writes two events with the action `release.download`. `details.step` is `start` before the first byte is sent, and `end` afterwards, with the number of bytes that Packstation sent. The network and a reverse proxy buffer several MB, so a client that disconnected early may have received less, and a small file can count as complete. The result of the second event is `failed` if the download was not complete, and `reason` contains the cause. Requests from users outside the audience are recorded as `refused`.
