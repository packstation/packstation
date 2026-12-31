# Downloads

Open **My Parcels** and select **Download** next to the file. If you can also upload files, select **Received** first. Requires [sign-in with a browser](sign-in.md#sign-in-with-a-browser), but no role.

You can download a file until the time under **Until**, unless its release is revoked earlier. If a download is interrupted, delete the file and start again.

If a file is missing, ask the uploader or a releaser whether it was released to you or one of your groups. You can find your groups in the menu under your name. If you released the file yourself, you [can't download it through your group](policy.md#releases-to-the-releaser) by default.

## Check a download

Compare the SHA-256 of your copy with the one on the page of the file:

| System | Command |
|---|---|
| Linux | `sha256sum FILE` |
| macOS | `shasum -a 256 FILE` |
| Windows | `Get-FileHash FILE` |

## Download a file with the API

See [Send requests](api.md#send-requests) for `$token`.

1. **List the files** you can download, newest first:

    ```bash
    curl -sf -H "Authorization: Bearer $token" \
      'https://packstation.example.org/api/v1/releases?downloadable=true' | jq
    ```

    To search, add `filename` with a part of the filename.

2. **Download a file.** `$id` is the `id` of the release:

    ```bash
    curl -f -OJ -H "Authorization: Bearer $token" \
      https://packstation.example.org/api/v1/releases/$id/content
    ```

3. **Check the exit code** of `curl`. If it is not `0`, delete the file and download it again.

## If a download fails

| Response | Cause |
|---|---|
| `403 forbidden` | You can view the release, but are not in its audience, or you released it yourself and [can't download it through your group](policy.md#releases-to-the-releaser) |
| `404 not_found` | The release does not exist, or you are not in its audience |
| `409 release_paused` | Packstation was restored from a backup, and a releaser has to [confirm the release](shipments.md#confirm-releases-after-a-restore) first. Try again later. |
| `410 release_inactive` | The release was revoked or has expired |
| `429 limit_reached` | You already have 100 downloads running |
| `503 unavailable` | 200 downloads are already running, or the storage or the database is down. Wait for the time in `Retry-After`, then try again. |

## Releases that have ended

Expired and revoked files stay in the list for 30 days, then they move to **Older files**. Open a revoked file to read the reason.

To include paused, expired and revoked releases in the API, use `received=true` instead of `downloadable=true`. Add `current=true` to leave out releases that ended more than 30 days ago, or `current=false` to list only these. For a revoked release, `GET /api/v1/releases/{id}` returns the reason as `revocation_reason`.

## Who can download

Packstation checks the audience of the release for each download: the users and groups it was [released to](shipments.md#release-a-file), and the uploader if they are included. The roles `releaser`, `security_officer` and `admin` let you view a release, but not download it. For groups of the identity provider, Packstation uses the ones from your last sign-in.

## Details for API clients

- **Scan result:** `scan_warning` is `suspicious`, `unknown` or `unsupported` if the file was released although a scanner found it suspicious, didn't scan all of it or doesn't check its format. For other files it is `null`.
- **SHA-256:** Packstation checks the SHA-256 of a file during the download. If the stored file is damaged, the connection closes before the last part, and `curl` fails with error `18` or `92`. The header `X-Checksum-Sha256` contains the SHA-256 of the file.
- **Filenames:** `/`, `\`, `"`, invisible characters and a dot at the start are replaced with `_`. `curl` also replaces letters such as `ü`.
- **No resume:** an interrupted download starts again from the beginning, range requests are not supported.
- **`HEAD`** returns the same headers without the file, and does not count as a download.
- **Time limits:** one download can take up to 12 hours. If the client reads nothing for one minute, Packstation closes the connection.
- **Running downloads** are checked every minute. The connection closes if you are blocked or no longer in the audience, if the release has ended, or if a service account token has expired or was revoked. A download continues after a session or an access token ends. The connection also closes if the database does not respond for 5 minutes, or if [restore mode](backup.md#restore) begins.

## Damaged files

If the server log shows `a released file is damaged`, the file in the release store has changed since the release. Check the [storage](configuration.md#storage). The release stays active, but all downloads of the file fail.

## Audit events

Each download writes two events with the action `release.download`. `details.step` is `start` before the first byte is sent, and `end` afterwards, with the number of bytes that Packstation sent. The network and a reverse proxy buffer several MB, so a client that disconnected early may have received less, and a small file can be logged as complete. The result of the second event is `failed` if the download was not complete, and `reason` contains the cause. Requests from users outside the audience are recorded as `refused`.
