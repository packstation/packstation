# Uploads

Requires the `submitter` role. See [Roles](roles.md) to grant it.

Packstation doesn't change the file. Its dates and permissions on your disk are not part of the upload. To keep them, upload an archive.

## Upload a file in the browser

1. Open **My Parcels** and select **Upload a file**.
2. Choose the file, and under **For**, select who should be able to download it: yourself, groups, or both. Up to five of your own groups have a checkbox. If you have more, select the field **Groups** to list them.
3. Answer the questions under **Parcel Form**, if there are any. The answers cannot be changed later.
4. Select **Upload** and keep the page open until the file is complete.

**Not uploaded, the questions have changed** means that the [Parcel Form](compliance-form.md) was changed while you had the page open. Answer the questions that are marked as changed or new, and select **Upload** again.

If the upload stops, select **Retry**. If you closed the page, open the file in **My Parcels > Sent** and select **Choose the file**. The upload starts from the beginning each time, and has to be complete within one hour.

The page needs JavaScript. See [My Parcels](files.md) for what happens next.

## Upload a file with the API

An upload has two steps: create a submission, then send the file.

Set `$token` to an access token of your identity provider or to the token of a service account.

1. **Create a submission.**

    ```bash
    id=$(curl -sf https://packstation.example.org/api/v1/submissions \
      -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
      -d '{"filename":"report.pdf"}' | jq -r .id)
    ```

    Use `requested_audience` to name the users and groups who should be able to download the file. If the [Parcel Form](compliance-form.md) has required fields, also send `compliance`. See the [API](api.md) for all fields.

2. **Send the file.**

    ```bash
    curl -f -T report.pdf https://packstation.example.org/api/v1/submissions/$id/content \
      -H "Authorization: Bearer $token" -H "X-Checksum-Sha256: $(sha256sum report.pdf | cut -d ' ' -f 1)"
    ```

    The response shows `"state": "QUARANTINED"`, the size and the SHA-256. `X-Checksum-Sha256` is optional. With it, Packstation rejects a file that was damaged on the way.

Send the file itself as the body. Packstation rejects forms, so do not use `-F` or `-d`.

To see the state of the file, use `GET /api/v1/submissions/{id}`. After the release, `released_to` shows who can download it: you, groups, and the number of other users.

## If an upload with the API fails

Send the whole file again to the same submission. You have one hour after you created it. After that, Packstation cancels the submission and you create a new one.

| Response | Cause |
|---|---|
| `400 bad_request` | The connection broke off, no data arrived for one minute, or a header or the body is not accepted |
| `409 form_outdated` | The Parcel Form has changed since the version in `form_version` |
| `409 upload_in_progress` | Another upload to this submission is running |
| `409 state_conflict` | The submission already has a file, was cancelled or is older than one hour |
| `413 too_large` | The file is larger than `uploads.maxBytes` |
| `422 digest_mismatch` | The file differs from `X-Checksum-Sha256` |
| `429 limit_reached` | You have too many open submissions, too many bytes in quarantine or too many running uploads. The field `limit` shows the limit that you reached. |
| `503 unavailable` | Too many uploads are running, or a service that Packstation depends on is down. Wait for the time in `Retry-After`, then try again. |
| `503 storage_full` | The quarantine has no space for new files. Retry later. |

See [Configuration](configuration.md#uploads) for the limits.
