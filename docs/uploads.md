# Uploads

Requires the `submitter` role. See [Roles](roles.md) to grant it.

Packstation doesn't change the file. The browser sends the file's modification date, and the page of the file shows it as given by the uploader's computer. Other dates and permissions on your disk are not part of the upload. To keep them, upload an archive.

## Upload a file in the browser

1. Open **My Parcels** and select **Upload a file**.
2. Choose the file. Under **For**, add the users and groups who should get it. You are already in the list. The field suggests your own groups. To find other groups and users, type a part of the name.
3. Optional: under **Last day**, choose the last day for downloads. If you leave it empty, the release uses the default of the [policy](policy.md). A releaser can change the day.
4. Answer the questions under **Parcel Form**, if there are any. The answers cannot be changed later.
5. Select **Upload**. Keep the page open until the upload is complete.

If the upload is interrupted, you can retry it. It has to be complete within one hour after you select **Upload**. An administrator can [change this limit](configuration.md#uploads).

Uploads in the browser require JavaScript. See [My Parcels](my-parcels.md) to track the file after the upload.

If the [Parcel Form](forms.md) changes while you fill it in, answer the marked questions and select **Upload** again.

## Upload a file with the API

An upload has two steps: create a submission, then send the file.

See [Send requests](api.md#send-requests) for `$token`.

1. **Create a submission.**

    ```bash
    id=$(curl -sf https://packstation.example.org/api/v1/submissions \
      -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
      -d '{"filename":"report.pdf"}' | jq -r .id)
    ```

    Use `requested_audience` for the users and groups who should get the file. See [Find users and groups](#find-users-and-groups) for their IDs. If the [Parcel Form](forms.md) has required fields, also send `compliance`. See the [API](api.md) for all fields.

    If you only need the file until a certain time, add this time as `requested_expires_at`, for example `"requested_expires_at": "2027-01-31T00:00:00Z"`. A releaser can choose another time. If a [rule](policy.md#rules) releases the file, the release ends at this time at the latest. If the policy has a [longest time for releases](policy.md#settings), a later time returns `422 invalid`.

    To include when the file was last changed on disk, add `file_modified_at` in RFC 3339, for example `"file_modified_at": "2026-12-20T13:30:00Z"`. It is shown on the page of the file as given by the uploader, and the policy never uses it.

2. **Send the file.**

    ```bash
    curl -f -T report.pdf https://packstation.example.org/api/v1/submissions/$id/content \
      -H "Authorization: Bearer $token" -H "X-Checksum-Sha256: $(sha256sum report.pdf | cut -d ' ' -f 1)"
    ```

    The response contains `"state": "QUARANTINED"`, the size and the SHA-256. `X-Checksum-Sha256` is optional. If you send it, Packstation rejects the file if it was damaged during the upload.

Send the file itself as the body. Packstation rejects forms, so do not use `-F` or `-d`.

To get the state of the file, use `GET /api/v1/submissions/{id}`. After the release, `released_to` contains the recipients: you, groups, and the number of other users.

## Find users and groups

To get the values for `requested_audience`, search with at least 2 characters:

```bash
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/users?q=alex' | jq
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/groups?q=finance' | jq
```

Use the `id` of a user and the `name` of a group. Users of an identity provider or LDAP directory are only found after their first sign-in. If a user is missing, use one of their groups.

With only the `submitter` role, you can search for usernames and names. You get at most 10 results, without email addresses. If the name of a user contains an `@`, it could be an email address. The search then ignores the name, and the result contains the username instead. Usernames are always included, even if they look like an email address.

> [!NOTE]
> For admins: if this search finds no users, the identity provider probably sends no names. Add the claims `name` and `preferred_username` to its access tokens. You can find a user by name after their next sign-in.

## If an upload with the API fails

Send the whole file again to the same submission. By default, it has to be complete one hour after you created the submission. After that, Packstation cancels the submission, and you have to create a new one.

| Response | Cause |
|---|---|
| `400 bad_request` | The connection was interrupted, no data arrived for one minute, or a header or the body is invalid |
| `409 form_outdated` | The Parcel Form has changed since the version in `form_version` |
| `409 upload_in_progress` | Another upload to this submission is running |
| `409 state_conflict` | The submission already has a file, was cancelled or is older than the time limit, one hour by default |
| `409 limit_reached` | You have too many open submissions or too many bytes in quarantine. The field `limit` contains the limit that you reached. Wait until a submission is finished, or [withdraw a file](my-parcels.md#withdraw-a-file). |
| `413 too_large` | The file is larger than `uploads.maxBytes` |
| `422 digest_mismatch` | The file differs from `X-Checksum-Sha256` |
| `429 limit_reached` | You have too many running uploads. Wait until one of them has finished, then try again. |
| `503 unavailable` | Too many uploads are running, or a service that Packstation depends on is down. Wait for the time in `Retry-After`, then try again. |
| `503 storage_full` | The quarantine has no space for new files. Retry later. |

See [Configuration](configuration.md#uploads) for the limits.
