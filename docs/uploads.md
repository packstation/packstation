# Uploads

Requires the `submitter` role. See [Roles](roles.md) to grant it.

Packstation doesn't change the file. Its dates and permissions on your disk are not part of the upload. To keep them, upload an archive.

## Upload a file in the browser

1. Open **My Parcels** and select **Upload a file**.
2. Choose the file. Under **For**, choose who can download it. You are already in the list. Select the field to choose one of your own groups, or type to find other groups and people.
3. Optional: under **Last day**, choose until when the file is needed. A releaser can choose another day. If you leave it empty, the release uses the default of the [policy](policy.md).
4. Answer the questions under **Parcel Form**, if there are any. The answers cannot be changed later.
5. Select **Upload** and keep the page open until the file is complete.

An upload can be retried and has to be complete within one hour. An administrator can [change this limit](configuration.md#uploads).

The page needs JavaScript. See [My Parcels](my-parcels.md) for what happens next.

If the [Parcel Form](forms.md) changes in the meantime, answer the marked questions and select **Upload** again.

## Upload a file with the API

An upload has two steps: create a submission, then send the file.

See [Send requests](api.md#send-requests) for `$token`.

1. **Create a submission.**

    ```bash
    id=$(curl -sf https://packstation.example.org/api/v1/submissions \
      -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
      -d '{"filename":"report.pdf"}' | jq -r .id)
    ```

    Use `requested_audience` to name the users and groups who should be able to download the file. See [Find users and groups](#find-users-and-groups) for their IDs. If the [Parcel Form](forms.md) has required fields, also send `compliance`. See the [API](api.md) for all fields.

    If the file is only needed until a certain time, send it as `requested_expires_at`, for example `"requested_expires_at": "2027-01-31T00:00:00Z"`. The releaser sees it and can choose another end. If a [rule](policy.md#rules) releases the file, the release never lasts longer than that. If the policy has a [longest time for releases](policy.md#settings), a later time returns `422 invalid`.

2. **Send the file.**

    ```bash
    curl -f -T report.pdf https://packstation.example.org/api/v1/submissions/$id/content \
      -H "Authorization: Bearer $token" -H "X-Checksum-Sha256: $(sha256sum report.pdf | cut -d ' ' -f 1)"
    ```

    The response shows `"state": "QUARANTINED"`, the size and the SHA-256. `X-Checksum-Sha256` is optional. With it, Packstation rejects a file that was damaged on the way.

Send the file itself as the body. Packstation rejects forms, so do not use `-F` or `-d`.

To see the state of the file, use `GET /api/v1/submissions/{id}`. After the release, `released_to` shows who can download it: you, groups, and the number of other users.

## Find users and groups

To get the values for `requested_audience`, search with at least 2 characters:

```bash
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/users?q=alex' | jq
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/groups?q=finance' | jq
```

Use the `id` of a user and the `name` of a group. Users of an identity provider or LDAP directory are only found after their first sign-in. If a user is missing, use one of their groups.

With only the `submitter` role, the search for users returns at most 10 results and shows no email addresses. It searches usernames and names. If a name contains an `@`, it can be an email address: the search ignores it and shows the username instead. A username is always shown, even if it looks like an email address.

> [!NOTE]
> For admins: if uploaders find no users, the identity provider probably sends no names. Add the claims `name` and `preferred_username` to its access tokens. They appear after the next sign-in of the user.

## If an upload with the API fails

Send the whole file again to the same submission. By default, it has to be complete one hour after you created the submission. After that, Packstation cancels the submission and you create a new one.

| Response | Cause |
|---|---|
| `400 bad_request` | The connection broke off, no data arrived for one minute, or a header or the body is not accepted |
| `409 form_outdated` | The Parcel Form has changed since the version in `form_version` |
| `409 upload_in_progress` | Another upload to this submission is running |
| `409 state_conflict` | The submission already has a file, was cancelled or is older than the time limit, one hour by default |
| `409 limit_reached` | You have too many open submissions or too many bytes in quarantine. The field `limit` shows the limit that you reached. Wait until a submission is finished, or [withdraw a file](my-parcels.md#withdraw-a-file). |
| `413 too_large` | The file is larger than `uploads.maxBytes` |
| `422 digest_mismatch` | The file differs from `X-Checksum-Sha256` |
| `429 limit_reached` | You have too many running uploads. Try again when one has ended. |
| `503 unavailable` | Too many uploads are running, or a service that Packstation depends on is down. Wait for the time in `Retry-After`, then try again. |
| `503 storage_full` | The quarantine has no space for new files. Retry later. |

See [Configuration](configuration.md#uploads) for the limits.
