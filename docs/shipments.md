# Shipments

Open **Shipments** to check files and to release or reject them. Requires the `releaser`, `security_officer` or `admin` role and [sign-in with a browser](sign-in.md#sign-in-with-a-browser).

You can also open **Shipments** with a [custom role](roles.md#custom-roles) that has **See all files**. If the role doesn't have **Release files**, you see all files that it covers, but no paused releases. You can only use the buttons that the role allows.

| Tab | Files | Order |
|---|---|---|
| Waiting for release | `PENDING_RELEASE` | Oldest upload first |
| Needs a retry | `INSPECTION_FAILED` and `RELEASE_FAILED` | Newest upload first |
| Paused | Releases that wait for a [confirmation after a restore](#confirm-releases-after-a-restore) | Newest release first |
| All files | Every [state](my-parcels.md#states) | Newest upload first |
| Scans | The [scan results](#scan-results-of-all-files) of all files | Newest scan first |

Before you release a file, check its [scan result](my-parcels.md#scan-results), the uploader and the requested audience.

- If a [scan](my-parcels.md#scan-a-file-again) failed, select **Scan again**. If a [release](#retry-a-failed-release) failed, select **Retry**.
- Your own uploads are in the list too, but another releaser has to release them, unless you have the permission [`submissions:release-own`](roles.md#own-uploads). To leave out files that you can't release, select **Only files that you can release**.
- With a [limited role](roles.md#limit-a-releaser), you only see your own uploads and the files of certain groups and users. Their names are next to the title of the list. The numbers on the tabs only include these files.
- If a scanner that the policy requires isn't ready on any worker, users who can manage [workers](workers.md) see a warning above the list.
- **Misleading name** marks a filename with characters that change how other programs display it. Packstation shows their code points instead, for example `invoice[U+202E]fdp.exe`.

Open a file to see its details and its history. You also see a note if the same content was uploaded or refused before. Refused means that a releaser rejected it, its release was revoked, or a scanner found malware in it. You might not have access to the earlier upload.

In the API, `refused_before` is `true` if the same content was [refused in another upload](policy.md#rules). For your own uploads, the field is missing.

## Release a file

1. Open the file and select **Release**. The form already contains the requested audience.
2. Under **For**, add or remove users and groups. If the uploader is missing, select the field and choose the first suggestion to add them.
3. Check the **Last day**. The form uses the default of the [policy](policy.md), 24 hours in a new installation, or the day that the uploader asked for if it is earlier. If that day has passed, choose another one. If you choose a day, the release ends at the end of that day. The policy can limit how long a release lasts.
4. Enter a reason and answer the questions, if there are any. The [Approval Form](forms.md#approval-form) can make the reason optional, except for your own uploads and files with the result Suspicious, Not fully scanned or Unsupported format.
5. Select **Release File**.

If the file needs a closer check, the button has one of these names. If several cases match, it has the first one:

| Button | When |
|---|---|
| **Release Your Own File** | The file is treated as your own upload |
| **Release Anyway** | The scan result is Suspicious, Not fully scanned or Unsupported format, or the same content was refused before |
| **Release File with Misleading Name** | The filename contains characters that change how other programs display it |

Packstation evaluates the policy again with this audience, then copies the file to the release store. It compares the SHA-256 of the copy with the upload. The state changes from `RELEASING` to `RELEASED` when the copy is complete.

If something has changed since you opened the page, the file isn't released:

| Message | What to do |
|---|---|
| The policy has changed, or the file was scanned again | Check the page again, then send the form. Your entries are still there. |
| The questions have changed | Answer the questions that are marked as changed or new, then send the form. |
| A scan result was too old | Wait for the new scan. The file then comes back to **Shipments**. |
| The policy blocks a group | Remove the group, or change the policy |

By default, you can't [release a file to yourself](policy.md#releases-to-the-releaser). If you release it to a group that you are in, the other members can download it, but you can't.

### Release with the API

1. **Read the file** and check its scan results and `evaluation`:

   ```bash
   curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/submissions/$id | jq
   ```

2. **Release it** to users and groups. `evaluation_id` is the `id` of the evaluation you read:

   ```bash
   curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
     https://packstation.example.org/api/v1/submissions/$id/release \
     -d '{"evaluation_id": "evl_...", "audience": {"groups": ["research"]}, "expires_at": "2027-01-31T00:00:00Z", "reason": "Requested by the project lead"}' | jq
   ```

- `audience` can contain `groups`, `users` and `"uploader": true`. It replaces the audience the uploader requested. Packstation must know the groups: a group of your identity provider is added when one of its members signs in for the first time. To use it earlier, [add it](groups.md#display-names-for-groups).
- `expires_at` is optional. It can be at most 10 years ahead, or `max_expires_after` seconds if the `evaluation` contains this limit. A later time returns `422 invalid`. Without `expires_at`, the release ends after the number of seconds in `default_expires_after` of the `evaluation`, even if the uploader asked for another end. To use the end that the uploader asked for, send `requested_expires_at` of the file as `expires_at`. If the time passes before the copy is complete, the file is not released and the state changes to `RELEASE_FAILED`.
- `reason` is required, unless the [Approval Form](forms.md#approval-form) makes it optional. It is always required for your own uploads and for files that a scanner didn't find clean. Your own uploads also require the permission [`submissions:release-own`](roles.md#own-uploads). See [who can read it](forms.md#who-can-see-the-reason-and-the-answers).
- `compliance` contains the answers to the Approval Form, for example `{"form_version": "approval-2", "answers": {"change_ticket": "CHG-2041"}}`. It is only required if the form has required questions. Set `form_version` to make sure that the questions haven't changed since you read them.

| Status | `code` | Meaning |
|---|---|---|
| `403` | `own_upload` | You uploaded the file, or you are responsible for the service account that did. Also returned if the uploader's identity provider isn't configured any more, or the uploader hasn't signed in since its address was changed: `own_upload_reason` of the submission is `source_not_in_use`, and the release requires `submissions:release-own`. The same applies to `service_account_not_confirmed`, if the service account wasn't [confirmed](change-provider.md#confirm-service-accounts) when the file was uploaded. With `same_address` and `no_address`, the file could be from [another account of yours](local-users.md#accounts-of-the-same-person). |
| `409` | `evaluation_outdated` | The evaluation, the policy or the age of the scan results changed. Read the file again before you decide. |
| `409` | `state_conflict` | The file cannot be released in its current state, for example because another releaser has already released it. An expired file needs `after_release_id`. |
| `409` | `form_outdated` | The approval form has changed since the version in `form_version`. Read it again. |
| `409` | `file_removed` | The release has expired, and the file is no longer in quarantine. Upload it again. |
| `422` | `invalid` | The reason or a required answer is missing, or Packstation does not know a group or user of the audience. `fields` contains the place, for example `compliance.answers.change_ticket` or `audience.groups[0]`. |
| `422` | `policy_denied` | The policy denies this audience. `rule` is the name of the rule, and `fields` lists the denied users and groups. |
| `422` | `release_to_self` | The audience contains you, another account of yours or a service account you are responsible for, and [the policy doesn't allow that](policy.md#releases-to-the-releaser). `fields` lists these users. |

## Reject a file

Select **Reject** and enter a reason for the uploader. You can reject files in the states `PENDING_RELEASE`, `INSPECTION_FAILED`, `RELEASING` and `RELEASE_FAILED`, and [expired files](#release-an-expired-file-again) that can still be released again. This cannot be undone, but the file can be uploaded again.

Rejecting a file in the state `RELEASING` stops the release and deletes the copy, for example if the release store is down. If the file is already released, you can't reject it, and the API returns `409`. [Revoke the release](#revoke-a-release) instead.

With the API:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/submissions/$id/reject -d '{"reason": "Wrong version"}' | jq
```

## Retry a failed release

If the copy fails, Packstation tries it again, by default three times. Then the state is `RELEASE_FAILED`. Check the server log and the [storage](configuration.md#storage), then select **Retry**, or call `POST /api/v1/submissions/{id}/retry`. The file is released to the same audience.

If the policy has changed, the scan results are too old or the last day has passed, the file isn't released, and the request returns `409` with the code `evaluation_outdated`. Packstation then applies the current policy, or scans the file again first. If the policy requires an approval, the file waits in **Shipments** for a releaser.

The same applies if the user who released the file is [blocked](block-users.md) now, or was missing, disabled or expired in the LDAP directory at the last check.

If the server log shows `these are not the bytes that were uploaded`, the bytes in quarantine have changed. Do not retry. Reject the file and investigate what changed them.

## Revoke a release

Open the released file, select **Revoke** and enter a reason for the uploader and the recipients. New downloads are refused at once, and running downloads end within a minute. Copies that were already downloaded are not affected. This cannot be undone: to share the file again, upload it again.

With the API, `$release` is the `release_id` of the submission:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/releases/$release/revoke -d '{"reason": "Wrong version"}' | jq
```

If you cannot sign in, run the command [on the host](commands.md). It takes the ID of the release or of the submission:

```bash
packstation revoke rel_... --reason "Wrong version"
```

## When a release ends

Every release ends automatically. Its state changes to `EXPIRED` within about a minute, but downloads are refused from the exact time.

The default is `expireAfter` in the [policy](policy.md), 24 hours in a new installation. It can be from `1h` to `3650d` (10 years), but Packstation isn't an archive: [keep the original](backup.md#backup) somewhere else. A releaser can choose another end, at most 10 years ahead. The policy can set a shorter limit with `maxExpireAfter`. An automatic release uses the default, or the end that the uploader asked for if it is earlier. A new policy does not change the end of a release that has already started.

Packstation deletes the file of a revoked or expired release after [`uploads.keepFinished`](configuration.md#uploads). The record of the release and its history stay.

## Release an expired file again

After a release has expired, the file can be released again for some time, with another audience and expiry. A revoked file cannot.

Open the file, for example in **Shipments > All files** with the state **Expired**. You can release it again until the time under **Can be released again**, by default 7 days after the release has expired ([`uploads.keepFinished`](configuration.md#uploads)). This is only possible if the release didn't last longer than that. Otherwise, upload the file again.

- **Release Again** opens the same form as [the first time](#release-a-file), with the audience of the last release. It requires the same permissions, and the policy is evaluated again.
- If the scan results are too old for a release, the button is **Scan again** instead. Afterwards the file waits for a release, even if a policy rule releases such files automatically.
- **Reject** prevents another release. This cannot be undone.

With the API:

- **Release:** send the [same request](#release-with-the-api) and add `"after_release_id": "rel_..."` with the `release_id` of the submission.
- **Scan:** `POST /api/v1/submissions/{id}/retry`
- **Reject:** `POST /api/v1/submissions/{id}/reject` with a `reason`

`release_again_until` of the submission is the end of this period. After that, all three requests return `409` with the code `file_removed`.

> [!WARNING]
> If a release lasts longer than `uploads.keepFinished`, you can't release the file again afterwards, because Packstation deletes it from quarantine while the release is still active. The release form also shows a warning.

Each release has its own ID, audience and expiry. `release_id` of the submission is the ID of the newest release. To list all releases, use `GET /api/v1/releases?submission_id=$id`.

## Confirm releases after a restore

After a [restore from a backup](backup.md#restore), all active releases are paused, because some of them could have been revoked since the backup. These files can't be downloaded until you confirm their release.

1. Open **Shipments > Paused**. The tab only appears while a release is paused.
2. Select a file and check the audience, the releaser and the reason of the release.
3. Select **Confirm Release**, and again in the question that opens. If you are not sure, select **Revoke**.

With the API:

```bash
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/releases?status=paused' | jq
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/releases/$release/confirm -d '{}' | jq
```

- **Your own upload** needs another releaser, or the permission [`submissions:release-own`](roles.md#own-uploads) and a `reason`. This also applies if a rule of the policy released it.
- **A release to yourself** needs another releaser too, unless [the policy allows it](policy.md#releases-to-the-releaser).
- **If the storage has lost the file**, you can only revoke the release. The API returns `409` with the code `file_missing`.
- **`expires_at` stays the same.** A paused release can expire too.
- **Files that were uploaded before the restore** are not released by a rule of the policy anymore. They wait in **Shipments** for a releaser.

### Confirm all releases

An admin can confirm all paused releases at once: revoke those that must not be active again, then select **Confirm All** in **Shipments > Paused**. A reason is required, and the audit event of each release contains it.

Releases that only another releaser can confirm, such as those of your own uploads, stay paused. The list says so next to each of them.

> [!WARNING]
> Releases that were revoked after the backup are paused too, and this makes them active again. Revoke these first: see [how to find them](backup.md#optional-repeat-changes-made-after-the-backup).

With the API:

1. Read the time of the restore, before you look at the paused releases:

    ```bash
    at=$(curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/restore | jq .restored_at)
    ```

2. Look at the releases, and revoke those that must not be active again.

3. Confirm the rest:

    ```bash
    curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      https://packstation.example.org/api/v1/releases/confirm \
      -d "{\"reason\": \"Compared with the exported events\", \"restored_at\": $at}" | jq
    ```

    The response contains the number of `confirmed` releases and of releases that stay paused: `missing` have lost their file, and `own` are your own uploads and releases to yourself. If the request fails, send it again: it continues with the rest. `409 state_conflict` means that the database was restored again. Start again with step 1.

## Search

- **Filename or full SHA-256:** a part of the filename, or all 64 characters of the SHA-256. Spaces in the SHA-256 are ignored.
- **Uploaded by:** a part of the name or username of the uploader, or of the name of one of their groups at the time of the upload. At least 2 characters. An email address must be complete. Choose a user from the list to find only their files.

On a phone, the uploader and the state are under **More filters**.

If no file matches, **Search all files** repeats the search in every state. **No file that you can release matches** means that a matching file might exist, but your roles don't allow you to release it.

## API

```bash
curl -s -H "Authorization: Bearer $token" \
  'https://packstation.example.org/api/v1/submissions?releasable=true&state=PENDING_RELEASE&order=oldest' | jq
```

To find the files of a person or a group, add `uploaded_by` with at least 2 characters. It is a part of the name or username of the uploader, or of the name or display name of one of their groups at the time of the upload. An email address must be complete.

`GET /api/v1/submissions/counts` returns the number of open files in each state:

```bash
curl -s -H "Authorization: Bearer $token" \
  'https://packstation.example.org/api/v1/submissions/counts?releasable=true&state=PENDING_RELEASE&state=RELEASE_FAILED' | jq
```

Without `state`, it counts all open states: `RECEIVING`, `QUARANTINED`, `INSPECTING`, `INSPECTION_FAILED`, `EVALUATING`, `PENDING_RELEASE`, `RELEASING` and `RELEASE_FAILED`. Other states are not possible.

With very many open files, counting takes a few seconds. Add `max=1000` to stop at 1000 in each state. `more` in the response lists the states with more files.

With the `admin` role, or a [custom role](roles.md#custom-roles) with the permission `components:manage`, the response also contains `scanners_not_ready`: the scanners that the policy requires and that no worker has [ready](workers.md#states). New uploads wait until one does.

Both requests leave out your own uploads if you don't have `submissions:release-own`. Add `include_own=true` to include them. `own_upload_reason` contains the reason why a file is treated as your own upload.

## Scan results of all files

Open **Shipments > Scans** to see which files were scanned and what the scanners found. The list starts with the last 30 days. Select a scan to open its file with that scan marked.

- **Search:** choose a result, a scanner or a period. If the policy only has one scanner, there is no field for it. A scanner that was removed from the policy isn't in the field, but its scans are still in the list.
- **Your own uploads** are missing if your role doesn't include them. You can find them in [My Parcels](my-parcels.md).
- **Failed scans** have no result and are not in the list. You can find those files under **Needs a retry**.
- **The list takes too long:** choose a shorter period.

### List scan results with the API

`GET /api/v1/scans` returns every finished scan of the files that you can read with `submissions:read`, newest first. This example lists the files in which a scanner found malware:

```bash
curl -s -H "Authorization: Bearer $token" \
  'https://packstation.example.org/api/v1/scans?verdict=MALICIOUS&since=2026-01-01T00:00:00Z' | jq
```

- **Period:** without `since`, the list contains the last 30 days. `since` and `until` in the response show the period.
- **Filters:** `verdict` is one of the [scan results](my-parcels.md#scan-results), `scanner` the name of a scanner. `scanners` in the response contains the names from the [policy](policy.md).
- **Your own uploads** are missing if your role doesn't include them. Use [`GET /api/v1/submissions/{id}/inspections`](my-parcels.md#with-the-api) for those.
- **Failed scans** have no result and are not in the list.

A long period can be slow if your role is limited to the uploads of some users or groups. If the request returns `503` after 10 seconds, choose a shorter period.
