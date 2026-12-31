# My Parcels

Open **My Parcels** to track the files you sent and to get the files that were released to you. Requires [sign-in with a browser](sign-in.md#sign-in-with-a-browser).

- **Sent** lists the files you uploaded. Requires the `submitter` role.
- **Received** lists the files that were released to you or to one of your groups. You can [download](downloads.md) them there, without a role.

A file that ended more than 30 days ago is under **Older files**. The search finds it too.

## Track a file

Open a file to see its status, its scan results and its history. A file is addressed to users, groups or everyone. Once it is **Released**, the page shows who can download it, and until when. If you asked for another last day, it shows both.

## Withdraw a file

You can withdraw a file before it is released: open it and select **Withdraw file**. This cannot be undone.

## Upload a new version

On a rejected file, select **Upload a new version**, and answer the questions of the [Parcel Form](forms.md) again. The new version is a separate file with its own scan and decision.

## States

| My Parcels | API | Meaning |
|---|---|---|
| Uploading | `RECEIVING` | The file is not complete yet |
| Waiting for scan | `QUARANTINED` | The file is complete. If a scanner is not ready, the page of the file names it, and the scan starts automatically later. |
| Scanning | `INSPECTING` | Scanners check the file |
| Scan incomplete | `INSPECTION_FAILED` | A scanner failed, or its result cannot be used. A releaser can [scan the file again](#scan-a-file-again). |
| Checking policy | `EVALUATING` | The policy decides what happens next |
| Waiting for release | `PENDING_RELEASE` | A releaser has to decide |
| Releasing | `RELEASING` | The file is being copied to the release store |
| Release failed | `RELEASE_FAILED` | The copy failed, or the release expired before it was complete. A releaser can [retry it](shipments.md#retry-a-failed-release). |
| Released | `RELEASED` | The file can be [downloaded](downloads.md) |
| Rejected | `REJECTED` | The file is not released |
| Cancelled | `CANCELLED` | The file was withdrawn, the upload was not complete in time, or the file [waited for too long](#files-that-wait-for-too-long) |
| Revoked | `REVOKED` | The file can no longer be downloaded |
| Expired | `EXPIRED` | The download period has ended. A releaser can [release the file again](shipments.md#release-an-expired-file-again) for some time. |

## Scan results

| Result | `verdict` | Meaning |
|---|---|---|
| Nothing found | `CLEAN` | Scanned completely, nothing found |
| Suspicious | `SUSPICIOUS` | The scanner found something that is not certainly malware. The finding says what it is about. |
| Not fully scanned | `UNKNOWN` | The scanner could not check the whole file, for example an encrypted archive |
| Unsupported format | `UNSUPPORTED` | The scanner does not check files of this format |
| Malware found | `MALICIOUS` | Malware found |

The policy decides what happens with each result. If several scanners checked the file, or if it was scanned more than once, all results count, and the strictest [setting](policy.md#settings) decides.

## Scan a file again

A file in the state Scan incomplete stays there until you scan it again or withdraw it, for [30 days at most](#files-that-wait-for-too-long). An [expired file](shipments.md#release-an-expired-file-again) can be scanned again too. Requires the `releaser` role.

Select **Scan again** on the page of the file, or in [Shipments](shipments.md) under **Needs a retry**. With the API, call `POST /api/v1/submissions/{id}/retry`. Earlier results still count, so a new scan does not clear a file that a scanner found suspicious.

If the scanner [stopped](workers.md#start-a-worker-without-compose) while it scanned the file, the new scan starts after a pause of up to 20 minutes, or longer if other files of the uploader also keep stopping the scanner. The page of the file shows when.

If the server log shows that a file in quarantine is missing, first check that its volume is mounted and that the [storage settings](configuration.md#storage) are right.

## Files with malware

A file in which a scanner found malware is rejected, and Packstation deletes it from quarantine within an hour. If the malware is found when an expired file is scanned again, the copy in the release store is deleted too. The record of the file stays, with its SHA-256, the scan results and the history.

To examine such files, keep them for some time with [`uploads.keepMalware`](configuration.md#uploads). This setting doesn't apply to files that a person rejected: they stay for `uploads.keepFinished`.

## Files that wait for too long

If nothing happens to a file for 30 days, Packstation cancels it, and the uploader can read the reason. The page of the file shows the date. When less than 7 days are left, [Shipments](shipments.md) shows the remaining time. This applies in the states Waiting for scan, Scan incomplete, Waiting for release and Release failed, and in the state Scanning while no scan runs, for example because one of several scanners is not ready. Every state change and every start of a scan begins a new period. A running scan is never cancelled for this reason. After a [restore](backup.md#restore), the period begins at the end of restore mode.

If a scanner will not come back, remove its block from `scanners` in the [policy](policy.md). Files that only wait for this scanner are then evaluated without it.

An admin can change the time with [`uploads.keepWaiting`](configuration.md#uploads). With the API, `cancelled_after` of the submission is the time at which the file is cancelled.

## With the API

- **Track a file:** `GET /api/v1/submissions/{id}` returns its `state`, and the decision of the policy in `evaluation`.
- **Read its scans**, newest first:

    ```bash
    curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/submissions/$id/inspections | jq
    ```

- **Withdraw a file:** `POST /api/v1/submissions/{id}/cancel`. It works in the states `RECEIVING`, `QUARANTINED`, `INSPECTING`, `INSPECTION_FAILED` and `PENDING_RELEASE`.
- **Upload a new version** for single users: only the API can address a file to them, so the button is missing on such a file. [Upload it with the API](uploads.md#upload-a-file-with-the-api).
