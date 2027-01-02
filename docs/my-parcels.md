# My Parcels

Open **My Parcels** to track the files you sent and to download the files you received. Requires [sign-in with a browser](sign-in.md#sign-in-with-a-browser).

- **Sent** lists the files you uploaded. Requires the `submitter` role.
- **Received** lists the files that were released to you or to one of your groups. You can [download](downloads.md) them there. This doesn't require a role.

A file moves to **Older files** 30 days after it has expired or was rejected, revoked or cancelled. You can still search for it.

## Track a file

Open a file to see its status, scan results and history. After the release, you can also see the recipients and the last day for downloads.

## Withdraw a file

You can withdraw a file until its release starts: open it and select **Withdraw file**. This cannot be undone.

## Upload a new version

On a rejected file, select **Upload a new version**, and answer the questions of the [Parcel Form](forms.md) again. The new version is a separate file with its own scan and decision.

## States

| My Parcels | API | Meaning |
|---|---|---|
| Uploading | `RECEIVING` | The upload is not complete yet |
| Waiting for scan | `QUARANTINED` | The upload is complete. If a scanner isn't ready, the scan starts automatically later. |
| Scanning | `INSPECTING` | Scanners check the file |
| Scan incomplete | `INSPECTION_FAILED` | A scanner failed, or its result cannot be used. A releaser can [scan the file again](#scan-a-file-again). |
| Checking policy | `EVALUATING` | Packstation applies the [policy](policy.md) to the scan results |
| Waiting for release | `PENDING_RELEASE` | A releaser has to release or reject the file |
| Releasing | `RELEASING` | The file is being copied to the release store |
| Release failed | `RELEASE_FAILED` | The copy failed, or the release expired before it was complete. A releaser can [retry it](shipments.md#retry-a-failed-release). |
| Released | `RELEASED` | The file can be [downloaded](downloads.md) |
| Rejected | `REJECTED` | The policy or a releaser rejected the file. You can find the reason on its page. |
| Cancelled | `CANCELLED` | The file was withdrawn, the upload was not complete in time, or the file [waited for too long](#files-that-wait-for-too-long) |
| Revoked | `REVOKED` | The release was ended early. The file can no longer be downloaded. |
| Expired | `EXPIRED` | The download period has ended. A releaser can [release the file again](shipments.md#release-an-expired-file-again) for some time. |

## Scan results

| Result | `verdict` | Meaning |
|---|---|---|
| Nothing found | `CLEAN` | Scanned completely, nothing found |
| Suspicious | `SUSPICIOUS` | The scanner found something that is not certainly malware. Check the finding for details. |
| Not fully scanned | `UNKNOWN` | The scanner could not check the whole file, for example an encrypted archive |
| Unsupported format | `UNSUPPORTED` | The scanner does not check files of this format |
| Malware found | `MALICIOUS` | Malware found |

The [policy](policy.md#settings) sets what happens with each result. If several scanners checked the file, or if it was scanned more than once, Packstation uses the strictest result.

## Scan a file again

You can repeat the scan of a file in the state Scan incomplete and of an [expired file](shipments.md#release-an-expired-file-again). Requires the `releaser` role. Without a new scan, Packstation [cancels a file in the state Scan incomplete after 30 days](#files-that-wait-for-too-long).

Select **Scan again** on the page of the file, or in [Shipments](shipments.md) under **Needs a retry**. With the API, call `POST /api/v1/submissions/{id}/retry`. Packstation still uses the earlier results too, so a new scan does not clear a file that a scanner found suspicious.

If the scanner [stopped](workers.md#start-a-worker-without-compose) while it scanned the file, the new scan starts after a pause of up to 20 minutes, or longer if other files of the uploader also keep stopping the scanner. You can see the start time on the page of the file.

If the server log shows that a file in quarantine is missing, first check that its volume is mounted and that the [storage settings](configuration.md#storage) are right.

## Files with malware

If a scanner finds malware, Packstation rejects the file and deletes it from quarantine within an hour. If an expired file is scanned again and contains malware, its copy in the release store is deleted too. You can still see the SHA-256, the scan results and the history of the file.

To examine such files, keep them for some time with [`uploads.keepMalware`](configuration.md#uploads). This setting doesn't apply to files that a releaser rejected. Packstation keeps rejected files for `uploads.keepFinished`.

## Files that wait for too long

Packstation cancels a file if nothing happens to it for 30 days. You can find the planned date on the page of the file. After the file was cancelled, you can find the reason there. If less than 7 days are left, you can also see the remaining time in [Shipments](shipments.md).

- **States:** files are cancelled in the states Waiting for scan, Scan incomplete, Waiting for release and Release failed. In the state Scanning, they are only cancelled if no scan is running, for example because one of several scanners isn't ready.
- **Start:** the 30 days start again after every state change and at the start of every scan. After a [restore](backup.md#restore), they start at the end of restore mode.

If a scanner will not come back, an admin can remove its block from `scanners` in the [policy](policy.md). Packstation then continues without it.

An admin can change the time with [`uploads.keepWaiting`](configuration.md#uploads). In the API, `cancelled_after` of the submission contains the planned date.

## With the API

- **Track a file:** `GET /api/v1/submissions/{id}` returns its `state`, and the decision of the policy in `evaluation`.
- **Read its scans**, newest first:

    ```bash
    curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/submissions/$id/inspections | jq
    ```

    `history` contains the attempts of each scan with their errors. Packstation deletes them [after 30 days](configuration.md#jobs), but keeps the results.

- **Withdraw a file:** `POST /api/v1/submissions/{id}/cancel`. It works in the states `RECEIVING`, `QUARANTINED`, `INSPECTING`, `INSPECTION_FAILED` and `PENDING_RELEASE`.
