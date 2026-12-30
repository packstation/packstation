# My Parcels

Open **My Parcels** to see your files. Requires [sign-in with a browser](sign-in.md#sign-in-with-a-browser).

- **Sent** lists the files you uploaded, with their state and audience. Requires the `submitter` role.
- **Received** lists the files that were released to you or to one of your groups. You can [download](downloads.md) them there. This does not need a role.

A file that you uploaded and that was released to you is in both lists.

Both lists start with the current files, and those that ended in the last 30 days. **Older files** shows the rest. The search and the filter **State** cover all files.

## Files you sent

Select a file to see its history: the answers given at the upload, its SHA-256, and each decision with its reason. If it was released to you, you can also download it there.

**For** shows the audience you requested. After the release, it shows who can download the file: you, groups, and the number of other people. Releasers also see the names of these people, and the number of downloads.

While Packstation scans, checks or copies a file, a spinner is shown next to the state, and the page updates automatically. While the file has to wait for its next scan, a clock is shown instead, and the page still updates.

## States

| My Parcels | API | Meaning |
|---|---|---|
| Uploading | `RECEIVING` | The file is not complete yet |
| Waiting for scan | `QUARANTINED` | The file is complete. If no scanner is ready, the page of the file says so, and the scan starts automatically later. |
| Scanning | `INSPECTING` | Scanners check the file |
| Scan incomplete | `INSPECTION_FAILED` | A scanner failed, or its result cannot be used. A releaser can [scan the file again](#scan-a-file-again). |
| Checking policy | `EVALUATING` | The policy decides what happens next |
| Waiting for release | `PENDING_RELEASE` | A releaser has to decide |
| Releasing | `RELEASING` | The file is being copied to the release store |
| Release failed | `RELEASE_FAILED` | The copy failed, or the release expired before it was complete. A releaser can [retry it](release-queue.md#retry-a-failed-release). |
| Released | `RELEASED` | The file can be [downloaded](downloads.md) |
| Rejected | `REJECTED` | The file is not released |
| Cancelled | `CANCELLED` | The file was withdrawn, the upload was not complete in time, or the file [waited for too long](#files-that-wait-for-too-long) |
| Revoked | `REVOKED` | The file can no longer be downloaded |
| Expired | `EXPIRED` | The download period has ended. A releaser can [release the file again](release-queue.md#release-an-expired-file-again) for some time. |

## Upload a new version

On a rejected file, select **Upload a new version**. The upload form opens with the same audience. Answer the questions of the [Parcel Form](compliance-form.md) again. The new version is a separate file with its own scan and decision.

If the audience includes single users, which only the API can set, the button is missing. Use the API to upload the new version.

## Scan results

Open a file to see its scan results. With several scanners, the heading is the worst result and each scanner has its own line.

All results of a file count, also those of earlier scans. If an earlier result is worse than the newest one of the same scanner, it stays visible as **earlier**, for example `clamav, earlier`. While the file waits for a release, **still counts** marks this result.

With the API, read the scans of a file, newest first:

```bash
curl -s -H "Authorization: Bearer $token" http://127.0.0.1:8080/api/v1/submissions/$id/inspections | jq
```

| Result | `verdict` | Meaning |
|---|---|---|
| Nothing found | `CLEAN` | Scanned completely, nothing found |
| Suspicious | `SUSPICIOUS` | Only a heuristic matched |
| Not fully scanned | `UNKNOWN` | The scanner could not check the whole file, for example an encrypted archive |
| Malware found | `MALICIOUS` | Malware found |

The verdict does not release a file. The policy decides what happens next. Its decision is in `evaluation` of `GET /api/v1/submissions/{id}`.

### Files with malware

A file in which a scanner found malware is rejected, and Packstation deletes it from quarantine within an hour. Its page then shows **File deleted**. If the malware is found when an expired file is scanned again, the copy in the release store is deleted too. The record of the file stays, with its SHA-256, the scan results and the history.

To examine such files, keep them for some time with [`uploads.keepMalware`](configuration.md#uploads). This setting doesn't apply to files that a person rejected: they stay for `uploads.keepFinished`.

## Scan a file again

A file in the state Scan incomplete stays there until you scan it again or withdraw it, for [30 days at most](#files-that-wait-for-too-long). An [expired file](release-queue.md#release-an-expired-file-again) can be scanned again too. Requires the `releaser` role.

Select **Scan again** on the page of the file, or in [Shipments](release-queue.md) under **Needs a retry**. With the API, call `POST /api/v1/submissions/{id}/retry`. Earlier results still count, so a new scan does not clear a file that a scanner found suspicious.

If the scanner [stopped](workers.md#start-a-worker) while it scanned the file, the new scan starts after a pause of up to 20 minutes, or longer if other files of the uploader also keep stopping the scanner. The page of the file shows when.

If the server log shows that a file in quarantine is missing, first check that its volume is mounted and that the [storage settings](configuration.md#storage) are right.

## Withdraw a file

Open the file and select **Withdraw file**. This cannot be undone. It works in the states Uploading, Waiting for scan, Scanning, Scan incomplete and Waiting for release.

With the API, call `POST /api/v1/submissions/{id}/cancel`.

## Files that wait for too long

If nothing happens to a file for 30 days, Packstation cancels it, and the uploader can read the reason. The page of the file shows the date, and [Shipments](release-queue.md) shows the remaining time when it is less than 7 days. This applies in the states Waiting for scan, Scan incomplete, Waiting for release and Release failed. Every state change starts a new period. After a [restore](backup.md#restore), the period begins at the end of restore mode.

An admin can change the time with [`uploads.keepWaiting`](configuration.md#uploads). With the API, `cancelled_after` of the submission is the time at which the file is cancelled.
