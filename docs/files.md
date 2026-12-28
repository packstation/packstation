# Your files

Open **Your files** to see the files you uploaded, newest first. Requires the `submitter` role and [sign-in with a browser](sign-in.md#sign-in-with-a-browser).

Select a file to see what happened to it: the answers given at the upload, its SHA-256, and each decision with its reason.

## States

| Your files | API | Meaning |
|---|---|---|
| Uploading | `RECEIVING` | The file is not complete yet |
| Waiting for scan | `QUARANTINED` | The file is complete |
| Scanning | `INSPECTING` | Scanners check the file |
| Scan incomplete | `INSPECTION_FAILED` | A scanner failed |
| Checking policy | `EVALUATING` | The policy decides what happens next |
| Waiting for release | `PENDING_RELEASE` | A releaser has to decide |
| Releasing | `RELEASING` | The file is copied to where it can be downloaded |
| Release failed | `RELEASE_FAILED` | The copy failed |
| Released | `RELEASED` | The file can be downloaded |
| Rejected | `REJECTED` | The file is not released |
| Cancelled | `CANCELLED` | The file was withdrawn, or the upload was not complete in time |
| Revoked | `REVOKED` | The file can no longer be downloaded |
| Expired | `EXPIRED` | The time for downloads is over |

## Withdraw a file

Open the file and select **Withdraw file**. This cannot be undone. It works in the states Uploading, Waiting for scan, Scanning, Scan incomplete and Waiting for release.

With the API, call `POST /api/v1/submissions/{id}/cancel`.
