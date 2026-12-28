# Release queue

Open **Release queue** to see the files you may release. Requires the `releaser` or `admin` role and [sign-in with a browser](sign-in.md#sign-in-with-a-browser).

| Tab | Files | Order |
|---|---|---|
| Waiting for release | `PENDING_RELEASE` | Oldest upload first |
| Needs a retry | `INSPECTION_FAILED` and `RELEASE_FAILED` | Newest upload first |
| All files | Every [state](files.md#states) | Newest upload first |

- **Scan** is the [result of the scan](files.md#scan-results).
- **Waiting** is the time since the upload.
- **Scan again** starts a [new scan](files.md#scan-a-file-again). For a failed release, this is not implemented yet.
- Your own uploads are only in the queue if you have the `self_release` role. They are always in [Your files](files.md).
- With a [limited role](roles.md#limit-a-releaser), the queue has only the files of the groups and users next to its title. The numbers on the tabs count only these files.
- **Misleading name** marks a filename with characters that change how other programs show it. Packstation shows them by their code, for example `invoice[U+202E]fdp.exe`.

Select a file to see its uploader, SHA-256, scan results, history and the requested audience. Releasing and rejecting files is not implemented yet.

## Search

- **Filename or full SHA-256:** a part of the filename, or all 64 characters of the SHA-256. Spaces in the SHA-256 are ignored.
- **Uploader's group:** the name or display name of a group. The groups of the uploader at the time of the upload count.

If nothing is found, **Search all files** repeats the search in every state.

## API

```bash
curl -s -H "Authorization: Bearer $token" \
  'http://127.0.0.1:8080/api/v1/submissions?releasable=true&state=PENDING_RELEASE&order=oldest' | jq
```

`GET /api/v1/submissions/counts?releasable=true` returns the number of files in each state.
