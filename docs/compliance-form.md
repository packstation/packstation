# Compliance form

The compliance form asks questions about each upload, for example its classification or a ticket number. The answers are stored with the file and shown to releasers. Packstation does not check whether an answer is true, and the policy does not use it.

A new installation has an empty form. To change it, you need the `security_officer` or `admin` role.

> [!NOTE]
> The web interface shows the answers, but cannot ask the questions or change the form yet. With a required field, uploads in the browser are rejected.

## Change the form

1. **Read the form in force.** Note its `version`.

    ```bash
    curl -s -H "Authorization: Bearer $token" http://127.0.0.1:8080/api/v1/compliance-form | jq
    ```

2. **Save the new form.** `replaces` is the version from step 1. Send all fields, in the order in which they are shown.

    ```bash
    curl -s -X PUT -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      'http://127.0.0.1:8080/api/v1/compliance-form?replaces=form-1' -d '{
        "fields": [
          {"id": "classification", "label": "Classification", "type": "choice", "choices": ["Public", "Internal"], "required": true},
          {"id": "personal_data", "label": "Does the file contain personal data?", "type": "yes_no", "required": true},
          {"id": "ticket", "label": "Change ticket", "help": "For example CHG-12345", "type": "text", "required": false}
        ]
      }' | jq
    ```

    The response contains the new version, `form-2`. If another user saved the form in the meantime, you get `409 form_outdated`. Read the form again and repeat your change.

The new form applies to new uploads. Earlier ones keep their answers and the wording of the questions. This includes an upload that was created before the change and is still running.

> [!WARNING]
> Scripts that upload files fail if you add a required field, remove or rename a field, remove a choice or change a type. Update them together with the form.

## Field types

| `type` | Answer |
|---|---|
| `choice` | One of `choices`, exactly as written there |
| `yes_no` | `true` or `false`, without quotes |
| `text` | Up to 2000 characters |
| `date` | A day, for example `"2026-01-31"` |

All `text` answers of a submission together have at most 10000 characters.

`id` names the field in requests. Keep it when you change the label. Text with nothing to see, such as spaces, counts as no answer.

## Answer the form

Send the answers when you create the submission, by the `id` of each field:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  http://127.0.0.1:8080/api/v1/submissions -d '{
    "filename": "report.pdf",
    "compliance": {"answers": {"classification": "Internal", "personal_data": false}}
  }' | jq
```

If an answer is missing or not valid, the response is `422 invalid` and names the field, for example `compliance.answers.classification`. No submission is created.

To make sure that the questions have not changed since you read them, send the version as `form_version` next to `answers`. If another version is in force, you get `409 form_outdated`.

Answers cannot be changed. If one is wrong, cancel the submission and upload the file again.

## Who can see the answers

The uploader, releasers who can view the file, and admins. A single submission contains the answers, the list of submissions does not. The [audit event](audit-events.md) of the new submission contains them too, so auditors can read them. Users who only download the file do not see them.

Audit events cannot be deleted. Prefer `choice` over `text` to keep personal data out of the answers.
