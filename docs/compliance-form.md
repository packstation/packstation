# Compliance form

The compliance form asks questions about each upload, for example its classification or a ticket number. The answers are stored with the file and shown to releasers. Packstation does not check whether an answer is true, and the policy does not use it.

A new installation has an empty form. To change it, you need the `security_officer` or `admin` role.

Releasers fill in a separate form, see [Questions for releasers](#questions-for-releasers).

## Change the form in the browser

1. Open **Administration > Compliance form** and select **Change the form**.
2. Add, change, move or remove questions. **Preview** shows them as uploaders will see them.
3. Check **Changes**. Scripts that upload files fail after the changes under **Automation has to change too**, until you update them.
4. Select **Save as form-2**.

The draft is only on this page. If you leave the page, it is lost. If another user saves the form in the meantime, your draft is not saved, and **Changes** compares it with their form. Select **Save** again to replace their form with your draft.

The **ID for automation** names the question in requests. It cannot be changed after you save the question.

## Change the form with the API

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

## Questions for releasers

Releasers fill in the approval form each time they release a file. By default, it requires a reason and has no other questions. It doesn't apply to files that a policy rule releases.

You can make the reason optional and add questions with the same [field types](#field-types). This requires the `security_officer` or `admin` role. There is no page for it yet, so use the API:

1. **Get the current form.** Note its `version`.

    ```bash
    curl -s -H "Authorization: Bearer $token" http://127.0.0.1:8080/api/v1/approval-form | jq
    ```

2. **Save the new form.** Send both `reason_required` and all fields.

    ```bash
    curl -s -X PUT -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      'http://127.0.0.1:8080/api/v1/approval-form?replaces=approval-1' -d '{
        "reason_required": true,
        "fields": [
          {"id": "change_ticket", "label": "Change ticket", "help": "For example CHG-2041", "type": "text", "required": true}
        ]
      }' | jq
    ```

    The response contains the new version, `approval-2`.

> [!WARNING]
> If the form has a required question, you can't release files in the browser: the release page doesn't show the questions yet. [Use the API](release-queue.md#release-with-the-api) instead.

With `"reason_required": false`, a reason is still required for your own uploads and for files with the result Suspicious or Not fully scanned.

Both forms are versioned separately. A new version only applies to new releases. Earlier releases keep their answers and the wording of the questions. [Retrying a failed release](release-queue.md#retry-a-failed-release) doesn't ask again.

Admins, and releasers who can view the file, see the reason and the answers in the release. The [audit event](audit-events.md) contains them too, so auditors can read them. They are not visible to the uploader or to users who download the file.
