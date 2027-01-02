# Parcel Form

The Parcel Form asks questions about each upload, for example its classification or a ticket number. The answers are stored with the file and shown to releasers. Packstation does not check whether an answer is true, and the policy does not use it.

A new installation has an empty form. To change it, you need the `security_officer` or `admin` role.

Releasers fill in a separate form, the [Approval Form](#approval-form).

## Change the form in the browser

1. Open **Administration > Parcel Form** and select **Change the form**. If the form is empty, select **Add a question** instead.
2. Add, change, move or remove questions. **Preview** shows them as uploaders will see them.
3. Check **Changes**. The changes listed under **Scripts that use this form have to change too** break these scripts until you update them. If the page has not shown them yet, **Save** shows them first. Select it again to save.
4. Select **Save as form-2**.

The draft only exists on this page. If you leave the page, it is lost. If another user saves the form in the meantime, your draft is not saved, and **Changes** compares it with their form. Select **Save** again to replace their form with your draft.

The **ID for automation** identifies the question in requests. It cannot be changed after you save the question.

## Change the form with the API

1. **Get the current form.** Note its `version`.

    ```bash
    curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/compliance-form | jq
    ```

2. **Save the new form.** `replaces` is the version from step 1. Send all fields, in the order in which the form should show them.

    ```bash
    curl -s -X PUT -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      'https://packstation.example.org/api/v1/compliance-form?replaces=form-1' -d '{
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
| `date` | A date, for example `"2026-01-31"` |

All `text` answers of a submission together have at most 10000 characters.

`id` identifies the field in requests. Keep it when you change the label. Text without any visible characters, such as only spaces, is treated as no answer.

## Answer the form

Send the answers when you create the submission, by the `id` of each field:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/submissions -d '{
    "filename": "report.pdf",
    "compliance": {"answers": {"classification": "Internal", "personal_data": false}}
  }' | jq
```

If an answer is missing or not valid, the response is `422 invalid` with the name of the field, for example `compliance.answers.classification`. No submission is created.

To make sure that the questions have not changed since you read them, send the version as `form_version` next to `answers`. If the current version is different, you get `409 form_outdated`.

Answers cannot be changed. If one is wrong, cancel the submission and upload the file again.

## Who can see the answers

The uploader, releasers and security officers who can view the file, and admins. A single submission contains the answers, the list of submissions does not. The [audit event](audit-events.md) of the new submission contains them too, so auditors can read them. Users who only download the file do not see them.

Audit events cannot be deleted. Prefer `choice` over `text` to keep personal data out of the answers.

## Approval Form

Releasers fill in the Approval Form each time they release a file. By default, it requires a reason and has no other questions. It doesn't apply to files that a policy rule releases.

You can make the reason optional and add questions with the same [field types](#field-types). This requires the `security_officer` or `admin` role.

Open **Administration > Approval Form** and select **Change the form**. The page works like the one for the [Parcel Form](#change-the-form-in-the-browser). To make the reason optional, clear **Required** under **Reason**.

With the API:

1. **Get the current form.** Note its `version`.

    ```bash
    curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/approval-form | jq
    ```

2. **Save the new form.** Send both `reason_required` and all fields.

    ```bash
    curl -s -X PUT -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      'https://packstation.example.org/api/v1/approval-form?replaces=approval-1' -d '{
        "reason_required": true,
        "fields": [
          {"id": "change_ticket", "label": "Change ticket", "help": "For example CHG-2041", "type": "text", "required": true}
        ]
      }' | jq
    ```

    The response contains the new version, `approval-2`.

With `"reason_required": false`, a reason is still required for your own uploads and for files with the result Suspicious, Not fully scanned or Unsupported format.

Both forms are versioned separately. A new version only applies to new releases. Earlier releases keep their answers and the wording of the questions. [Retrying a failed release](shipments.md#retry-a-failed-release) doesn't require the reason or the answers again.

### Who can see the reason and the answers

Admins, auditors, and releasers and security officers who can view the file. [Custom roles](roles.md#custom-roles) need one of these permissions:

- `submissions:read` or `releases:read`, for the files that the role is limited to
- `audit:read`, because the [audit event](audit-events.md) of the release contains them too

The uploader and users who only download the file can't see them.
