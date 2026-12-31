# Audit events

Packstation records every change as an audit event, with the user, time, IP address and file. `actor` is who did it, with the `id`, `name`, `username` and `source` at the time of the event. To find all events of a user, use the `id`: a name or a username can be given to somebody else. Requests that are denied because of a missing permission are recorded too.

Events are stored in the database and are read-only in the API and UI. A database admin can still modify them, so export them to a separate system.

## Search events

Requires the `auditor` or `admin` role, or a [custom role](roles.md#custom-roles) with the permission `audit:read`.

**In the browser,** open **Audit**. Admins find it under **Administration**. Select the time of an event to view its details, for example the request ID and IP address. For the history of an upload, select **All events of this upload**. If the same content was uploaded several times, **All events of this hash** shows the events of all these uploads. To open the page of a file, select its name or **Show file**. This requires the permission `submissions:read` without a [limit](roles.md#limit-a-releaser), for example the `admin` or `releaser` role. Times are in the zone set in [`ui.timeZone`](configuration.md#browser).

**With the API,** filter by user, action, filename or time:

```bash
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/events?filename=report' | jq
```

If an event is about another user, for example a new grant, `about` contains their current name. `users` does the same for all user IDs in `details`, for example those a file was released to. To read a single event, use `GET /api/v1/events/{id}`.

If an event is about a [custom role](roles.md#custom-roles), `details` contains its name as `role_name`, because `role` is only an ID.

If the uploader asked for a certain end of the release, the event `submission.create` contains it as `requested_expires_at` in `details`.

The result of a scan is `submission.scan`, with `scanner` and `verdict` in `details`. If the scanner found something, `findings` contains the first five names, and `finding_types` contains each type once, at most five. The page of the file shows all of them.

The first release of a file by a user is `submission.release`. Every later one is `submission.release_again`, with the ID of the release before it. To find all releases, search for both actions.

Requests with an invalid token are written to the server log only. A failed sign-in of a [local user](sign-in.md#local-users) is an event with the action `session.create` and the result `refused`. If the username does not exist, it is only written to the server log.

## Export events

`packstation serve` writes each event to stdout as one line of JSON. The server log goes to stderr. Collect stdout with your log collector, and store it where Packstation admins do not have write access.

Exported events contain only the IDs of users in `details`, not `about` and `users`.

- After a restart, the export continues where it stopped.
- After a crash, an event can be exported twice with the same `id`. Deduplicate by `id`.
- If stdout is blocked, the export pauses and shutdown waits for it. Events stay in the database.
