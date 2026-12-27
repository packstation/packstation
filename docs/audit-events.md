# Audit events

Packstation records every change as an audit event: who did what, when, from which address, and to which file. An attempt without the permission is recorded too. Events are kept in the database, and nobody can change or delete them through Packstation.

Someone with full access to the database could still change them. To protect against that, send a copy to another system.

## Search events

Auditors and admins search events through the API, for example by person, action, filename or time:

```bash
curl -s -H "Authorization: Bearer $token" 'http://127.0.0.1:8080/api/v1/events?filename=report' | jq
```

A token that Packstation refuses does not create an event, because anyone could fill the audit trail that way. You find those attempts in the log of the server.

## Send events to another system

`packstation serve` writes each event to stdout as one line of JSON. Its own log goes to stderr, so the two do not mix.

Collect stdout with the tool you already use for logs. Choose a system that the admins of Packstation cannot change.

- After a restart, Packstation continues where it stopped.
- After a crash, it can write an event a second time, with the same `id`. Ignore an `id` you already have.
- Keep reading stdout. If nobody reads it, Packstation cannot export any more events and waits when you stop it. The events are not lost, they stay in the database.
