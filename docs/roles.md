# Roles

A new user has no rights. To give someone access, grant a role to one of their groups at the identity provider. This page explains the roles and how to grant them.

| Role | What it allows |
|---|---|
| `submitter` | Upload files and follow your own |
| `releaser` | See all files, and release, reject and revoke those of others |
| `auditor` | Read the audit events |
| `security_officer` | Change the compliance form |
| `admin` | All of the above, and manage roles, the policy and components |
| `self_release` | Release your own files. Needs `releaser` as well. |

You do not need a role to download. A file can be downloaded by everyone it was released to.

> [!WARNING]
> Nobody has `self_release` at first, not even admins. With it, one person can upload a file and release it without anyone else looking at it. Grant it only for emergencies, and with an end date.

## Give a role to a group

Admins grant roles through the API:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  http://127.0.0.1:8080/api/v1/grants -d '{"role": "auditor", "group": "audit-team"}' | jq
```

Write the group exactly as the provider sends it, including upper and lower case. The role works with the next request of each member. To end it at a certain time, add `expires_at`.

## Give a role to a program

The token of a program usually has no groups, so grant the role to its user ID.

1. **Let the program call `/api/v1/me` once.** The answer shows its `id`, for example `usr_7Qk2mX9aLr4T`.
2. **Grant the role** with `user_id` instead of `group`.

## Grant a role on the host

If nobody can sign in as an admin any more, grant the role on the host. The command needs the same configuration as the server, and it is recorded as an audit event.

```bash
packstation grant --role admin --group new-admins
packstation grant --role admin --user usr_7Qk2mX9aLr4T --for 2h
```

`--for` ends the role after that time.
