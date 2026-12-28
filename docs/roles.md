# Roles

Roles are granted to groups of the identity provider or to single users. New users have no role.

| Role | Permissions |
|---|---|
| `submitter` | Upload files and view your own uploads |
| `releaser` | View all files. Release, reject and revoke files of other users. |
| `auditor` | Read audit events |
| `security_officer` | Edit the compliance form |
| `admin` | All of the above, and manage roles, policy and components |
| `self_release` | Release your own uploads. Requires `releaser`. |

Downloads do not need a role. They depend on the users and groups a file was released to.

> [!WARNING]
> `self_release` lets a user release a file without a second review. It is not granted by default and not part of `admin`. Use it for emergencies, with an expiry date.

## Grant a role to a group

Requires the `admin` role:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  http://127.0.0.1:8080/api/v1/grants -d '{"role": "auditor", "group": "audit-team"}' | jq
```

Group names are case-sensitive and must match the token. The grant applies from the next request. Set `expires_at` for a temporary grant.

## Grant a role to a service account

1. **Request `/api/v1/me`** with a token of the service account. The response contains its `id`, for example `usr_7Qk2mX9aLr4T`.
2. **Grant the role** with `user_id` instead of `group`.

## Grant a role on the host

Use this if no admin can sign in. The command uses the configuration of the server and is recorded as an audit event.

```bash
packstation grant --role admin --group new-admins
packstation grant --role admin --user usr_7Qk2mX9aLr4T --for 2h
```

`--for` sets how long the grant is valid. Run the command again to change the end of an existing grant. Without `--for`, the grant becomes permanent.
