# Roles

Roles are granted to groups of the identity provider or to single users. New users have no role.

| Role | Permissions |
|---|---|
| `submitter` | Upload files and view your own uploads. Find all groups, and all users by name or username, but not their email addresses. |
| `releaser` | View all files. Release, reject and revoke files of other users. Can be [limited](#limit-a-releaser) to certain uploaders. |
| `auditor` | Read audit events |
| `security_officer` | The same as `releaser`, and edit the [policy](policy.md), the [Parcel Form](forms.md) and the [Approval Form](forms.md#approval-form). Rules with `action: release` require an [extra permission](#automatic-releases). |
| `admin` | All of the above, [confirm all releases](shipments.md#confirm-all-releases) after a restore, and manage roles and components. Your own uploads require an [extra permission](#own-uploads). |

Downloads do not need a role. They depend on the users and groups a file was released to. See [Downloads](downloads.md).

If none of these roles fits, create a [custom role](#custom-roles).

## Manage roles in the browser

Open **Administration > Roles**. The roles of the table above have the label **Built-in**. Requires the `admin` role and [sign-in with a browser](sign-in.md#sign-in-with-a-browser).

- **To assign roles,** select **Assign Role**. See [Grant a role to a group](#grant-a-role-to-a-group). The pages of a role, group, user and service account have the same button.
- **To revoke grants,** select the role and then **Edit**. Select the bin next to each grant, then **Save**. Other grants of the group or user stay. You can also revoke a grant of a single user on the page of that user.
- **To let all users upload files,** select **Submitter** and then **Edit**. **Everyone can upload files** grants the role to the group [`local:everyone`](groups.md#default-role).

## Grant a role to a group

Requires the `admin` role.

**In the browser,** open **Administration > Roles** and select **Assign Role**. For a single sign-on group that isn't in Packstation yet, enter the name exactly as it is in the token and choose **Use exactly**. The group is marked **Never seen in a sign-in** until one of its members signs in. Users of an identity provider or LDAP directory appear after their first sign-in, local users and service accounts at once.

**Last day** is in the zone of `ui.timeZone`. A role that the group or user already has keeps its own. The form saves one role after the other. If one fails, select **Retry** to save the rest.

**With the API,** see [Send requests](api.md#send-requests) for `$token`:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/grants -d '{"role": "auditor", "group": "audit-team"}' | jq
```

Group names are case-sensitive and must match the token. The grant applies from the next request. Set `expires_at` for a temporary grant.

## Check the access of a user

**In the browser,** open **Administration > Users** or **Service accounts** and select the user or account.

**With the API,** use the `id` from the user search:

```bash
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/users?q=ada' | jq
curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/users/usr_7Qk2mX9aLr4T/access | jq
```

Both show the roles of a user and the grants they come from. The groups are those of the user's newest token. `groups_as_of` is the time it was issued. If the groups have changed in the identity provider since then, Packstation picks up the change with the user's next token. `limits` lists the [limits](#limit-a-releaser) and the permissions they apply to.

`GET /api/v1/roles` lists the permissions of each role.

## List users and their roles

Requires the `admin` role.

**In the browser,** open **Administration > Users**, **Groups**, or **Service accounts**. The search in **Users** also finds email addresses. **Members** of a single sign-on group doesn't list users who haven't signed in yet.

**With the API,** list all users, most recently active first, or only the members of a group:

```bash
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/users?source=people' | jq
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/users?group=grp_3Pd8kV5wQx1B' | jq
```

| Field or parameter | Description |
|---|---|
| `grants` | All active roles of the user. `group` is the group a role comes from, `uploads_from` its [limit](#limit-a-releaser) |
| `other_accounts` | Other accounts with the [same email address](local-users.md#accounts-of-the-same-person), at most 20. `more_accounts` is `true` if there are more |
| `source=people` | Excludes service accounts |
| `group` | ID of a group. For identity provider groups, members who haven't signed in yet are missing |

`GET /api/v1/groups` returns the `grants` of each group, including those of Packstation groups it is a member of.

## Limit a releaser

By default, a releaser can view and release the files of all users.

**In the browser,** open **Assign Role** and select the role. Under **Uploads from**, choose **Only these** and then the groups or users. If the form shows **Already assigned without a limit**, revoke the other grant, because the new one has no effect beside it.

**With the API,** set `uploads_from` to limit a grant to the files of certain groups or users:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/grants \
  -d '{"role": "releaser", "group": "finance-leads", "uploads_from": {"groups": ["finance"]}}' | jq
```

Members of `finance-leads` can only view and release files that a member of `finance` uploaded. For all other files, they get `404`.

- Packstation uses the groups that the uploader had at the time of the upload.
- With several grants, a user can view and release the files that any of them covers. A grant with a limit doesn't limit a user or group that also has the role without one, so revoke that grant.
- Of the default roles, `releaser` and `security_officer` can be limited. A security officer with a limit can still change the policy and the forms, and both apply to all files. A [custom role](#custom-roles) can be limited if it has a permission for files of other users.
- Permissions that aren't about files, for example `audit:read`, apply without the limit.
- [Shipments](shipments.md) shows the limit next to its title.

## Custom roles

Create a role if the default ones allow too much or too little. Requires the `admin` role.

**In the browser,** open **Administration > Roles**:

- **To create a role,** select **Add a role** and choose its permissions. **Start from** copies those of another role. If a permission requires another one, the page selects that too.
- **To assign it,** use **Assign Role**, as for the default roles.
- **To change it,** select the role and then **Edit**. If the role is assigned, the page lists what changes before it saves.
- **To delete it,** revoke its grants in **Edit**. Then select **Delete**.

**With the API:**

1. **List the permissions.** `needs` lists the permissions that a role must have too.

    ```bash
    curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/roles | jq .permissions
    ```

2. **Create the role.** The response contains its `id` and `version`.

    ```bash
    curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      https://packstation.example.org/api/v1/roles \
      -d '{"name": "Night shift", "description": "Rejects files", "permissions": ["submissions:read", "submissions:reject"]}' | jq
    ```

3. **Grant it** with its `id` as `role`, as in [Grant a role to a group](#grant-a-role-to-a-group). With `role_version`, the request fails if somebody has changed the role in the meantime.

To change a role, send all three fields and the version you started from. Without `description`, the role loses its description:

```bash
curl -s -X PUT -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  'https://packstation.example.org/api/v1/roles/rol_4Tz8wK1nYb6R?replaces=1' \
  -d '{"name": "Night shift", "description": "Rejects and retries files", "permissions": ["submissions:read", "submissions:reject", "submissions:retry"]}' | jq
```

The change applies to everybody who has the role, from their next request.

| Code | Cause |
|---|---|
| `409 role_outdated` | Somebody has changed the role in the meantime. Read it again and repeat your change. |
| `409 grant_in_the_way` | The role is granted to `local:everyone`, or only for certain uploads, and the new permissions don't allow that. Delete the `grant` in the response first. |
| `409 role_assigned` | You can delete a role only if nobody has it. Delete its grants first. |

> [!WARNING]
> `components:manage` allows adding a worker, which decides whether a file is clean.

- `access:manage` can't be part of a custom role. Only admins can manage roles.
- There can be 100 custom roles. Only admins can see them.
- `packstation grant` on the host only knows the default roles.

### Own uploads

By default, another user has to release your uploads. This also applies to admins. To let a user release their own uploads, for example in an emergency, create a role with `submissions:release-own`:

1. Open **Administration > Roles** and select **Add a role**.
2. In **Start from**, choose **Releaser**. Then add **Release own uploads**, enter a name and save.
3. Select **Assign Role**, choose the group or user and set a **Last day**.

If you work alone, assign the role to yourself.

If no admin can sign in, [grant the `admin` role on the host](#grant-a-role-on-the-host) first.

With the API, create the role and use its `id` as `role` in the grant:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/roles \
  -d '{"name": "Emergency releaser", "description": "Releases own uploads", "permissions": ["submissions:read", "submissions:release", "submissions:release-own", "releases:read"]}' | jq
```

> [!WARNING]
> A user with this role can release a file without a second review. The role also releases files of other users, like `releaser`:
>
> - **Set the same limit** as for the user's `releaser` role. Without [**Uploads from**](#limit-a-releaser), the role applies to all files.
> - **Assign it to the same group** as `releaser`, or set a last day. If you assign it to a user directly, they can still release files after they leave the group.
> - **Revoke both roles,** and `security_officer`, if a user must not release files any more.

With this permission, they can also release their own uploads to themselves. Files of other users [can't be released to the releaser](policy.md#releases-to-the-releaser), unless the policy allows it.

These files are treated as your own uploads too:

- Files from your [other accounts](local-users.md#accounts-of-the-same-person), and from service accounts you are responsible for.
- Files whose uploader used an identity provider that isn't configured any more, or hasn't signed in since [its address was changed](change-provider.md#change-the-address-of-the-provider). They can belong to somebody else, so you can't release them to yourself.

### Automatic releases

A policy with a rule that has `action: release` releases files without an approval. Only admins can save it. To let other users save such a policy, create a role with `policy:automatic-release`:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/roles \
  -d '{"name": "Release rules", "description": "Changes the policy, also automatic releases", "permissions": ["policy:manage", "policy:automatic-release"]}' | jq
```

These users decide which files are released without an approval, including their own. They can also change the rest of the policy, so revoke this role and `security_officer` together. The policy they saved stays in force.

Service accounts can't use either of the two permissions. Only a service account with the `admin` role can save a policy with automatic releases.

## Grant a role on the host

Use this if no admin can sign in. See [Commands](commands.md) to run it with Compose, `podman kube play` or Kubernetes. It uses the configuration of the server and is recorded as an audit event.

```bash
packstation grant --role admin --group new-admins
packstation grant --role admin --user usr_7Qk2mX9aLr4T --for 2h
packstation grant --role releaser --group finance-leads --uploads-from-group finance
```

`--for` sets how long the grant is valid. Run the command again to change the end of an existing grant. Without `--for`, the grant becomes permanent.
