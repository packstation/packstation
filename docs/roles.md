# Roles

Roles are granted to groups of the identity provider or to single users. New users have no role.

| Role | Permissions |
|---|---|
| `submitter` | Upload files and view your own uploads |
| `releaser` | View all files. Release, reject and revoke files of other users. Can be [limited](#limit-a-releaser) to certain uploaders. |
| `auditor` | Read audit events |
| `security_officer` | Edit the [policy](policy.md), the [Parcel Form](compliance-form.md) and the [Approval Form](compliance-form.md#approval-form). Rules with `release: automatic` require `automatic_release`. |
| `admin` | All of the above, [confirm all releases](release-queue.md#confirm-all-releases) after a restore, and manage roles and components |
| `self_release` | Release your own uploads, including those of your [other accounts](sign-in.md#accounts-of-the-same-person) and of service accounts you are responsible for. Also required for files whose uploader used an identity provider that isn't configured any more, or hasn't signed in since [its address was changed](sign-in.md#change-the-address-of-the-provider). Requires `releaser`. |
| `automatic_release` | Save a policy with rules that release files automatically. Requires `security_officer`. Admins don't need it. |

Downloads do not need a role. They depend on the users and groups a file was released to. See [Downloads](downloads.md).

If none of these roles fits, create a [custom role](#custom-roles).

> [!WARNING]
> `self_release` lets a user release a file without a second review. It is not granted by default and not part of `admin`. Use it for emergencies, with an expiry date. It is deleted with the last grant of the same group or user that allows releases, for example of `releaser` or `admin`. If that grant expires instead, `self_release` has no effect any more, and is deleted when you assign the role again.

`automatic_release` lets a user decide which files are released without an approval, including their own. Like `self_release`, it is deleted with the last grant it depends on, for example of `security_officer`. Service accounts can't have either of them.

Only grants of the same group or user count:

- If a user has one of the two directly and the role it depends on through a group, it isn't deleted with the grant of the group. It works again when the group gets the role back.
- The same applies the other way round: if a group has `self_release` and a user in it has `releaser` directly, it works again when the user gets `releaser` back.
- If the `releaser` or `admin` grant of a user has expired, their own `self_release` grant is deleted when you delete the expired grant or assign the role again. This also happens if the user is still a releaser through a group.

## Manage roles in the browser

Open **Administration > Roles**. The page lists the roles and how many groups and users have each of them. Select a role to see who has it. Requires the `admin` role and [sign-in with a browser](sign-in.md#sign-in-with-a-browser).

- **Assign Role** gives one or more roles to a group or a user. It creates one grant for each role.
- **To revoke grants,** select the role and then **Edit**. Select the bin next to each grant, then **Save**. Other grants of the group or user stay.
- **To let all users upload files,** select **Submitter** and then **Edit**. **Everyone can upload files** grants the role to the group [`local:everyone`](#default-role).

In the form of **Assign Role**:

- **Group** finds groups by name or display name. For a group that isn't in Packstation yet, enter the name exactly as it is in the token and choose **Use exactly**. A group is marked "Never seen in a sign-in" until one of its members signs in.
- **User** finds users who have signed in at least once, and service accounts.
- **Own uploads** is available if a selected role can release files. It grants `self_release` as another grant with the same expiry. Clearing the check box of a group or user that has `self_release` revokes it.
- **Automatic releases** is available if you select `security_officer` or a custom role that can change the policy. It grants `automatic_release` in the same way.
- **Uploads from** [limits a releaser](#limit-a-releaser) to the files of certain groups or users. The form names the selected roles that this limit does not change.
- **Last day** is the last day on which the grants are valid, in the zone of `ui.timeZone`. A role that the group or user already has keeps its own.

The form saves one role after the other. If one fails, the page shows what is saved, and **Retry** sends only the rest.

## Grant a role to a group

Requires the `admin` role. See [Send requests](api.md#send-requests) for `$token`.

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/grants -d '{"role": "auditor", "group": "audit-team"}' | jq
```

Group names are case-sensitive and must match the token. The grant applies from the next request. Set `expires_at` for a temporary grant.

## Check the access of a user

**In the browser,** open **Administration > Users** and select the user. You see their roles, and the group that each role comes from.

**With the API,** use the `id` from the user search:

```bash
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/users?q=ada' | jq
curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/users/usr_7Qk2mX9aLr4T/access | jq
```

Both show the roles of a user and the grants they come from. The groups are those of the user's newest token. `groups_as_of` is the time it was issued. If the groups have changed in the identity provider since then, Packstation picks up the change with the user's next token. `limits` lists the [limits](#limit-a-releaser) and the permissions they apply to.

`GET /api/v1/roles` lists the permissions of each role.

## List users and their roles

Requires the `admin` role. List all users, most recently active first, or only the members of a group:

```bash
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/users?source=people' | jq
curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/users?group=grp_3Pd8kV5wQx1B' | jq
```

| Field or parameter | Description |
|---|---|
| `grants` | All active roles of the user. `group` is the group a role comes from, `uploads_from` the [limit of a releaser](#limit-a-releaser) |
| `other_accounts` | Other accounts with the [same email address](sign-in.md#accounts-of-the-same-person), at most 20. `more_accounts` is `true` if there are more |
| `source=people` | Excludes service accounts |
| `group` | ID of a group. For identity provider groups, members who haven't signed in yet are missing |

`GET /api/v1/groups` returns the `grants` of each group, including those of Packstation groups it is a member of.

## Limit a releaser

By default, a releaser can view and release the files of all users. Set `uploads_from` to limit a grant to the files of certain groups or users:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/grants \
  -d '{"role": "releaser", "group": "finance-leads", "uploads_from": {"groups": ["finance"]}}' | jq
```

Members of `finance-leads` can only view and release files that a member of `finance` uploaded. For all other files, they get `404`.

- Packstation uses the groups that the uploader had at the time of the upload.
- With several grants, a user can view and release the files that any of them covers.
- Of the default roles, only `releaser` can be limited. A [custom role](#custom-roles) can be limited if it has a permission for files of other users.
- Permissions that aren't about files, for example `audit:read`, apply without the limit.
- [Shipments](release-queue.md) shows the limit next to its title.

## Custom roles

Create a role if the default ones allow too much or too little. Requires the `admin` role.

**In the browser,** open **Administration > Roles**:

- **To create a role,** select **Add a role** and choose its permissions. **Start from** copies those of another role. If a permission requires another one, the page selects that too.
- **To assign it,** use **Assign Role**, as for the default roles.
- **To change it,** select the role and then **Edit**. If the role is assigned, the page lists what changes before it saves, also for `self_release` and `automatic_release`.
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
> `submissions:release-own` in a custom role works like `self_release`, and `policy:automatic-release` like `automatic_release`. `components:manage` allows adding a worker, which decides whether a file is clean.

- `access:manage` can't be part of a custom role. Only admins can manage roles.
- If a change adds or removes `submissions:release` or `submissions:release-own`, the `self_release` grants of everybody with this role are deleted, unless another of their roles needs it. Grant it again if they should keep it.

    This also happens when you revoke the grant of a role that has `submissions:release-own` itself.

    **Exception:** if a group or user has `self_release` but never had a role that can release at the same time, it stays. If you then add `submissions:release` to their role, they can release their own uploads. Check who has `self_release` before you add this permission.

    The same applies to `automatic_release` with `policy:manage` and `policy:automatic-release`.
- There can be 100 custom roles. Only admins can see them.
- `packstation grant` on the host only knows the default roles.

## Display names for groups

Some identity providers send IDs instead of group names, for example Entra ID. Give these groups a display name, so that users can find them.

**In the browser,** open **Administration > Groups**, select the group and then **Rename**. An empty display name removes it. **Add a group > Directory group** adds a group that isn't in Packstation yet.

**With the API:**

1. **Search for the group.** `q` is a part of its name with at least 2 characters.

    ```bash
    curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/groups?q=5f0c' | jq
    ```

    To list all groups, leave out `q`. Packstation adds a group when it is first used in a token or a grant. To add it earlier, send its `name` with `POST /api/v1/groups`.

2. **Set the display name** with the `id` of the group.

    ```bash
    curl -s -X PATCH -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      https://packstation.example.org/api/v1/groups/grp_3Pd8kV5wQx1B -d '{"display_name": "Research"}' | jq
    ```

Search results contain `seen`. It is `false` if the group was never part of a token. In this case, check the name for typos.

Names that start with `local:`, `service:` or `ldap:` are reserved. If a token contains such a group, Packstation ignores it and writes a warning to the server log.

Requires the `admin` role. Grants, audiences and the policy always use the name from the token, not the display name.

## Groups of an LDAP directory

To grant a role to a group of the directory or to release files to it, add the group to Packstation first.

**In the browser:**

1. Open **Administration > Groups** and select **Add from** with the name of your directory.
2. Search for a part of the name with at least 2 characters. The results show where each group is in the directory.
3. Select the groups, then **Add**.

Each display name can exist only once. If the name of a group is taken, Packstation suggests one with its place in the directory, for example `Lab operators (Site B)`. You can change it.

**With the API:**

1. **Search for the group:**

    ```bash
    curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/directory-groups?source=default&q=lab' | jq
    ```

    The response contains up to 200 groups. If `more` is `true`, use a longer search text.

2. **Add the group** with its `name` from the response. `display_name` is optional, the default is the name in the directory.

    ```bash
    curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      https://packstation.example.org/api/v1/groups -d '{"name": "ldap:6f1c2b9e-0d54-4a7b-9b0e-5a4c1f7e2d30", "display_name": "Lab operators"}' | jq
    ```

## Packstation groups

If you cannot change the groups of your identity provider, create a group in Packstation. Its name starts with `local:`.

**In the browser,** open **Administration > Groups**, select **Add a group**, and then add the members. The page also shows where the group is used.

To add one user to several groups, open the page of the user and select **Add to Group**.

**With the API:**

1. **Create the group.** The response contains its `id`.

    ```bash
    curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      https://packstation.example.org/api/v1/groups -d '{"name": "local:finance-releasers", "display_name": "Finance releasers"}' | jq
    ```

2. **Add members.** A member is a `user_id` or a `group` of your identity provider.

    ```bash
    curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      https://packstation.example.org/api/v1/groups/grp_3Pd8kV5wQx1B/members -d '{"group": "finance"}' | jq
    ```

3. **Grant a role** to `local:finance-releasers`, as for any other group.

A Packstation group cannot contain another one and has at most 1000 members. For more users, add a group of your identity provider. You can delete a Packstation group if no grant, service account, active release or policy references it. `GET /api/v1/groups/{id}` lists these in `used_by`.

### Default role

All users are in the group `local:everyone`. Grant it the `submitter` role to let all users upload files. You can only grant it roles for own uploads.

With [several identity providers](sign-in.md#several-identity-providers), the `everyone` setting of each provider controls whether its users are in the group. Local users are always in it, service accounts never.

## Grant a role to a service account

**In the browser,** open the page of the account and select **Assign Role**.

**With the API,** use the `id` of the [service account](sign-in.md#service-accounts) as `user_id`:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/grants -d '{"role": "submitter", "user_id": "usr_7Qk2mX9aLr4T"}' | jq
```

You can also add it to a [Packstation group](#packstation-groups). It is not part of `local:everyone`.

A service account cannot release files or [confirm releases](release-queue.md#confirm-releases-after-a-restore). Use an automatic rule in the policy. The roles `releaser` and `admin` give it all their other permissions.

For a client of the identity provider, request `/api/v1/me` with its token to get the `id`.

## Grant a role on the host

Use this if no admin can sign in. See [Commands](backup.md#commands) to run it with Compose, `podman kube play` or Kubernetes. It uses the configuration of the server and is recorded as an audit event.

```bash
packstation grant --role admin --group new-admins
packstation grant --role admin --user usr_7Qk2mX9aLr4T --for 2h
packstation grant --role releaser --group finance-leads --uploads-from-group finance
```

`--for` sets how long the grant is valid. Run the command again to change the end of an existing grant. Without `--for`, the grant becomes permanent.
