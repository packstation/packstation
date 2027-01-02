# Groups

Groups come from your identity provider or LDAP directory, or you create them in Packstation.

## Display names for groups

Some identity providers send IDs instead of group names, for example Entra ID. Give these groups a display name, so that users can find them.

**In the browser,** open **Administration > Groups**, select the group and then **Rename**. An empty display name removes it. **Add a group > Single sign-on group** adds a group that isn't in Packstation yet.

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

2. **Add members.** A member is a `user_id` or a `group` of your identity provider or LDAP directory.

    ```bash
    curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      https://packstation.example.org/api/v1/groups/grp_3Pd8kV5wQx1B/members -d '{"group": "finance"}' | jq
    ```

3. **Grant a role** to `local:finance-releasers`, as for any other group.

A Packstation group cannot contain another one and has at most 1000 members. For more users, add a group of your identity provider or LDAP directory. You can delete a Packstation group if no grant, service account, active release or policy references it. `GET /api/v1/groups/{id}` lists these in `used_by`.

### Default role

All users are in the group `local:everyone`. Grant it the `submitter` role to let all users upload files. You can only grant it roles for own uploads.

With [several identity providers](several-providers.md), the `everyone` setting of each provider controls whether its users are in the group. Local users are always in it, service accounts never.
