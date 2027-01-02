# Block a user

A block takes effect at once for every kind of user, also with a valid token or an open browser session. Packstation rejects changes that are still in progress. Requires the `admin` role.

**In the browser,** open the user in **Administration > Users** and select **Block**. **Unblock** is in the same place. For a service account, select **Turn off** on its page instead.

**With the API,** send `{"blocked": true}` or `{"blocked": false}`:

```bash
curl -s -X PATCH -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/users/usr_7Qk2mX9aLr4T -d '{"blocked": true}' | jq
```

**[On the host](commands.md),** for example if no admin can sign in or an admin account is misused. Admins cannot undo this block in the browser or with the API:

```bash
packstation block-user ada@example.org
```

The user can be a username, an email address, a Packstation user ID, or the user ID of the provider. For users of an LDAP directory, the user ID of the provider is the permanent ID of their entry. A Packstation user ID always takes precedence. If the value matches several users, the command lists them and changes nothing. Use `packstation unblock-user` to undo any block.

After a block is undone, the user has to sign in again in the browser.

## Files that the user released

A block doesn't end the releases that this user approved. If the account was misused, [revoke](shipments.md#revoke-a-release) them. To find them, open **Audit**, enter the user under **Done by** and select the action **Release** under **More filters**.

## When a user leaves

Block the user in Packstation too, not only at your identity provider or in your LDAP directory. If the user has several accounts, block each of them. Without a block, access ends later:

| Sign-in | Access ends |
|---|---|
| Identity provider, in the browser | When the access token expires and the provider rejects the refresh, after 12 hours at the latest ([`auth.session.max`](configuration.md#sign-in)) |
| Identity provider, with an access token | When the token expires |
| LDAP directory | After about 5 minutes, or after up to one hour during an outage of the directory |
| Local user | Only after a block |

A running download of a user of an identity provider also continues until it is complete, for up to 12 hours. After a block, it ends within a minute.

If Keycloak gets its users from LDAP, also set its [cache policy](keycloak.md).

**Replace the tokens of service accounts** that the user had access to. A block of the user doesn't revoke them:

1. **Change who is responsible.** Open the account in **Administration > Service accounts**, select **Edit**, and remove the user from the responsible users.
2. **Create a new token** and use it in your jobs.
3. **Revoke the old tokens.**

The list of service accounts shows **Responsible user can't sign in** if a responsible user is blocked, or if their account in the LDAP directory was removed or disabled, or has expired. Packstation checks the directory [once a day](ldap.md#changes-in-the-directory). The warning disappears after step 1, even if the old tokens are still valid, and also when the last token has ended or is revoked. Until step 1, the page of the account shows who can't sign in under **Responsible**, also without a valid token. Neither appears for:

- Users who were removed or disabled at an identity provider, until you block them in Packstation.
- Members of a responsible group.

## Accounts with the same email address

A block applies to one account. An account that gets its first email address is also blocked if this address belongs to a blocked account. This applies to new and to existing accounts. The page of the user and `blocked_for` in the API show which account has the same address, and the audit event `user.block` has its ID in `same_address_as`.

Only connect identity providers where users can't enter an email address of their choice. Otherwise, a user can enter the address of a colleague. If you block this user, a new account of the colleague is blocked, too.

An admin can unblock the account. It then stays unblocked, even if the other account is blocked again. If the only admin is blocked this way, run `packstation unblock-user` [on the host](commands.md).
