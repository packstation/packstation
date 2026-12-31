# Change the identity provider

Change the address of your identity provider, or replace it with another one.

## Change the address of the provider

If your provider gets a new issuer URL, for example because of a new host name, users keep their roles and files when you do this:

1. **Set the new address** in `auth.oidc.issuer`, or in the `issuer` of the entry in `auth.additionalProviders`.
2. **Move the users** [on the host](commands.md). Use both issuers exactly as in the configuration:

    ```bash
    packstation move-sign-in https://old.example.org https://sso.example.org
    ```

3. **Restart Packstation.**

All users of the provider have to sign in again. Until the uploader of a file has signed in again, releasing the file requires the permission [`submissions:release-own`](roles.md#own-uploads), and the policy doesn't release it automatically. If a group of the provider is responsible for a service account, this applies to the files of the account until the first user has signed in again. If no admin can sign in, [grant the `admin` role on the host](roles.md#grant-a-role-on-the-host) first, and then create a role with this permission.

If you restart first, users of the provider can't sign in, and the log shows both issuers. Run the command and restart again.

If you also have to change `userIdClaim`, change the issuer first, wait until a user has signed in again, and then change the claim.

Until the first user has signed in again, service accounts with a group of the provider as responsible have the state **Not confirmed**. If none of the earlier users can sign in, for example because the claim was changed at the same time, [confirm these service accounts](#confirm-service-accounts). If earlier users who can't sign in are responsible for an account, remove them from it and from its responsible Packstation groups. Otherwise its new files still require `submissions:release-own`. Files that were uploaded before the confirmation still require `submissions:release-own`.

> [!WARNING]
> Use the command like this only if it's the same provider with the same users. Otherwise a user of the new provider with the same user ID gets the account of the old user. See [Change to another provider](#change-to-another-provider).

After you restore a backup from before the change, run the command again. In restore mode, run it after `packstation restored`.

## Change to another provider

Use this to replace the provider, or to go from a test provider to the real one. All users of the new provider get new accounts.

1. **Configure the new provider** in `auth.oidc`.
2. **Replace the old one** [on the host](commands.md):

    ```bash
    packstation move-sign-in --new-users https://old.example.org https://sso.example.org
    ```

    The command lists the roles, memberships and policy rules of groups, the blocked users, the local users without an email address and the service accounts to confirm, and asks before it changes anything. In a script, use `--yes`.

3. **Restart Packstation.**
4. **Enter the missing email addresses** of the local users that the command has listed. Otherwise Packstation doesn't recognize [their new accounts](local-users.md#accounts-of-the-same-person) at the provider.
5. **[Confirm the service accounts](#confirm-service-accounts)** that the command has listed.

> [!WARNING]
> Groups are identified by name. Users in a group with the same name at the new provider get its roles, and can download files that were released to it. The rules of the [policy](policy.md) that name the group apply to them too, so their uploads can be released automatically. If the group `admins` has the role `admin`, check who is in `admins` at the new provider first.

What changes:

- **Users of the old provider** can't sign in any more. Their files can only be released with the permission [`submissions:release-own`](roles.md#own-uploads). If no admin can sign in, [grant the `admin` role on the host](roles.md#grant-a-role-on-the-host) first, and then create a role with this permission. Roles granted to single users don't apply to the new accounts.
- **Blocked users** get a new account. It is only blocked if the new provider sends the [same email address](block-users.md#accounts-with-the-same-email-address). Otherwise block them at the new provider, or again in Packstation after their first sign-in.
- **Files of service accounts** from before the change also require `submissions:release-own` if a group of the provider is responsible for the account. If a user of the old provider is responsible, this also applies to new files, until you change who is responsible. If a group of the provider is responsible, it applies to new files until you [confirm the account](#confirm-service-accounts).
- **Local users and service accounts** can sign in and upload as before.

To go back, run the command again with the two issuers swapped, change the configuration and restart. The users of the first provider then have their accounts and roles again. Files that service accounts uploaded before that still require `submissions:release-own` if a group of the provider is responsible for the account, and you have to confirm these service accounts again.

After you restore a backup from before the change, run the command again. In restore mode, run it after `packstation restored`.

### Confirm service accounts

The new provider can use other group names. A group that is responsible for a service account can then be empty, and a user with a token of the account could release their own upload. So an admin has to confirm each service account with a group of the provider as responsible, directly or as a member of a Packstation group. Until then, a release of its files requires the permission [`submissions:release-own`](roles.md#own-uploads), and the policy doesn't release them automatically.

**In the browser,** open **Administration > Service accounts**. Accounts to confirm have the state **Not confirmed**. The page of the account shows the responsible users and groups. **Never seen in a sign-in** means that no user of the new provider with this group has signed in yet. If the group is wrong, select **Edit** and replace it. Then select **Confirm**.

**With the API,** read the responsible users and groups:

```bash
curl -s -H "Authorization: Bearer $token" \
  https://packstation.example.org/api/v1/service-accounts/usr_7Qk2mX9aLr4T/confirmation | jq
```

If they are right, send the `version` from the response:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/service-accounts/usr_7Qk2mX9aLr4T/confirm \
  -d '{"version": "..."}' | jq
```

If the responsible users, groups or members have changed in the meantime, the request returns `409` with `responsible_outdated`. Read them again and repeat the request with the new `version`.

The confirmation applies to files that are uploaded afterwards. Changing the account doesn't confirm it. An account also has to be confirmed if you later make a group from before the change responsible, or add it to a responsible Packstation group, and no user of the new provider with this group has signed in yet.
