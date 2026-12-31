# Service accounts

Create a service account for automation, such as a CI job that uploads files. It uses the API with tokens from Packstation. Requires the `admin` role.

**In the browser,** open **Administration > Service accounts** and select **Add a service account**. On the page of the account, select **New token** and **Assign Role**. **Edit** changes the description and who is responsible. The list shows accounts without a valid token, tokens that end within 14 days, accounts that were not used for 90 days, and accounts that an admin has to [confirm](change-provider.md#confirm-service-accounts).

**With the API:**

1. **Create the account.** `responsible` names the groups or users who look after it. The response contains its `id`.

    ```bash
    curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      https://packstation.example.org/api/v1/service-accounts \
      -d '{"name": "build-server", "responsible": {"groups": ["build-team"]}}' | jq
    ```

2. **Create a token.** Copy `value` from the response. Packstation does not show it again.

    ```bash
    curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      https://packstation.example.org/api/v1/service-accounts/usr_7Qk2mX9aLr4T/tokens \
      -d '{"name": "nightly", "networks": ["10.20.0.0/16"]}' | jq
    ```

    A token is valid for 90 days. Set `expires_at` for another end, at most 365 days from now. An upload that is running when the token expires still finishes, but a running download is cut off. With `networks`, it only works from these addresses. Behind a reverse proxy, this requires [`trustedProxies`](configuration.md#server).

3. **[Grant a role](#grant-a-role)**, for example `submitter`.
4. **Use the token** as `Authorization: Bearer pks_...`.

To replace a token, create a new one, change the job, and then revoke the old one on the page of the account or with `DELETE /api/v1/service-accounts/{id}/tokens/{token}`. To turn off the account, select **Turn off** or send `{"disabled": true}` with `PATCH /api/v1/service-accounts/{id}`. To revoke all tokens at once, send `{"revoke_tokens": true}` the same way. All of this applies from the next request.

If a token is refused, the response is always the same `401`. The log shows the reason and the ID of the token.

**Responsible users** cannot release files of the account without the permission [`submissions:release-own`](roles.md#own-uploads), because these are treated as their own uploads. This also applies to:

- Users who were responsible at the time of the upload.
- Users who are no longer responsible, for example because they left a responsible Packstation group, as long as the account has a valid token from that time. Files that were uploaded until then stay their own uploads.

When you remove a responsible user or group, you can also select **Revoke all tokens**, or add `"revoke_tokens": true` to the request. Jobs fail until you give them a new token. If you keep the old tokens:

- Packstation can't recognize a former responsible user who has another account with a different email address.
- After you remove a group of a provider whose tokens never contain groups, files are treated as own uploads of all users of this provider until the old tokens end.

If a user only leaves a group of your identity provider or LDAP directory, Packstation doesn't notice it, and the page doesn't offer the checkbox. Revoke the tokens in the list, or send `{"revoke_tokens": true}`.

With several identity providers, a single responsible user [without an email address](several-providers.md#users-without-an-email-address) is enough to require the role from the users of all other sources.

> [!IMPORTANT]
> Make every user who has access to a token responsible for the account. A `releaser` who has the token but isn't responsible can upload a file with it and release the same file without a second review.

**Clients of the identity provider.** A job can also use a client ID and secret of your provider. Its tokens usually have no groups, so grant the role to its user ID.

## Grant a role

**In the browser,** open the page of the account and select **Assign Role**.

**With the API,** use the `id` of the [service account](service-accounts.md) as `user_id`:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/grants -d '{"role": "submitter", "user_id": "usr_7Qk2mX9aLr4T"}' | jq
```

You can also add it to a [Packstation group](groups.md#packstation-groups). It is not part of `local:everyone`.

A service account cannot release files or [confirm releases](shipments.md#confirm-releases-after-a-restore). Use an automatic rule in the policy. The roles `releaser`, `security_officer` and `admin` give it all their other permissions, for example to view all files, and to reject and revoke them. For an account that only changes the policy, create a [custom role](roles.md#custom-roles) with only `policy:manage`.

For a client of the identity provider, request `/api/v1/me` with its token to get the `id`.
