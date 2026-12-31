# Several identity providers

Use this if your company has several providers, for example one for employees and one for external staff. The provider in `auth.oidc` stays as it is. Add the others to `auth.additionalProviders`:

```yaml
auth:
  oidc:
    issuer: https://sso.example.org/realms/main
    apiAudiences: [packstation]
    clientId: packstation-ui
    name: Example Corp
    everyone: true
  additionalProviders:
    - id: external
      name: External staff
      issuer: https://sso.example.org/realms/external
      apiAudiences: [packstation]
      clientId: packstation-ui
      clientSecretFile: /etc/packstation/secrets/external-secret
      everyone: false
```

> [!NOTE]
> You can also connect the provider of another company. Its admins decide who can sign in there and which groups they are in, so do this only if you trust them. Set `everyone: false`, and give roles only to the groups that need them. For a few people, [local users](local-users.md) are simpler.

1. **Register a client** at the new provider. Its redirect URI ends with the `id`. Enter exactly this URI, without a wildcard. Otherwise a sign-in response for one provider could be sent to another:

    ```text
    https://packstation.example.org/sign-in/callback/external
    ```

2. **Use the group prefix.** Packstation puts the `id` and a colon in front of the group names in the token, so `admins` of this provider is `external:admins` in roles, releases, the policy and `packstation init --admin-group`. For another prefix, set `groupPrefix`, for example to `partner:`.

    Only the provider in `auth.oidc` can have no prefix. Before you replace it with another provider without a prefix, check the roles of groups without a prefix, for example those from `packstation init --admin-group admins`. These roles apply to the provider's groups with the same names.
3. **Set `everyone` for each provider.** Without it, Packstation doesn't start. `everyone: true` keeps the users of your first provider in `local:everyone`, with its roles and the files released to it. With `everyone: false`, the users of a provider don't get them.
4. **Check the [policy](policy.md#several-identity-providers).** With several providers, automatic releases need a rule for certain groups.
5. **Restart Packstation.** The sign-in page has a button for each provider with a `clientId`. A link to `/sign-in?provider=external` skips the page. `default` is the ID of `auth.oidc`.

After the restart, you can grant roles to groups such as `external:uploaders`, also before the first user signs in. Before the restart, the provider isn't registered in Packstation yet, and a role for one of its groups would block the prefix. Only `packstation init --admin-group` can run earlier.

**The prefix is final** after the first sign-in at the provider or the first role for one of its groups, also if one of its groups only appears in the policy. In `auth.oidc`, an empty prefix is final, too. Before that, you can correct it in the configuration. Stop the server first, because a sign-in at a server with the old configuration disables the provider.

**If you change the `id` later,** set `groupPrefix` to the old prefix, and register the new redirect URI. If you move the provider in `auth.oidc` to the list, keep its prefix too. If it has none, it has to stay there.

**The issuer is final** after the first sign-in. A new one needs [`packstation move-sign-in`](change-provider.md#change-the-address-of-the-provider).

If the issuer or the prefix doesn't match the database, or if Packstation already has groups with the prefix of a new provider, users of this provider can't sign in. The log shows the reason and the expected value. All other users can still work.

**If you remove a provider** from the configuration, its users can't sign in, and their sessions and tokens don't work. Files that they uploaded can only be released with the permission [`submissions:release-own`](roles.md#own-uploads). When you add the provider again, everything works as before, including sessions that haven't expired.

**An outage** of one provider doesn't affect the others.

**Users can have the same name or username** at two providers. With several providers, or a provider and an LDAP directory, the pages show the `name` of the source next to each user. They show the issuer if `name` isn't set or the provider isn't configured any more. The API returns the issuer in `source`.

## Users with accounts at several providers

Each account has its own roles and files. Accounts with the [same email address](local-users.md#accounts-of-the-same-person) are treated as the same person for own uploads.

### Users without an email address

With several providers, Packstation can't check whether a user without an email address also has an account somewhere else. If such an account uploads a file and an account from another source releases it, or the other way around, it is treated as an own upload, so the release requires the permission [`submissions:release-own`](roles.md#own-uploads). Local users are a source too: enter an [email address](local-users.md#accounts-of-the-same-person) for each of them.

This doesn't apply to a source where the releaser also has an account with the same current email address. This check is only reliable if users can't set any email address they like at the provider.

If the users of a provider have no other account in Packstation, set `withoutEmail: separate` for it.

> [!WARNING]
> With `withoutEmail: separate`, a user with a second account and no email address can upload a file with one and release it with the other.
