# OpenID Connect

Connect an identity provider that supports OpenID Connect. For the settings in the provider, see [Keycloak](keycloak.md), [Entra ID](entra-id.md) or [Dex](dex.md).

1. **Register Packstation** as an application or API with its own audience (`aud`). If other applications share the audience, their tokens are valid for Packstation too.
2. **Issue access tokens as signed JWTs.** Opaque tokens are not supported.
3. **Add the groups of the user** to the access token, in the claim `groups`. For another claim, set `auth.oidc.groupsClaim`. Configure the provider to always send the claim, with an empty list for a user or client without groups. See [Tokens without groups](#tokens-without-groups).

    Packstation identifies a group only by its name in the token. Make sure that two different groups never have the same name there, otherwise the members of one get the roles and files of the other.

    Use groups that are made only for Packstation, for example `packstation-admins` and `packstation-releasers`, and grant the roles to the same names. The group of a department can be renamed, for example after a reorganization.

    If you rename a group at the provider, its members lose its roles and files in Packstation. Grant the roles to the new name, and remove those of the old name. Otherwise a group that gets the old name later has them. It can also download the files that were released to the old name.
4. **Use a short token lifetime,** for example 10 minutes. Tokens stay valid until they expire, even if the user is removed at the provider.
5. **Configure the provider** in `packstation.yaml`:

    ```yaml
    auth:
      oidc:
        issuer: https://sso.example.org/realms/main
        apiAudiences: [packstation]
    ```

6. **Add the claims** `preferred_username`, `name` and `email` to the access token, if they are missing. Packstation shows the username and the name so that people can be found and told apart. They give no rights, because they can change and be given to somebody else.

    If a provider sends no `preferred_username`, Packstation shows the part of the email address before the `@`, for example `ada`. If another user of this provider has it already, it shows `ada@e***.org` instead of `ada@example.org`.
7. **Check the result.** Request `/api/v1/me` with a token. If `groups` is empty, the token does not contain the claim.

See [Configuration](configuration.md#sign-in) for all settings.

> [!NOTE]
> For Entra ID, set `auth.oidc.userIdClaim` to `oid`. Its `sub` claim is different in every application.

Choose `issuer` and `userIdClaim` before the first sign-in:

- **After a change of `userIdClaim`,** each user gets a new account at the next sign-in. Roles granted to a group still apply. Grant roles to single users again, and block users again who were blocked. Files that were uploaded with the old accounts can only be released with the permission [`submissions:release-own`](roles.md#own-uploads).
- **After a change of `issuer`,** users of the provider can't sign in, and the log shows both issuers. Local users and service accounts still work. If it's the same provider with a new URL, [move the users](change-provider.md#change-the-address-of-the-provider). For another provider, see [Change to another provider](change-provider.md#change-to-another-provider).

## Tokens without groups

If a token does not contain the groups claim, the user's groups at the provider are unknown. The user gets no rights from groups of the provider, but the restrictions for those groups still apply:

- Files of a service account are treated as the user's own uploads if a group of the provider is responsible for the account. This also applies to a group of Packstation with a group of the provider as a member.
- A file that the user uploads is not released automatically if a policy rule for certain uploaders could prevent it. It waits in **Shipments**, and its page shows **Groups of the uploader unknown**. The page also shows this if the file waits anyway and a `deny` rule could apply.

An empty list means that the user is in no group of the provider, so these restrictions do not apply.
