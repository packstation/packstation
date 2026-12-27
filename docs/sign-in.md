# Sign-in

Packstation uses an OpenID Connect provider such as Keycloak, Entra ID or Authentik. API requests carry an access token from the provider, and Packstation reads the user and groups from it.

## Set up the provider

1. **Register Packstation** as an application or API with its own audience (`aud`). If other applications share the audience, their tokens are valid for Packstation too.
2. **Issue access tokens as signed JWTs.** Opaque tokens are not supported.
3. **Add the groups of the user** to the access token, in the claim `groups`. For another claim, set `auth.oidc.groupsClaim`.
4. **Use a short token lifetime,** for example 10 minutes. Tokens stay valid until they expire, even if the user is removed at the provider.
5. **Configure the provider** in `packstation.yaml`:

    ```yaml
    auth:
      oidc:
        issuer: https://sso.example.org/realms/main
        apiAudiences: [packstation]
    ```

6. **Check the result.** Request `/api/v1/me` with a token. If `groups` is empty, the token does not contain the claim.

See [Configuration](configuration.md#sign-in) for all settings.

> [!NOTE]
> For Entra ID, set `auth.oidc.userIdClaim` to `oid`. Its `sub` claim is different in every application.

## LDAP

Packstation does not connect to LDAP directly. Use a provider that supports it, such as Keycloak or [Dex](https://dexidp.io/docs/connectors/ldap/). If you only need LDAP, Dex is the smaller option.

With Dex, register a client `packstation` and add the clients that call the API to its `trustedPeers`. They request the scope `audience:server:client_id:packstation`. See [scripts/dex.yaml](../scripts/dex.yaml) for an example.

## Service accounts

Service accounts, such as a CI job that uploads files, use a client ID and secret of the same provider. Their tokens usually have no groups, so grant the role to the user ID. See [Roles](roles.md#grant-a-role-to-a-service-account).

## Block a user

To revoke access before the token expires, run on the host:

```bash
packstation block-user ada@example.org
```

The user can be an email address, a Packstation user ID, or the user ID of the provider. A Packstation user ID always takes precedence. If an email address or provider ID matches several users, the command lists them and changes nothing. Use `packstation unblock-user` to restore access.

## Provider outage

Valid tokens keep working during an outage. If Packstation is restarted while the provider is down, API requests return `503` until the provider is back.
