# Sign-in

Packstation has no passwords of its own. People sign in at your identity provider, for example Keycloak, Entra ID or Authentik. Every request to the API then carries an access token from that provider, and Packstation reads the user and their groups from it.

## Set up the provider

1. **Register Packstation** as an application or API. Its name becomes the audience of the tokens (`aud`). Do not use an audience that other applications share, because their tokens would then open Packstation too.
2. **Issue access tokens as signed JWTs.** Packstation refuses tokens in any other format.
3. **Add the groups of the user** to the access token, in the claim `groups`. If your provider uses another name, set `auth.oidc.groupsClaim`.
4. **Keep the lifetime short,** for example 10 minutes. A token stays valid until it expires, even after you remove the user at the provider.
5. **Enter the provider** in `packstation.yaml`:

    ```yaml
    auth:
      oidc:
        issuer: https://sso.example.org/realms/main
        apiAudiences: [packstation]
    ```

6. **Check the result.** Request `/api/v1/me` with a token. The answer shows your groups. If `groups` is empty, the claim is missing in the token.

See [Configuration](configuration.md#sign-in) for all settings.

> [!NOTE]
> Entra ID gives a user a different `sub` in every application. Set `auth.oidc.userIdClaim` to `oid` there, otherwise Packstation can take one person for two.

## Connect an LDAP directory

Packstation does not read LDAP itself. Put a provider in between that signs people in with their LDAP account and adds their LDAP groups to the token. Keycloak and [Dex](https://dexidp.io/docs/connectors/ldap/) can do this. If you have no provider yet and only need LDAP, Dex is the smaller one.

With Dex, register a client `packstation`, and list the applications that call the API in its `trustedPeers`. They request the scope `audience:server:client_id:packstation`. See [scripts/dex.yaml](../scripts/dex.yaml) for an example.

## Programs

A program, such as a build job that uploads files, gets its token from the same provider with its own client ID and secret. Its token usually has no groups. Give the role to its user ID instead, see [Roles](roles.md#give-a-role-to-a-program).

## Block a user at once

If an account was stolen, do not wait for its token to expire. Run this on the host:

```bash
packstation block-user ada@example.org
```

Packstation then refuses every request of that user. You can name the user by email, by user ID, or by the user ID of the provider. If several users match, nothing is changed and the command lists them. To let the user in again, run `packstation unblock-user`.

## When the provider is down

Tokens that are still valid keep working, but nobody can get a new one. If you restart Packstation during that time, requests get `503` until the provider has answered once.
