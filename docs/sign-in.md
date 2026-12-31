# Sign-in

Packstation uses an OpenID Connect provider such as Keycloak, Entra ID or Authentik. API requests carry an access token from the provider, and Packstation reads the user and groups from it.

Packstation can also check passwords with an [LDAP directory](ldap.md) such as Active Directory. For users who are in neither of them, use [local users](local-users.md).

## Sign-in with a browser

Users open `/sign-in` and sign in at the provider. The browser then has a session cookie, and the tokens stay on the server.

1. **Set up HTTPS** in Packstation or in a reverse proxy. Browsers do not accept the cookie over plain HTTP. See [TLS](configuration.md#tls).
2. **Register a client** for the authorization code flow at the provider, with exactly this redirect URI. Don't use a wildcard:

    ```text
    https://packstation.example.org/sign-in/callback
    ```

3. **Set the client ID and the public address:**

    ```yaml
    auth:
      oidc:
        clientId: packstation-ui
        clientSecretFile: /etc/packstation/secrets/oidc-client-secret
    ui:
      publicUrl: https://packstation.example.org
    ```

4. **Save the client secret** in this file. With Compose and `podman kube play`, it is `site/secrets/central/oidc-client-secret`.
5. **Give Packstation its own host name.** Browsers send cookies to all ports of a host, so another service there would receive the session cookie.
6. **Check the tokens of this client.** Its access tokens need the audience of Packstation and the groups, and its ID tokens need the claim in `auth.oidc.userIdClaim`.

If a sign-in fails, the page shows a request ID. Search the server log for it to find the reason. If the provider shows an error instead of its sign-in page, check `clientId` and the redirect URI: Packstation doesn't notice this error.

**Refresh tokens.** When the access token expires, Packstation uses a refresh token to get a new one with the current groups of the user. If the provider rejects the request, for example because the user was removed, the session ends. If the provider doesn't issue a refresh token, the user has to sign in again. Most providers need the scope `offline_access`. If yours doesn't support it, change `auth.oidc.scopes`. During an outage of the provider, the session is kept.

**Sign-out** ends the session in Packstation. The user can still be signed in at the provider. If the provider supports it, the next page has the link **Sign out of single sign-on**.

## Provider outage

Valid tokens keep working during an outage. A browser session works until its access token expires. After that, requests return `503` until the provider is back. If Packstation is restarted during the outage, tokens of the provider return `503`, too.

Local users and service accounts do not need the provider. Local users can sign in, and their sessions keep working, also after a restart.
