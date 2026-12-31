# Sign-in

Packstation uses an OpenID Connect provider such as Keycloak, Entra ID or Authentik. API requests carry an access token from the provider, and Packstation reads the user and groups from it.

Packstation can also check passwords with an [LDAP directory](ldap.md) such as Active Directory. For users who are in neither of them, use [local users](local-users.md).

## Which sign-in should I use?

If you have an identity provider, use OpenID Connect.

| | OpenID Connect | LDAP | Local users |
|---|---|---|---|
| Use it when | You have an identity provider such as Keycloak, Entra ID or Authentik | Your users are in Active Directory or another LDAP server, and no identity provider is connected to it | A user is in neither, for example an external partner, or you have no identity provider |
| Second factor | If the provider requires it. Packstation doesn't check it | No | Always, a code from an authenticator app |
| Password | Stays at the provider | Packstation sends it to the directory and doesn't store it | Packstation stores only its hash |
| Own API access | Yes, with an access token from the provider | No, use a service account | No, use a service account |
| A user leaves | Block the user. Without a block: browser access ends when the access token expires and the provider rejects the refresh (12 hours at the latest, see [`auth.session.max`](configuration.md#sign-in)), API access when the token expires | Block the user. Without a block, access ends after about 5 minutes, or up to 1 hour during an outage of the directory | Block the user. Access doesn't end without a block |
| Several at once | Several providers | One directory | Any number of users |

You can combine all three.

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
