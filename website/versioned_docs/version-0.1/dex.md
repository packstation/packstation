# Dex

Follow the steps for [OpenID Connect](openid-connect.md). With Dex, also note:

- Add `groups` and `audience:server:client_id:packstation` to `auth.oidc.scopes`.
- Dex keeps one refresh token for each user and client. If a user signs in with a second browser, the session in the first browser ends when its access token expires. Its lifetime is `expiry.idTokens` in Dex, 24 hours by default. With a short lifetime, these users have to sign in again more often.
- If users sign in with passwords that Dex stores itself, use PostgreSQL as the storage of Dex. With SQLite, Dex [stops responding](https://github.com/dexidp/dex/issues/4209) when a token is refreshed.
