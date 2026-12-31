# Entra ID

Follow the steps for [OpenID Connect](openid-connect.md), with these settings in Entra ID:

- Add a scope of your own API to `auth.oidc.scopes`, for example `api://packstation/access`. Entra ID then issues the access token for Packstation. See [Scopes](https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc).
- Under **Token configuration > Add groups claim**, select **Groups assigned to the application**, and assign the groups that you use in Packstation. If a user is in more than 200 groups, Entra ID [omits the groups claim](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference#groups-overage-claim). The user then has no roles from groups, and their groups are [unknown](openid-connect.md#tokens-without-groups).

    Users must be direct members of an assigned group, because Entra ID ignores nested groups with this option. Assigning groups requires a P1 license.
