# Keycloak

Create a client scope that adds the audience and the groups to the tokens, and a client that uses it. The names are those of the admin console in Keycloak 26.8. Select your realm first.

1. **Create the scope.** Open **Client scopes > Create client scope**, enter the name `packstation`, and select **Save**.
2. **Add the audience.** On the tab **Mappers** of the scope, select **Configure a new mapper > Audience**. Enter a name, and set **Included Custom Audience** to `packstation`, the value in `auth.oidc.apiAudiences`.
3. **Add the groups.** Back on the tab **Mappers**, select **Add mapper > By configuration > Group Membership**. Enter a name, set **Token Claim Name** to `groups`, and leave **Full group path** on.

    Group names in Packstation then start with a slash, for example `/finance`. Use these names in roles, releases and the policy.

    Turn off **Full group path** only if your realm has no subgroups. Without it, `/finance/admins` and `/admins` have the same name `admins` in the token, so the members of both get the same roles in Packstation.

4. **Create the client.** Open **Clients > Create client**, and enter the client ID `packstation-ui`. On the next page, turn on **Client authentication**. Without it, the client has no secret. Under **Valid redirect URIs**, enter the redirect URI from [Sign-in with a browser](sign-in.md#sign-in-with-a-browser).
5. **Add the scope to the client.** On its tab **Client scopes**, select **Add client scope**, choose `packstation`, and select **Add > Default**. Do the same for every other client that calls the API.
6. **Save the client secret** from the tab **Credentials** in the file for `auth.oidc.clientSecretFile`.
7. **Remove `offline_access`** from the scopes. With it, Keycloak issues an offline token, which [stays valid after the user signs out](https://www.keycloak.org/docs/latest/server_admin/index.html#offline-access) at Keycloak.

    ```yaml
    auth:
      oidc:
        scopes: [openid, profile, email]
    ```

8. **Check a token.** On the tab **Client scopes** of the client, open **Evaluate**, select a user, and open **Generated access token**. `aud` has to contain `packstation`, and `groups` the groups of the user.
9. **Assign the first admin** with the name of the group in the token:

    ```bash
    packstation init --admin-group /packstation-admins
    ```

    If Packstation is already set up, use `packstation grant --role admin --group /packstation-admins`.

Also note:

- Keycloak omits the groups claim for users without any group. Packstation then treats their groups as [unknown](openid-connect.md#tokens-without-groups). Add these users to a group to avoid this.
- If Keycloak gets its users from LDAP, keep "Import users" turned on. Without it, the user ID contains the username, so a new user with the username of a former one gets the same account in Packstation.
- If Keycloak gets its users from LDAP, set **Cache policy** of the LDAP provider to `MAX_LIFESPAN` and **Max lifespan** to `300000` ms (5 minutes). With the default policy, Keycloak can miss that a user was deleted, disabled or removed from a group in the directory. The user then keeps their access, and a removed group stays even after a new sign-in.
- To turn on **Full group path** later, first run `packstation grant --role admin --group` with the new name of your admin group. Then turn it on, and replace the old names in roles, limits, Packstation groups, service accounts and the policy. Files that were released to an old name have to be released again.
