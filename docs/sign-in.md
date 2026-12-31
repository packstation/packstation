# Sign-in

Packstation uses an OpenID Connect provider such as Keycloak, Entra ID or Authentik. API requests carry an access token from the provider, and Packstation reads the user and groups from it.

Packstation can also check passwords with an [LDAP directory](#ldap) such as Active Directory. For users who are in neither of them, use [local users](#local-users).

## Set up the provider

For the steps in the admin console of Keycloak, see [Keycloak](#notes-for-some-providers).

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
- **After a change of `issuer`,** users of the provider can't sign in, and the log shows both issuers. Local users and service accounts still work. If it's the same provider with a new URL, [move the users](#change-the-address-of-the-provider). For another provider, see [Change to another provider](#change-to-another-provider).

### Tokens without groups

If a token does not contain the groups claim, the user's groups at the provider are unknown. The user gets no rights from groups of the provider, but the restrictions for those groups still apply:

- Files of a service account count as own uploads of the user if a group of the provider is responsible for the account. This also applies to a group of Packstation with a group of the provider as a member.
- A file that the user uploads is not released automatically if a policy rule for certain uploaders could prevent it. It waits in **Shipments**, and its page shows **Groups of the uploader unknown**. The page also shows this if the file waits anyway and a `deny` rule could apply.

An empty list means that the user is in no group of the provider, so these restrictions do not apply.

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

### Notes for some providers

**Dex**

- Add `groups` and `audience:server:client_id:packstation` to `auth.oidc.scopes`.
- Dex keeps one refresh token for each user and client. If a user signs in with a second browser, the session in the first one ends when its access token expires. Its lifetime is `expiry.idTokens` in Dex, 24 hours by default. With a short lifetime, these users have to sign in again more often.
- If users sign in with passwords that Dex stores itself, use PostgreSQL as the storage of Dex. With SQLite, Dex [stops responding](https://github.com/dexidp/dex/issues/4209) when a token is refreshed.

**Keycloak**

Create a client scope that adds the audience and the groups to the tokens, and a client that uses it. The names are those of the admin console in Keycloak 26.8. Select your realm first.

1. **Create the scope.** Open **Client scopes > Create client scope**, enter the name `packstation`, and select **Save**.
2. **Add the audience.** On the tab **Mappers** of the scope, select **Configure a new mapper > Audience**. Enter a name, and set **Included Custom Audience** to `packstation`, the value in `auth.oidc.apiAudiences`.
3. **Add the groups.** Back on the tab **Mappers**, select **Add mapper > By configuration > Group Membership**. Enter a name, set **Token Claim Name** to `groups`, and leave **Full group path** on.

    Group names in Packstation then start with a slash, for example `/finance`. Use these names in roles, releases and the policy.

    Turn off **Full group path** only if your realm has no subgroups. Without it, `/finance/admins` and `/admins` have the same name `admins` in the token, so the members of both get the same roles in Packstation.

4. **Create the client.** Open **Clients > Create client**, and enter the client ID `packstation-ui`. On the next page, turn on **Client authentication**. Without it, the client has no secret. Under **Valid redirect URIs**, enter the redirect URI from [Sign-in with a browser](#sign-in-with-a-browser).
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

- Keycloak omits the groups claim for users without any group. Packstation then treats their groups as [unknown](#tokens-without-groups). Add these users to a group to avoid this.
- If Keycloak gets its users from LDAP, keep "Import users" turned on. Without it, the user ID contains the username, so a new user with the username of a former one gets the same account in Packstation.
- If Keycloak gets its users from LDAP, set **Cache policy** of the LDAP provider to `MAX_LIFESPAN` and **Max lifespan** to `300000` ms (5 minutes). With the default policy, Keycloak can miss that a user was deleted, disabled or removed from a group in the directory. The user then keeps their access, and a removed group stays even after a new sign-in.
- To turn on **Full group path** later, first run `packstation grant --role admin --group` with the new name of your admin group. Then turn it on, and replace the old names in roles, limits, Packstation groups, service accounts and the policy. Files that were released to an old name have to be released again.

**Entra ID**

- Add a scope of your own API to `auth.oidc.scopes`, for example `api://packstation/access`. Entra ID then issues the access token for Packstation. See [Scopes](https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc).
- Under **Token configuration > Add groups claim**, select **Groups assigned to the application**, and assign the groups that you use in Packstation. If a user is in more than 200 groups, Entra ID [omits the groups claim](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference#groups-overage-claim). The user then has no roles from groups, and their groups are [unknown](#tokens-without-groups).

    Users must be direct members of an assigned group, because Entra ID ignores nested groups with this option. Assigning groups requires a P1 license.

## Several identity providers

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
> You can also connect the provider of another company. Its admins decide who can sign in there and which groups they are in, so do this only if you trust them. Set `everyone: false`, and give roles only to the groups that need them. For a few people, [local users](#local-users) are simpler.

1. **Register a client** at the new provider. Its redirect URI ends with the `id`. Enter exactly this one, without a wildcard. Otherwise a sign-in response for one provider could be sent to another:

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

**The issuer is final** after the first sign-in. A new one needs [`packstation move-sign-in`](#change-the-address-of-the-provider).

If the issuer or the prefix doesn't match the database, or if Packstation already has groups with the prefix of a new provider, users of this provider can't sign in. The log shows the reason and the expected value. All other users can still work.

**If you remove a provider** from the configuration, its users can't sign in, and their sessions and tokens don't work. Files that they uploaded can only be released with the permission [`submissions:release-own`](roles.md#own-uploads). When you add the provider again, everything works as before, including sessions that haven't expired.

**An outage** of one provider doesn't affect the others.

**Users can have the same name or username** at two providers. With several providers, or a provider and an LDAP directory, the pages show the `name` of the source next to each user. They show the issuer if `name` isn't set or the provider isn't configured any more. The API returns the issuer in `source`.

### Users with accounts at several providers

Each account has its own roles and files. Accounts with the [same email address](#accounts-of-the-same-person) count as one person for own uploads.

#### Users without an email address

With several providers, Packstation can't check whether a user without an email address also has an account somewhere else. If such an account uploads a file and an account from another source releases it, or the other way around, it counts as an own upload, so the release requires the permission [`submissions:release-own`](roles.md#own-uploads). Local users are a source too: enter an [email address](#accounts-of-the-same-person) for each of them.

This doesn't apply to a source where the releaser also has an account with the same current email address. This check is only reliable if users can't set any email address they like at the provider.

If the users of a provider have no other account in Packstation, set `withoutEmail: separate` for it.

> [!WARNING]
> With `withoutEmail: separate`, a user with a second account and no email address can upload a file with one and release it with the other.

## LDAP

Users sign in with their username and password from Active Directory, OpenLDAP or another LDAP server. Packstation reads users and groups with a search account, and never writes to the directory.

If you already have an identity provider that uses the directory, connect the provider instead. It can require a second factor, and Packstation never gets the passwords. Users of the directory can only sign in with a browser. For the API, use a [service account](#service-accounts).

### Connect the directory

1. **Set up HTTPS** and a separate host name for Packstation, as for [sign-in with a browser](#sign-in-with-a-browser). Packstation also needs its own certificate in [`tls`](configuration.md#server), or `trustedProxies` if a reverse proxy handles HTTPS.
2. **Create a search account** in the directory that can only read users and groups. See [Rights of the search account](#rights-of-the-search-account). Give it a long random password, because Packstation stores a small part of its hash after the directory refuses it.
3. **Save the password** in a file that only Packstation can read. With Compose and `podman kube play`, it is `site/secrets/central/ldap-password`.
4. **Configure Packstation** in `packstation.yaml`:

    ```yaml
    auth:
      ldap:
        type: activeDirectory
        addresses: [ldaps://dc1.example.org, ldaps://dc2.example.org]
        searchAccount: packstation@example.org
        searchPasswordFile: /etc/packstation/secrets/ldap-password
        baseDn: dc=example,dc=org
    ui:
      publicUrl: https://packstation.example.org
    ```

    For OpenLDAP, use `type: other` and the DN of the search account, for example `cn=packstation,dc=example,dc=org`. See [LDAP directory](configuration.md#ldap-directory) for all settings.

5. **Trust the CA** of the LDAP servers if it is a [private one](configuration.md#trust-a-private-ca). Packstation only connects with TLS and always checks the certificate.
6. **Assign the first admin.** Use `ldap:` and the permanent ID of a group:

    ```bash
    packstation init --admin-group ldap:S-1-5-21-1004336348-1177238915-682003330-1105
    ```

    If Packstation is already set up, use `packstation grant --role admin --group` with the same ID.

7. **Start Packstation.** The log shows `users of the LDAP directory can sign in`. Otherwise it shows the reason, and Packstation tries again every 30 seconds. Until the directory has answered once, the sign-in page shows that sign-in with it is unavailable.
8. **Check a user** with the [test](#check-the-directory) before you announce the sign-in.

To find the ID of a group:

- **Active Directory:** `(Get-ADGroup "Packstation Admins").SID.Value` in PowerShell.
- **OpenLDAP:** the attribute `entryUUID`, for example with `ldapsearch ... '(cn=packstation-admins)' entryUUID`.

### Rights of the search account

**Active Directory:** by default, every account of the domain has the required rights. If your domain removed **Authenticated Users** from the group **Pre-Windows 2000 Compatible Access**, grant them to the search account. In a command prompt of a domain admin:

```bat
dsacls "DC=example,DC=org" /I:S /G "EXAMPLE\packstation:RP;tokenGroups;user" "EXAMPLE\packstation:RP;userAccountControl;user" "EXAMPLE\packstation:RP;accountExpires;user" "EXAMPLE\packstation:RP;pwdLastSet;user" "EXAMPLE\packstation:RP;msDS-ResultantPSO;user"
```

Without the first three, users can't sign in, and the [test](#check-the-directory) shows the missing attribute. The other two cause no error:

- Without `pwdLastSet`, sessions continue after a password change.
- Without `msDS-ResultantPSO`, Packstation doesn't detect users with their own password policy, so wrong passwords can lock their accounts.

Domain admins and members of other [protected groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory) don't inherit these rights, so they can't sign in this way.

**OpenLDAP:** the account must be able to read `entryUUID`, the username, `cn`, the email address and the members of groups. With the overlay `ppolicy`, it also needs `pwdChangedTime`, `pwdReset` and `pwdPolicySubentry`. If they are hidden, Packstation shows no error: sessions continue after a password change, and users who have to change their password can sign in.

### Check the directory

Open **Administration > Sign-in** to check whether the directory answers and which settings it uses.

To find out why somebody can't sign in, select the directory and enter the username under **Test**. The page shows:

- **State:** everything that prevents the sign-in. **Active** means that the user can sign in with the correct password.
- **Groups:** the groups of the user with their roles. **Group not added** means that the group has no effect until you add it in **Administration > Groups**. If a group is missing, see [Groups of the directory](#groups-of-the-directory).

The test doesn't need the password, and it doesn't count as a sign-in.

#### With the API

Both requests require the `admin` role.

**State:** `GET /api/v1/sign-in-sources` lists all identity providers and the directory with their settings. If `state` isn't `in_use`, `reason` contains the cause, for example `no_answer` or `search_account`.

**Test:** `POST /api/v1/directory-test` looks up a username:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/directory-test -d '{"source": "default", "username": "ada"}' | jq
```

- `problems` lists everything that prevents the sign-in, for example `disabled` or `blocked`. If it is empty, the user can sign in with the correct password, unless `failed_sign_ins` shows too many wrong ones.
- `groups` contains the groups of the user with their roles.
- `422` means that the directory has no such user, several entries have this username, or the search account can't read an attribute or the groups. The message shows the reason. If the user exists, check `baseDn` and `userFilter`.

### Groups of the directory

Groups count with their members and nested groups. Packstation identifies them by their permanent ID, so roles still apply after a group is renamed.

Before you can grant a role to a group, an admin has to add it in **Administration > Groups** or with the API. See [Groups of an LDAP directory](roles.md#groups-of-an-ldap-directory). `packstation init` and `packstation grant` add the group themselves. If its name is already used in Packstation, choose another one with `--group-name`. The name in Packstation doesn't change if the group is renamed in the directory.

Which groups count depends on the type of the directory:

- **Active Directory:** security groups of the domain. Built-in groups, distribution groups and groups of other domains don't count. `groupBaseDn` only limits the groups that an admin can find and add.
- **Other servers:** groups in `groupBaseDn` that match `groupFilter`. If an excluded group is a member of another group, its users aren't members of that group either.

### Changes in the directory

Packstation reads users and their groups again every 5 minutes while they use it. When a user is removed or disabled, expires, or changes the password, their sessions end.

Once a day, Packstation also checks each user who is responsible for a [service account](#service-accounts) with a valid token, even if the user doesn't use Packstation any more. This doesn't include members of a responsible group.

- **Disabled users:** only Active Directory has a common attribute for them. For other servers, exclude them with `userFilter`, for example `(!(employeeType=disabled))`.
- **Changed passwords:** with OpenLDAP, this needs the overlay `ppolicy`. Without it, sessions continue after a password change.
- **Several domain controllers:** a change can take some minutes to reach all of them.
- **Outage:** users can't sign in. Open sessions use the last known groups for up to one hour. After that, requests return `503` with the code `directory_unavailable` until the directory responds again.

### Account lockout

Packstation sends only a few wrong passwords per user to the directory, so that an attacker can't lock accounts with it. After that, sign-in is blocked for this user until the failed attempts expire. A browser in which the user has signed in before has an attempt of its own.

With Active Directory, you normally don't need `failedSignIns`. Packstation reads the lockout policy of the domain and stays below its threshold. OpenLDAP doesn't provide its policy this way. If yours locks accounts after 3 or fewer wrong passwords, or counts them for longer than an hour, change [`failedSignIns`](configuration.md#ldap-directory). If yours doesn't lock accounts, `failedSignIns.max` can be higher, for example 10.

If a user is blocked by failed sign-ins, the page of the user in **Administration > Users** shows it, and an admin can select **Reset** there. In the API, it is `DELETE /api/v1/users/{id}/failed-sign-ins`.

A user who has never signed in isn't listed in **Users**. [Look up the username](#check-the-directory) in **Administration > Sign-in** and select **Reset** there. In the API, send the `id` from the test to `POST /api/v1/directory-test/reset-failed-sign-ins`.

After a reset, the user can sign in again. If they have tried 5 times or more, they may still have to wait up to 15 minutes. With a different browser in another network, for example a phone with mobile data, they can sign in immediately. If they enter a wrong password again, the page can still show the old waiting time, but the next attempt counts.

> [!IMPORTANT]
> Wrong passwords at Packstation can still lock an account in Active Directory that has its own password policy, if this policy has a threshold of 1 or 2, or counts wrong passwords for longer than the domain.

### If the search account is refused

Packstation sends a refused password only once, so that it doesn't lock the search account. The log shows `the directory refuses the search account` and the time of the next attempt.

- **Wrong password:** correct the file. Packstation picks up the change within 30 seconds. If users still can't sign in after a minute, run `packstation retry-search-account` [on the host](backup.md#commands): Packstation can rarely take the new password for the refused one.
- **Expired password:** set a new one in the directory, then correct the file. The log shows the same message for it.
- **Locked or disabled account:** unlock it in the directory, then run this [on the host](backup.md#commands). Packstation tries the same password once more:

    ```bash
    packstation retry-search-account
    ```

- **Wrong address:** correct it, restart Packstation, then run `packstation retry-search-account`.

### Replace the directory

Packstation reads the ID of the directory at the start. If all addresses belong to another directory than before, the log shows a warning. The new directory takes over at its first sign-in. Its users get new accounts, and the roles of the previous users and groups don't apply to them.

If the new directory is a copy with the same IDs, move the users before the first sign-in, and restart Packstation. Use the two IDs from the log:

```bash
packstation move-sign-in OLD NEW
```

Until then, users can't sign in, and the [test](#check-the-directory) shows `directory_copy`.

If the test shows `previous_directory_group`, the user is in a group that belongs to the previous directory. Remove the user from the group, or exclude the group with `groupBaseDn` or `groupFilter`. The user can't sign in before that.

### Known limitations

- **No second factor.** If you need one, use an identity provider that is connected to the directory.
- **Usernames can be guessed if the directory is slow.** Packstation responds to all failed sign-ins after 2 seconds. If the directory needs longer to check a password, the response for an existing username takes longer.

## Local users

Local users sign in with a username and a password, then with a code from an authenticator app. Use them for external partners, or to run Packstation without an identity provider. They are turned off by default. External partners who can upload files can also [find your users and groups](uploads.md#find-users-and-groups).

If an identity provider is configured too, the sign-in page has both: a button for each provider and a form for local users. With an [LDAP directory](#ldap), users select the directory or **Local user** above the form.

If you have an identity provider, use it for everyone who has an account there. Local users have to be blocked in Packstation when they leave. See [When a user leaves](#when-a-user-leaves).

### Turn on local users

1. **Set up HTTPS** and a separate host name for Packstation, as for [sign-in with a browser](#sign-in-with-a-browser).
2. **Configure Packstation:**

    ```yaml
    auth:
      local:
        enabled: true
    ui:
      publicUrl: https://packstation.example.org
    ```

    To run without an identity provider, leave out `auth.oidc`.

    Packstation also needs its own certificate in [`tls`](configuration.md#server), or `trustedProxies` if a reverse proxy handles HTTPS. Otherwise it does not start: all users would share the address of the proxy, and failed sign-ins of one user would block the others.

3. **Back up the key,** but not together with the database. Packstation encrypts the secrets of the authenticator apps with it. `packstation init` creates it as `local.key` in [`keysDir`](configuration.md#internal-port).

    To use your own key, or without `keysDir`, create it with `openssl rand -base64 32` and set [`auth.local.keyFile`](configuration.md#sign-in).

#### If the key is lost

Packstation does not start without the key. If you have no backup:

1. Run `packstation setup-code` for each local user. `packstation ca create` lists the names.
2. Create a new key with `packstation ca create`.
3. Start Packstation, and give each user the new setup code.

### Create a local user

Requires the `admin` role.

**In the browser,** open **Administration > Users** and select **Add a local user**.

**With the API:**

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/local-users \
  -d '{"username": "jane", "name": "Jane Doe"}' | jq
```

Both show a setup code once. Give it to the user in person or by phone. It is valid for 3 days and works once. With it, the user sets up the account:

1. Select **I have a setup code** on the sign-in page, or open `https://packstation.example.org/setup`, and enter the setup code.
2. Choose a password.
3. Scan the QR code with an authenticator app, or type the key into the app.
4. Enter the code from the app and select **Finish**.

Then the user signs in with the next code of the app. It shows a new one every 30 seconds, and each code works only once. If the page is reloaded before **Finish**, the QR code changes and has to be scanned again.

A password needs 12 to 128 characters. Packstation rejects common passwords. A password also can't contain the username, unless the username is shorter than 3 characters.

A new user has no role. [Grant one](roles.md), or add the user to a [group of Packstation](roles.md#packstation-groups). A username cannot be changed or used again.

### First admin without an identity provider

Run this [on the host](backup.md#commands) instead of `packstation init --admin-group`:

```bash
packstation init --admin-user jane
```

It prints the user ID and the setup code. [Set up the account](#create-a-local-user) with it.

If you also have an account at an identity provider, add `--admin-email` with the same address, so that both accounts [count as one person](#accounts-of-the-same-person). If the address belongs to a blocked account, the command fails and changes nothing.

### Lost phone or forgotten password

Open the user in **Administration > Users** and select **New setup code**, or use `POST /api/v1/local-users/{id}/setup-code`. If no admin can sign in, run this [on the host](backup.md#commands):

```bash
packstation setup-code jane
```

The old password and app stop working at once. All sessions of the user end, and so do requests that are still running.

### Accounts of the same person

Each account has its own roles and groups, and a block applies to one account. Accounts with the same email address count as one person only for these two rules:

- **Own uploads:** if one of them uploads a file, releasing it with another one requires the permission [`submissions:release-own`](roles.md#own-uploads).
- **[Releases to the releaser](policy.md#releases-to-the-releaser):** if one of them releases a file, another one can't receive it, unless the policy allows it.

Upper and lower case don't matter, and earlier addresses of an account count too.

If a local user also has an account at your identity provider, enter the same address under **Email** when you create or edit the user. In the API, it is `email`. Packstation doesn't recognize accounts with different addresses as the same person.

> [!IMPORTANT]
> With a single identity provider, a missing address isn't checked. If you keep a local user for emergencies, enter the address of your other account there. If your provider sends no email addresses, give only one of the two accounts a role that can release files. The other account then doesn't count as the releaser, so it can receive files that the first one released.

The page of a user lists the other accounts under **Same email address**. In the API, `GET /api/v1/users/{id}/access` returns up to 20 of them in `other_accounts`, and `more_accounts` is `true` if there are more. All users of a shared mailbox count as the same person.

To find out which addresses count for a user, open the page of the user: **Earlier addresses** lists all except the current one. In the API, they are in `earlier_emails`. When a user of the identity provider signs in with a new address, the audit log has the event `user.add_email`. For local users, it is `local_user.update`.

### Failed sign-ins

After 5 failed attempts for a username from one network, the user has to wait 5 seconds. Each further attempt doubles the time, up to 15 minutes. An IPv6 network is a `/64`. After 50 failed attempts from all networks together, the wait applies to all networks. After 100 failed attempts from one network for any usernames, it applies to all users on that network.

Failed attempts expire after one hour without a new one. For a username with 5 or more attempts from all networks together, they expire after 24 hours. A restart of Packstation also resets them.

**Known browsers.** After a sign-in or a finished setup, Packstation stores the cookie `__Host-packstation-known` in the browser for one year. Failed attempts from other browsers do not affect a browser with this cookie. It has its own 5 attempts before it has to wait. The cookie does not replace the password or the code.

If a user is locked out on a new device because another client keeps guessing the password, create a [new setup code](#lost-phone-or-forgotten-password). After the setup, the device is known.

The sign-in page shows how long the user has to wait, but not the reason for the failure. The reason is in the server log and, if the username exists, in the audit events.

## Service accounts

Create a service account for automation, such as a CI job that uploads files. It uses the API with tokens from Packstation. Requires the `admin` role.

**In the browser,** open **Administration > Service accounts** and select **Add a service account**. On the page of the account, select **New token** and **Assign Role**. **Edit** changes the description and who is responsible. The list shows accounts without a valid token, tokens that end within 14 days, accounts that were not used for 90 days, and accounts that an admin has to [confirm](#confirm-service-accounts).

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

3. **[Grant a role](roles.md#grant-a-role-to-a-service-account)**, for example `submitter`.
4. **Use the token** as `Authorization: Bearer pks_...`.

To replace a token, create a new one, change the job, and then revoke the old one on the page of the account or with `DELETE /api/v1/service-accounts/{id}/tokens/{token}`. To turn off the account, select **Turn off** or send `{"disabled": true}` with `PATCH /api/v1/service-accounts/{id}`. To revoke all tokens at once, send `{"revoke_tokens": true}` the same way. All of this applies from the next request.

If a token is refused, the response is always the same `401`. The log shows the reason and the ID of the token.

**Responsible users** cannot release files of the account without the permission [`submissions:release-own`](roles.md#own-uploads), because these count as their own uploads. This also applies to:

- Users who were responsible at the time of the upload.
- Users who are no longer responsible, as long as the account has a valid token from that time. Files that were uploaded until then stay their own uploads. Leaving a responsible Packstation group counts too.

When you remove a responsible user or group, you can also select **Revoke all tokens**, or add `"revoke_tokens": true` to the request. Jobs fail until you give them a new token. If you keep the old tokens:

- Packstation can't recognize a former responsible user who has another account with a different email address.
- After you remove a group of a provider whose tokens never contain groups, files count as own uploads of all users of this provider until the old tokens end.

If a user only leaves a group of your identity provider or LDAP directory, Packstation doesn't notice it, and the page doesn't offer the checkbox. Revoke the tokens in the list, or send `{"revoke_tokens": true}`.

With several identity providers, a single responsible user [without an email address](#users-without-an-email-address) is enough to require the role from the users of all other sources.

> [!IMPORTANT]
> Make every user who has access to a token responsible for the account. A `releaser` who has the token but isn't responsible can upload a file with it and release the same file without a second review.

**Clients of the identity provider.** A job can also use a client ID and secret of your provider. Its tokens usually have no groups, so grant the role to its user ID.

## Block a user

A block takes effect at once for every kind of user, also with a valid token or an open browser session. Packstation rejects changes that are still in progress. Requires the `admin` role.

**In the browser,** open the user in **Administration > Users** and select **Block**. **Unblock** is in the same place. For a service account, select **Turn off** on its page instead.

**With the API,** send `{"blocked": true}` or `{"blocked": false}`:

```bash
curl -s -X PATCH -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/users/usr_7Qk2mX9aLr4T -d '{"blocked": true}' | jq
```

**[On the host](backup.md#commands),** for example if no admin can sign in or an admin account is misused. Admins cannot undo this block in the browser or with the API:

```bash
packstation block-user ada@example.org
```

The user can be a username, an email address, a Packstation user ID, or the user ID of the provider. For users of an LDAP directory, the last one is the permanent ID of their entry. A Packstation user ID always takes precedence. If the value matches several users, the command lists them and changes nothing. Use `packstation unblock-user` to undo any block.

After a block is undone, the user has to sign in again in the browser.

### When a user leaves

Block the user in Packstation too, not only at your identity provider or in your LDAP directory. If the user has several accounts, block each of them. Without a block, access ends later:

| Sign-in | Access ends |
|---|---|
| Identity provider, in the browser | When the access token expires and the provider rejects the refresh, after 12 hours at the latest ([`auth.session.max`](configuration.md#sign-in)) |
| Identity provider, with an access token | When the token expires |
| LDAP directory | After about 5 minutes, or after up to one hour during an outage of the directory |
| Local user | Only after a block |

A running download of a user of an identity provider also continues until it is complete, for up to 12 hours. After a block, it ends within a minute.

If Keycloak gets its users from LDAP, also set its [cache policy](#notes-for-some-providers).

**Replace the tokens of service accounts** that the user had access to. A block of the user doesn't revoke them:

1. **Change who is responsible.** Open the account in **Administration > Service accounts**, select **Edit**, and remove the user from the responsible users.
2. **Create a new token** and use it in your jobs.
3. **Revoke the old tokens.**

The list of service accounts shows **Responsible user can't sign in** if a responsible user is blocked, or if their account in the LDAP directory was removed or disabled, or has expired. Packstation checks the directory [once a day](#changes-in-the-directory). The warning disappears after step 1, even if the old tokens are still valid. It doesn't appear for:

- Users who were removed or disabled at an identity provider, until you block them in Packstation.
- Members of a responsible group.

### Accounts with the same email address

A block applies to one account. An account that gets its first email address is also blocked if this address belongs to a blocked account. This applies to new and to existing accounts. The page of the user and `blocked_for` in the API show which account has the same address, and the audit event `user.block` has its ID in `same_address_as`.

An admin can unblock the account. It then stays unblocked, even if the other account is blocked again. If the only admin is blocked this way, run `packstation unblock-user` [on the host](backup.md#commands).

## Change the address of the provider

If your provider gets a new issuer URL, for example because of a new host name, users keep their roles and files when you do this:

1. **Set the new address** in `auth.oidc.issuer`, or in the `issuer` of the entry in `auth.additionalProviders`.
2. **Move the users** [on the host](backup.md#commands). Use both issuers exactly as in the configuration:

    ```bash
    packstation move-sign-in https://old.example.org https://sso.example.org
    ```

3. **Restart Packstation.**

All users of the provider have to sign in again. Until the uploader of a file has signed in again, releasing the file requires the permission [`submissions:release-own`](roles.md#own-uploads), and the policy doesn't release it automatically. If a group of the provider is responsible for a service account, this applies to the files of the account until the first user has signed in again. If no admin can sign in, [grant the `admin` role on the host](roles.md#grant-a-role-on-the-host) first, and then create a role with this permission.

If you restart first, users of the provider can't sign in, and the log shows both issuers. Run the command and restart again.

If you also have to change `userIdClaim`, change the issuer first, wait until a user has signed in again, and then change the claim.

Until the first user has signed in again, service accounts with a group of the provider as responsible have the state **Not confirmed**. If none of the earlier users can sign in, for example because the claim was changed at the same time, [confirm these service accounts](#confirm-service-accounts). If earlier users who can't sign in are responsible for an account, remove them from it and from its responsible Packstation groups. Otherwise its new files still require `submissions:release-own`. Files that were uploaded before the confirmation still require `submissions:release-own`.

> [!WARNING]
> Use the command like this only if it's the same provider with the same users. Otherwise a user of the new provider with the same user ID gets the account of the old user. See [Change to another provider](#change-to-another-provider).

After you restore a backup from before the change, run the command again. In restore mode, run it after `packstation restored`.

## Change to another provider

Use this to replace the provider, or to go from a test provider to the real one. All users of the new provider get new accounts.

1. **Configure the new provider** in `auth.oidc`.
2. **Replace the old one** [on the host](backup.md#commands):

    ```bash
    packstation move-sign-in --new-users https://old.example.org https://sso.example.org
    ```

    The command lists the roles, memberships and policy rules of groups, the blocked users, the local users without an email address and the service accounts to confirm, and asks before it changes anything. In a script, use `--yes`.

3. **Restart Packstation.**
4. **Enter the missing email addresses** of the local users that the command has listed. Otherwise Packstation doesn't recognize [their new accounts](#accounts-of-the-same-person) at the provider.
5. **[Confirm the service accounts](#confirm-service-accounts)** that the command has listed.

> [!WARNING]
> Groups are identified by name. Users in a group with the same name at the new provider get its roles, and can download files that were released to it. The rules of the [policy](policy.md) that name the group apply to them too, so their uploads can be released automatically. If the group `admins` has the role `admin`, check who is in `admins` at the new provider first.

What changes:

- **Users of the old provider** can't sign in any more. Their files can only be released with the permission [`submissions:release-own`](roles.md#own-uploads). If no admin can sign in, [grant the `admin` role on the host](roles.md#grant-a-role-on-the-host) first, and then create a role with this permission. Roles granted to single users don't apply to the new accounts.
- **Blocked users** get a new account. It is only blocked if the new provider sends the [same email address](#accounts-with-the-same-email-address). Otherwise block them at the new provider, or again in Packstation after their first sign-in.
- **Files of service accounts** from before the change also require `submissions:release-own` if a group of the provider is responsible for the account. If a user of the old provider is responsible, this also applies to new files, until you change who is responsible. If a group of the provider is responsible, it applies to new files until you [confirm the account](#confirm-service-accounts).
- **Local users and service accounts** can sign in and upload as before.

To go back, run the command again with the two issuers swapped, change the configuration and restart. The users of the first provider then have their accounts and roles again. Files that service accounts uploaded before that still require `submissions:release-own` if a group of the provider is responsible for the account, and you have to confirm these service accounts again.

After you restore a backup from before the change, run the command again. In restore mode, run it after `packstation restored`.

### Confirm service accounts

The new provider can use other group names. A group that is responsible for a service account can then be empty, and a user with a token of the account could release their own upload. So an admin has to confirm each service account with a group of the provider as responsible, directly or as a member of a Packstation group. Until then, a release of its files requires the permission [`submissions:release-own`](roles.md#own-uploads), and the policy doesn't release them automatically.

**In the browser,** open **Administration > Service accounts**. Accounts to confirm have the state **Not confirmed**. The page of the account shows the responsible users and groups. **Never seen in a sign-in** means that no user of the new provider with this group has signed in yet. If the group is wrong, select **Edit** and replace it. Then select **Confirm**.

**With the API,** read the responsible users and groups:

```bash
curl -s -H "Authorization: Bearer $token" \
  https://packstation.example.org/api/v1/service-accounts/usr_7Qk2mX9aLr4T/confirmation | jq
```

If they are right, send the `version` from the response:

```bash
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  https://packstation.example.org/api/v1/service-accounts/usr_7Qk2mX9aLr4T/confirm \
  -d '{"version": "..."}' | jq
```

If the responsible users, groups or members have changed in the meantime, the request returns `409` with `responsible_outdated`. Read them again and repeat the request with the new `version`.

The confirmation applies to files that are uploaded afterwards. Changing the account doesn't confirm it. An account also has to be confirmed if you later make a group from before the change responsible, or add it to a responsible Packstation group, and no user of the new provider with this group has signed in yet.

## Provider outage

Valid tokens keep working during an outage. A browser session works until its access token expires. After that, requests return `503` until the provider is back. If Packstation is restarted during the outage, tokens of the provider return `503`, too.

Local users and service accounts do not need the provider. Local users can sign in, and their sessions keep working, also after a restart.
