# Local users

Local users sign in with a username and a password, then with a code from an authenticator app. Use them for external partners, or to run Packstation without an identity provider. They are turned off by default. External partners who can upload files can also [find your users and groups](uploads.md#find-users-and-groups).

If an identity provider is configured too, the sign-in page has both: a button for each provider and a form for local users. With an [LDAP directory](ldap.md), users select the directory or **Local user** above the form.

If you have an identity provider, use it for everyone who has an account there. Local users have to be blocked in Packstation when they leave. See [When a user leaves](block-users.md#when-a-user-leaves).

## Turn on local users

1. **Set up HTTPS** and a separate host name for Packstation, as for [sign-in with a browser](sign-in.md#sign-in-with-a-browser).
2. **Configure Packstation:**

    ```yaml
    auth:
      local:
        enabled: true
    ui:
      publicUrl: https://packstation.example.org
    ```

    To run without an identity provider, leave out `auth.oidc`.

    Packstation also needs its own certificate in [`tls`](configuration.md#server), or `trustedProxies` if a reverse proxy handles HTTPS. Otherwise it does not start: all users would share the address of the proxy, so their [failed sign-ins](#failed-sign-ins) would be counted together.

3. **Back up the key,** but not together with the database. Packstation encrypts the secrets of the authenticator apps with it. `packstation init` creates it as `local.key` in [`keysDir`](configuration.md#internal-port).

    To use your own key, or without `keysDir`, create it with `openssl rand -base64 32` and set [`auth.local.keyFile`](configuration.md#sign-in).

### If the key is lost

Packstation does not start without the key. If you have no backup:

1. Run `packstation setup-code` for each local user. `packstation ca create` lists the names.
2. Create a new key with `packstation ca create`.
3. Start Packstation, and give each user the new setup code.

## Create a local user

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

A new user has no role. [Grant one](roles.md), or add the user to a [group of Packstation](groups.md#packstation-groups). A username cannot be changed or used again.

## First admin without an identity provider

Run this [on the host](commands.md) instead of `packstation init --admin-group`:

```bash
packstation init --admin-user jane
```

It prints the user ID and the setup code. [Set up the account](#create-a-local-user) with it.

If you also have an account at an identity provider, add `--admin-email` with the same address, so that both accounts [are treated as the same person](#accounts-of-the-same-person). If the address belongs to a blocked account, the command fails and changes nothing.

## Lost phone or forgotten password

Open the user in **Administration > Users** and select **New setup code**, or use `POST /api/v1/local-users/{id}/setup-code`. If no admin can sign in, run this [on the host](commands.md):

```bash
packstation setup-code jane
```

The old password and app stop working at once. All sessions of the user end, and so do requests that are still running.

## Accounts of the same person

Each account has its own roles and groups, and a block applies to one account. Accounts with the same email address are treated as the same person, but only for these two rules:

- **Own uploads:** if one of them uploads a file, releasing it with another one requires the permission [`submissions:release-own`](roles.md#own-uploads).
- **[Releases to the releaser](policy.md#releases-to-the-releaser):** if one of them releases a file, another one can't receive it, unless the policy allows it.

Upper and lower case don't matter. Packstation also compares the earlier addresses of an account.

If a local user also has an account at your identity provider, enter the same address under **Email** when you create or edit the user. In the API, it is `email`. Packstation doesn't recognize accounts with different addresses as the same person.

> [!IMPORTANT]
> With a single identity provider, a missing address isn't checked. If you keep a local user for emergencies, enter the address of your other account there. If your provider sends no email addresses, give only one of the two accounts a role that can release files. Packstation then can't recognize the two accounts as the same person, so files that you release with one of them can be released to the other.

The page of a user lists the other accounts under **Same email address**. In the API, `GET /api/v1/users/{id}/access` returns up to 20 of them in `other_accounts`, and `more_accounts` is `true` if there are more. All users of a shared mailbox are treated as the same person.

To see which addresses Packstation compares for a user, open the page of the user: **Earlier addresses** lists all except the current one. In the API, they are in `earlier_emails`. When a user of the identity provider signs in with a new address, the audit log has the event `user.add_email`. For local users, it is `local_user.update`.

## Failed sign-ins

After 5 failed attempts for a username from one network, the user has to wait 5 seconds. Each further attempt doubles the time, up to 15 minutes. An IPv6 network is a `/64`. After 50 failed attempts from all networks together, the wait applies to all networks. After 100 failed attempts from one network for any usernames, it applies to all users on that network.

Failed attempts expire after one hour without a new one. For a username with 5 or more attempts from all networks together, they expire after 24 hours. A restart of Packstation also resets them.

**Known browsers.** After a sign-in or a finished setup, Packstation stores the cookie `__Host-packstation-known` in the browser for one year. Failed attempts from other browsers do not affect a browser with this cookie. It has its own 5 attempts before it has to wait. The cookie does not replace the password or the code.

If a user is locked out on a new device because another client keeps guessing the password, create a [new setup code](#lost-phone-or-forgotten-password). After the setup, the device is known.

The sign-in page shows how long the user has to wait, but not the reason for the failure. The reason is in the server log and, if the username exists, in the audit events.
