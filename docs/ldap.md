# LDAP and Active Directory

Users sign in with their username and password from Active Directory, OpenLDAP or another LDAP server. Packstation reads users and groups with a search account, and never writes to the directory.

If you already have an identity provider that uses the directory, connect the provider instead. It can require a second factor, and Packstation never gets the passwords. Users of the directory can only sign in with a browser. For the API, use a [service account](service-accounts.md).

## Connect the directory

1. **Set up HTTPS** and a separate host name for Packstation, as for [sign-in with a browser](sign-in.md#sign-in-with-a-browser). Packstation also needs its own certificate in [`tls`](configuration.md#server), or `trustedProxies` if a reverse proxy handles HTTPS.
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

5. **Trust the CA** of the LDAP servers if it is a [private one](reverse-proxy.md#trust-a-private-ca). Packstation only connects with TLS and always checks the certificate.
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

## Rights of the search account

**Active Directory:** by default, every account of the domain has the required rights. If your domain removed **Authenticated Users** from the group **Pre-Windows 2000 Compatible Access**, grant them to the search account. In a command prompt of a domain admin:

```bat
dsacls "DC=example,DC=org" /I:S /G "EXAMPLE\packstation:RP;tokenGroups;user" "EXAMPLE\packstation:RP;userAccountControl;user" "EXAMPLE\packstation:RP;accountExpires;user" "EXAMPLE\packstation:RP;pwdLastSet;user" "EXAMPLE\packstation:RP;msDS-ResultantPSO;user"
```

Without the first three, users can't sign in, and the [test](#check-the-directory) shows the missing attribute. The other two cause no error:

- Without `pwdLastSet`, sessions continue after a password change.
- Without `msDS-ResultantPSO`, Packstation doesn't detect users with their own password policy, so wrong passwords can lock their accounts.

Domain admins and members of other [protected groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory) don't inherit these rights, so they can't sign in this way.

**OpenLDAP:** the account must be able to read `entryUUID`, the username, `cn`, the email address and the members of groups. With the overlay `ppolicy`, it also needs `pwdChangedTime`, `pwdReset` and `pwdPolicySubentry`. If they are hidden, Packstation shows no error: sessions continue after a password change, and users who have to change their password can sign in.

## Check the directory

Open **Administration > Sign-in** to check whether the directory answers and which settings it uses.

To find out why somebody can't sign in, select the directory and enter the username under **Test**. The page shows:

- **State:** everything that prevents the sign-in. **Active** means that the user can sign in with the correct password.
- **Groups:** the groups of the user with their roles. **Group not added** means that the group has no effect until you add it in **Administration > Groups**. If a group is missing, see [Groups of the directory](#groups-of-the-directory).

The test doesn't need the password, and it doesn't count as a sign-in.

### With the API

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

## Groups of the directory

Packstation includes the members of nested groups. It identifies groups by their permanent ID, so roles still apply after a group is renamed.

Before you can grant a role to a group, an admin has to add it in **Administration > Groups** or with the API. See [Groups of an LDAP directory](groups.md#groups-of-an-ldap-directory). `packstation init` and `packstation grant` add the group themselves. If its name is already used in Packstation, choose another one with `--group-name`. The name in Packstation doesn't change if the group is renamed in the directory.

Which groups Packstation uses depends on the type of the directory:

- **Active Directory:** security groups of the domain. Built-in groups, distribution groups and groups of other domains aren't used. `groupBaseDn` only limits the groups that an admin can find and add.
- **Other servers:** groups in `groupBaseDn` that match `groupFilter`. If an excluded group is a member of another group, its users aren't members of that group either.

## Changes in the directory

Packstation reads users and their groups again every 5 minutes while they use it. When a user is removed or disabled, expires, or changes the password, their sessions end.

Once a day, Packstation also checks each user who is responsible for a [service account](service-accounts.md) with a valid token, even if the user doesn't use Packstation any more. This doesn't include members of a responsible group.

- **Disabled users:** only Active Directory has a common attribute for them. For other servers, exclude them with `userFilter`, for example `(!(employeeType=disabled))`.
- **Changed passwords:** with OpenLDAP, this needs the overlay `ppolicy`. Without it, sessions continue after a password change.
- **Several domain controllers:** a change can take some minutes to reach all of them.
- **Outage:** users can't sign in. Open sessions use the last known groups for up to one hour. After that, requests return `503` with the code `directory_unavailable` until the directory responds again.

## Account lockout

Packstation sends only a few wrong passwords per user to the directory, so that an attacker can't lock accounts with it. After that, sign-in is blocked for this user until the failed attempts expire. A browser in which the user has signed in before has an attempt of its own.

With Active Directory, you normally don't need `failedSignIns`. Packstation reads the lockout policy of the domain and stays below its threshold. OpenLDAP doesn't provide its policy this way. If yours locks accounts after 3 or fewer wrong passwords, or counts them for longer than an hour, change [`failedSignIns`](configuration.md#ldap-directory). If yours doesn't lock accounts, `failedSignIns.max` can be higher, for example 10.

If a user is blocked by failed sign-ins, the page of the user in **Administration > Users** shows it, and an admin can select **Reset** there. In the API, it is `DELETE /api/v1/users/{id}/failed-sign-ins`.

A user who has never signed in isn't listed in **Users**. [Look up the username](#check-the-directory) in **Administration > Sign-in** and select **Reset** there. In the API, send the `id` from the test to `POST /api/v1/directory-test/reset-failed-sign-ins`.

After a reset, the user can sign in again. If they have tried 5 times or more, they may still have to wait up to 15 minutes. With a different browser in another network, for example a phone with mobile data, they can sign in immediately. If they enter a wrong password again, the page can still show the old waiting time, but Packstation checks the next attempt.

> [!IMPORTANT]
> Wrong passwords at Packstation can still lock an account in Active Directory that has its own password policy, if this policy has a threshold of 1 or 2, or counts wrong passwords for longer than the domain.

## If the search account is refused

Packstation sends a refused password only once, so that it doesn't lock the search account. The log shows `the directory refuses the search account` and the time of the next attempt.

- **Wrong password:** correct the file. Packstation picks up the change within 30 seconds. If users still can't sign in after a minute, run `packstation retry-search-account` [on the host](commands.md): Packstation can rarely take the new password for the refused one.
- **Expired password:** set a new one in the directory, then correct the file. The log shows the same message for it.
- **Locked or disabled account:** unlock it in the directory, then run this [on the host](commands.md). Packstation tries the same password once more:

    ```bash
    packstation retry-search-account
    ```

- **Wrong address:** correct it, restart Packstation, then run `packstation retry-search-account`.

## Replace the directory

Packstation reads the ID of the directory at the start. If all addresses belong to another directory than before, the log shows a warning. The new directory takes over at its first sign-in. Its users get new accounts, and the roles of the previous users and groups don't apply to them.

If the new directory is a copy with the same IDs, move the users before the first sign-in, and restart Packstation. Use the two IDs from the log:

```bash
packstation move-sign-in OLD NEW
```

Until then, users can't sign in, and the [test](#check-the-directory) shows `directory_copy`.

If the test shows `previous_directory_group`, the user is in a group that belongs to the previous directory. Remove the user from the group, or exclude the group with `groupBaseDn` or `groupFilter`. The user can't sign in before that.

## Known limitations

- **No second factor.** If you need one, use an identity provider that is connected to the directory.
- **Usernames can be guessed if the directory is slow.** Packstation responds to all failed sign-ins after 2 seconds. If the directory needs longer to check a password, the response for an existing username takes longer.
