# Commands

Run the commands of `packstation` with Compose, `podman kube play` or Kubernetes. The program is in the image.

## Run a command

| | Compose | `podman kube play` | Kubernetes |
|---|---|---|---|
| Stop Packstation | `docker compose down` | `../deploy/kube/play.sh down` | `kubectl scale deployment/packstation --replicas 0` |
| Run a command of Packstation, such as `restored` | `docker compose run --rm central restored` | `../deploy/kube/play.sh run restored --yes` | `helm upgrade packstation charts/packstation -f values.yaml --set 'command={restored,--yes}'` |
| Start Packstation | `docker compose up -d` | `../deploy/kube/play.sh central` | `helm upgrade packstation charts/packstation -f values.yaml` |

These commands run `packstation` in a container of its own. For other commands with `podman kube play`, such as those for the database, see [Use podman kube play](podman.md).

## All commands

"Central" means a host or container that has the configuration of Central Packstation.

| Command | What it does | Runs on | Database |
|---|---|---|---|
| `serve` | Runs Central Packstation | Central | Yes |
| `worker` | Scans files for Central Packstation | Worker host | No |
| `gate` | Forwards the connection of a worker to Central Packstation | Gate container | No |
| `migrate` | Creates or updates the tables. Run it before the first start and after every update. | Central | Yes, also `database.migrationUrl` |
| `init` | Sets up a new installation and assigns the first admin | Central | Yes |
| `ca create` | Creates the CA for workers and the key for local users, if they are missing | Central | Yes |
| `ca request` | Prints a certificate request for the CA, so that [your company can sign it](ca.md#let-your-company-sign-the-ca) | Central | Yes |
| `ca import FILE` | Imports the signed certificate. `-` reads it from standard input. | Central | Yes |
| `ca renew` | [Renews the CA](ca.md#renew-the-ca) with the same key. Workers don't have to join again. | Central | Yes |
| `ca replace` | Replaces the CA for workers with a new one. Every worker has to join again. | Central | Yes |
| `grant` | Assigns a role to a group or a user | Central | Yes |
| `setup-code USER` | Creates a new setup code for a local user. The old password and authenticator app stop working. | Central | Yes |
| `block-user USER` | Blocks a user. `USER` is a user ID, a username, an email address, or the user ID of the provider. | Central | Yes |
| `unblock-user USER` | Unblocks a user | Central | Yes |
| `revoke RELEASE` | Ends a release permanently | Central | Yes |
| `restored` | Turns on restore mode after you restored the database. Run it before `serve`. | Central | Yes |
| `move-sign-in OLD NEW` | Changes the issuer of the identity provider, or the ID of the LDAP directory, in the database. Restart Packstation afterwards. | Central | Yes |
| `retry-search-account` | Tries the refused password of the LDAP search account again | Central | Yes |
| `version` | Prints the version | Anywhere | No |
| `completion` | Prints a shell completion script | Anywhere | No |
| `help` | Prints the help of a command | Anywhere | No |

The commands from `init` to `retry-search-account` work directly on the database, so you can use them when you can't sign in.

## Flags

`serve`, `worker`, `migrate` and the commands from `init` to `retry-search-account` read the configuration file in `-c`, `--config`, by default `$PACKSTATION_CONFIG`.

`gate` reads no configuration file. It listens on port 9443 and forwards to `PACKSTATION_CENTRAL_URL`.

| Command | Flag | Description |
|---|---|---|
| `init` | `--admin-group NAME` | Group of the first admins. Use this or `--admin-user`. |
| `init` | `--admin-user NAME` | Username of a new local user as the first admin |
| `init` | `--admin-email ADDRESS` | Email address of this user |
| `init` | `--group-name NAME` | Name in Packstation for a new LDAP group |
| `init` | `--worker NAME` | Also registers a worker and prints its join token |
| `init` | `--join-token-file FILE` | Writes the join token to a new file instead. Needs `--worker`. |
| `init` | `--trial` | For a trial on `localhost`. Also creates a certificate, and a role with which the admin can release their own uploads. Needs `--admin-user`. |
| `ca import` | `--allow-short` | Also imports a certificate that is valid for less than 60 days |
| `ca renew`, `ca replace` | `--discard-signed` | Required if your company signed the CA. Packstation signs the new certificate itself. |
| `grant` | `--role ROLE` | `submitter`, `releaser`, `auditor`, `security_officer` or `admin`. Required. |
| `grant` | `--group NAME`, `--user ID` | Who gets the role. Use one of them. |
| `grant` | `--group-name NAME` | Name in Packstation for a new LDAP group |
| `grant` | `--uploads-from-group NAME`, `--uploads-from-user ID` | Limits a releaser to these uploads. Can be repeated. |
| `grant` | `--for DURATION` | Ends the grant after this time, such as `2h`. By default, it doesn't end. |
| `revoke` | `--reason TEXT` | Required. The uploader and the recipients can read it. |
| `restored` | `--yes` | Doesn't ask for confirmation |
| `restored` | `--moved` | The database was moved and nothing is lost. See [Move the database](backup.md#move-the-database). |
| `move-sign-in` | `--new-users` | `NEW` is another provider with other users |
| `move-sign-in` | `--yes` | Doesn't ask for confirmation |
