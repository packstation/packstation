# Database

Encrypt the connection to PostgreSQL, log in without a password, or use PgBouncer.

## Encryption

If PostgreSQL runs on another host, both URLs need `sslmode`. Without it, Packstation does not start.

| `sslmode` | Encrypted | Checks the server | |
|---|---|---|---|
| `verify-full` | yes | certificate and name | Recommended |
| `verify-ca` | yes | certificate | Logs a warning |
| `require` | yes | no | Logs a warning. With `sslrootcert`, it works like `verify-ca`. |
| `prefer`, `allow` | only if the server supports it | no | Logs a warning |
| `disable` | no | no | Logs a warning |

If the certificate is from an internal CA, also add `sslrootcert` with the path of the CA file:

```text
postgres://packstation:PASSWORD@db.example.org/packstation?sslmode=verify-full&sslrootcert=/etc/packstation/db-ca.pem
```

A connection to `localhost` or over a Unix socket does not leave the host and needs no `sslmode`.

## Log in without a password

**With a client certificate,** add `sslcert` and `sslkey` to the URL. The common name (CN) of the certificate must be the database user:

```text
postgres://packstation@db.example.org/packstation?sslmode=verify-full&sslrootcert=/etc/packstation/db-ca.pem&sslcert=/etc/packstation/db.pem&sslkey=/etc/packstation/db.key
```

Set `ssl_ca_file` in PostgreSQL to the CA of the client certificates, and add this line to `pg_hba.conf`:

```text
hostssl packstation packstation,packstation_owner 10.0.0.5/32 cert
```

**Over a Unix socket,** PostgreSQL checks the operating system user that connects. Add the directory of the socket to the URL:

```text
postgres://packstation@/packstation?host=/run/postgresql
```

If the user of the operating system has the same name as the database user, `peer` is all you need in `pg_hba.conf`. For other names, add a map in `pg_ident.conf`:

```text
# pg_hba.conf
local packstation packstation,packstation_owner peer map=packstation

# pg_ident.conf: map, user of the operating system, database user
packstation packstation packstation
packstation packstation-admin packstation_owner
```

Run `packstation migrate` as `packstation-admin` and the server as `packstation`. If one user of the operating system can log in as both database users, the server could change audit events.

## Connections

Each instance opens up to 16 connections, and 4 more for workers if `internal.listen` is set. Make sure `max_connections` in PostgreSQL allows them. To change the 16, add `pool_max_conns` to `database.url`. The 4 for workers are separate, so that workers never slow down users.

If the database does not answer, each attempt to connect ends after 10 seconds. To change this, add `connect_timeout` with the number of seconds to `database.url` and `database.migrationUrl`.

**PgBouncer:** most installations do not need it, because Packstation has its own connection pool. If you use it, you need version 1.21 or newer:

1. Allow the two parameters that Packstation sets when it connects. Otherwise PgBouncer refuses the connection:

    ```ini
    ignore_startup_parameters = statement_timeout, jit
    ```

    Before version 1.24, also turn on prepared statements. Otherwise Packstation fails with `prepared statement "..." already exists`:

    ```ini
    max_prepared_statements = 200
    ```

2. PgBouncer ignores `statement_timeout` and `jit`, so set them for the user of the server in PostgreSQL:

    ```sql
    ALTER ROLE packstation SET statement_timeout = '10s';
    ALTER ROLE packstation SET jit = off;
    ```

    Open connections of PgBouncer keep the old values. Run `RECONNECT` in its admin console, or restart it.

3. Use the address of PostgreSQL, not of PgBouncer, in `database.migrationUrl`. `packstation migrate` uses a lock for its whole session, which does not work with transaction pooling.

Before you [restore the database](backup.md#restore), stop all instances of Packstation. PgBouncer keeps their connections open, so a running instance can use the restored database for up to 5 seconds before it detects the restore.
