# Getting started

Run Packstation locally, with PostgreSQL and an identity provider in containers.

## What you need

- The Go version in [go.mod](../go.mod), and `make`.
- Podman, to run PostgreSQL and the identity provider.
- `curl` and `jq`, to try the API.

## Start Packstation

Run the commands in the root of the repository. To skip the setup and only try Packstation out, run `make dev` instead. See [Development](development.md#run-a-local-instance).

1. **Start PostgreSQL and an identity provider.** Packstation signs users in through an OpenID Connect provider. This guide uses [Dex](https://dexidp.io) with the test users in `scripts/dex.yaml`.

    ```bash
    podman run -d --name packstation-db -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=postgres docker.io/library/postgres:17-alpine
    podman run -d --name packstation-dex -p 127.0.0.1:5556:5556 -v ./scripts/dex.yaml:/etc/dex/config.yaml:ro,z ghcr.io/dexidp/dex:v2.46.1 dex serve /etc/dex/config.yaml
    ```

    > [!WARNING]
    > The passwords in `scripts/dex.yaml` are public. Do not use it in production.

2. **Create the database and its two users.** `packstation_owner` creates and updates the tables. The server runs as `packstation`, which cannot change or delete audit events.

    ```bash
    podman exec -i packstation-db psql -h 127.0.0.1 -U postgres <<'SQL'
    CREATE ROLE packstation_owner LOGIN PASSWORD 'change-me-too';
    CREATE ROLE packstation LOGIN PASSWORD 'change-me';
    CREATE DATABASE packstation OWNER packstation_owner;
    SQL
    ```

    If `psql` cannot connect, PostgreSQL is still starting. Wait a few seconds and run the command again.

3. **Create the storage directories.**

    ```bash
    mkdir -p data/quarantine data/release
    ```

4. **Write the configuration.** Create `packstation.yaml`:

    ```bash
    cat > packstation.yaml <<EOF
    database:
      url: postgres://packstation:change-me@127.0.0.1:5432/packstation
    storage:
      quarantine:
        path: $PWD/data/quarantine
      release:
        path: $PWD/data/release
    auth:
      oidc:
        issuer: http://127.0.0.1:5556/dex
        apiAudiences: [packstation]
        allowHttp: true # only to try it out
    EOF
    ```

5. **Build Packstation and create the tables.**

    ```bash
    make build
    export PACKSTATION_CONFIG=packstation.yaml
    PACKSTATION_DATABASE_MIGRATION_URL=postgres://packstation_owner:change-me-too@127.0.0.1:5432/packstation dist/packstation migrate
    ```

    The last command prints the version of the schema.

6. **Grant the admin role** to a group of the identity provider. The test user `ada` is in `research/admins`.

    ```bash
    dist/packstation init --admin-group research/admins
    ```

    `init` also creates the default policy: every file needs a clean ClamAV result and a manual release.

7. **Start the server.**

    ```bash
    dist/packstation serve
    ```

    The log shows `listening` and the address.

8. **Check the result** in another terminal.

    ```bash
    curl -i http://127.0.0.1:8080/readyz
    ```

    You should see `204 No Content`. If you see `503`, the database or one of the directories cannot be reached. The log shows which one.

9. **Sign in** as the test user `ada` and request your profile.

    ```bash
    token=$(curl -s -u cli:cli-secret http://127.0.0.1:5556/dex/token \
      -d grant_type=password -d username=ada@example.org -d password=password \
      --data-urlencode 'scope=openid profile email groups audience:server:client_id:packstation' | jq -r .access_token)
    curl -s -H "Authorization: Bearer $token" http://127.0.0.1:8080/api/v1/me | jq
    ```

    The response shows your user ID, your groups and the permissions of an admin.

Press Ctrl+C to stop the server. To remove the two containers and everything in the database, run `podman rm -f packstation-db packstation-dex`.

## Update

Build the new version and run `packstation migrate` before you start the server again. If you forget it, the server exits with an error that ends in `run packstation migrate`.

## Next steps

- See [Sign-in](sign-in.md) to connect your own identity provider.
- See [Roles](roles.md) to give other users access.
- See [Configuration](configuration.md) for all settings, and for keeping files in an S3 bucket.
- See [API](api.md) to browse the API.
