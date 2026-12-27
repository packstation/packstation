# Getting started

This guide shows how to start Packstation on your own machine and sign in for the first time. The database and the identity provider run in containers.

## What you need

- The Go version in [go.mod](../go.mod), and `make`.
- Podman, to run PostgreSQL and the identity provider.
- `curl` and `jq`, to try the API.

## Start Packstation

Run the commands in the root of the repository.

1. **Start PostgreSQL and an identity provider.** Packstation has no passwords of its own, so it needs a provider to sign people in. [Dex](https://dexidp.io) is a small one. `scripts/dex.yaml` gives it one test user.

    ```bash
    podman run -d --name packstation-db -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=postgres docker.io/library/postgres:17-alpine
    podman run -d --name packstation-dex -p 127.0.0.1:5556:5556 -v ./scripts/dex.yaml:/etc/dex/config.yaml:ro,z ghcr.io/dexidp/dex:v2.46.1 dex serve /etc/dex/config.yaml
    ```

    > [!WARNING]
    > The passwords in `scripts/dex.yaml` are public. Never use this file for a real installation.

2. **Create the database and its two users.** `packstation_owner` creates and updates the tables. The server runs as `packstation`, which cannot change or delete audit events.

    ```bash
    podman exec -i packstation-db psql -h 127.0.0.1 -U postgres <<'SQL'
    CREATE ROLE packstation_owner LOGIN PASSWORD 'change-me-too';
    CREATE ROLE packstation LOGIN PASSWORD 'change-me';
    CREATE DATABASE packstation OWNER packstation_owner;
    SQL
    ```

    If `psql` cannot connect, PostgreSQL is still starting. Wait a few seconds and run the command again.

3. **Create the directories for the files.** Packstation does not create them itself.

    ```bash
    mkdir -p data/quarantine data/release
    ```

4. **Write the configuration.** This creates `packstation.yaml` with the full paths of the two directories:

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

6. **Choose the first admins.** This gives the admin role to a group of the identity provider. The test user is in the group `research/admins`.

    ```bash
    dist/packstation init --admin-group research/admins
    ```

7. **Start the server.**

    ```bash
    dist/packstation serve
    ```

    The log shows `listening` and the address.

8. **Check the result** in another terminal.

    ```bash
    curl -i http://127.0.0.1:8080/readyz
    ```

    You should see `204 No Content`. If you see `503`, the database or one of the directories cannot be reached. The log says which one.

9. **Sign in** as the test user and ask Packstation who you are.

    ```bash
    token=$(curl -s -u cli:cli-secret http://127.0.0.1:5556/dex/token \
      -d grant_type=password -d username=ada@example.org -d password=password \
      --data-urlencode 'scope=openid profile email groups audience:server:client_id:packstation' | jq -r .access_token)
    curl -s -H "Authorization: Bearer $token" http://127.0.0.1:8080/api/v1/me | jq
    ```

    The answer shows your user ID, your groups and the permissions of an admin.

Press Ctrl+C to stop the server. To remove the two containers and everything in the database, run `podman rm -f packstation-db packstation-dex`.

## Update

Build the new version and run `packstation migrate` before you start the server again. If you forget it, the server stops with a message that ends in `run packstation migrate`.

## Next steps

- See [Sign-in](sign-in.md) to connect your own identity provider.
- See [Roles](roles.md) to give other people access.
- See [Configuration](configuration.md) for all settings, and for keeping files in an S3 bucket.
- See [API](api.md) to browse the API.
