# API

The API is described in an OpenAPI file. Download `openapi.yaml` from the [release](https://github.com/packstation/packstation/releases) that you have installed. `info.version` in the file is the version of Packstation.

Don't use the file from Git: [api/openapi.yaml](https://github.com/packstation/packstation/blob/v0.1.0/api/openapi.yaml) always has the version `0.0.0-dev`, also at the tag of a release, and on `main` it can already contain changes that are not released.

`scanner.yaml` for [custom scanners](custom-scanners.md) works the same way.

`v1` in the paths is the version of the API, not of Packstation.

## Send requests

The examples in this documentation use `curl` and `jq`. Replace `packstation.example.org` with your host name, and set `$token`. If your certificate is from a private CA, add `--cacert ca.crt` to `curl`.

```bash
token=... # an access token of your identity provider, or the token of a service account
curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/me | jq
```

The response contains your permissions.

[Local users](local-users.md) and users of an [LDAP directory](ldap.md) have no access token. For their requests, create a [service account](service-accounts.md) in the browser and [grant it a role](service-accounts.md#grant-a-role). With `admin`, it can send all requests in this documentation, except to release files and to confirm releases. In [restore mode](backup.md#restore), it can't send any. Treat its token like the password of an admin: anyone who has it can also manage roles.

## Browse the API

Run Swagger UI with a mock server that returns sample data. Requires Podman.

1. **Start both.**

    ```bash
    make api-docs
    ```

2. **Open `http://127.0.0.1:8081`** in your browser.

3. **Choose Authorize** and enter any text as the token.

4. **Try a request.** Open an operation, choose **Try it out** and then **Execute**.

To develop a client, use the mock server at `http://127.0.0.1:4010`.

Use `DOCS_PORT` and `MOCK_PORT` to change the ports:

```bash
DOCS_PORT=9081 make api-docs
```
