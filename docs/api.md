# API

You can do everything in Packstation through its API. [api/openapi.yaml](../api/openapi.yaml) describes it in the OpenAPI format.

> [!NOTE]
> The description is ahead of the server. Sign-in, users, groups, grants and audit events work so far. Everything else answers `404`.

## Browse the API

Start Swagger UI together with a mock server that answers with sample data. You need Podman.

1. **Start both.**

    ```bash
    make api-docs
    ```

2. **Open `http://127.0.0.1:8081`** in your browser.

3. **Choose Authorize** and enter any text as the token. The mock server accepts everything.

4. **Try a request.** Open an operation, choose **Try it out** and then **Execute**.

To develop a client, send its requests to the mock server at `http://127.0.0.1:4010`.

If a port is already in use, choose another one with `DOCS_PORT` or `MOCK_PORT`:

```bash
DOCS_PORT=9081 make api-docs
```
