# API

The API is described in [api/openapi.yaml](../api/openapi.yaml) (OpenAPI).

> [!NOTE]
> Only sign-in, users, groups, grants, audit events and uploads are implemented so far. Other endpoints return `404`.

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
