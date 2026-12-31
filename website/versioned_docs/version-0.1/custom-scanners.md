# Custom scanners

Scan files with your own scanner, instead of ClamAV or in addition to it. You write a small HTTP service that runs your scanner, in any language. A Packstation [worker](workers.md) sends it the files and handles the rest:

```text
Packstation  <-- mTLS --  worker  -- HTTP -->  your scanner
```

The worker is part of the Packstation image. It has the certificate for the encrypted connection to Packstation, and handles retries and time limits. Your scanner needs no certificate and no TLS, because it runs [next to the worker in a private network](#protect-the-scanner).

For ClamAV, you don't need this page.

## Write the service

For Python and Go, start with [scanner-base](https://github.com/packstation/scanner-base). It contains the HTTP service, and you add your scanner. It also has a script that checks a running service.

For other languages, implement the requests in `scanner.yaml`. Download it from the [release](https://github.com/packstation/packstation/releases) that you have installed, [not from Git](api.md). You can generate the server code from this OpenAPI file, for example with `openapi-generator`. Check that the generated code reads large files in parts, not into memory, and that it accepts an empty body. Users can upload empty files, and some generated servers reject them with `422`.

| Request | Response |
|---|---|
| `GET /v1/version` | The versions of your scanner and its signatures |
| `POST /v1/scan`, with the file as the body | The result |
| `GET /v1/tests`, optional | [Your own test files](#your-own-test-files) |

Results look like this:

```json
{"verdict": "CLEAN", "bytes": 48213}
{"verdict": "MALICIOUS", "bytes": 48213, "findings": [{"type": "malware", "name": "Example.Trojan"}]}
{"verdict": "SUSPICIOUS", "bytes": 48213, "findings": [{"type": "export-control", "name": "Project list"}]}
{"verdict": "UNKNOWN", "bytes": 48213, "coverage_gaps": ["Encrypted content"]}
{"verdict": "UNSUPPORTED", "bytes": 48213, "coverage_gaps": ["Windows installer"]}
```

The `type` is the kind of finding: `malware`, or a short name that you choose. Releasers see it next to the name. It doesn't change what happens to the file, only the verdict does.

These rules keep the result safe:

- **Return `CLEAN` only if your scanner looked at all of the file.** For archives that it can't open, encrypted or damaged files, files that are too large and anything unexpected, return `UNKNOWN` and what was not scanned.
- **Return `UNSUPPORTED` only for a format that your scanner recognizes and doesn't check,** with the name of the format as the coverage gap. "I can't look inside" is not enough: that is `UNKNOWN`. The policy can treat the two differently.
- **Return `MALICIOUS` only for malware, and only if you are sure.** By default, Packstation deletes the file. If anyone uploads the same content again and it is clean then, it still [needs an approval](policy.md#rules). If you are not sure, or if you found something else that somebody has to look at, return `SUSPICIOUS`, and the [policy](policy.md) decides.
- **Don't put what you found into a finding,** such as a password, a card number or the name of a secret project. The first findings stay in the audit trail permanently. Name the rule that matched.
- **Count the bytes that you pass to your scan engine,** and return them as `bytes`. Then the worker notices if a web server or framework cuts large files. If the engine has a size limit, return `UNKNOWN` for larger files.
- **Read the whole file before you respond,** also if you already know the result. Otherwise the worker usually loses the connection before it gets your response.
- **Return an error if the scan fails,** for example `500`. The worker tries again. While your scanner loads or is busy, return `503`. If it has a time limit of its own and reaches it, return `504`. If you use a reverse proxy in front of it, its time limit must be longer than your longest scan.
- **Return `404` for every other address,** not `400` or `405`. A later version of the worker can send new requests, and `404` means that your scanner doesn't support them.
- **Change the versions only when the scanner or its signatures change.** The worker tests the scanner again after each change.
- **Return the real time of your signatures.** Without `signature_time`, set `maxSignatureAge` to `any` in the policy.

## Try the service

Before you connect it to Packstation, send it three files. The [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) is harmless, but every scanner reports it:

```bash
echo hello > clean.txt
zip -P secret encrypted.zip clean.txt
for file in clean.txt eicar.com encrypted.zip; do
  curl -s --data-binary @$file -H 'Content-Type: application/octet-stream' http://127.0.0.1:8000/v1/scan
done
```

The results must be `CLEAN`, `MALICIOUS` and `UNKNOWN`. If your scanner doesn't look for malware, add [your own test files](#your-own-test-files).

## Connect it to Packstation

1. **Register a worker.** Open **Administration > Workers**, select **Add a worker** and **Custom**, and enter a name for your scanner, for example `acme`. Copy the join token.

2. **Start the worker** with the name and the address of your scanner:

    ```bash
    export PACKSTATION_WORKER_URL=https://packstation.internal:9443
    export PACKSTATION_WORKER_DIR=/var/lib/packstation-worker-acme
    export PACKSTATION_WORKER_JOIN_TOKEN_FILE=/etc/packstation/join-token
    export PACKSTATION_WORKER_SCANNERS=acme=http://127.0.0.1:8000
    packstation worker
    ```

    By default, a worker sends one file at a time. Increase [`worker.parallel`](configuration.md#worker) only if your scanner can scan that many files at the same time.

    For now, a worker can only have one scanner. To use ClamAV too, run a second worker for it. With Compose, see [Start it with Compose](#start-it-with-compose).

3. **Wait for `the scanner works`** in the log of the worker. Otherwise the log shows which [test](#tests-of-the-worker) failed.

4. **Add the scanner to the [policy](policy.md),** with the same name. Files that are waiting for a release are then scanned again:

    ```yaml
    scanners:
      clamav:
        maxSignatureAge: 2d
        maxResultAge: 3d
        suspicious: deny
        unknown: deny
      acme:
        maxSignatureAge: 2d
        maxResultAge: 3d
        suspicious: deny
        unknown: deny
    ```

If one of the parts is missing:

| Missing | Effect |
|---|---|
| The scanner in the policy | It gets no files. Packstation releases files without its result. |
| A worker for the scanner | Files stay in quarantine until there is one |

## Start it with Compose

[deploy/compose/compose.scanner.yaml](https://github.com/packstation/packstation/blob/v0.1.0/deploy/compose/compose.scanner.yaml) runs a worker and the container image of your scanner. Your service must listen on port 8000. The container runs as the user `65532`, and it can only write to `/tmp`.

1. **Set the name and the image** in `site/.env`, and add the file to `COMPOSE_FILE`:

    ```bash
    COMPOSE_FILE=../deploy/compose/compose.central.yaml:../deploy/compose/compose.worker.yaml:../deploy/compose/compose.scanner.yaml:compose.yaml
    PACKSTATION_SCANNER_NAME=acme
    PACKSTATION_SCANNER_IMAGE=registry.example.org/acme-scanner:1.0
    ```

2. **Save the join token.** Paste it, press Enter and then Ctrl+D:

    ```bash
    mkdir -p secrets/scanner-worker
    install -T -m 644 /dev/stdin secrets/scanner-worker/join-token
    ```

3. **Start it** and check the log:

    ```bash
    docker compose up -d
    docker compose logs -f scanner-worker
    ```

With `podman kube play`, run `../deploy/kube/play.sh scanner` instead of step 3. To change the limits for memory and processors, see [Settings](compose.md#settings).

## Tests of the worker

The worker tests your scanner when it starts, every hour, after a change of a version and after an error. Your scanner gets no files until it passes:

| Test file | Expected result |
|---|---|
| A short text | `CLEAN` |
| The EICAR test file | `MALICIOUS` |
| A ZIP file with the EICAR test file | `MALICIOUS`, `SUSPICIOUS` or `UNKNOWN` |
| An encrypted ZIP file | `UNKNOWN` or `SUSPICIOUS` |
| An empty file | Any result except `MALICIOUS` |
| A file of 101 MB with a ZIP file at the end, which contains the EICAR test file. Not every hour. | `MALICIOUS`, `SUSPICIOUS` or `UNKNOWN` |

It also requests `/v1/not-found`, and the response must be `404`.

All of these except the large one must be done within 5 minutes.

When your scanner returns `MALICIOUS` or `504` for a file and the last test is more than a minute old, the worker repeats the small tests first. If one fails, the result isn't used, and the file is scanned again later.

> [!NOTE]
> If your scanner sends alerts, exclude these files. The EICAR test file arrives at least once an hour, and this is not an attack.

The tests find mistakes: a broken connection, a scanner that finds nothing, or one that doesn't report what it can't read. They don't show how much malware it finds, whether it scans files above 101 MB completely, or whether an attacker controls it. If you are not sure about your scanner, require ClamAV too, or set `default: review` in the policy.

### Your own test files

A scanner that looks for something else, for example passwords or card numbers, may call the EICAR test file clean. Then respond to `GET /v1/tests` with 1 to 20 files that it knows, about 750 KB together:

```json
{"tests": [
  {"name": "card-number", "content": "Q2FyZCA0MTExIDExMTEgMTExMSAxMTExCg==", "verdict": "SUSPICIOUS"}
]}
```

`content` is the file in Base64, and `verdict` is the result that your scanner must return. At least one file must be `SUSPICIOUS` or `MALICIOUS`. Don't use real passwords or personal data. If a test fails, the log of the worker shows its `name`.

The worker then tests your scanner with these files:

| Test file | Expected result |
|---|---|
| Each of your files | Its `verdict` |
| The first of your files that is `SUSPICIOUS` or `MALICIOUS`, in a ZIP file | `MALICIOUS`, `SUSPICIOUS` or `UNKNOWN` |
| A few random words | `CLEAN` |
| An encrypted ZIP file | `UNKNOWN` or `SUSPICIOUS` |
| An empty file | Any result except `MALICIOUS` |

The request to `/v1/not-found` stays the same. There is no test with a large file. If your engine has a size limit, check yourself that you return `UNKNOWN` above it.

If your test files can't be loaded, return `500`. After a `404`, the worker tests with the EICAR test file, and doesn't notice that your own rules are missing.

Your scanner also gets the EICAR test file, but may return any result for it. If no scanner in the policy returns `MALICIOUS`, **Administration > Policy** can show **No scanner here has shown that it finds malware**. Add a scanner for malware to the policy, for example ClamAV.

## Protect the scanner

Your scanner opens files from users you may not trust. An attacker who takes it over can report every file as clean.

- **Network:** the connection has no password and no encryption. Run the scanner next to its worker, in a network that only the worker can reach. For a scanner on another host, run the worker there too.
- **Container:** run it without root and capabilities, with a read-only file system and limits for memory and processes.
- **Temporary files:** delete the copy of a file after each scan, also if the scan fails, and empty `/tmp` when the scanner starts. In the examples for Compose and Podman, `/tmp` is a volume, so files stay there after a crash.
- **Internet:** don't give it access. If it needs updates, download them in another container.
- **Cloud scanners:** a service on the internet receives the content of files in quarantine. Check that you are allowed to send them there.

## Updates

Packstation only adds optional fields and new values, such as another verdict, to version 1 of the requests. The worker and Central reject those that they don't know. So before you use a new one, update Central first, then the workers, then your scanner. An incompatible change becomes version 2, and workers support both for at least one minor version.
