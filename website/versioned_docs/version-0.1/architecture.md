# Architecture

The parts of Packstation, and how a file moves through them. For their code and tests, see [Development](development.md). To run Packstation, see [Deployment](deployment.md).

Packstation is one Go program. The same binary and the same image run as Central, as a worker or as a gate, depending on the command. A package in `internal` belongs to a task, such as the policy, not to one of the services.

[![Browsers and scripts connect to Central over HTTPS. Central connects to PostgreSQL, the quarantine, the release store, and an identity provider or LDAP directory. The worker connects to Central through the gate, with mutual TLS between the worker and Central, and sends each file to its scanner, which is ClamAV or your own. Central, the gate, the worker and the scanner are parts of Packstation. The others are infrastructure.](images/architecture.svg)](images/architecture.svg)

An arrow starts at the side that opens the connection, so Central never connects to a worker. The gate only forwards the connection of the worker, and can't read it. [Services](#services) describes each part. For diagrams with containers and networks, see [Kubernetes](kubernetes.md#what-runs-where) and [Compose](compose.md#choose-a-layout).

## Terms

| Term | Meaning |
|---|---|
| Submission | One upload: the file with its name, uploader and state |
| Quarantine | The storage for files that are not released |
| Verdict | The result of a scanner: `CLEAN`, `MALICIOUS` (malware), `SUSPICIOUS` (something that somebody has to look at), `UNKNOWN` (not all of the file was scanned) or `UNSUPPORTED` (a format that it does not check) |
| Evidence | The verdict of one scan with its details, as Central stores it |
| Policy | A YAML document of the admins. It decides what happens to a file after its scans. See [Policy](policy.md). |
| Releaser | A user who can decide about files that wait for an approval. See [Roles](roles.md). |
| Audience | The users and groups that a file is released to |

## The way of a file

[![The user uploads a file to Central. Central stores it in quarantine, calculates its SHA-256 and creates one job for each scanner that the policy requires. The worker takes a job from Central, reads the file from Central, streams it to the scanner, and sends the result to Central. Central applies the policy: reject, release, or wait for an approval by a releaser. For a release, Central copies the file to the release store. Users download it from Central, which reads it from the release store.](images/file-sequence.svg)](images/file-sequence.svg)

The gate between the worker and Central is not shown.

| Step | What happens | State | Code |
|---|---|---|---|
| Upload | Central writes the bytes to quarantine and calculates the SHA-256. Then it creates one job for each scanner that the policy requires. | `RECEIVING`, then `QUARANTINED` | [submission](https://github.com/packstation/packstation/blob/v0.1.2/internal/submission), [queue](https://github.com/packstation/packstation/blob/v0.1.2/internal/queue) |
| Scan | A worker takes a job, streams the file from Central to its scanner, and returns the result | `INSPECTING` | [worker](https://github.com/packstation/packstation/blob/v0.1.2/internal/worker) |
| Policy | When all results are there, `Evaluate` applies the policy: reject, release, or wait for an approval | `EVALUATING`, then `REJECTED`, `RELEASING` or `PENDING_RELEASE` | [inspection.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/inspection/inspection.go) |
| Approval, if the policy requires one | A releaser decides. For a release, `Release` checks the permission of the releaser and the policy again. | `RELEASING` or `REJECTED` | [release.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/release/release.go) |
| Release | A job in Central copies the file from quarantine to the release store | `RELEASED` | [copy.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/release/copy.go) |
| Download | Users in the audience get the file from the release store. There is no way to download from quarantine. | `RELEASED` | [download.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/release/download.go) |

For the other states, for example after a failed scan, see [States](my-parcels.md#states).

## Start order

1. **PostgreSQL** has to run first.
2. **`packstation migrate`** creates or updates the tables, and ends. It connects as the owner of the database.
3. **`packstation init`** runs once for each installation. It creates the first admin, the default policy and the CA for workers.
4. **`packstation serve`** is Central. It doesn't start without the current schema, or without the CA if the internal port is on.
5. **Gate, scanner and worker** are independent of this order. They can already run before Central. A worker that has joined retries until it reaches Central and its scanner. For its first join, it exits if it can't reach Central, and the container restarts it.

On your computer, `make dev` does steps 1 to 4 and adds test users. It starts no worker, so uploaded files wait for a scan. To try a scan, use [Getting started](getting-started.md), which runs the image with a worker and ClamAV.

## Services

| Service | Part of | Does | Connects to | Keeps |
|---|---|---|---|---|
| Central | Packstation | Serves the API and the web interface, checks permissions, applies the policy, hands out jobs and copies released files | Database, storage, and the identity provider or LDAP directory | The CA and the key for local users in `keysDir`. Everything else is in the database and the storage. |
| Worker | Packstation | Takes jobs from Central, passes the files to its scanner and reports the results. Tests the scanner at the start and every hour. | Central, usually through a gate, and its scanner | Its certificate and key in `worker.dir`. Files are streamed and never written to disk. |
| Gate | Packstation | Passes the TCP connection of a worker on to Central, and to nothing else | Central | Nothing, not even a key |
| Scanner | Packstation, or your own | Scans the files. The default is ClamAV in [scanner-clamav](https://github.com/packstation/scanner-clamav). You can add [your own scanner](custom-scanners.md), a small HTTP service in any language. | Nothing. For ClamAV, a second container, `signatures`, downloads new signatures from the internet. | Temporary files while it scans. ClamAV also keeps its signatures, in a volume that both containers share. |
| Database | Infrastructure | PostgreSQL. Stores everything except the files: submissions, jobs, results, releases, users, roles, policy and audit events. It is also the job queue. | Nothing | Its data directory. See [Backup](backup.md). |
| Storage | Infrastructure | Stores the bytes of the files in two separate stores, `quarantine` and `release`. Each is a directory or an S3 bucket. | Nothing | One object per file, under a random key without the filename |
| Identity provider or LDAP directory | Infrastructure, optional | Signs users in and provides their groups. Without one, use [local users](local-users.md). | Nothing | Your users and groups |

You provide and back up the infrastructure. The Compose files and `podman kube play` also start PostgreSQL, and use volumes as storage. The Helm charts don't install a database for production.

### Ports and access

- **Central** has one port for browsers and API clients, and another one for workers ([internal port](configuration.md#internal-port)).
- **The worker** accepts no connections, except for [metrics](monitoring.md) if you turn them on.
- **The scanner** answers the worker on port 8000.
- **The database** has two users: Central connects with limited rights, `packstation migrate` as the owner.
- **The storage** is only used by Central. Workers get files through Central.
- **The gate** matters most for a worker on another host or in a cluster. On the same host as Central it adds little, and is there so that all setups are the same. See [Why there is a gate](workers.md#why-there-is-a-gate).
