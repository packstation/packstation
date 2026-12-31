# Trust model

This page describes what each part of Packstation and each role can do, and what stays protected if one of them is compromised. The parts are those of the [Compose deployment](compose.md#networks).

## Parts

| Compromised part | Can | Can't |
|---|---|---|
| Worker | Fetch every file that waits for one of its scanners and read it. Report any result, for example `CLEAN` for malware. Delay scans or make them fail. | See filenames or users, change or release a file, access the database or the storage |
| ClamAV | Read the files it scans. Report any result to the worker. | Reach any network except the worker's |
| nginx | Read and change all traffic: files, passwords and tokens. Act as any user who is signed in, including admins. Fake IP addresses in the audit log. Reach everything the host can reach. | Access the database or the storage directly |
| `central` | Read and release all files, and grant roles. Add false audit events or leave events out. Use the CA for workers and the key for the second factors. | Change or delete existing audit events |
| Database admin | Change everything in the database: roles, results, releases, audit events. This includes access to every file through Packstation. | Read files from the database alone |
| Storage admin | Read, replace and delete files | Replace a file unnoticed. See [Changed files](#changed-files). |
| Identity provider | Sign in as any of its users with any of its groups, including those with the `admin` role | Sign in as a [local user](sign-in.md#local-users) |

These have the same access as `central`, or more:

- **The host:** whoever controls it controls all parts on it. To separate a worker from the files of Central Packstation, run it on [another host](compose.md#worker-on-another-host).
- **The image:** whoever can change the image or its tag controls the parts that use it. [Check a release](security.md#check-a-release) and use its digest.
- **Backups** of the database together with the keys. Store the two [in different places](backup.md#backup).

The token of a [service account](sign-in.md#service-accounts) grants all the permissions of the account, until it expires or is revoked.

### If nginx was compromised

1. **Replace the TLS key** and the certificate.
2. **[Create new setup codes](sign-in.md#lost-phone-or-forgotten-password)** for all local users. This also ends their sessions.
3. **Replace the tokens** of all service accounts.
4. **Wait until the sessions** of all other users have ended. This takes at most [`auth.session.max`](configuration.md#sign-in), by default 12 hours. To end a session at once, [block the user](sign-in.md#block-a-user).
5. **Then check the [audit log](audit-events.md#search-events)** since the compromise for new roles, users, service accounts and workers, and for releases. Undo any changes that an attacker could have made.

### Automatic releases trust the worker

By default, a releaser approves every file. If a policy rule releases clean files automatically, a compromised worker can get malware released. See [If a worker was compromised](workers.md#if-a-worker-was-compromised).

An approval helps only if the releaser checks more than the scan result, for example who uploaded the file and why. The text of a finding also comes from the worker, so don't follow instructions in it.

### Changed files

Packstation stores the SHA-256 of each upload in the database. It checks it when a worker reads the file, when the file is copied to the release store, and during every download. If the file was changed, the download is cut off before its last part. Don't use an incomplete download, because it can contain changed data.

This doesn't protect against an attacker who controls nginx, or both the storage and the database.

## Roles

| Role | Can | Can't |
|---|---|---|
| `submitter` | Upload files, suggest who receives them, and find all users and groups by name | Release a file |
| `releaser` | Release files of other users to any user or group that the policy allows | Release their own uploads without [`submissions:release-own`](roles.md#own-uploads), release files [to themselves](policy.md#releases-to-the-releaser) unless the policy allows it, change roles or the policy |
| `security_officer` | The same as `releaser`. Change the questions of both forms and the [policy](#security-officers-can-weaken-the-policy) | Release their own uploads without [`submissions:release-own`](roles.md#own-uploads), release files [to themselves](policy.md#releases-to-the-releaser) unless the policy allows it, change roles, or save a policy with automatic releases without [`policy:automatic-release`](roles.md#automatic-releases) |
| `auditor` | Read all audit events | Change anything |
| `admin` | Release files, change roles and the policy | Release their own uploads directly without [`submissions:release-own`](roles.md#own-uploads), or release files [to themselves](policy.md#releases-to-the-releaser) unless the policy allows it |
| [Custom role](roles.md#custom-roles) | What its permissions allow | Manage roles and users |

### Admins are trusted

Packstation doesn't prevent an admin from releasing their own file without a second person. For example, an admin can:

- create a role with `submissions:release-own` and assign it to themselves.
- upload the file with a second user, or with a service account that another user is responsible for.
- add a policy rule that releases the file automatically.

All of these are in the audit log.

### Security officers can weaken the policy

A security officer can make the checks weaker and then release a file of another user, without a second person. For example, they can allow older scan results and signatures, or remove a required scanner. They can also let releasers [release files to themselves](policy.md#releases-to-the-releaser), and then download the file. All of these are in the audit log.

- A file that a scanner reported as malicious is always rejected.
- If the policy only requires [scanners that don't find malware](policy.md#scanners-that-dont-find-malware), nobody looks for malware.

To require two people, don't assign `security_officer`. Create a [custom role](roles.md#custom-roles) with only `policy:manage` and `forms:manage`, and assign it to users who aren't releasers.

With `policy:automatic-release`, they can also release their own files, through a rule in the policy. If a user loses the role, the policy they saved stays in force. Check it when you revoke the role.

## Detect misuse

- **Export the [audit events](audit-events.md#export-events)** to a system that Packstation and database admins can't write to. Comparing the two then shows events that were changed or deleted in the database. If `central` is compromised, only trust the events from before the compromise.
- **Watch the server log** for these messages:

  | Message | Meaning |
  |---|---|
  | `a worker sent a result about another file` | The worker is broken or compromised |
  | `a worker does not hold the job` | Normal after an interruption. Check the worker if it repeats. |
  | `a released file is damaged` | The file in the release store was changed or is damaged |

- **Look for unusual events:**
  - `grant.create` with the role `admin`
  - `role.create` and `role.update` with `submissions:release-own`, `policy:automatic-release` or `components:manage` in `permissions`, and `grant.create` with such a [custom role](roles.md#custom-roles)
  - `policy.save`

## Encryption at rest

Packstation doesn't encrypt files. Use an encrypted disk or bucket for quarantine, the release store, the temporary directory of ClamAV, the database and all backups.
