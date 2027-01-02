# Policy

The policy decides what happens to a file after its scan: it is rejected, released, or waits in [Shipments](shipments.md) for a releaser. It is a YAML document. Packstation keeps every version.

To change the policy, you need the `security_officer` or `admin` role. If the document contains a rule with `action: release`, a security officer also needs the permission [`policy:automatic-release`](roles.md#automatic-releases), even if the rule was there before.

## Settings

A new installation starts with this policy:

```yaml
scanners:
  clamav:
    maxSignatureAge: 2d
    maxResultAge: 3d
    suspicious: deny
    unknown: deny
default: review
expireAfter: 1d
```

| Setting | Description |
|---|---|
| `scanners` | One block for each scanner that must have scanned the file. The names must match those of your [workers](workers.md). |
| `scanners.NAME.maxSignatureAge` | Maximum age of its signatures at the time of the scan, or `any`. While the signatures are older, files wait. |
| `scanners.NAME.maxResultAge` | Maximum age of a scan result, at least `1h`, or `any`. After that, this scanner scans the file again before a release. See [Old scan results](#old-scan-results). |
| `scanners.NAME.suspicious` | For files with the result Suspicious: `deny`, or `review` to let a releaser decide |
| `scanners.NAME.unknown` | The same for files that were not fully scanned |
| `scanners.NAME.unsupported` | Optional: the same for files with a format that the scanner doesn't check. Default: the value of `unknown`. |
| `rules` | Optional, see [Rules](#rules) |
| `default` | If no rule matches: `review` or `deny` |
| `expireAfter` | How long a release lasts, from `1h` to `3650d` (10 years), unless the releaser sets another end. If a rule releases the file and the uploader asked for an earlier end, the release ends at that time. A long time doesn't make Packstation an archive: [keep the original](backup.md#backup). |
| `maxExpireAfter` | Optional: the longest time that a releaser can choose for a release and an uploader can ask for, from `1h` to `3650d`, but not shorter than `expireAfter`. Without it, a release can last up to 10 years. Active releases keep their end if you change it. |
| `releaseToSelf` | Optional: `true` lets releasers name themselves as a recipient. Default: `false`. See [Releases to the releaser](#releases-to-the-releaser). |
| `releaserInGroupCanDownload` | Optional: `true` lets releasers download a file that they released to a group they are in. Default: `false` |

Times are whole days such as `3d`, or hours and minutes such as `36h` or `1h30m`. The maximum is `3650d`.

With several scanners, Packstation uses the strictest result: if one of them leads to `deny`, the file is rejected. If one leads to `review`, no rule releases the file, but a `deny` rule can still reject it. If a scanner that is no longer in the policy found something or didn't scan all of the file, that is treated as `review`.

Files with the result `MALICIOUS` are always rejected, as soon as one scanner finds malware, without waiting for the other scanners. Their results are then missing. After a false alarm, the file has to be uploaded again, because Packstation [deletes it within an hour](my-parcels.md#files-with-malware), unless `uploads.keepMalware` is set.

### Old scan results

Packstation checks the age of the scan results after each scan, when somebody releases a file, and when the policy changes. If a result is missing, too old, or was made with signatures older than `maxSignatureAge`, the file goes back to **Waiting for scan**. Only the scanners without a valid result scan it again, and nobody can release it until then.

If another result becomes too old in the meantime, all scanners with a time limit scan the file once more. If a result still isn't valid after that, the state is **Scan incomplete**, and a releaser can [scan the file again](my-parcels.md#scan-a-file-again). So `maxResultAge` should be longer than files wait for a scan at busy times, preferably a day or more.

With `maxResultAge: any`, a result never becomes too old:

- New signatures or rules of this scanner don't reach files that it has already scanned.
- If you add a rule with `action: release`, it can release waiting files at once, with results that are months old. The preview shows how many files a policy releases.

### Releases to the releaser

By default, nobody can release a file to themselves, whatever their role is:

- **As a user:** releasers can't add themselves as a recipient. `releaseToSelf: true` allows it.
- **In a group:** the release is allowed, and the other members get the file. The releaser can't download it, also if the group is `local:everyone`. `releaserInGroupCanDownload: true` allows it.

The same rules apply to [other accounts of the releaser](local-users.md#accounts-of-the-same-person) and to service accounts they are responsible for. Users who may release [their own uploads](roles.md#own-uploads) can also release these to themselves.

The settings apply to new releases. Each release keeps the value of `releaserInGroupCanDownload` from the time of the release, so a later policy doesn't change it. Automatic releases have no releaser, so the settings don't affect them.

## Rules

This example never releases files to `/external`, and releases uploads from `/build` to `/qa` without an approval:

```yaml
rules:
  - name: never-external
    to:
      groups: [/external]
    action: deny
  - name: builds
    from:
      groups: [/build]
    to:
      groups: [/qa]
      destinations: [central]
    action: release
```

| Field | Matches |
|---|---|
| `from.groups` | Uploads from a member of one of these groups. Without `from`, all uploads. See also [Several identity providers](#several-identity-providers). |
| `to.groups` | Files for these groups |
| `to.users: true` | Files for individual users |
| `to.uploader: true` | Files for the uploader |
| `to.destinations` | Release destinations, currently only `central` |

`action` is `release`, `review` or `deny`:

- **`deny`** rejects the file. It matches if any part of the audience is in the rule. Two [Packstation groups](groups.md#packstation-groups) also match if they share a member. `local:everyone` contains all users, so it matches every group, and every group matches it. Packstation doesn't know who is in a group from single sign-on or LDAP, so it only matches by name. A rule for `research/admins` stops neither a file for `research` nor one for a Packstation group with the same people, unless `research/admins` itself is a member of that group. Single users aren't checked for their groups. Without `to`, it matches every audience. Packstation checks these rules first, also when a releaser releases a file.
- **`release`** releases the file without a releaser, and **`review`** lets a releaser decide. They match only if the rule lists the whole audience. Packstation uses the first of these rules that matches. Both need an audience and `destinations` in `to`.

`release` only applies to clean files. These files always need an approval:

- A file that was released before, for example if its release has expired. This is about the same submission, not about a new upload of the same content.
- A file that is older than a [restore](backup.md#restore).
- A file that the uploader only needed until a [certain time](uploads.md#upload-a-file-with-the-api), if that time is over.
- A file with the same content as one that was refused: a releaser rejected it, its release was revoked, or a scanner found malware in it. This applies to all uploaders and doesn't expire. After a restore, [add what was refused since the backup](backup.md#optional-repeat-changes-made-after-the-backup). Files that a `deny` rule rejected aren't included. Releases that a rule has already started aren't stopped.

Packstation compares the content by its SHA-256 digest. If a single byte is different, it is another file.

Use the group names from the token of your identity provider, or `local:NAME` for a [Packstation group](groups.md#packstation-groups), not display names.

If a `deny` rule references a group that was never added or part of a sign-in, Packstation can't check the rule. It then stops all automatic releases, and the files wait for a releaser. **Administration > Policy** and the preview show the rule and the group. Add the group, or change the rule.

### Groups of an LDAP directory

For a [group of the LDAP directory](groups.md#groups-of-an-ldap-directory), use the name that starts with `ldap:`. **Administration > Groups** shows it below the display name.

A `deny` rule with a group of a replaced directory also stops all automatic releases, even if the group is only a member of a Packstation group. You can't add such a group, so remove it from the rule or from the Packstation group.

### Several identity providers

With [several identity providers](several-providers.md), a new provider must not get automatic releases by accident:

- **A rule with `action: release` needs `from`,** without `local:everyone`. Otherwise the file waits for a releaser, who sees the reason on its page.
- **A `deny` rule for all uploads has no `from`.** With `local:everyone`, it doesn't apply to users of a provider with `everyone: false`.
- **Groups belong to one provider.** To deny uploads of a team that has accounts at two providers, add the group of each one to `from.groups`.

Before you add a provider, check the rules with `local:everyone` in `from.groups`. With one provider, such a `deny` rule applies to all its users. With a second one, it only applies to local users and to the users of providers with `everyone: true`.

## Change the policy

> [!WARNING]
> A new policy also applies to waiting files. If it denies one, the file is rejected permanently.

### In the browser

1. Open **Administration > Policy** and select **Edit**.
2. Change the scanners, the rules and the settings under **Release**. **Changes** lists what is different from the current policy, and warns if a rule is never used because another one always matches first. Rules with **Reject** are always checked first. Of the other rules, Packstation uses the first one that matches. Change their order with the arrows.
3. Select **Preview**. **Waiting files** shows how many files the policy would reject, release, keep waiting or scan again. It also lists the files that it would reject, release or scan again, if your role can see them: up to 100 each, the oldest first. If a setting has an error, the page links to it. If no worker has a scanner that the policy requires, new uploads would wait for it, so the page shows a warning. **No scanner here has shown that it finds malware** means that no required scanner has reported the EICAR test file, see [below](#scanners-that-dont-find-malware).
4. Select **Save as policy-2**. If the policy rejects or releases files, or no scanner has shown that it finds malware, Packstation asks you to confirm. It also asks if you change the scanners or rules of a policy that releases files automatically. It counts the files again before that.

To edit the document itself, select **Edit as YAML**. The fields and the document are the same draft, and you can switch at any time. The fields only change the lines of the setting that you change, so your comments and the order of the lines stay. A document that the fields can't display, for example one with a syntax error, can only be edited as YAML.

The draft only exists on this page. If you leave the page, it is lost. If another user saves the policy in the meantime, your draft isn't saved. You see what they changed. Make the same changes in your draft if you want to keep them, then preview it again.

### With the API

1. **Read the policy** and save it to a file. Keep the version for step 3:

    ```bash
    curl -sf -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/policy > current.json
    jq -r .document current.json > policy.yaml
    version=$(jq -r .version current.json)
    ```

2. **Edit `policy.yaml` and preview it:**

    ```bash
    curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/yaml' \
      --data-binary @policy.yaml https://packstation.example.org/api/v1/policy/preview | jq
    ```

    You see how many waiting files the policy would release, keep waiting, reject or scan again. `files` lists the files it would release, reject or scan again, the oldest 100 of each. This requires `submissions:read` and only shows files that you can view. The numbers count all files. If the document isn't valid, `fields` lists the problems.

3. **Save it:**

    ```bash
    curl -s -X PUT -H "Authorization: Bearer $token" -H 'Content-Type: application/yaml' \
      --data-binary @policy.yaml "https://packstation.example.org/api/v1/policy?replaces=$version" | jq
    ```

| Response | What to do |
|---|---|
| `403 automatic_release` | The document has a rule with `action: release`, and you don't have the permission [`policy:automatic-release`](roles.md#automatic-releases). Nothing was saved. |
| `409 policy_outdated` | Another user saved a version in the meantime. Start again with step 1. |
| `422 invalid` | Fix the problems in `fields`. The current policy stays in force. |
| `503 unavailable` | Nothing was saved. Try again. |

`scanners` in the response lists the scanners of the policy and of all workers, with their state and the age of their signatures. With the preview, you can see the state for a new policy before you save it.

If `scanners_without_worker` isn't empty, no worker has these scanners, and new uploads wait for them. Check the names, or [add a worker](workers.md).

If `no_malware_scanner` is `true`, see [Scanners that don't find malware](#scanners-that-dont-find-malware).

If `unknown_groups` isn't empty, Packstation makes no automatic releases. See [Groups of an LDAP directory](#groups-of-an-ldap-directory).

### Scanners that don't find malware

A [custom scanner](custom-scanners.md#your-own-test-files) can look for something else, for example passwords. If the policy only requires such scanners, nobody looks for malware. So each worker also sends the EICAR test file to its scanner, and tells Packstation whether the scanner reported it.

**Administration > Policy**, the preview and the API show a warning if no required scanner has reported it, and one of these applies:

- A worker has tested its scanner, and the scanner did not report it.
- A rule has `action: release`. Then the warning also shows as long as no worker has tested its scanner, for example in a new installation.

If several workers have the same scanner, all of them must report it. Workers without contact are ignored, unless no worker has contact.

To fix it, add a scanner for malware, for example ClamAV, to `scanners` in the policy. You can still save the policy with this warning, and it doesn't stop releases.

## Waiting files after a change

Packstation evaluates the waiting files and the failed releases in the background. 10,000 files take about two minutes. The page **Policy** shows the progress. In the API, it is in `GET /api/v1/policy`:

- `files_to_evaluate`: files that still have to be evaluated. They can't be released until then.
- `files_to_scan`: files that need a new scan, for example because you added a scanner. New uploads are scanned first. To scan a file sooner, call `POST /api/v1/submissions/{id}/retry`.

Active releases and copies in progress don't change. To end a release, [revoke it](shipments.md#revoke-a-release).

If the new policy doesn't require a scanner anymore, files stop waiting for it. A scan that is already running isn't cancelled, and Packstation still uses its result. If it fails and was the last attempt, the file moves to `INSPECTION_FAILED` and you have to retry it.

If the signatures of a scanner are older than the new `maxSignatureAge`, files wait for their scan. It starts after an update of the signatures, or after you allow older ones.

If you change only comments or the layout, the files aren't evaluated again.
