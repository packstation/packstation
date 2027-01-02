# After a compromise

What to do if somebody else had access to nginx or to a worker.

## If nginx was compromised

1. **Replace the TLS key** and the certificate.
2. **[Create new setup codes](local-users.md#lost-phone-or-forgotten-password)** for all local users. This also ends their sessions.
3. **Replace the tokens** of all service accounts.
4. **Wait until the sessions** of all other users have ended. This takes at most [`auth.session.max`](configuration.md#sign-in), by default 12 hours. To end a session at once, [block the user](block-users.md).
5. **Then check the [audit log](audit-events.md#search-events)** since the compromise for new roles, users, service accounts and workers, and for releases. Undo any changes that an attacker could have made.

## If a worker was compromised

Removing a worker doesn't invalidate its earlier results. Files that it scanned can still be released. **Scan again** adds a new result, but Packstation still uses the earlier ones too.

1. **Remove the worker.**

   To see its files in the browser, open **Administration > Audit** and filter by the action **Worker removed**. Open the event and select **All events of this worker**. Then set **Action** to **Scan result** and **From** to the day since which you no longer trust it. Continue with step 4.

2. **Get its ID** from the audit log:

   ```bash
   curl -s -H "Authorization: Bearer $token" 'https://packstation.example.org/api/v1/events?action=component.delete' \
     | jq '.items[] | {time, details}'
   ```

3. **List the files that it scanned** since the time you no longer trust it. If `next_cursor` isn't `null`, repeat the request with it as `cursor`:

   ```bash
   curl -s -H "Authorization: Bearer $token" \
     "https://packstation.example.org/api/v1/events?actor_id=$worker&action=submission.scan&since=2026-12-01T00:00:00Z&limit=200" \
     | jq -r '.next_cursor, (.items[] | [.submission_id, .filename] | @tsv)'
   ```

4. **[Revoke](shipments.md#revoke-a-release) the files that are released, and [reject](shipments.md#reject-a-file) all others,** including [expired files that can be released again](shipments.md#release-an-expired-file-again). Both are final, so ask the uploaders to upload the files again.

If the worker reported malware in a clean file, this content is treated as [refused](policy.md#rules) for all uploaders, and this doesn't expire. If somebody uploads it again, a rule no longer releases it. A releaser still can.

The worker also had access to the content of these files. An option to distrust the results of a worker is planned.

## Replace the CA

If `ca.pem` was stolen or lost, create a new CA. Run this [on the host](commands.md) as the user that runs Packstation:

```bash
packstation ca replace
```

If your company [signed the CA](ca.md#let-your-company-sign-the-ca), add `--discard-signed`. Also ask for the stolen certificate to be revoked, because other systems of your company may trust it.

1. Restart `packstation serve`. Until then, it uses the old CA.
2. Create a new join token for each worker. The command prints their names.
3. Set the token and restart the worker.

All previous certificates and join tokens stop working. Back up the new `ca.pem`. To have it signed by your company, run `packstation ca request` again after that.

`packstation ca renew` and `packstation ca import` don't help after a theft, because they keep the key. If you still have `ca.pem` in a backup and it was not stolen, restore it instead.
