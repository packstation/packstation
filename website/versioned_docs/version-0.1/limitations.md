# Known limitations

Check these limitations before you plan an installation.

## Availability

- Run one replica of Central Packstation. Support for multiple replicas is planned.
- Central Packstation is not available during an update.

## Files

- A file can be at most 2 GB.
- A submission has one file. To upload several files, put them in an archive.
- Interrupted uploads and downloads don't resume. Start again.
- Packstation isn't long-term storage. Keep the original files somewhere else.
- No command moves files between a directory and an S3 bucket. Choose before the first upload.

## Scans

- A worker has one scanner. Run at least one worker for each scanner.
- A file with malware can't be released, also after a false alarm. Correct the scanner first, then upload the file again.

## Sign-in and roles

- You can connect one LDAP directory.
- Sign-in with LDAP has no second factor. Connect an identity provider to the directory instead.
- LDAP and local users have no access tokens. For the API, use a service account.
- Service accounts can't release files. Use an automatic rule in the policy.
- With Entra ID, a user in more than 200 groups gets no roles from groups.

## Other

- Packstation doesn't send emails.
- The web interface is in English only.
- In Firefox, a form is empty when you leave it and go back. Packstation doesn't let browsers store its pages, so that nothing is visible after you sign out.
