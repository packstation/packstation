# Getting started

Try Packstation on your computer: upload a file, watch the scan and release the file. Everything runs in containers.

You need:

- Podman or Docker, with Compose 2.25 or later. `docker compose version` shows the version.
- `git`.
- 4 GB of free memory for small files. For large files, ClamAV can use up to 6 GB.

Only with Podman: turn on its socket, because Compose connects to it:

```bash
systemctl --user enable --now podman.socket
```

> [!WARNING]
> This is only for a trial. For an installation that other people use, see [Deployment](deployment.md).

## Start Packstation

1. **Get the files** of the release:

    ```bash
    git clone --depth 1 --branch v0.1.0 https://github.com/packstation/packstation.git
    cd packstation
    ```

2. **Copy the settings.** `deploy/trial` contains the settings of a trial. Run all `docker compose` commands in the copy:

    ```bash
    cp -r deploy/trial site
    cd site
    ```

    ```text
    packstation      what you cloned
    |-- deploy       the Compose files
    |   `-- trial    settings of a trial
    `-- site         your copy of deploy/trial
    ```

3. **Start Packstation:**

    ```bash
    docker compose up -d
    ```

4. **Show the setup code** of the user `admin`:

    ```bash
    docker compose logs init
    ```

5. **Open <https://localhost:8443/setup>** and enter the setup code. Then choose a password, connect an authenticator app, and sign in with the next code from the app. The browser shows a warning, because the certificate is self-signed.

## Release a first file

1. **Upload a file.** Open **My Parcels**, select **Upload a file**, choose the file, and select **Upload**.
2. **Wait for the scan.** The page of the file shows **Waiting for release** when the scan is complete. The first file can wait for a few minutes, because ClamAV downloads its signatures first.
3. **Release it.** On the same page, select **Release Your Own File**, enter a reason, and select **Release Your Own File** again. In production, a second person releases the file, in **Shipments**. Only a trial lets `admin` release their own files.
4. **Download it** on the same page, or at **My Parcels > Received**.

Optional: to see how Packstation rejects a file, upload the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/). Its page shows **Malware found** and **Rejected**.

## Stop and remove it

Run the commands in `packstation/site`:

| | Command |
|---|---|
| Stop, and keep the data | `docker compose down` |
| Remove the containers and all data | `docker compose down -v` |

The images and the directory `packstation` stay on your computer. To remove the images too, run `docker compose down -v --rmi all`. With Podman, `systemctl --user disable --now podman.socket` turns off the socket again.

## If something does not work

Run the commands in `packstation/site`:

- **The setup code has expired:** run `docker compose up -d` and `docker compose logs init` again. If the log shows several setup codes, the last one is valid.
- **The file is not scanned:** check the log with `docker compose logs central worker clamav signatures`. Files wait while the signatures of ClamAV are older than 48 hours. If it can't download new ones, for example behind a proxy, see [Closed networks](closed-networks.md#signatures).
- **`docker compose` reports an error in the Compose file:** check the version with `docker compose version`. Versions before 2.25 can fail with `Additional property name is not allowed` or ``can't be used with `extends` ``, and version 1.29 with `'name' does not match any of the regexes`. With Podman, you can [install a newer version](compose.md#compose-with-podman).

## Next steps

- See [Deployment](deployment.md) to install Packstation on Kubernetes or on a server.
- See [Sign-in](sign-in.md) to connect your identity provider or LDAP directory.
- See [Roles](roles.md) to give other users access, and [Policy](policy.md) to decide which files need an approval.
- See [Development](development.md#run-a-local-instance) to run Packstation from the source code.
