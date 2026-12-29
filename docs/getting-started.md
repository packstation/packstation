# Getting started

Try Packstation on your computer: upload a file, watch the scan and release the file. Everything runs in containers.

You need Podman or Docker with Compose v2, `git`, `make`, and 4 GB of free memory for small files. For large files, ClamAV can use up to 5 GB.

> [!WARNING]
> This is only for a trial. For an installation that other people use, see [Deployment](deployment.md).

## Start Packstation

1. **Build the image.** There is no published image yet. With Docker, add `ENGINE=docker`.

    ```bash
    git clone https://github.com/packstation/packstation.git
    cd packstation
    make image IMAGE=packstation:trial
    ```

2. **Start it.** The last command shows the setup code of the user `admin`:

    ```bash
    cp -r deploy/trial site
    cd site
    docker compose up -d
    docker compose logs init
    ```

3. **Open <https://localhost:8443/setup>** and enter the setup code. Then choose a password, connect an authenticator app, and sign in with the next code from the app. The browser warns about the certificate, because Packstation created it on your computer.

    If the setup code has expired, run the last two commands again. If the log shows several setup codes, the last one is valid.

## Release a first file

1. **Allow `admin` to release their own files.** Open **Administration > Roles** and select **Assign Role**. Under **Who**, select **User** and choose `admin`. Under **Role**, select **Releaser** and **Release own uploads too**. Then select **Assign Role**. In production, a second person releases the file.
2. **Upload a file.** Open **My Parcels**, select **Upload a file**, choose the file, and select **Upload**.
3. **Wait for the scan.** The page of the file shows **Waiting for release** when the scan is complete. At the first start, ClamAV downloads its signatures and loads them, so the first file can wait for a few minutes.
4. **Release it.** On the same page, select **Release Your Own File**, enter a reason, and select **Release Your Own File** again. In production, releasers find the files in **Shipments**.
5. **Download it** on the same page, or at **My Parcels > Received**.

To see how Packstation rejects a file, upload the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/). Its page shows **Malware found** and **Rejected**.

## Stop and remove it

Run the commands in `site`:

| | Command |
|---|---|
| Stop, and keep the data | `docker compose down` |
| Remove everything | `docker compose down -v` |
| See why something does not work | `docker compose logs central worker clamav signatures` |

If ClamAV cannot download signatures, for example behind a proxy, see [Closed networks](closed-networks.md#signatures).

## Next steps

- See [Deployment](deployment.md) to install Packstation on Kubernetes or on a server.
- See [Sign-in](sign-in.md) to connect your identity provider.
- See [Roles](roles.md) to give other users access, and [Policy](policy.md) to decide which files need an approval.
- See [Development](development.md#run-a-local-instance) to run Packstation from the source code.
