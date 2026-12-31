# ClamAV

ClamAV scans the files. Each worker needs one, with scanner-clamav.

## Set up ClamAV

Follow [Run it without containers](https://github.com/packstation/scanner-clamav#run-it-without-containers) of scanner-clamav. It contains the settings for ClamAV, and rules for [archives that ClamAV can't open](#archives-that-clamav-cannot-open). With other settings, ClamAV reports some files as clean although it has not scanned them completely.

- **Memory:** 2 GB, and 4 GB for each file that is scanned at the same time, so 6 GB for one file. This depends on the size after unpacking, not on the size of the upload. With less, a single small archive can stop ClamAV.
- **Disk:** 6 GB for each file that is scanned at the same time, because a file that waits for ClamAV is already on this disk. When the temporary directory is full, ClamAV can report a RAR archive as clean although it could not unpack it. Put this directory on a disk, not in memory. Set `TMPDIR` to change it.
- **Signatures:** run `freshclam` at least once a day. The default policy does not accept a scan with signatures older than 48 hours. While they are older, files wait for their scan.
- **Network:** ClamAV and the worker process files from users you may not trust. Allow them to reach only each other and the internal port of Packstation, and `freshclam` also the servers with the signatures. scanner-clamav has no password, so do not open its port to other hosts. `clamd` has no port, only a socket for scanner-clamav.

## Files at the same time

By default, a worker scans one file at a time. A large file can take 20 minutes. If you have only one worker, all other files wait until this scan has finished.

If your users send many or large files, [add another worker](compose.md#more-workers) with its own ClamAV. Scans then also continue while one worker is updated or fails. For a larger company, use at least two.

To scan more files with one worker instead, set `PACKSTATION_WORKER_PARALLEL` in `site/.env`:

```bash
PACKSTATION_WORKER_PARALLEL=2
```

Each additional file needs 4 GB more memory and 6 GB more disk for ClamAV:

| Files | Memory for ClamAV | Disk for ClamAV |
|---|---|---|
| 1 | 6 GB | 6 GB |
| 2 | 10 GB | 12 GB |
| 4 | 18 GB | 24 GB |

With `podman kube play`, the limits change automatically. With Compose, set them in `site/compose.yaml`:

```yaml
services:
  clamav:
    mem_limit: 10g
    cpus: 2
```

ClamAV loads new signatures only when no scan runs. With more than one file at the same time, the worker may have to wait for a long scan before it can start the next one. Its scanner is shown as **Scanner not ready** meanwhile.

Without containers, set [`worker.parallel`](configuration.md#worker) and `MaxThreads` in `clamd.conf` to the same number. With a higher `MaxThreads`, ClamAV can run out of memory after a restart of the worker, because the interrupted scan continues in ClamAV.

## Results

| ClamAV | Result |
|---|---|
| Nothing found | `CLEAN` |
| A virus or other malware | `MALICIOUS` |
| Something that only looks dangerous, for example a link that hides its real address | `SUSPICIOUS` |
| Encrypted content, more than ClamAV can read, or an archive that it cannot open | `UNKNOWN`, with the part that was not scanned |
| An error, or the scan took too long | None. The scan is repeated, see [Jobs](configuration.md#jobs). |

ClamAV reads at most 2 GB of an archive after unpacking it. A larger one is `UNKNOWN`. The policy decides what happens to each result, see [My Parcels](my-parcels.md#states).

Scanning 2 GB takes 5 to 10 minutes, and some installers of 30 MB take as long. On a slow computer, increase both times: the limit of ClamAV, and `jobs.maxScanTime` of Central Packstation. Keep `jobs.maxScanTime` more than twice as long, for example 90 minutes for a limit of 40 minutes. It also covers the time to send the file to the worker, and to wait for an interrupted scan after a restart of the worker.

Set the limit of ClamAV in `site/.env`, in milliseconds:

```bash
CLAMAV_MAX_SCAN_TIME=2400000
```

Without containers, set `MaxScanTime` in `clamd.conf` instead.

### Archives that ClamAV cannot open

ClamAV reports these files as clean without checking their content. The rules of scanner-clamav make them `UNKNOWN`, also inside other archives. If ClamAV finds a virus in the same file, the result is `MALICIOUS` or `UNKNOWN`, because ClamAV can stop at the first match.

Examples are 7z, `.deb`, `.rpm`, zstd, ZIP files with newer compression methods, and disk images. Some normal files are `UNKNOWN` because of this too, for example bootable ISO images. A few formats without a marker, such as Brotli, are still `CLEAN`. See [Formats](https://github.com/packstation/scanner-clamav/blob/main/FORMATS.md) for all of them.

In HTML and script files above 500 MB, ClamAV does not detect obfuscated code.
