# cert-expiry-watch

Find TLS certificates that are about to expire, on live hosts, in PEM files and in Kubernetes secrets, before they cause an outage.

**Status: working (v0.2.0).** Scanning hosts over the network, PEM files and directories, and Kubernetes TLS secrets (with the ingresses that use them) works today, with a table or JSON report and exit codes. Notifications are not built yet.

## Install

Python 3.10 or newer. One dependency: [`cryptography`](https://cryptography.io/), used to parse certificates. `--kube` also needs [`kubectl`](https://kubernetes.io/docs/tasks/tools/) on your `PATH`.

```bash
git clone https://github.com/narayana006/cert-expiry-watch
cd cert-expiry-watch
pip install .
```

## Quick start

The repository includes three sample certificates (public certificates only, issued for `.test` names):

```bash
cert-expiry-watch --pem examples/certs
```

```text
STATUS    DAYS  EXPIRES (UTC)     SUBJECT              ISSUER               SOURCE
EXPIRED  -1036  2024-03-01 00:00  legacy.example.test  Example Internal CA  examples/certs/legacy.pem
EXPIRED     -7  2026-12-25 00:00  api.example.test     Example Internal CA  examples/certs/api.pem
OK        3287  2036-01-01 00:00  shop.example.test    Example Internal CA  examples/certs/shop.pem

3 checked: 1 ok, 0 expiring within 21 days, 2 expired, 0 could not be checked
```

The command exits with status `1` because certificates have expired. The output above was captured on 2026-12-31; the `DAYS` column counts from the moment you run it, so your numbers will be lower.

Widen the warning window and a certificate that is years away is flagged too:

```bash
cert-expiry-watch --pem examples/certs/shop.pem --warn-days 3650
```

```text
STATUS    DAYS  EXPIRES (UTC)     SUBJECT            ISSUER               SOURCE
EXPIRING  3287  2036-01-01 00:00  shop.example.test  Example Internal CA  examples/certs/shop.pem

1 checked: 0 ok, 1 expiring within 3650 days, 0 expired, 0 could not be checked
```

To check live endpoints, list them in a file (see [`examples/hosts.txt`](examples/hosts.txt)) or name them directly:

```bash
cert-expiry-watch --hosts examples/hosts.txt --warn-days 21
cert-expiry-watch example.com www.python.org:443
```

To check the TLS secrets in the cluster your `kubectl` currently points at:

```bash
cert-expiry-watch --kube
```

## Usage

```text
cert-expiry-watch [HOST[:PORT] ...] [--hosts FILE] [--pem PATH]
                  [--kube] [-n NAMESPACE] [--context NAME]
                  [--warn-days N] [--timeout SECONDS] [--json]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `HOST[:PORT]` | port 443 | Endpoints to connect to. Also accepts `[ipv6]:port` and `https://` URLs. |
| `--hosts FILE` | | File with one endpoint per line; blank lines and `#` comments are ignored. Repeatable. |
| `--pem PATH` | | A PEM file, or a directory whose `.pem`, `.crt` and `.cer` files are checked (not recursive). Repeatable. |
| `--kube` | off | Check Kubernetes TLS secrets and the secrets ingresses use. See [Kubernetes](#kubernetes). |
| `-n`, `--namespace NAME` | all namespaces | With `--kube`: scan only this namespace. Repeatable. |
| `--context NAME` | current context | With `--kube`: the `kubectl` context to use. |
| `--warn-days N` | 21 | Flag certificates with fewer than N days left. `0` flags only expired ones. |
| `--timeout SECONDS` | 5 | Connection and handshake timeout per host. |
| `--json` | off | Machine-readable output. |

Hosts, host files, PEM paths and `--kube` can be combined freely in one run. Hosts are checked in parallel. Rows are sorted with the most urgent first: errors, then by days remaining.

### Statuses

| Status | Meaning |
| --- | --- |
| `OK` | At least `--warn-days` days remain. |
| `EXPIRING` | Still valid, but fewer than `--warn-days` days remain. |
| `EXPIRED` | The expiry time has passed. `DAYS` is negative. |
| `ERROR` | The certificate could not be read (DNS failure, connection refused, timeout, unreadable file, no certificate in file, missing Kubernetes secret or permission). The reason is shown in the row. |

`DAYS` is rounded down: a certificate with 20 days and 23 hours left shows `20`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every certificate was read and none is inside the warning window. |
| `1` | At least one certificate is expired or expiring. |
| `2` | Nothing is expired or expiring, but at least one check failed. Also used for invalid arguments. |

That makes it usable directly in cron or CI:

```bash
cert-expiry-watch --hosts hosts.txt --warn-days 14 || echo "certificates need attention"
```

### JSON

```bash
cert-expiry-watch --pem examples/certs/shop.pem --json
```

```json
{
  "checked_at": "2026-12-31T11:54:46Z",
  "warn_days": 21,
  "summary": {
    "ok": 1,
    "expiring": 0,
    "expired": 0,
    "error": 0
  },
  "results": [
    {
      "source": "examples/certs/shop.pem",
      "kind": "file",
      "status": "ok",
      "subject": "shop.example.test",
      "issuer": "Example Internal CA",
      "not_after": "2036-01-01T00:00:00Z",
      "days_remaining": 3287,
      "san": [
        "shop.example.test"
      ],
      "used_by": [],
      "error": null
    }
  ]
}
```

`status` is one of `ok`, `expiring`, `expired`, `error`; `kind` is `host`, `file` or `secret`. `used_by` lists the ingresses that serve a secret and is empty for hosts and files. For errors the certificate fields are `null` and `error` holds the reason.

### How hosts are checked

The tool opens a TCP connection, completes a TLS handshake with SNI set to the host name, reads the leaf certificate the server presents and disconnects. Certificate verification is deliberately off, so that expired, self-signed and privately issued certificates can still be read and reported. This means the tool tells you *when* a certificate expires, not whether clients will trust it.

### PEM files

Every `CERTIFICATE` block in a file is checked, so a chain file produces one row per certificate (`chain.pem#1`, `chain.pem#2`, ...). Private keys in the same file are ignored and never parsed.

### Kubernetes

`--kube` runs `kubectl get` with your existing kubeconfig and credentials. It never changes anything in the cluster. It checks:

- every secret of type `kubernetes.io/tls`, in all namespaces or those given with `-n`;
- every secret named in an ingress's `spec.tls`, whatever the secret's type. If the secret does not exist, that is reported as an `ERROR`.

This excerpt comes from real `kubectl` talking to a local stand-in API server loaded with the sample certificates, not from a production cluster:

```text
STATUS    DAYS  EXPIRES (UTC)     SUBJECT              ISSUER               SOURCE
ERROR        -  -                 -                    -                    secret/legacy/portal-tls <- ingress/legacy/portal  (secret does not exist)
EXPIRED  -1036  2024-03-01 00:00  legacy.example.test  Example Internal CA  secret/legacy/legacy-tls
EXPIRED     -7  2026-12-25 00:00  api.example.test     Example Internal CA  secret/shop/api-tls <- ingress/shop/api
OK        3287  2036-01-01 00:00  shop.example.test    Example Internal CA  secret/shop/shop-tls <- ingress/shop/storefront
```

`secret/NAMESPACE/NAME <- ingress/NAMESPACE/NAME` shows which ingresses use the secret; no arrow means no scanned ingress does. A `tls.crt` holding a chain produces one row per certificate (`#1`, `#2`, ...).

**Permissions.** Your account needs `list` on `secrets` and on `ingresses.networking.k8s.io`, plus `get` on `secrets` for ingress secrets of another type. If one request is denied, it is reported as an `ERROR` row and the rest is still checked.

**Private keys.** `kubectl` is asked to print only `tls.crt`, so private keys are never passed to this tool. Kubernetes has no permission for reading only part of a secret, however: the API server still sends whole secrets to `kubectl`, and the account you use can read the keys.

## Features

- [x] Scans a list of hostnames over the network
- [x] Scans PEM certificate files and directories on disk
- [x] Scans Kubernetes TLS secrets and ingress resources (`--kube`)
- [x] Reports expiry date, issuer and days remaining
- [x] Exit code and JSON output for use in CI or cron
- [ ] Slack or webhook notification for certificates inside a warning window

## Limitations

- For hosts, only the leaf certificate is examined. An intermediate that expires sooner is not noticed unless you check the chain as a PEM file.
- No trust, hostname or revocation checks. A certificate for the wrong name with a year left is reported as `OK`.
- Direct TLS only. STARTTLS protocols (SMTP, IMAP, PostgreSQL) and connections through an HTTP proxy are not supported.
- PEM only; DER files, PKCS#12 bundles and Java keystores are not read.
- A certificate whose validity period has not started yet is not flagged.
- `--kube` reads standard ingresses only, not Gateway API or controller-specific resources. An ingress entry without a `secretName` is skipped, because it uses the controller's default certificate. `ca.crt` is not checked.
- `kubectl` reports nothing for a namespace that does not exist, so a misspelt `-n` looks like an empty one. The tool prints a notice when it finds no TLS secrets at all, but still exits with `0`.

## Contributing

Bug reports and pull requests are welcome. The test suite generates its own certificates and runs TLS servers on `127.0.0.1`; Kubernetes tests use a fake `kubectl`. It never contacts external hosts or a cluster.

```bash
pip install -e ".[dev]"
pytest
```

Built and maintained by [Narayana Vemburaj](https://github.com/narayana006).

## License

[MIT](LICENSE)
