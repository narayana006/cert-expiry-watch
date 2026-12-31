"""Certificates stored in Kubernetes TLS secrets, read through ``kubectl``.

Only ``kubectl get`` is ever run. Secrets are printed with a template that
selects ``tls.crt``, so private keys are never passed to this program.
"""

from __future__ import annotations

import base64
import binascii
import json
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field

REQUEST_TIMEOUT = 30  # seconds, per API request
PROCESS_TIMEOUT = 120  # seconds, for a whole kubectl call (large clusters are paged)

_ROW = (
    '{{.metadata.namespace}}{{"\\t"}}{{.metadata.name}}{{"\\t"}}'
    '{{with .data}}{{with index . "tls.crt"}}{{.}}{{end}}{{end}}{{"\\n"}}'
)
SECRET_TEMPLATE = _ROW
SECRET_LIST_TEMPLATE = "{{range .items}}" + _ROW + "{{end}}"


class KubectlError(Exception):
    """kubectl is missing, timed out or reported a failure."""


@dataclass
class KubeItem:
    """A secret's certificate data, or the reason it could not be read."""

    source: str
    pem: bytes = b""
    used_by: list[str] = field(default_factory=list)
    error: str | None = None


def run_kubectl(args: list[str]) -> str:
    """Run kubectl and return its standard output."""
    try:
        done = subprocess.run(
            ["kubectl", f"--request-timeout={REQUEST_TIMEOUT}s", *args],
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=PROCESS_TIMEOUT,
        )
    except FileNotFoundError:
        raise KubectlError("kubectl not found on PATH") from None
    except subprocess.TimeoutExpired:
        raise KubectlError(f"kubectl gave no answer within {PROCESS_TIMEOUT} seconds") from None
    if done.returncode != 0:
        # kubectl may log retries first; the last line holds the actual reason.
        lines = done.stderr.strip().splitlines()
        raise KubectlError(lines[-1] if lines else f"kubectl exited with status {done.returncode}")
    return done.stdout


def _parse_rows(output: str) -> dict[tuple[str, str], KubeItem]:
    items = {}
    for line in output.splitlines():
        if not line:
            continue
        namespace, name, encoded = line.split("\t")
        item = KubeItem(source=f"secret/{namespace}/{name}")
        if not encoded:
            item.error = "secret has no tls.crt"
        else:
            try:
                item.pem = base64.b64decode(encoded, validate=True)
            except binascii.Error:
                item.error = "tls.crt is not valid base64"
        items[namespace, name] = item
    return items


def _ingress_references(output: str) -> dict[tuple[str, str], list[str]]:
    """Map (namespace, secret name) to the ingresses whose spec.tls names it."""
    references: dict[tuple[str, str], list[str]] = {}
    for ingress in json.loads(output).get("items") or []:
        namespace, name = ingress["metadata"]["namespace"], ingress["metadata"]["name"]
        label = f"ingress/{namespace}/{name}"
        for entry in (ingress.get("spec") or {}).get("tls") or []:
            secret = entry.get("secretName")
            if not secret:
                continue  # served with the ingress controller's default certificate
            users = references.setdefault((namespace, secret), [])
            if label not in users:
                users.append(label)
    return references


def load_kube_items(
    namespaces: list[str] | None = None,
    context: str | None = None,
    kubectl: Callable[[list[str]], str] = run_kubectl,
) -> list[KubeItem]:
    """Read TLS secrets, and the secrets that ingresses refer to.

    ``namespaces`` limits the scan; by default every namespace is read. A
    request that fails becomes an item with ``error`` set, so that one denied
    permission does not hide the certificates that could be read.
    """
    base = [f"--context={context}"] if context else []
    results: list[KubeItem] = []
    for namespace in dict.fromkeys(namespaces or [""]):
        scope = [f"--namespace={namespace}"] if namespace else ["--all-namespaces"]
        where = f"namespace {namespace}" if namespace else "all namespaces"

        secrets: dict[tuple[str, str], KubeItem] = {}
        try:
            secrets = _parse_rows(
                kubectl(
                    [*base, "get", "secrets", *scope, "--field-selector=type=kubernetes.io/tls",
                     f"--output=go-template={SECRET_LIST_TEMPLATE}"]
                )
            )
        except KubectlError as exc:
            results.append(KubeItem(source=f"secrets in {where}", error=str(exc)))

        references: dict[tuple[str, str], list[str]] = {}
        try:
            references = _ingress_references(
                kubectl([*base, "get", "ingresses.networking.k8s.io", *scope, "--output=json"])
            )
        except KubectlError as exc:
            results.append(KubeItem(source=f"ingresses in {where}", error=str(exc)))

        for key, users in references.items():
            if key not in secrets:
                secrets[key] = _load_referenced_secret(key, base, kubectl)
            secrets[key].used_by = users
        results.extend(secrets.values())
    return results


def _load_referenced_secret(
    key: tuple[str, str], base: list[str], kubectl: Callable[[list[str]], str]
) -> KubeItem:
    """Fetch one secret that was not in the list: another type, or missing."""
    namespace, name = key
    source = f"secret/{namespace}/{name}"
    try:
        output = kubectl(
            [*base, "get", f"secrets/{name}", f"--namespace={namespace}", "--ignore-not-found",
             f"--output=go-template={SECRET_TEMPLATE}"]
        )
    except KubectlError as exc:
        return KubeItem(source=source, error=str(exc))
    return _parse_rows(output).get(key) or KubeItem(source=source, error="secret does not exist")
