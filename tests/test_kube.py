import base64
import io
import json
import os

import pytest

from cert_expiry_watch import cli
from cert_expiry_watch.check import run_checks
from cert_expiry_watch.kube import KubectlError, load_kube_items, run_kubectl
from conftest import NOW, make_cert


def row(namespace, name, data):
    return f"{namespace}\t{name}\t{base64.b64encode(data).decode()}\n"


def ingress(namespace, name, *secrets):
    tls = [{"hosts": ["x.test"], **({"secretName": s} if s else {})} for s in secrets]
    return {"metadata": {"namespace": namespace, "name": name}, "spec": {"tls": tls}}


class FakeKubectl:
    """Answers the three kinds of call; a KubectlError value is raised."""

    def __init__(self, secrets="", ingresses=(), single=None):
        self.secrets, self.ingresses, self.single = secrets, ingresses, single or {}
        self.calls = []

    def __call__(self, args):
        self.calls.append(args)
        resource = args[args.index("get") + 1]
        if resource == "secrets":
            answer = self.secrets
        elif resource.startswith("ingresses"):
            answer = self.ingresses
            if not isinstance(answer, Exception):
                answer = json.dumps({"items": list(answer)})
        else:
            answer = self.single.get(resource.removeprefix("secrets/"), "")
        if isinstance(answer, Exception):
            raise answer
        return answer


def check(fake, **kwargs):
    items = load_kube_items(kubectl=fake, **kwargs)
    return {r.source: r for r in run_checks([], [], 21, now=NOW, secrets=items)}


def test_secrets_are_checked_and_linked_to_ingresses():
    secrets = row("shop", "web-tls", make_cert("web.test", days_left=5)[0])
    secrets += row("shop", "spare-tls", make_cert("spare.test", days_left=90)[0])
    fake = FakeKubectl(secrets, [ingress("shop", "web", "web-tls", "web-tls"), ingress("shop", "alt", "web-tls")])
    results = check(fake)
    web = results["secret/shop/web-tls"]
    assert (web.status, web.days_remaining, web.subject, web.kind) == ("expiring", 5, "web.test", "secret")
    assert web.used_by == ["ingress/shop/web", "ingress/shop/alt"]
    assert results["secret/shop/spare-tls"].used_by == []
    assert len(fake.calls) == 2  # nothing fetched one by one


def test_same_secret_name_in_another_namespace_is_not_linked():
    pem = make_cert()[0]
    fake = FakeKubectl(row("a", "tls", pem) + row("b", "tls", pem), [ingress("b", "web", "tls")])
    results = check(fake)
    assert results["secret/a/tls"].used_by == []
    assert results["secret/b/tls"].used_by == ["ingress/b/web"]


def test_ingress_secret_of_another_type_or_missing():
    opaque = row("shop", "opaque", make_cert("opaque.test", days_left=-1)[0])
    fake = FakeKubectl("", [ingress("shop", "web", "opaque", "gone", None)], {"opaque": opaque})
    results = check(fake)
    assert results["secret/shop/opaque"].status == "expired"
    gone = results["secret/shop/gone"]
    assert (gone.status, gone.error, gone.used_by) == ("error", "secret does not exist", ["ingress/shop/web"])
    assert len(results) == 2  # the entry without a secretName is skipped


def test_chain_and_unusable_secrets():
    chain = make_cert("leaf.test", days_left=5)[0] + make_cert("ca.test", days_left=900)[0]
    secrets = row("a", "chain", chain) + row("a", "junk", b"hello") + "a\tempty\t\na\tbad\t%%%\n"
    results = check(FakeKubectl(secrets))
    assert results["secret/a/chain#1"].status == "expiring"
    assert results["secret/a/chain#2"].status == "ok"
    assert results["secret/a/junk"].error == "no PEM certificate found"
    assert results["secret/a/empty"].error == "secret has no tls.crt"
    assert results["secret/a/bad"].error == "tls.crt is not valid base64"


def test_denied_request_does_not_hide_the_rest():
    pem = row("a", "tls", make_cert()[0])
    results = check(FakeKubectl(pem, KubectlError("forbidden")))
    assert results["secret/a/tls"].status == "ok"
    assert results["ingresses in all namespaces"].error == "forbidden"

    results = check(FakeKubectl(KubectlError("forbidden"), [ingress("a", "web", "tls")], {"tls": pem}))
    assert results["secrets in all namespaces"].error == "forbidden"
    assert results["secret/a/tls"].used_by == ["ingress/a/web"]


def test_scope_flags_and_private_key_never_requested():
    fake = FakeKubectl("", [ingress("a", "web", "x")])
    load_kube_items(kubectl=fake)
    assert all("--all-namespaces" in call for call in fake.calls[:2])

    fake = FakeKubectl("", [ingress("a", "web", "x")])
    load_kube_items(["a", "b", "a"], "prod", kubectl=fake)
    assert all(call[:2] == ["--context=prod", "get"] for call in fake.calls)
    lists = [call for call in fake.calls if call[2] == "secrets"]
    assert ["--namespace=a" in call for call in lists] == [True, False]
    for call in fake.calls:
        if call[2].startswith("secrets"):
            assert any(arg.startswith("--output=go-template=") for arg in call)
        assert "tls.key" not in " ".join(call)


@pytest.fixture
def fake_binary(tmp_path, monkeypatch):
    def install(script):
        path = tmp_path / "kubectl"
        path.write_text("#!/bin/sh\n" + script)
        path.chmod(0o755)
        monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")

    return install


def test_run_kubectl(fake_binary, monkeypatch):
    fake_binary('echo "$@"\n')
    assert run_kubectl(["get", "secrets"]) == "--request-timeout=30s get secrets\n"
    fake_binary("echo retrying >&2; echo 'Unauthorized' >&2; exit 1\n")
    with pytest.raises(KubectlError, match="^Unauthorized$"):
        run_kubectl(["get"])
    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(KubectlError, match="not found"):
        run_kubectl(["get"])


def test_cli_kube(monkeypatch, capsys):
    fake = FakeKubectl(row("shop", "web-tls", make_cert("web.test", days_left=5)[0]), [ingress("shop", "web", "web-tls")])
    seen = []

    def load(namespaces, context):
        seen.append((namespaces, context))
        return load_kube_items(namespaces, context, kubectl=fake)

    monkeypatch.setattr(cli, "load_kube_items", load)
    out = io.StringIO()
    assert cli.main(["--kube", "-n", "shop", "--context", "prod"], stdout=out, now=NOW) == 1
    assert seen == [(["shop"], "prod")]
    assert out.getvalue().splitlines()[1].endswith("secret/shop/web-tls <- ingress/shop/web")

    out = io.StringIO()
    cli.main(["--kube", "--json"], stdout=out, now=NOW)
    assert json.loads(out.getvalue())["results"][0]["used_by"] == ["ingress/shop/web"]

    fake.secrets, fake.ingresses = "", []
    assert cli.main(["--kube"], stdout=io.StringIO(), now=NOW) == 0
    assert "no TLS secrets found" in capsys.readouterr().err

    with pytest.raises(SystemExit):
        cli.main(["-n", "shop", "example.com"])
    assert "need --kube" in capsys.readouterr().err
