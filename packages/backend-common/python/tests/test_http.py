"""suite_client presents the app's own suite certificate (mutual TLS), under the names
ops/step-ca/issue-cert.sh writes."""

import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from suite_common.http import tls_context

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl command")


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def pki(tmp_path):
    """A suite root, a server certificate for 127.0.0.1 and a client certificate for jot.suite.internal."""
    openssl(
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "1",
        "-subj",
        "/CN=Suite root",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        cwd=tmp_path,
    )
    for name, ext in (
        ("server", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth"),
        ("client", "subjectAltName=DNS:jot.suite.internal\nextendedKeyUsage=clientAuth"),
    ):
        (tmp_path / f"{name}.ext").write_text(ext + "\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
        openssl(
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            f"{name}.key",
            "-out",
            f"{name}.csr",
            "-subj",
            f"/CN={name}",
            cwd=tmp_path,
        )
        openssl(
            "x509",
            "-req",
            "-in",
            f"{name}.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            f"{name}.pem",
            "-days",
            "1",
            "-extfile",
            f"{name}.ext",
            cwd=tmp_path,
        )
    return tmp_path


def peer_seen_by_server(pki, client_context) -> dict:
    """Run one handshake against a server that asks for a client certificate; return what it saw."""
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(pki / "server.pem", pki / "server.key")
    server.load_verify_locations(pki / "ca.pem")
    server.verify_mode = ssl.CERT_OPTIONAL
    seen: dict = {}
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]

        def accept():
            conn, _ = listener.accept()
            with server.wrap_socket(conn, server_side=True) as tls:
                seen.update(tls.getpeercert() or {})

        thread = threading.Thread(target=accept)
        thread.start()
        with socket.create_connection(("127.0.0.1", port)) as raw, client_context.wrap_socket(raw, server_hostname="127.0.0.1"):
            pass
        thread.join(5)
    return seen


@pytest.mark.parametrize("names", [("cert.pem", "key.pem"), ("tls.crt", "tls.key")])
def test_the_client_presents_its_suite_certificate(pki, settings, names):
    certs = pki / "certs"
    certs.mkdir()
    shutil.copy(pki / "client.pem", certs / names[0])
    shutil.copy(pki / "client.key", certs / names[1])
    ctx = tls_context(settings.model_copy(update={"suite_ca_file": pki / "ca.pem"}), certs)
    assert ("DNS", "jot.suite.internal") in peer_seen_by_server(pki, ctx)["subjectAltName"]


def test_without_a_certificate_the_client_still_trusts_only_the_suite_root(pki, settings, tmp_path):
    ctx = tls_context(settings.model_copy(update={"suite_ca_file": pki / "ca.pem"}), tmp_path / "none")
    assert peer_seen_by_server(pki, ctx) == {}
    assert tls_context(settings, tmp_path) is True  # no suite root configured: development only
