import asyncio
import contextlib
import datetime
import inspect
import platform
import socket
import ssl
import socket
import ssl
import sys
from collections.abc import Iterator
from unittest import mock

import pytest
import trustme
import urllib3
from pytest_httpserver import HTTPServer
from urllib3.exceptions import InsecureRequestWarning, SSLError

import truststore
from tests.conftest import NETWORK_TIMEOUT
from truststore import _api


@contextlib.contextmanager
def _check_chain_extraction() -> Iterator[None]:
    # Only the Windows and macOS verifiers need the chain after the handshake.
    with mock.patch.object(
        _api, "_get_unverified_chain_bytes", wraps=_api._get_unverified_chain_bytes
    ) as extract:
        yield

    assert extract.called == (platform.system() in ("Windows", "Darwin"))


def test_minimum_maximum_version(trustme_ca, httpserver):
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme_ca.configure_trust(ctx)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2

    with (
        socket.create_connection(
            (httpserver.host, httpserver.port), timeout=NETWORK_TIMEOUT
        ) as sock,
        ctx.wrap_socket(sock, server_hostname="localhost") as tls,
    ):
        assert tls.version() == "TLSv1.2"

    assert ctx.minimum_version in (
        ssl.TLSVersion.TLSv1_2,
        ssl.TLSVersion.MINIMUM_SUPPORTED,
    )
    assert ctx.maximum_version == ssl.TLSVersion.TLSv1_2


def test_check_hostname_rejects_mismatch(trustme_ca, httpserver):
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme_ca.configure_trust(ctx)
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED

    # Establish trust first so an unrelated CA failure cannot satisfy the rejection.
    with (
        socket.create_connection(
            (httpserver.host, httpserver.port), timeout=NETWORK_TIMEOUT
        ) as sock,
        _check_chain_extraction(),
        ctx.wrap_socket(sock, server_hostname="localhost"),
    ):
        pass

    with (
        socket.create_connection(
            (httpserver.host, httpserver.port), timeout=NETWORK_TIMEOUT
        ) as sock,
        pytest.raises(ssl.SSLCertVerificationError),
    ):
        ctx.wrap_socket(sock, server_hostname="wrong.example")


@pytest.mark.asyncio
async def test_asyncio_verifies_issuer_and_hostname(
    trustme_ca: trustme.CA, httpserver: HTTPServer
) -> None:
    # asyncio uses wrap_bio(), where the handshake runs after wrapping.
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    address = httpserver.host, httpserver.port

    with pytest.raises(ssl.SSLCertVerificationError):
        await asyncio.open_connection(*address, ssl=ctx, server_hostname="localhost")

    trustme_ca.configure_trust(ctx)
    with _check_chain_extraction():
        _, writer = await asyncio.open_connection(
            *address, ssl=ctx, server_hostname="localhost"
        )
        writer.close()
        await writer.wait_closed()

    with pytest.raises(ssl.SSLCertVerificationError):
        await asyncio.open_connection(
            *address, ssl=ctx, server_hostname="wrong.example"
        )


def test_verify_mode_cert_none(trustme_ca, httpserver, httpserver_ssl_context):
    expired = trustme_ca.issue_cert(
        "localhost",
        not_before=datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc),
        not_after=datetime.datetime(2001, 1, 1, tzinfo=datetime.timezone.utc),
    )
    expired.configure_cert(httpserver_ssl_context)
    httpserver.expect_request("/").respond_with_data("ok")

    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme_ca.configure_trust(ctx)
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED

    with (
        urllib3.PoolManager(
            ssl_context=ctx, retries=False, timeout=NETWORK_TIMEOUT
        ) as http,
        pytest.raises(SSLError),
    ):
        http.request("GET", httpserver.url_for("/"), redirect=False)

    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    assert ctx.check_hostname is False
    assert ctx.verify_mode == ssl.CERT_NONE

    with (
        urllib3.PoolManager(
            ssl_context=ctx, retries=False, timeout=NETWORK_TIMEOUT
        ) as http,
        pytest.warns(InsecureRequestWarning) as w,
    ):
        response = http.request("GET", httpserver.url_for("/"), redirect=False)

    assert response.status == 200
    assert response.data == b"ok"
    assert len(w) == 1


def _handshake(ctx: ssl.SSLContext, httpserver) -> None:
    with (
        socket.create_connection(
            (httpserver.host, httpserver.port), timeout=NETWORK_TIMEOUT
        ) as sock,
        ctx.wrap_socket(sock, server_hostname="localhost"),
    ):
        pass


def test_set_ecdh_curve_is_applied(trustme_ca, httpserver, httpserver_ssl_context):
    httpserver_ssl_context.set_ecdh_curve("prime256v1")

    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme_ca.configure_trust(ctx)
    ctx.set_ecdh_curve("prime256v1")
    _handshake(ctx, httpserver)

    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme_ca.configure_trust(ctx)
    ctx.set_ecdh_curve("secp384r1")
    with pytest.raises(ssl.SSLError):
        _handshake(ctx, httpserver)


def requires_sslcontext_methods(*names: str) -> pytest.MarkDecorator:
    # Added in Python 3.15, detected by feature in case of backports.
    return pytest.mark.skipif(
        not all(hasattr(ssl.SSLContext, name) for name in names),
        reason="ssl.SSLContext doesn't have "
        + ", ".join(f"{name}()" for name in names),
    )


@requires_sslcontext_methods("set_groups")
def test_set_groups_is_applied(trustme_ca, httpserver, httpserver_ssl_context):
    httpserver_ssl_context.set_groups("X25519")

    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme_ca.configure_trust(ctx)
    ctx.set_groups("X25519:secp384r1")
    _handshake(ctx, httpserver)

    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme_ca.configure_trust(ctx)
    ctx.set_groups("secp384r1")
    with pytest.raises(ssl.SSLError):
        _handshake(ctx, httpserver)


@requires_sslcontext_methods("set_ciphersuites")
def test_set_ciphersuites_is_applied(trustme_ca, httpserver, httpserver_ssl_context):
    httpserver_ssl_context.set_ciphersuites("TLS_AES_256_GCM_SHA384")

    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme_ca.configure_trust(ctx)
    ctx.set_ciphersuites("TLS_CHACHA20_POLY1305_SHA256")
    with pytest.raises(ssl.SSLError):
        _handshake(ctx, httpserver)


@requires_sslcontext_methods("set_server_sigalgs")
def test_set_server_sigalgs_is_applied(trustme_ca, httpserver):
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme_ca.configure_trust(ctx)
    # trustme issues ECDSA certificates, which can't sign with Ed25519.
    ctx.set_server_sigalgs("ed25519")
    with pytest.raises(ssl.SSLError):
        _handshake(ctx, httpserver)


@requires_sslcontext_methods("set_client_sigalgs", "get_groups")
def test_set_client_sigalgs_and_get_groups_delegate():
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with mock.patch.object(ctx._ctx, "set_client_sigalgs") as set_client_sigalgs:
        ctx.set_client_sigalgs("ed25519")
    set_client_sigalgs.assert_called_once_with("ed25519")

    with mock.patch.object(ctx._ctx, "get_groups", return_value=["x25519"]) as get:
        assert ctx.get_groups(include_aliases=True) == ["x25519"]
    get.assert_called_once_with(include_aliases=True)


# Server-side settings that truststore.SSLContext doesn't need to forward.
_NOT_FORWARDED = {"load_dh_params", "set_servername_callback"}


@pytest.mark.skipif(
    sys.implementation.name != "cpython",
    reason="Only CPython subclasses ssl.SSLContext, elsewhere a gap raises",
)
def test_public_sslcontext_methods_are_forwarded():
    # On CPython a method inherited from ssl.SSLContext acts on the outer
    # context, which truststore never uses for handshakes, so the setting
    # would be lost without any error.
    missing = {
        name
        for name in dir(ssl.SSLContext)
        if not name.startswith("_")
        and inspect.isroutine(inspect.getattr_static(ssl.SSLContext, name))
        and name not in truststore.SSLContext.__dict__
        and name not in _NOT_FORWARDED
    }
    assert missing == set()
