import asyncio
import concurrent.futures
import contextlib
import gc
import socket
import ssl
import sys
import sysconfig
import threading
import typing
import warnings

import pytest

import truststore
from tests.conftest import NETWORK_TIMEOUT, Server
from truststore import _api

# Make sure the httpserver doesn't hang
# if the client drops the connection due to a cert verification error
socket.setdefaulttimeout(10)


def wrap_and_close_sockets(ctx: truststore.SSLContext, host: str, port: int) -> None:
    for _ in range(100):
        sock = None
        try:
            sock = socket.create_connection((host, port))
            sock = ctx.wrap_socket(sock, server_hostname=host)
        finally:
            if sock:
                sock.close()


@pytest.mark.asyncio
async def test_threading(server):
    def run_threads():
        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        threads = [
            threading.Thread(
                target=wrap_and_close_sockets, args=(ctx, server.host, server.port)
            )
            for _ in range(16)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    pypy = sys.implementation.name == "pypy"
    with warnings.catch_warnings():
        # PyPy reports aiohttp resources after the stress server closes.
        if pypy:
            warnings.filterwarnings(
                "ignore",
                message=r"unclosed (?:<socket\.socket|transport <_SelectorSocketTransport).*",
                category=ResourceWarning,
            )
        await asyncio.to_thread(run_threads)
        await server.close()
        if pypy:
            gc.collect()


def test_wrap_bio_configures_context_under_lock(monkeypatch):
    """wrap_bio() must configure the shared context while holding the
    context lock, the same as wrap_socket() does, because configuring
    the context mutates it.
    """
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    original_configure_context = _api._configure_context
    locked_while_configuring = []

    def is_locked(ctx_lock):
        if acquired := ctx_lock.acquire(blocking=False):
            ctx_lock.release()
        return not acquired

    @contextlib.contextmanager
    def tracking_configure_context(inner_ctx):
        with original_configure_context(inner_ctx):

            def check_lock():
                # Has to be checked from another thread to avoid
                # RLock allowing us to acquire the lock.
                locked_while_configuring.append(is_locked(ctx._ctx_lock))

            check_thread = threading.Thread(target=check_lock)
            check_thread.start()
            check_thread.join()

            yield

    monkeypatch.setattr(_api, "_configure_context", tracking_configure_context)

    ctx.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_hostname="localhost")

    assert locked_while_configuring == [True]
    # The lock is only held across the configuration itself,
    # not for the duration of the wrap.
    assert not is_locked(ctx._ctx_lock)


def test_threading_wrap_bio():
    """Stress the wrap_bio() path from many threads sharing one context.

    Unlike the test above this one is probabilistic: without the lock the
    concurrent mutation of the shared context is a data race inside OpenSSL,
    so the failure is a native abort or segfault that takes the whole
    process (and therefore the test run) down rather than a failed assert.
    """

    def wrap_bios(ctx: truststore.SSLContext, host: str) -> None:
        for _ in range(100):
            ctx.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_hostname=host)

    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    threads = [
        threading.Thread(target=wrap_bios, args=(ctx, "localhost")) for _ in range(16)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


def handshake_on_connect(ctx: ssl.SSLContext, server: Server) -> None:
    # wrap_socket() on a connected socket, handshake during wrap.
    sock = socket.create_connection((server.host, server.port))
    try:
        ctx.wrap_socket(sock, server_hostname=server.host).close()
    finally:
        sock.close()


def handshake_deferred(ctx: ssl.SSLContext, server: Server) -> None:
    # wrap_socket(do_handshake_on_connect=False), then explicit do_handshake().
    sock = socket.create_connection((server.host, server.port))
    try:
        tls = ctx.wrap_socket(
            sock, server_hostname=server.host, do_handshake_on_connect=False
        )
        try:
            tls.do_handshake()
        finally:
            tls.close()
    finally:
        sock.close()


def handshake_wrap_then_connect(
    ctx: ssl.SSLContext, server: Server, *, connect_ex: bool = False
) -> None:
    address = (server.host, server.port)
    with (
        socket.socket() as raw,
        ctx.wrap_socket(raw, server_hostname=server.host) as tls,
    ):
        if connect_ex:
            assert tls.connect_ex(address) == 0
        else:
            tls.connect(address)

        assert tls.version() is not None


def handshake_bio(ctx: ssl.SSLContext, server: Server) -> None:
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname=server.host)
    _finish_handshake(obj, incoming, outgoing, server)


def _finish_handshake(
    obj: ssl.SSLObject, incoming: ssl.MemoryBIO, outgoing: ssl.MemoryBIO, server: Server
) -> None:
    with socket.create_connection((server.host, server.port)) as sock:
        while True:
            try:
                obj.do_handshake()
                return
            except ssl.SSLWantReadError:
                if pending := outgoing.read():
                    sock.sendall(pending)
                if chunk := sock.recv(65536):
                    incoming.write(chunk)
                else:
                    incoming.write_eof()


handshakes = pytest.mark.parametrize(
    "handshake",
    [
        handshake_on_connect,
        handshake_deferred,
        handshake_wrap_then_connect,
        handshake_bio,
    ],
    ids=["on_connect", "deferred", "wrap_then_connect", "bio"],
)

post_handshake_verification_only = pytest.mark.skipif(
    sys.platform not in ("darwin", "win32"),
    reason="requires post-handshake peer verification",
)


@pytest.mark.parametrize("connect_ex", [False, True], ids=["connect", "connect_ex"])
@pytest.mark.asyncio
async def test_unconnected_socket_trusts_system_ca(
    server: Server, *, connect_ex: bool
) -> None:
    # The server's CA is installed in the system store only.
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    await asyncio.to_thread(
        handshake_wrap_then_connect, ctx, server, connect_ex=connect_ex
    )


@post_handshake_verification_only
@pytest.mark.parametrize("connect_ex", [False, True], ids=["connect", "connect_ex"])
@pytest.mark.asyncio
async def test_unconnected_socket_uses_system_verifier(
    invalid_server: Server, *, connect_ex: bool
) -> None:
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    # Both paths must report the native verifier's error for the same CA.
    # A premature rejection by OpenSSL produces a different error code.
    with pytest.raises(ssl.SSLCertVerificationError) as connected:
        await asyncio.to_thread(handshake_on_connect, ctx, invalid_server)
    with pytest.raises(ssl.SSLCertVerificationError) as unconnected:
        await asyncio.to_thread(
            handshake_wrap_then_connect, ctx, invalid_server, connect_ex=connect_ex
        )

    assert unconnected.value.verify_code == connected.value.verify_code
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


@post_handshake_verification_only
@pytest.mark.asyncio
async def test_deferred_socket_verifies_without_the_context_lock(
    invalid_server: Server,
) -> None:
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    address = invalid_server.host, invalid_server.port

    with (
        await asyncio.to_thread(
            socket.create_connection, address, NETWORK_TIMEOUT
        ) as raw,
        ctx.wrap_socket(
            raw, server_hostname=invalid_server.host, do_handshake_on_connect=False
        ) as tls,
    ):
        # The worker must finish verification while this thread owns the lock.
        with ctx._ctx_lock, pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.wait_for(
                asyncio.to_thread(tls.do_handshake), timeout=NETWORK_TIMEOUT
            )

        assert tls.fileno() == -1


@post_handshake_verification_only
@pytest.mark.asyncio
async def test_peer_verification_does_not_need_the_context_lock(
    invalid_server: Server,
) -> None:
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname=invalid_server.host)

    # A different thread owns the context lock for the whole handshake.
    # The native verifier still has to reject the untrusted issuer.
    with ctx._ctx_lock, pytest.raises(ssl.SSLCertVerificationError):
        await asyncio.wait_for(
            asyncio.to_thread(
                _finish_handshake, obj, incoming, outgoing, invalid_server
            ),
            timeout=NETWORK_TIMEOUT,
        )


@handshakes
@pytest.mark.asyncio
async def test_single_handshake_fails_verification(
    handshake: typing.Callable[[ssl.SSLContext, Server], None], invalid_server: Server
) -> None:
    def test_thread():
        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is True

        with pytest.raises(ssl.SSLCertVerificationError):
            handshake(ctx, invalid_server)

        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is True

    thread = asyncio.to_thread(test_thread)
    await thread


@handshakes
@pytest.mark.asyncio
async def test_concurrent_handshakes_never_skip_verification(
    handshake: typing.Callable[[ssl.SSLContext, Server], None],
    invalid_server: Server,
) -> None:
    def test_thread():
        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is True

        worker_count = 10
        handshake_count = 50
        if sys.platform == "win32" and sysconfig.get_config_var("Py_GIL_DISABLED"):
            # One attempt per worker retains concurrent coverage without repeating
            # slow Windows chain validation on free-threaded builds.
            handshake_count = worker_count

        # Observer thread: through the public API, the context must never appear
        # relaxed, even while other threads are inside _configure_context().
        stop = threading.Event()
        relaxed_observations: list[tuple[ssl.VerifyMode, bool]] = []

        def observer_thread() -> None:
            while not stop.wait(0.0005):
                mode, check = ctx.verify_mode, ctx.check_hostname
                if mode != ssl.CERT_REQUIRED or check is not True:
                    relaxed_observations.append((mode, check))

        observer = threading.Thread(target=observer_thread, daemon=True)
        observer.start()

        def attempt_handshake(
            handshake: typing.Callable[[ssl.SSLContext, Server], None],
            ctx: ssl.SSLContext,
            server: Server,
        ) -> BaseException | None:
            # Attempt a handshake, returning None only if the handshake
            # fails with a cert verification error, otherwise an exception.
            try:
                handshake(ctx, server)
            except ssl.SSLCertVerificationError:
                return None
            # Return any unexpected error to the parent thread for assertion.
            except Exception as e:  # noqa: BLE001
                return e
            return AssertionError("Handshake didn't raise an error")

        try:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=worker_count
            ) as pool:
                outcomes = list(
                    pool.map(
                        lambda _: attempt_handshake(handshake, ctx, invalid_server),
                        range(handshake_count),
                    )
                )
        finally:
            stop.set()
            observer.join(timeout=5)

        failures = [o for o in outcomes if o is not None]
        unexpected_successes = sum(isinstance(o, AssertionError) for o in failures)
        assert not failures
        assert not relaxed_observations
        assert not unexpected_successes

        # Context hasn't been downgraded.
        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is True

        with pytest.raises(ssl.SSLCertVerificationError):
            handshake(ctx, invalid_server)

    thread = asyncio.to_thread(test_thread)
    await thread
