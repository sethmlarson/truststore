import datetime as dt
import os
import platform
import ssl
from pathlib import Path

import pytest
import trustme
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from OpenSSL.crypto import X509

import truststore
import truststore._openssl as openssl_backend

pytestmark = pytest.mark.skipif(
    platform.system() != "Linux",
    reason="These tests exercise the OpenSSL system-store backend",
)


def _handshake(ctx: truststore.SSLContext, cert: trustme.LeafCert) -> None:
    """Complete one in-memory client/server TLS handshake."""

    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert.configure_cert(server_context)

    client_in = ssl.MemoryBIO()
    client_out = ssl.MemoryBIO()
    server_in = ssl.MemoryBIO()
    server_out = ssl.MemoryBIO()

    client = ctx.wrap_bio(client_in, client_out, server_hostname="localhost")
    server = server_context.wrap_bio(server_in, server_out, server_side=True)
    connections = (client, server)
    transfers = ((client_out, server_in), (server_out, client_in))
    completed = [False, False]

    while True:
        progress = False
        # Advance each side until it needs records from its peer.
        for index, connection in enumerate(connections):
            if completed[index]:
                continue

            try:
                connection.do_handshake()
                completed[index] = True
                progress = True
            except ssl.SSLWantReadError:
                pass

        # Transfer pending records in both directions.
        for outgoing, incoming in transfers:
            if data := outgoing.read():
                incoming.write(data)
                progress = True

        if all(completed):
            return
        if not progress:
            raise RuntimeError("TLS handshake made no progress")


def _make_crl(
    ca: trustme.CA,
    leaf: x509.Certificate,
    *,
    revoked: bool,
    number: int,
    age_minutes: int,
) -> bytes:
    """Return a signed CRL for the generated CA and leaf."""

    now = dt.datetime.now(dt.timezone.utc)
    ca_certificate = x509.load_pem_x509_certificate(ca.cert_pem.bytes())
    ca_key = serialization.load_pem_private_key(ca.private_key_pem.bytes(), None)
    assert isinstance(ca_key, (ec.EllipticCurvePrivateKey, rsa.RSAPrivateKey))

    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_certificate.subject)
        .last_update(now - dt.timedelta(minutes=age_minutes))
        .next_update(now + dt.timedelta(days=1))
        .add_extension(x509.CRLNumber(number), critical=False)
    )

    if revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(leaf.serial_number)
            .revocation_date(now - dt.timedelta(seconds=1))
            .build()
        )
    return builder.sign(ca_key, hashes.SHA256()).public_bytes(
        serialization.Encoding.PEM
    )


def _default_bundle(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    contents: bytes,
) -> Path:
    """Create a CA bundle selected through OpenSSL's environment variables."""

    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(contents)
    monkeypatch.setenv("SSL_CERT_FILE", str(bundle))
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path / "missing"))
    return bundle


def test_reused_context_loads_replaced_default_bundle(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    first_ca = trustme.CA()
    second_ca = trustme.CA()
    first_pem = first_ca.cert_pem.bytes()
    second_pem = second_ca.cert_pem.bytes()

    # The two signatures can produce PEM encodings of different lengths.
    size = max(len(first_pem), len(second_pem))
    first_pem = first_pem.ljust(size, b"\n")
    second_pem = second_pem.ljust(size, b"\n")

    bundle = _default_bundle(monkeypatch, tmp_path, first_pem)
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    _handshake(ctx, first_ca.issue_cert("localhost"))

    # Preserve common cache fields so ctime is the only invalidation signal.
    before = bundle.stat()
    bundle.write_bytes(second_pem)
    os.utime(bundle, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = bundle.stat()

    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) == (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    )
    if before.st_ctime_ns == after.st_ctime_ns:
        pytest.skip("The filesystem did not record a distinct change time")

    _handshake(ctx, second_ca.issue_cert("localhost"))


def test_reused_context_loads_changed_default_crl(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    ca = trustme.CA()
    server_cert = ca.issue_cert("localhost")
    leaf = x509.load_pem_x509_certificate(server_cert.cert_chain_pems[0].bytes())

    initial_bundle = ca.cert_pem.bytes() + _make_crl(
        ca, leaf, revoked=False, number=1, age_minutes=2
    )
    bundle = _default_bundle(monkeypatch, tmp_path, initial_bundle)

    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    _handshake(ctx, server_cert)

    # OpenSSL selects the newer CRL for the same issuer.
    revoked_bundle = ca.cert_pem.bytes() + _make_crl(
        ca, leaf, revoked=True, number=2, age_minutes=0
    )
    bundle.write_bytes(revoked_bundle)

    with pytest.raises(ssl.SSLCertVerificationError, match="certificate revoked"):
        _handshake(ctx, server_cert)


def _hashed_directory(directory: Path, ca: trustme.CA) -> str:
    directory.mkdir()
    pem = ca.cert_pem.bytes()
    certificate = X509.from_cryptography(x509.load_pem_x509_certificate(pem))
    (directory / f"{certificate.subject_name_hash():08x}.0").write_bytes(pem)
    return str(directory)


@pytest.mark.parametrize("multiple", [False, True])
def test_changed_directory_on_reused_context(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, multiple: bool
) -> None:
    _default_bundle(monkeypatch, tmp_path, trustme.CA().cert_pem.bytes())
    first, second = trustme.CA(), trustme.CA()
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    prefix = [str(tmp_path / "missing")] if multiple else []

    for name, ca in (("first", first), ("second", second)):
        directory = _hashed_directory(tmp_path / name, ca)
        monkeypatch.setenv("SSL_CERT_DIR", os.pathsep.join([*prefix, directory]))

        _handshake(ctx, ca.issue_cert("localhost"))


@pytest.mark.parametrize("contents", [b"", b"invalid\n"])
def test_changed_default_file_keeps_usable_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, contents: bytes
) -> None:
    ca = trustme.CA()
    bundle = _default_bundle(monkeypatch, tmp_path, ca.cert_pem.bytes())
    other = trustme.CA()
    monkeypatch.setenv("SSL_CERT_DIR", _hashed_directory(tmp_path / "certs", other))
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    _handshake(ctx, ca.issue_cert("localhost"))

    bundle.write_bytes(contents)
    _handshake(ctx, other.issue_cert("localhost"))


def _set_default_directory(
    monkeypatch: pytest.MonkeyPatch,
    directory: str,
    cafile: str,
    override: str | None = None,
) -> None:
    """Keep the resolved paths fixed while varying the explicit setting."""
    monkeypatch.setenv("SSL_CERT_FILE", cafile)
    monkeypatch.setenv("SSL_CERT_DIR", directory)
    paths = ssl.get_default_verify_paths()
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: paths)

    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        if name != override:
            monkeypatch.delenv(name)


@pytest.mark.parametrize("override", [None, "SSL_CERT_FILE", "SSL_CERT_DIR"])
def test_missing_default_file_with_hashed_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, override: str | None
) -> None:
    ca = trustme.CA()
    directory = _hashed_directory(tmp_path / "certs", ca)
    missing = str(tmp_path / "missing.pem")
    _set_default_directory(monkeypatch, directory, missing, override)
    attempts = 0

    # PyPy tries to open the file before registering the directory.
    def load_missing_file(context: ssl.SSLContext) -> None:
        nonlocal attempts
        attempts += 1
        context.load_verify_locations(cafile=missing, capath=directory)

    monkeypatch.setattr(ssl.SSLContext, "set_default_verify_paths", load_missing_file)
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cert = ca.issue_cert("localhost")

    if override is not None:
        with pytest.raises(FileNotFoundError):
            _handshake(ctx, cert)
        return

    _handshake(ctx, cert)
    assert attempts == 1

    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(ctx, trustme.CA().issue_cert("localhost"))
    assert attempts == 1


@pytest.mark.parametrize("error", [FileNotFoundError, PermissionError])
def test_default_directory_does_not_hide_file_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, error: type[OSError]
) -> None:
    ca = trustme.CA()
    directory = _hashed_directory(tmp_path / "certs", ca)
    bundle = tmp_path / "bundle.pem"

    # A file selected during discovery can disappear before the loader runs.
    if error is FileNotFoundError:
        ca.cert_pem.write_to_path(bundle)
    _set_default_directory(monkeypatch, directory, str(bundle))
    bundle.unlink(missing_ok=True)

    def load_default_file(context: ssl.SSLContext) -> None:
        if error is PermissionError:
            raise PermissionError(str(bundle))

        context.load_verify_locations(cafile=str(bundle), capath=directory)

    monkeypatch.setattr(ssl.SSLContext, "set_default_verify_paths", load_default_file)
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    with pytest.raises(error):
        _handshake(ctx, ca.issue_cert("localhost"))


class _CountingContext(ssl.SSLContext):
    registrations = 0
    file_loads = 0

    def set_default_verify_paths(self) -> None:
        super().set_default_verify_paths()
        self.registrations += 1

    def load_verify_locations(self, cafile=None, capath=None, cadata=None) -> None:
        super().load_verify_locations(cafile, capath, cadata)
        if cafile is not None:
            self.file_loads += 1


def test_changed_file_does_not_reregister_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    bundle = _default_bundle(monkeypatch, tmp_path, trustme.CA().cert_pem.bytes())
    ctx = _CountingContext(ssl.PROTOCOL_TLS_CLIENT)

    # Neither reuse nor a file-only change should register the directory again.
    for _ in range(2):
        with openssl_backend._configure_context(ctx):
            pass

        assert ctx.registrations == 1
        assert ctx.file_loads == 0
        assert len(ctx.get_ca_certs()) == 1

    other = trustme.CA()
    other.cert_pem.write_to_path(bundle)
    with openssl_backend._configure_context(ctx):
        pass

    assert ctx.registrations == 1
    assert ctx.file_loads == 1
    assert len(ctx.get_ca_certs()) == 2


def test_retry_default_file_after_silent_load_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _default_bundle(monkeypatch, tmp_path, trustme.CA().cert_pem.bytes())
    ctx = _CountingContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme.CA().configure_trust(ctx)
    defaults = ssl.get_default_verify_paths()

    # OpenSSL can report success even when the file disappears after discovery.
    with monkeypatch.context() as patch:
        patch.setenv("SSL_CERT_FILE", str(tmp_path / "missing"))
        openssl_backend._load_defaults(ctx, defaults)

    assert len(ctx.get_ca_certs()) == 1

    with openssl_backend._configure_context(ctx):
        pass

    assert len(ctx.get_ca_certs()) == 2
    assert ctx.registrations == 1


def _default_paths(
    monkeypatch: pytest.MonkeyPatch, cafile: str, capath: str
) -> ssl.DefaultVerifyPaths:
    """Let Python filter the paths, then treat them as compiled defaults."""
    monkeypatch.setenv("SSL_CERT_FILE", cafile)
    monkeypatch.setenv("SSL_CERT_DIR", capath)
    paths = ssl.get_default_verify_paths()._replace(
        openssl_cafile=cafile, openssl_capath=capath
    )
    monkeypatch.delenv("SSL_CERT_FILE")
    monkeypatch.delenv("SSL_CERT_DIR")
    return paths


def test_failed_alternate_can_be_retried(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    bundle = tmp_path / "bundle.pem"
    defaults = _default_paths(monkeypatch, str(tmp_path / "missing.pem"), "")

    openssl_backend._load_alternates(ctx, defaults, [str(bundle)])
    assert not ctx.get_ca_certs()

    bundle.write_bytes(b"invalid\n")

    # A failed load must never mark the same file as already loaded.
    for _ in range(2):
        with pytest.raises(ssl.SSLError):
            openssl_backend._load_alternates(ctx, defaults, [str(bundle)])

    trustme.CA().cert_pem.write_to_path(bundle)
    openssl_backend._load_alternates(ctx, defaults, [str(bundle)])

    assert len(ctx.get_ca_certs()) == 1


def test_fallback_stops_at_first_usable_source(tmp_path: Path) -> None:
    directory = tmp_path / "empty"
    directory.mkdir()
    (directory / "12345678.0").write_bytes(b"\xff")
    bundle = tmp_path / "roots.pem"
    trustme.CA().cert_pem.write_to_path(bundle)
    later = tmp_path / "later"
    later.mkdir(mode=0)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    candidates = [str(directory), str(bundle), str(later)]
    try:
        openssl_backend._load_alternates(
            ctx, ssl.get_default_verify_paths(), candidates
        )
    finally:
        later.chmod(0o700)

    assert len(ctx.get_ca_certs()) == 1


def test_runtime_roots_only_without_an_alternate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    defaults = _default_paths(monkeypatch, "", "")
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: defaults)

    bundle = tmp_path / "alternate.pem"
    alternate = trustme.CA()
    alternate.cert_pem.write_to_path(bundle)
    monkeypatch.setattr(openssl_backend, "_CA_FILE_CANDIDATES", [str(bundle)])

    runtime = trustme.CA()
    registrations = 0

    def load_runtime_roots(context: ssl.SSLContext) -> None:
        nonlocal registrations
        runtime.configure_trust(context)
        registrations += 1

    monkeypatch.setattr(ssl.SSLContext, "set_default_verify_paths", load_runtime_roots)
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cert = runtime.issue_cert("localhost")

    _handshake(ctx, alternate.issue_cert("localhost"))
    assert registrations == 0

    # A cached alternate must still exclude the runtime's other issuers.
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(ctx, cert)
    assert registrations == 0

    bundle.unlink()
    for _ in range(2):
        _handshake(ctx, cert)
        assert registrations == 1


@pytest.mark.parametrize(
    "cafile, capath, override",
    [
        ("missing.pem", "", None),
        ("", "missing", None),
        ("", "", "SSL_CERT_FILE"),
        ("", "", "SSL_CERT_DIR"),
    ],
)
def test_configured_paths_keep_caller_roots(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    cafile: str,
    capath: str,
    override: str | None,
) -> None:
    monkeypatch.chdir(tmp_path)
    defaults = _default_paths(monkeypatch, cafile, capath)
    if override is not None:
        monkeypatch.setenv(override, "")

    ctx = _CountingContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme.CA().configure_trust(ctx)
    expected = ctx.get_ca_certs(binary_form=True)

    openssl_backend._load_alternates(ctx, defaults, [])

    assert ctx.registrations == 0
    assert ctx.get_ca_certs(binary_form=True) == expected
