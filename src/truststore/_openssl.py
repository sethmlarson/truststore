import contextlib
import os
import re
import ssl
import typing

# candidates based on https://github.com/tiran/certifi-system-store by Christian Heimes
_CA_FILE_CANDIDATES = [
    # Alpine, Arch, Fedora 34-43, OpenWRT, RHEL 9-10, BSD
    "/etc/ssl/cert.pem",
    # Fedora 44+, RHEL 11+
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    # Fedora <= 34, RHEL <= 9, CentOS <= 9
    "/etc/pki/tls/cert.pem",
    # Debian, Ubuntu (requires ca-certificates)
    "/etc/ssl/certs/ca-certificates.crt",
    # SUSE
    "/etc/ssl/ca-bundle.pem",
    # Android stores its system CA certificates as one PEM file per certificate.
    # Since Android 14 the store lives in the (updatable) Conscrypt APEX module;
    "/apex/com.android.conscrypt/cacerts",
    "/system/etc/security/cacerts",
]

_HASHED_CERT_FILENAME_RE = re.compile(r"^[0-9a-fA-F]{8}\.[0-9]$")
_CONTEXT_CA_STATE_ATTR = "_truststore_openssl_ca_state"


class _FileIdentity(typing.NamedTuple):
    """Identify a file version without reading its contents."""

    path: str
    device: int
    inode: int
    size: int
    modified_ns: int
    changed_ns: int


class _DefaultPaths(typing.NamedTuple):
    cafile: _FileIdentity | None
    capath: str | None
    directory_override: str | None


@contextlib.contextmanager
def _configure_context(ctx: ssl.SSLContext) -> typing.Iterator[None]:
    """Refresh the selected source under the context's existing lock."""
    defaults = ssl.get_default_verify_paths()

    # Python filters out missing paths and treats a directory list as one
    # path. Let OpenSSL interpret either override, even an empty value.
    if (
        defaults.openssl_cafile_env in os.environ
        or defaults.openssl_capath_env in os.environ
        or defaults.cafile
        or (defaults.capath and _capath_contains_certs(defaults.capath))
    ):
        _load_defaults(ctx, defaults)
    else:
        _load_alternates(ctx, defaults, _CA_FILE_CANDIDATES)

    yield


def _load_defaults(ctx: ssl.SSLContext, defaults: ssl.DefaultVerifyPaths) -> None:
    # Python filters out directory lists like /one:/two. OpenSSL uses the
    # full setting, even if both lists resolve to None in defaults.capath.
    source = _DefaultPaths(
        _file_identity(defaults.cafile),
        defaults.capath,
        os.environ.get(defaults.openssl_capath_env),
    )
    previous = getattr(ctx, _CONTEXT_CA_STATE_ATTR, None)
    if source == previous:
        return

    if (
        isinstance(previous, _DefaultPaths)
        and source.capath == previous.capath
        and source.directory_override == previous.directory_override
        and source.cafile is not None
    ):
        # The directory is already registered. Keep it usable and retry the
        # file on the next wrap if the replacement isn't ready yet.
        try:
            ctx.load_verify_locations(cafile=source.cafile.path)
        except OSError:
            return
    else:
        before = ctx.cert_store_stats()
        ctx.set_default_verify_paths()

        # Default setup can silently skip a file. If nothing was added, confirm
        # the file with an explicit load on the next wrap, even for duplicates.
        if source.cafile is not None and ctx.cert_store_stats() == before:
            source = source._replace(cafile=None)

    setattr(ctx, _CONTEXT_CA_STATE_ATTR, source)


def _load_alternates(
    ctx: ssl.SSLContext,
    defaults: ssl.DefaultVerifyPaths,
    candidates: typing.Iterable[str],
) -> None:
    # Stop at the first usable source. Later candidates can be inaccessible.
    previous = getattr(ctx, _CONTEXT_CA_STATE_ATTR, None)
    for path in candidates:
        if os.path.isdir(path):
            files = _directory_file_identities(path)
            if not files:
                continue
            if files == previous:
                return

            cadata = load_cadir_to_cadata(path)
            if not cadata:
                continue

            ctx.load_verify_locations(cadata=cadata)
            setattr(ctx, _CONTEXT_CA_STATE_ATTR, files)
            return

        if os.path.isfile(path):
            identity = _file_identity(path)
            if identity is not None and identity == previous:
                return

            ctx.load_verify_locations(cafile=path)
            setattr(ctx, _CONTEXT_CA_STATE_ATTR, identity)
            return

    # GraalPy reports no paths but can still use the Java trust store.
    # Check the original paths since Python filters out missing files.
    if not (
        defaults.openssl_cafile
        or defaults.openssl_capath
        or defaults.openssl_cafile_env in os.environ
        or defaults.openssl_capath_env in os.environ
    ):
        _load_defaults(ctx, defaults)


def _file_identity(path: str | None) -> _FileIdentity | None:
    """Return the file metadata that changes for ordinary content updates."""

    if path is None:
        return None

    try:
        stat = os.stat(path)
    except OSError:
        return None
    return _FileIdentity(
        path=path,
        device=stat.st_dev,
        inode=stat.st_ino,
        size=stat.st_size,
        modified_ns=stat.st_mtime_ns,
        changed_ns=stat.st_ctime_ns,
    )


def _directory_file_identities(path: str) -> tuple[_FileIdentity, ...]:
    """Return hashed certificate file identities in filename order."""

    files = []
    for name in sorted(os.listdir(path)):
        if not _HASHED_CERT_FILENAME_RE.match(name):
            continue

        identity = _file_identity(os.path.join(path, name))
        if identity is not None:
            files.append(identity)
    return tuple(files)


def load_cadir_to_cadata(cadir: str) -> str | None:
    """Load the CA certificates in a directory by constructing a single PEM
    string.

    Returns None if no certificates could be found.
    """
    pems = []
    for name in os.listdir(cadir):
        if _HASHED_CERT_FILENAME_RE.match(name):
            try:
                with open(os.path.join(cadir, name), encoding="ascii") as f:
                    pems.append(f.read())
            except (OSError, UnicodeDecodeError):
                pass
    if pems:
        return "\n".join(pems)
    return None


def _capath_contains_certs(capath: str) -> bool:
    """Check whether capath exists and contains certs in the expected format."""
    if not os.path.isdir(capath):
        return False
    return any(_HASHED_CERT_FILENAME_RE.match(name) for name in os.listdir(capath))


def _verify_peercerts_impl(
    ssl_context: ssl.SSLContext,
    cert_chain: list[bytes],
    server_hostname: str | None = None,
) -> None:
    # This is a no-op because we've enabled SSLContext's built-in
    # verification via verify_mode=CERT_REQUIRED, and don't need to repeat it.
    pass
