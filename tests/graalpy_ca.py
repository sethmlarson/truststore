"""Check GraalPy's Java trust store using only the standard library."""

import os
import ssl
import sys
from unittest.mock import patch

import truststore
from truststore import _openssl


def loaded_roots(ctx: ssl.SSLContext | truststore.SSLContext) -> set[bytes]:
    client = ctx.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_hostname="localhost")
    return set(client.context.get_ca_certs(binary_form=True))


assert sys.implementation.name == "graalpy", sys.version
os.environ.pop("SSL_CERT_FILE", None)
os.environ.pop("SSL_CERT_DIR", None)

# A system CA path can bypass the Java fallback.
paths = ssl.get_default_verify_paths()
assert not any(
    (paths.cafile, paths.capath, paths.openssl_cafile, paths.openssl_capath)
), f"Expected GraalPy to report no CA paths, got {paths}"

reference = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
reference.load_default_certs()
expected = loaded_roots(reference)
assert expected, "GraalPy found no Java trust anchors"

# If GraalPy starts loading the same roots automatically, this test could
# pass even if truststore skipped the fallback.
plain = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
assert loaded_roots(plain) != expected, "A fresh SSLContext already has the Java roots"

# The runner's Linux bundles would otherwise take precedence over Java roots.
ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
with patch.object(_openssl, "_CA_FILE_CANDIDATES", []):
    actual = loaded_roots(ctx)

assert actual == expected, (
    f"Missing {len(expected - actual)} Java trust anchors, "
    f"found {len(actual - expected)} unexpected anchors"
)
