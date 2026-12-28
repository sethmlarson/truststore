import ssl
import sys

# Hold on to the original class so we can create it consistently
# even if we inject our own SSLContext into the ssl module.
_original_SSLContext = ssl.SSLContext
_original_super_SSLContext = super(_original_SSLContext, _original_SSLContext)

# CPython is known to be good, but non-CPython implementations
# may implement SSLContext differently so to be safe we don't
# subclass the SSLContext.

# This is returned by truststore.SSLContext.__class__()
_truststore_SSLContext_dunder_class: type | None

# This value is the superclass of truststore.SSLContext.
_truststore_SSLContext_super_class: type

if sys.implementation.name == "cpython":
    import _ssl as _ssl_cext  # C-extension, CPython only

    _truststore_SSLContext_super_class = _original_SSLContext
    _truststore_SSLContext_dunder_class = None
else:
    _truststore_SSLContext_super_class = object
    _truststore_SSLContext_dunder_class = _original_SSLContext


def _set_ssl_context_verify_mode(
    ssl_context: ssl.SSLContext, verify_mode: ssl.VerifyMode
) -> None:
    if sys.implementation.name == "cpython":
        # Use the C-extension descriptor directly to bypass all Python-level
        # ssl.SSLContext property setters. This avoids RecursionError when
        # ssl.SSLContext has been pre-patched by another library before this
        # module is imported — most commonly pip's own vendored truststore
        # (pip._vendor.truststore), which injects itself on every pip import.
        # When two truststore copies are both injected, the Python-level
        # verify_mode setter loops back through the patched MRO infinitely.
        #
        # _ctx holds the original SSLContext before truststore's wrapping;
        # fall back to ssl_context itself if _ctx is absent (e.g. PyPy).
        #
        # Fixes: https://github.com/sethmlarson/truststore/issues/214
        # Related: #222, #165, #143, #121
        target = getattr(ssl_context, "_ctx", ssl_context)
        _ssl_cext._SSLContext.verify_mode.__set__(target, verify_mode)  # type: ignore[attr-defined]
    else:
        _original_super_SSLContext.verify_mode.__set__(ssl_context, verify_mode)  # type: ignore[attr-defined]
