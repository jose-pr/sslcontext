"""Build a verifying :class:`ssl.SSLContext` from the usual knobs."""

from __future__ import annotations

import logging
import os
import ssl
from typing import Any, Iterable, Optional, Union

from ._sources import CertificatesLike, KeyLike, pem_and_der, read_sources

__all__ = ["create_context", "VerifyLike"]

_log = logging.getLogger(__name__)

VerifyLike = Union[bool, str, "os.PathLike[str]", None]
"""``True``/``False``, or a CA bundle file or hashed CA directory to trust."""

_PURPOSES = {"client": ssl.Purpose.SERVER_AUTH, "server": ssl.Purpose.CLIENT_AUTH}


def create_context(
    purpose: str = "client",
    *,
    verify: VerifyLike = None,
    cafile: str | os.PathLike[str] | None = None,
    capath: str | os.PathLike[str] | None = None,
    cadata: str | bytes | None = None,
    ca: Optional[CertificatesLike] = None,
    certificate: Optional[CertificatesLike] = None,
    key: Optional[KeyLike] = None,
    password: Any = None,
    identity: Any = None,
    minimum_version: ssl.TLSVersion | None = None,
    maximum_version: ssl.TLSVersion | None = None,
    alpn: Iterable[str] | None = None,
    strict: bool | None = None,
) -> ssl.SSLContext:
    """A context for ``purpose`` ``"client"`` or ``"server"``.

    ``verify`` decides whether the peer's certificate is checked. ``None``
    means the purpose's default: a client verifies the server, a server does
    not ask for a client certificate. ``True`` turns checking on (a server
    then requires a client certificate), ``False`` turns it off (a client
    also stops checking the host name). A path is shorthand for trusting that
    CA bundle file or hashed directory, as in ``requests``.

    Trust comes from ``ca``/``cafile``/``capath``/``cadata`` when any is
    given, and from the platform's default store otherwise. ``ca`` takes the
    CA certificates themselves or where they are, in any form
    :data:`CertificatesLike` names, one or a list.

    ``certificate`` (leaf first, then its chain; one source or a list),
    ``key`` and ``password`` load the context's own certificate as
    :func:`load_pem` does; ``identity`` (an :class:`Identity`) as
    :func:`load_identity` does. ``SSLKEYLOGFILE`` is honoured as by
    :func:`ssl.create_default_context`.

    ``strict`` sets (``True``) or clears (``False``) OpenSSL's strict X.509
    checking, ``ssl.VERIFY_X509_STRICT``. ``None``, the default, clears it on
    every interpreter, as Python before 3.13 did (3.13 made it the default), so
    a certificate lacking e.g. the authority key identifier verifies against a
    custom trust anchor; the chain, the validity period and the host name are
    still verified, and the clearing is logged at debug level. Strict checking refuses a CA
    without key usage or a subject key identifier, or whose basicConstraints
    is not critical, and a leaf without an authority key identifier, from
    OpenSSL 3.0; OpenSSL 1.1.1's strict mode does not check these.
    """
    try:
        ssl_purpose = _PURPOSES[purpose]
    except KeyError:
        raise ValueError(
            f"purpose must be 'client' or 'server', not {purpose!r}"
        ) from None
    if verify is not None and not isinstance(verify, (bool, str, os.PathLike)):
        raise TypeError(f"verify must be a bool or a path, not {type(verify).__name__}")
    if isinstance(verify, (str, os.PathLike)):
        if cafile is not None or capath is not None:
            raise ValueError("pass a CA path as verify or as cafile/capath, not both")
        if os.path.isdir(verify):
            capath = verify
        else:
            cafile = verify
        verify = True

    der = b""
    if ca is not None:
        if cadata is not None:
            raise ValueError("pass CA certificates as ca or as cadata, not both")
        pem, der = pem_and_der(read_sources(ca, "ca"))
        # cadata takes PEM text or DER bytes, not both in one call.
        cadata, der = (pem, der) if pem else (der, b"")
    context = ssl.create_default_context(
        ssl_purpose, cafile=cafile, capath=capath, cadata=cadata
    )
    if der:
        context.load_verify_locations(cadata=der)
    set_strict(context, strict)
    if purpose == "client":
        if verify is False:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
    elif verify:
        context.verify_mode = ssl.CERT_REQUIRED
    if minimum_version is not None:
        context.minimum_version = minimum_version
    if maximum_version is not None:
        context.maximum_version = maximum_version
    if alpn is not None:
        context.set_alpn_protocols(list(alpn))
    if certificate is not None:
        from ._load import load_pem

        load_pem(context, certificate, key, password)
    elif key is not None:
        raise ValueError("key needs its certificate")
    if identity is not None:
        from ._load import load_identity

        load_identity(context, identity)
    return context


def set_strict(context: ssl.SSLContext, strict: bool | None) -> None:
    """Set (``True``) or clear (``False``, ``None``) ``VERIFY_X509_STRICT``."""
    if strict is True:
        context.verify_flags |= ssl.VERIFY_X509_STRICT
    elif strict is None or strict is False:
        if context.verify_flags & ssl.VERIFY_X509_STRICT:
            _log.debug("clearing ssl.VERIFY_X509_STRICT (strict=%r)", strict)
            context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    else:
        raise TypeError(f"strict must be a bool or None, not {type(strict).__name__}")
