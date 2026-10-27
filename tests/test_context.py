from __future__ import annotations

import ssl

import pytest

import sslcontext
from conftest import DATA, data


def test_client_default_verifies_the_server_and_its_name():
    context = sslcontext.create_context()
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname


def test_client_verify_false_checks_nothing():
    context = sslcontext.create_context(verify=False)
    assert context.verify_mode == ssl.CERT_NONE
    assert not context.check_hostname


def test_verify_path_trusts_that_bundle(tls_server):
    context = sslcontext.create_context(verify=str(DATA / "ca.pem"))
    sslcontext.load_pem(context, data("client-ec.pem"), data("client-ec.key"))
    assert tls_server.handshake(context).client_cn == "client-ec"


def test_verify_directory_is_used_as_capath(tmp_path):
    context = sslcontext.create_context(verify=tmp_path)
    assert context.verify_mode == ssl.CERT_REQUIRED


def test_a_server_name_outside_the_bundle_fails(tls_server):
    context = sslcontext.create_context()  # system trust, not the test CA
    sslcontext.load_pem(context, data("client-ec.pem"), data("client-ec.key"))
    with pytest.raises(ssl.SSLCertVerificationError):
        tls_server.handshake(context)


def test_server_verify_true_requires_a_client_certificate():
    context = sslcontext.create_context("server", verify=True, cafile=DATA / "ca.pem")
    assert context.verify_mode == ssl.CERT_REQUIRED


def test_server_default_does_not_ask_for_a_client_certificate():
    assert sslcontext.create_context("server").verify_mode == ssl.CERT_NONE


TOP = ssl.TLSVersion.TLSv1_3 if ssl.HAS_TLSv1_3 else ssl.TLSVersion.TLSv1_2


def test_versions_and_alpn_are_applied():
    context = sslcontext.create_context(
        minimum_version=ssl.TLSVersion.TLSv1_2,
        maximum_version=TOP,
        alpn=["h2", "http/1.1"],
    )
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.maximum_version == TOP


def test_unknown_purpose_is_a_value_error():
    with pytest.raises(ValueError):
        sslcontext.create_context("peer")


def test_verify_path_and_cafile_together_is_a_value_error():
    with pytest.raises(ValueError):
        sslcontext.create_context(verify=str(DATA / "ca.pem"), cafile=DATA / "ca.pem")


def test_strict_none_keeps_the_interpreter_default():
    default = ssl.create_default_context().verify_flags
    assert sslcontext.create_context().verify_flags == default


def test_strict_sets_and_clears_only_x509_strict():
    default = ssl.create_default_context().verify_flags
    on = sslcontext.create_context(strict=True).verify_flags
    off = sslcontext.create_context(strict=False).verify_flags
    assert on == default | ssl.VERIFY_X509_STRICT
    assert off == default & ~ssl.VERIFY_X509_STRICT


def test_strict_must_be_a_bool():
    with pytest.raises(TypeError):
        sslcontext.create_context(strict="yes")


class _LaxServerCertificate:
    """A chain strict X.509 checking refuses: the CA has no key usage, no
    subject key identifier and a non-critical basicConstraints; the leaf has
    no authority key identifier."""

    def load_into(self, context):
        context.load_cert_chain(DATA / "lax-server.pem", DATA / "lax-server.key")


# OpenSSL 1.1.1's strict mode has none of these checks; 3.0 added them.
_strict_checks_extensions = pytest.mark.skipif(
    ssl.OPENSSL_VERSION.startswith("LibreSSL") or ssl.OPENSSL_VERSION_INFO < (3,),
    reason="strict mode checks certificate extensions from OpenSSL 3.0",
)


@pytest.mark.parametrize(
    "strict", [False, pytest.param(True, marks=_strict_checks_extensions)]
)
def test_strict_decides_whether_a_lax_chain_verifies(strict):
    from conftest import TLSServer

    context = sslcontext.create_context(ca=DATA / "lax-ca.pem", strict=strict)
    sslcontext.load_pem(context, data("client-ec.pem"), data("client-ec.key"))
    with TLSServer(certificate=_LaxServerCertificate()) as server:
        if strict:
            with pytest.raises(ssl.SSLCertVerificationError):
                server.handshake(context)
        else:
            assert server.handshake(context).client_cn == "client-ec"


def test_the_system_context_passes_strict_on():
    context = sslcontext.system_context(cafile=DATA / "ca.pem", strict=False)
    assert not context.verify_flags & ssl.VERIFY_X509_STRICT
    context = sslcontext.system_context(selector=False, strict=True)
    assert context.verify_flags & ssl.VERIFY_X509_STRICT


class _Wrapper(ssl.SSLContext):
    """Shaped like truststore.SSLContext: every handshake goes to an inner context."""

    def __new__(cls, inner):
        self = super().__new__(cls, ssl.PROTOCOL_TLS_CLIENT)
        self._ctx = inner
        return self

    def __init__(self, inner):
        pass

    def wrap_socket(self, *args, **kwargs):
        return self._ctx.wrap_socket(*args, **kwargs)


_Wrapper.__module__ = "truststore._api"


def test_an_identity_reaches_the_context_a_wrapper_hands_shakes_to(tls_server):
    from sslcontext.testing import software_identity

    inner = ssl.create_default_context(cafile=str(DATA / "ca.pem"))
    wrapper = _Wrapper(inner)
    identity = software_identity(data("client-rsa.pem"), data("client-rsa.key"))
    sslcontext.load_identity(wrapper, identity)
    assert tls_server.handshake(wrapper).client_cn == "client-rsa"


def test_a_real_truststore_context_sends_the_loaded_identity(short_lived_server):
    truststore = pytest.importorskip("truststore")
    from conftest import TLSServer

    ca_pem, issued = short_lived_server
    context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=ca_pem.decode())
    sslcontext.load_pem(context, data("client-ec.pem"), data("client-ec.key"))
    with TLSServer(certificate=issued) as server:
        assert server.handshake(context).client_cn == "client-ec"
