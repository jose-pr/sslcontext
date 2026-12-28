import ssl
import sys

import pytest

import sslcontext


def test_version_comes_from_installed_metadata():
    assert sslcontext.__version__ != "0+unknown"


@pytest.fixture
def hidden_openssl(monkeypatch):
    """An interpreter with OpenSSL built in and hidden, as uv's Pythons are.
    Another libssl is mapped, as a second extension module would do it."""
    import _ssl

    from sslcontext._openssl import _loader

    monkeypatch.delattr(_ssl, "__file__", raising=False)
    monkeypatch.setattr(_loader, "_linked_names", lambda path: set())
    return _loader


def test_a_built_in_openssl_that_is_hidden_is_unsupported(hidden_openssl):
    with pytest.raises(sslcontext.UnsupportedOpenSSLError):
        hidden_openssl.find_libraries()


def test_the_system_context_without_a_selector_needs_no_openssl_symbols(hidden_openssl):
    context = sslcontext.system_context(selector=False)
    assert context.verify_mode is ssl.CERT_REQUIRED and context.check_hostname


@pytest.mark.skipif(
    sys.platform == "win32", reason="Windows Pythons load OpenSSL from a DLL"
)
def test_a_built_in_openssl_is_the_one_the_interpreter_names(monkeypatch):
    import _ssl

    from sslcontext._openssl import _loader

    module = getattr(_ssl, "__file__", None)
    if module is None:
        pytest.skip("OpenSSL is really built in here")
    names = _loader._linked_names(module)
    if not names:
        pytest.skip("no shared OpenSSL here")
    monkeypatch.delattr(_ssl, "__file__")
    monkeypatch.setattr(_loader, "_linked_names", lambda path: names)
    _, libcrypto = _loader.find_libraries()
    assert libcrypto.OpenSSL_version_num() == ssl.OPENSSL_VERSION_NUMBER
