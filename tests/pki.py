"""Test certificates, generated once per test process into a temporary
directory removed at exit. Nothing here is a real credential and no key or
certificate is kept in the repository.

Files: a CA (`ca.pem`); a server certificate naming `localhost` and
`127.0.0.1` (`server.pem`/`.key`, RSA); two client certificates,
`client-rsa.pem`/`.key`/`.p12` and `client-ec.pem`/`.key`/`.der`/`.enc.key`/
`.enc.der` (P-256); and a chain that strict X.509 checking refuses
(`lax-ca.pem`, `lax-server.pem`/`.key`). Keys are unencrypted PKCS#8 except
the `.enc.*` ones and the PKCS#12 bundle, whose password is `test`."""

import atexit
import datetime
import ipaddress
import shutil
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PASSWORD = b"test"

_PEM = serialization.Encoding.PEM
_DER = serialization.Encoding.DER


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _key_usage(*allowed):
    names = (
        "digital_signature",
        "content_commitment",
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "key_cert_sign",
        "crl_sign",
        "encipher_only",
        "decipher_only",
    )
    return x509.KeyUsage(**{name: name in allowed for name in names})


def _builder(subject, key, issuer):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
    )


def _identifiers(builder, key, ca_key):
    return builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
    ).add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
        critical=False,
    )


def _write_cert(directory, stem, cert):
    (directory / (stem + ".pem")).write_bytes(cert.public_bytes(_PEM))


def _write_key(directory, name, key, encoding=_PEM, password=None):
    encryption = (
        serialization.NoEncryption()
        if password is None
        else serialization.BestAvailableEncryption(password)
    )
    (directory / name).write_bytes(
        key.private_bytes(encoding, serialization.PrivateFormat.PKCS8, encryption)
    )


def _ca(directory):
    name = "sslcontext test CA"
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        _builder(name, key, name)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_key_usage("key_cert_sign", "crl_sign"), critical=True)
    )
    cert = _identifiers(builder, key, key).sign(key, hashes.SHA256())
    _write_cert(directory, "ca", cert)
    return key, cert


def _leaf(directory, stem, subject, key, ca_key, usage, names=None):
    """A certificate issued by the test CA, with its key."""
    builder = (
        _builder(subject, key, "sslcontext test CA")
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=False
        )
        .add_extension(
            _key_usage("digital_signature", "key_encipherment"), critical=True
        )
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    )
    if names is not None:
        builder = builder.add_extension(names, critical=False)
    cert = _identifiers(builder, key, ca_key).sign(ca_key, hashes.SHA256())
    _write_cert(directory, stem, cert)
    _write_key(directory, stem + ".key", key)
    return cert


def _lax_chain(directory, names):
    """What strict X.509 checking refuses: the CA has no key usage, no subject
    key identifier and a non-critical basicConstraints; the leaf has no
    authority key identifier."""
    issuer = "sslcontext lax test CA"
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = (
        _builder(issuer, ca_key, issuer)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write_cert(directory, "lax-ca", ca_cert)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        _builder("localhost", key, issuer)
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=False
        )
        .add_extension(_key_usage("digital_signature"), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(names, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write_cert(directory, "lax-server", cert)
    _write_key(directory, "lax-server.key", key)


def _generate(directory):
    ca_key, ca_cert = _ca(directory)
    names = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]
    )
    _leaf(
        directory,
        "server",
        "server",
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        ca_key,
        ExtendedKeyUsageOID.SERVER_AUTH,
        names,
    )
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_cert = _leaf(
        directory,
        "client-rsa",
        "client-rsa",
        rsa_key,
        ca_key,
        ExtendedKeyUsageOID.CLIENT_AUTH,
    )
    (directory / "client-rsa.p12").write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"client-rsa",
            rsa_key,
            rsa_cert,
            [ca_cert],
            serialization.BestAvailableEncryption(PASSWORD),
        )
    )
    ec_key = ec.generate_private_key(ec.SECP256R1())
    _leaf(
        directory,
        "client-ec",
        "client-ec",
        ec_key,
        ca_key,
        ExtendedKeyUsageOID.CLIENT_AUTH,
    )
    _write_key(directory, "client-ec.der", ec_key, _DER)
    _write_key(directory, "client-ec.enc.key", ec_key, password=PASSWORD)
    _write_key(directory, "client-ec.enc.der", ec_key, _DER, PASSWORD)
    _lax_chain(directory, names)


def _make() -> Path:
    directory = Path(tempfile.mkdtemp(prefix="sslcontext-pki-"))
    atexit.register(shutil.rmtree, directory, True)
    _generate(directory)
    return directory


DATA = _make()
