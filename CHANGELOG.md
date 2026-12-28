# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.1.4] - 2026-12-28

### Security

- `truststore` 0.10.5 or later is required. With an older one, handshakes running at the
  same time through one shared `system_context()` could leave its verification switched off.

### Fixed

- On a Python with OpenSSL built in and hidden (uv's builds), what needs OpenSSL itself raises
  `UnsupportedOpenSSLError`, as documented, instead of `AttributeError`.
  `system_context(selector=False)` works there.

## [2.1.3] - 2026-12-25

### Added

- `create_context(strict=...)` and `system_context(strict=...)` set (`True`) strict
  X.509 checking (`ssl.VERIFY_X509_STRICT`), the opt-in for chains that must meet
  OpenSSL 3's extension checks. OpenSSL 1.1.1's strict mode checks less.

### Changed

- Strict X.509 checking is off by default on every Python version, as before
  3.13 made it the interpreter default. A server certificate without an
  Authority Key Identifier now verifies against a custom trust anchor; the chain
  and the host name are still verified. Clearing a flag the interpreter set is
  logged at debug level. `strict=True` turns it on.
- The package type-checks clean under `mypy --strict` for Linux, macOS and
  Windows, so the `py.typed` marker it ships is checked in CI.
  `rules_from_policy` is annotated `Iterable[str | Mapping[str, Any]]`.
- A PKCS#11 module that returns no function list, or a list missing a function,
  raises `KeystoreError` when loaded instead of a `TypeError` from ctypes.

### Fixed

- Listing a Windows certificate store no longer goes to the network for
  issuers a certificate names but the machine does not hold, which took
  seconds per certificate and could outlast a server's handshake timeout
  when `system_context` chose a client certificate. The chain is what is
  held locally, as documented.
- `ssl_ctx_pointer` raised `UnsupportedOpenSSLError` on interpreters whose
  `ssl.Options` cannot represent every option bit OpenSSL sets (CPython 3.11
  drops `SSL_OP_CRYPTOPRO_TLSEXT_BUG`); the cross-check now ignores those bits.

## [2.1.2] - 2026-10-28

### Fixed

- `load_identity` with a key only a legacy CryptoAPI CSP can use (no RSA-PSS)
  lowers the context's maximum version to TLS 1.2. Against a TLS 1.3 server the
  client used to send no certificate at all, and the server refused the
  connection ("certificate required").

## [2.1.1] - 2026-10-22

### Changed

- The command line ends through `duho.run`: Ctrl-C ends with status 130 and a closed
  standard output with status 1, both without a traceback. `--help`, `--version` and a
  usage error still raise `SystemExit`.
- `sslcontext list` and `sslcontext probe` take `--format {text,json}` besides `--json`.
  Their JSON is indented the same way; a non-ASCII character in it is now written as
  itself, not as a `\uXXXX` escape. The help text of `--json` now reads "Same as
  --format json".
- The `cli` extra needs `duho>=0.7.8,<0.8` (was `>=0.7.4`).

## [2.1.0] - 2026-10-19

### Added

- A PKCS#12 bundle (`.p12`/`.pfx`) is accepted wherever a certificate is
  (`certificate=`, `load_pem()`), decrypted with `password=`; encrypted DER
  (PKCS#8) private keys are decrypted with `password=` as PEM ones are.
- A password may be `bytes`, or a file holding it (a path object, or anything
  with `open()` or `read()`; its first line), read only when needed.

## [2.0.0] - 2026-10-19

### Added

- The `sslcontext` command (extra `cli`): `list` and `show` keystore
  identities, `probe URL` to see a server's certificate request, the
  candidates and the certificate sent.
- `KeychainBackend` (`sslcontext.backends`, name `keychain`): identities in
  the macOS Keychain and on smart cards, signed silently or, with
  `KEYSTORE_PROMPT`, after macOS's own dialog. `system_sources()` uses it on
  macOS.
- On Python 3.9, where truststore is unavailable, `system_context()` on macOS
  trusts the Keychain's anchors (system roots, and those an administrator or
  the user trusted) in addition to OpenSSL's default store.
- `create_context()` and `system_context()` take `ca=`, `certificate=`,
  `key=`, `password=` and `identity=`. Every certificate, key, CA and
  bundle argument (including `load_pem()` and `load_pkcs12()`) accepts PEM
  text, PEM or DER bytes, a path, an object with `open()` or `read()`, a
  `cryptography` certificate or private key, or a list of them.
- Apple's `/usr/bin/python3` (LibreSSL 2.8) is supported: keystore
  identities sign through it over TLS 1.2, and client certificates are
  chosen when the server asks.
- `system_context()`: a client context that behaves like the system's
  browser: OS verification through truststore (a dependency on Python 3.10+) and
  client certificates chosen when the server asks by a
  `ClientCertificateSelector` over `system_sources()` (the Windows
  Personal store, the default PKCS#11 module elsewhere), filtered as a
  browser filters (validity, client-authentication usage, key type, the
  CAs the server names) and picked by remembered choice, `AutoSelectRule`
  rules, the Edge/Chrome/Chromium `AutoSelectCertificateForUrls` policy
  (`browser_policies()`), a `choose` callback or the only candidate.
- `create_context()` builds a verifying `ssl.SSLContext` from
  `verify`/`cafile`/`capath`/`cadata`, TLS version bounds and ALPN.
- `load_pem()` and `load_pkcs12()` load a certificate, chain and key from
  memory, with no temporary files.
- `Identity`, the `Signer` protocol and `load_identity()`: a certificate whose
  private key is used only through a signer, for every handshake signature
  (RSA PKCS#1 v1.5 and PSS, ECDSA; TLS 1.2 and 1.3). OpenSSL 1.1.1 and 3.x.
- `sslcontext.testing.SoftwareSigner` and `software_identity()`.
- `sslcontext.issuing`: `CertificateAuthority` (create, or load from PEM;
  optional X.509 name constraints; encrypted key export) issuing server
  certificates (`IssuedCertificate`) that pass strict verification, made with
  the interpreter's own OpenSSL.
- `Identity.info` (`CertificateInfo`: subject, issuer, serial, validity,
  SHA-1/SHA-256 thumbprints, key type and size).
- `sslcontext.backends`: the `Backend` contract with thumbprint, subject,
  issuer, label and validity queries, a registry (`names()`, `get()`,
  `register_backend()`, entry-point group `sslcontext.backends`), and
  `CNGBackend` for Windows certificate stores: non-exportable, TPM and
  smart-card keys through CNG, and legacy CryptoAPI CSP keys (PKCS#1 v1.5,
  TLS 1.2).
- PIN and password sources: `pin=` on every backend takes a PIN,
  `KEYSTORE_PROMPT`, or a callback receiving a `PinRequest` (backend, token,
  certificate, purpose); with no PIN, an operation needing one fails at once
  instead of showing a dialog or waiting on a PIN pad. `load_pem()`,
  `load_pkcs12()` and `SoftwareSigner` accept a password callable, called
  only for an encrypted key.
- `PKCS11Backend` for PKCS#11 tokens: smart cards (real and virtual, through
  OpenSC), HSMs, TPMs and software tokens. RSA PKCS#1 v1.5 and PSS and
  ECDSA, PINs from the PIN source (see below),
  per-signature login for `CKA_ALWAYS_AUTHENTICATE` keys, and recovery after
  the card is removed and reinserted. `SSLCONTEXT_PKCS11_MODULE` selects the
  default module.

### Changed

- Rewritten from scratch. `sslcontext` now loads certificates and keystore-held
  private keys into the standard library's `ssl.SSLContext`; nothing of the
  1.x API (`SSLContext`/`SSLSocket` interfaces, `PyOpenSSLContext`,
  `SSLContextProvider`) remains. The 1.x companions `sslcontext-factory`,
  `openssl-engine` and `openssl-engine-capi` are superseded: OpenSSL 4 removed
  the ENGINE API they were built on.

[Unreleased]: https://github.com/jose-pr/sslcontext/compare/v2.1.3...HEAD
[2.1.3]: https://github.com/jose-pr/sslcontext/compare/v2.1.2...v2.1.3
[2.1.2]: https://github.com/jose-pr/sslcontext/compare/v2.1.1...v2.1.2
[2.1.1]: https://github.com/jose-pr/sslcontext/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/jose-pr/sslcontext/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/jose-pr/sslcontext/releases/tag/v2.0.0
