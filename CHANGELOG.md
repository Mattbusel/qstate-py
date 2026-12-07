# Changelog

## 0.1.0

- `SecretKey` (`generate`, `from_seed`, `sign`), `PublicKey` (`from_bytes`, `to_bytes`, `verify`, `fingerprint`), `verify`, `generate_seed`, `suites`, `suite_info`.
- Built on qstate 0.1.1 from crates.io; abi3 wheels for CPython 3.9+.
- Tests verify a qstate notary receipt offline and have the notary verify a signature made here.
