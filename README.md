# qstate-pq

Post-quantum hybrid signatures for Python. Python bindings to the [qstate](https://crates.io/crates/qstate) Rust crate.

- Signs every message with ML-DSA-87 (FIPS 204) and SLH-DSA-SHAKE-256f (FIPS 205). Valid only if both verify.
- 51 suites: 36 hybrids, 3 ML-DSA-only, 12 SLH-DSA-only.
- abi3 wheels for CPython 3.9+ on Linux (glibc and musl, x86_64 and arm64) and Windows, plus macOS (universal2) when the release has one. Other platforms build from the sdist with Rust 1.88+. No runtime dependencies.
- Releases the GIL while signing and verifying.
- Verifies signatures made by the Rust crate and by the Tensorust qstate notary (tested).

## Install

```bash
pip install qstate-pq --find-links https://github.com/Mattbusel/qstate-py/releases/expanded_assets/v0.1.0
```

## Use

```python
from qstate_pq import SecretKey, PublicKey, generate_seed

seed = generate_seed()                    # keep secret; same seed, same key
sk = SecretKey.from_seed(seed)            # default suite mldsa87+slh-shake-256f
sig = sk.sign(b"pay 10 USDC to bob", context=b"my-app/v1")

pk = PublicKey.from_bytes(bytes(sk.public_key))
pk.verify(b"pay 10 USDC to bob", sig, context=b"my-app/v1")   # True
```

Smaller, faster suites: `SecretKey.generate("mldsa44+slh-sha2-128f")`. All ids: `qstate_pq.suites()`.

Experimental. The RustCrypto `ml-dsa` and `slh-dsa` crates underneath say they have not been independently audited. Details and limits: [qstate DESIGN.md](https://github.com/Mattbusel/qstate/blob/main/DESIGN.md).

MIT. Tensorust LLC.
