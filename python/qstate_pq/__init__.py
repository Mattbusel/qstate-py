"""Post-quantum hybrid signatures: ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in one signature.

Bindings to the qstate Rust crate (https://crates.io/crates/qstate). With the default suite every
message is signed with ML-DSA-87 and SLH-DSA-SHAKE-256f, and a signature verifies only if both halves
do. Signing and verification release the GIL.

    >>> from qstate_pq import SecretKey
    >>> sk = SecretKey.generate()
    >>> sig = sk.sign(b"pay 10 USDC to bob", context=b"my-app/v1")
    >>> sk.public_key.verify(b"pay 10 USDC to bob", sig, context=b"my-app/v1")
    True

Experimental research software. The RustCrypto ml-dsa and slh-dsa crates it builds on say they have
not been independently audited.
"""
from ._qstate_pq import (
    DEFAULT_SUITE,
    QSTATE_VERSION,
    PublicKey,
    SecretKey,
    generate_seed,
    suite_info,
    suites,
    verify,
)

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_SUITE",
    "QSTATE_VERSION",
    "PublicKey",
    "SecretKey",
    "__version__",
    "generate_seed",
    "suite_info",
    "suites",
    "verify",
]
