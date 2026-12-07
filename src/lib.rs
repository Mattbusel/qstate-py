//! Python bindings for the `qstate` crate: hybrid ML-DSA (FIPS 204) + SLH-DSA (FIPS 205) signatures.

use std::str::FromStr;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use qstate::{HybridPublicKey, HybridSecretKey, HybridSignature, MasterSeed, SignatureSuite};

fn value_err(e: qstate::Error) -> PyErr {
    PyValueError::new_err(e.to_string())
}

fn parse_suite(suite: Option<&str>) -> PyResult<SignatureSuite> {
    match suite {
        None => Ok(SignatureSuite::DEFAULT),
        Some(s) => SignatureSuite::from_str(s).map_err(value_err),
    }
}

/// A signing key. Create with `SecretKey.generate(suite)` or, to keep the key, store a 32-byte
/// seed from `generate_seed()` and call `SecretKey.from_seed(seed, suite)`. Never printed.
#[pyclass(module = "qstate_pq", frozen)]
struct SecretKey {
    inner: HybridSecretKey,
}

#[pymethods]
impl SecretKey {
    /// New random key for `suite` (default "mldsa87+slh-shake-256f").
    #[staticmethod]
    #[pyo3(signature = (suite = None))]
    fn generate(suite: Option<&str>) -> PyResult<Self> {
        let suite = parse_suite(suite)?;
        Ok(SecretKey {
            inner: HybridSecretKey::generate(suite).map_err(value_err)?,
        })
    }

    /// Deterministic key from a 32-byte seed: the same seed and suite always give the same key.
    #[staticmethod]
    #[pyo3(signature = (seed, suite = None))]
    fn from_seed(seed: &[u8], suite: Option<&str>) -> PyResult<Self> {
        let suite = parse_suite(suite)?;
        let seed = MasterSeed::from_slice(seed).map_err(value_err)?;
        Ok(SecretKey {
            inner: HybridSecretKey::from_seed(&seed, suite),
        })
    }

    /// Sign `message` under FIPS context string `context` (at most 255 bytes). Returns the
    /// canonical signature encoding; both halves are produced for hybrid suites.
    #[pyo3(signature = (message, context = None))]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        message: &[u8],
        context: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let ctx = context.unwrap_or(b"");
        let sig = py
            .detach(|| self.inner.sign(message, ctx))
            .map_err(value_err)?;
        Ok(PyBytes::new(py, &sig.to_bytes()))
    }

    #[getter]
    fn public_key(&self) -> PublicKey {
        PublicKey {
            inner: self.inner.public_key().clone(),
        }
    }

    #[getter]
    fn suite(&self) -> String {
        self.inner.suite().id()
    }

    fn __repr__(&self) -> String {
        format!(
            "SecretKey(suite='{}', public_key={})",
            self.inner.suite().id(),
            hex(&self.inner.public_key().fingerprint()[..8])
        )
    }
}

/// A verifying key. `bytes(pk)` / `pk.to_bytes()` is the canonical encoding
/// (version, suite code, ML-DSA key, SLH-DSA key); `PublicKey.from_bytes` reads it strictly.
#[pyclass(module = "qstate_pq", frozen, eq, hash)]
#[derive(Clone, PartialEq, Eq, Hash)]
struct PublicKey {
    inner: HybridPublicKey,
}

#[pymethods]
impl PublicKey {
    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        Ok(PublicKey {
            inner: HybridPublicKey::from_bytes(data).map_err(value_err)?,
        })
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_bytes())
    }

    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_bytes())
    }

    /// True only if every half the suite defines verifies. A malformed signature is False, not an error.
    #[pyo3(signature = (message, signature, context = None))]
    fn verify(
        &self,
        py: Python<'_>,
        message: &[u8],
        signature: &[u8],
        context: Option<&[u8]>,
    ) -> bool {
        let ctx = context.unwrap_or(b"");
        match HybridSignature::from_bytes(signature) {
            Ok(sig) => py.detach(|| self.inner.verify(message, ctx, &sig)),
            Err(_) => false,
        }
    }

    /// SHA3-256 fingerprint of the encoding (32 bytes).
    #[getter]
    fn fingerprint<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.fingerprint())
    }

    #[getter]
    fn suite(&self) -> String {
        self.inner.suite().id()
    }

    fn __repr__(&self) -> String {
        format!(
            "PublicKey(suite='{}', fingerprint='{}')",
            self.inner.suite().id(),
            hex(&self.inner.fingerprint())
        )
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Verify with an encoded public key. False for malformed keys or signatures.
#[pyfunction]
#[pyo3(signature = (public_key, message, signature, context = None))]
fn verify(
    py: Python<'_>,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: Option<&[u8]>,
) -> bool {
    let (Ok(pk), Ok(sig)) = (
        HybridPublicKey::from_bytes(public_key),
        HybridSignature::from_bytes(signature),
    ) else {
        return false;
    };
    let ctx = context.unwrap_or(b"");
    py.detach(|| pk.verify(message, ctx, &sig))
}

/// 32 random bytes from the OS for `SecretKey.from_seed`. Keep them secret.
#[pyfunction]
fn generate_seed(py: Python<'_>) -> PyResult<Bound<'_, PyBytes>> {
    let seed = MasterSeed::generate().map_err(value_err)?;
    Ok(PyBytes::new(py, seed.expose_secret()))
}

/// Ids of all 51 suites: 36 hybrids ("<ml-dsa>+<slh-dsa>"), 3 ML-DSA-only, 12 SLH-DSA-only.
#[pyfunction]
fn suites() -> Vec<String> {
    SignatureSuite::list_all().iter().map(|s| s.id()).collect()
}

/// Human name, NIST category and encoded sizes of a suite.
#[pyfunction]
#[pyo3(signature = (suite = None))]
fn suite_info(suite: Option<&str>) -> PyResult<(String, String, u8, usize, usize)> {
    let s = parse_suite(suite)?;
    Ok((
        s.id(),
        s.name(),
        s.nist_category(),
        s.encoded_public_key_len(),
        s.encoded_signature_len(),
    ))
}

#[pymodule]
fn _qstate_pq(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SecretKey>()?;
    m.add_class::<PublicKey>()?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(generate_seed, m)?)?;
    m.add_function(wrap_pyfunction!(suites, m)?)?;
    m.add_function(wrap_pyfunction!(suite_info, m)?)?;
    m.add("DEFAULT_SUITE", SignatureSuite::DEFAULT.id())?;
    m.add("QSTATE_VERSION", "0.1.1")?;
    Ok(())
}
