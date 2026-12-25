//! canon._native — the Python runtime of the canon contract.
//!
//! A thin PyO3 shell over the [`canon_rs`] crate (canon-rs, published on
//! crates.io): the canonical forms (Inclusive C14N 1.1 for XML, RFC 8785
//! JCS for JSON, Psych-byte YAML, the HTML canonical form), the canonical
//! SHA-256 digests and the canonical-equivalence comparison with
//! structured differences live in Rust and are bound here, never
//! re-ported. Every conversion is Python-object shaping; every failure
//! is the contract's typed error raised as `ValueError`.

use canon_rs::{
    canonical_bytes as rs_canonical_bytes, canonical_digest as rs_canonical_digest,
    canonical_form_with as rs_canonical_form_with, diff_with_profile, equivalent_with_profile,
    jcs_canonicalize as rs_jcs_canonicalize, ruby_canonical_digest as rs_ruby_canonical_digest,
    ruby_canonical_form as rs_ruby_canonical_form, CanonicalizeOptions,
    ComparisonResult as RsComparisonResult, DiffValue, Difference as RsDifference, Error, Format,
    Profile,
};
use pyo3::conversion::IntoPyObjectExt;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyString};

fn canon_err(error: Error) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// Format name (`"xml"`, `"json"`, `"yaml"`, `"string"`, `"html"`,
/// `"html4"`, `"html5"`; case-insensitive) — unknown names are refused.
fn format_from(name: &str) -> PyResult<Format> {
    name.parse::<Format>().map_err(canon_err)
}

/// Ruby Canon profile symbol names.
fn profile_from(name: &str) -> PyResult<Profile> {
    match name {
        "default" => Ok(Profile::Default),
        "strict" => Ok(Profile::Strict),
        "rendered" => Ok(Profile::Rendered),
        "spec_friendly" => Ok(Profile::SpecFriendly),
        "content_only" => Ok(Profile::ContentOnly),
        "html4" => Ok(Profile::Html4),
        "html5" => Ok(Profile::Html5),
        other => Err(PyValueError::new_err(format!(
            "unknown profile '{other}' (expected default, strict, rendered, spec_friendly, content_only, html4 or html5)"
        ))),
    }
}

/// Document text: accepts `str` (UTF-8) or `bytes`.
fn content_text(input: &Bound<'_, PyAny>, name: &str) -> PyResult<String> {
    if let Ok(text) = input.cast::<PyString>() {
        return text.to_str().map(str::to_owned);
    }
    if let Ok(bytes) = input.cast::<PyBytes>() {
        return String::from_utf8(bytes.as_bytes().to_vec())
            .map_err(|error| PyValueError::new_err(format!("{name} is not valid UTF-8: {error}")));
    }
    Err(PyTypeError::new_err(format!("{name} must be str or bytes")))
}

/// A difference's structured value as a Python object: null/bool/int/
/// float/str, lists for sequences, dicts for mappings.
fn diff_value(py: Python<'_>, value: &DiffValue) -> PyResult<Py<PyAny>> {
    match value {
        DiffValue::Null => ().into_py_any(py),
        DiffValue::Bool(b) => (*b).into_py_any(py),
        DiffValue::Int(i) => (*i).into_py_any(py),
        DiffValue::Float(f) => (*f).into_py_any(py),
        DiffValue::String(s) => s.as_str().into_py_any(py),
        DiffValue::Sequence(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(diff_value(py, item)?)?;
            }
            list.into_py_any(py)
        }
        DiffValue::Mapping(entries) => {
            let dict = PyDict::new(py);
            for (key, item) in entries {
                let key_object = match key {
                    DiffValue::Sequence(_) | DiffValue::Mapping(_) => {
                        // YAML allows collection keys; Python dicts do
                        // not — those keys ride as their repr.
                        format!("{key:?}").into_py_any(py)?
                    }
                    _ => diff_value(py, key)?,
                };
                dict.set_item(key_object, diff_value(py, item)?)?;
            }
            dict.into_py_any(py)
        }
    }
}

fn optional_value(py: Python<'_>, value: Option<&DiffValue>) -> PyResult<Py<PyAny>> {
    match value {
        Some(value) => diff_value(py, value),
        None => ().into_py_any(py),
    }
}

/// One structured difference between two documents (Ruby Canon's
/// `DiffNode` shape): `path`, `dimension`, `code`, `reason`, `value_a`,
/// `value_b`, `normative`.
#[pyclass(name = "Difference")]
pub struct Difference {
    #[pyo3(get)]
    path: String,
    #[pyo3(get)]
    dimension: String,
    #[pyo3(get)]
    code: String,
    #[pyo3(get)]
    reason: String,
    #[pyo3(get)]
    value_a: Py<PyAny>,
    #[pyo3(get)]
    value_b: Py<PyAny>,
    #[pyo3(get)]
    normative: bool,
}

impl Difference {
    fn new(py: Python<'_>, difference: &RsDifference) -> PyResult<Self> {
        Ok(Difference {
            path: difference.path.clone(),
            dimension: difference.dimension.as_str().to_owned(),
            code: difference.code.as_str().to_owned(),
            reason: difference.reason.clone(),
            value_a: optional_value(py, difference.value_a.as_ref())?,
            value_b: optional_value(py, difference.value_b.as_ref())?,
            normative: difference.normative,
        })
    }
}

#[pymethods]
impl Difference {
    fn __repr__(&self) -> String {
        format!(
            "<canon.Difference path={} code={} dimension={} normative={}>",
            self.path, self.code, self.dimension, self.normative
        )
    }

    /// The difference as a plain dict (a JSON-serializable shape).
    fn to_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("path", &self.path)?;
        dict.set_item("dimension", &self.dimension)?;
        dict.set_item("code", &self.code)?;
        dict.set_item("reason", &self.reason)?;
        dict.set_item("value_a", self.value_a.bind(py))?;
        dict.set_item("value_b", self.value_b.bind(py))?;
        dict.set_item("normative", self.normative)?;
        Ok(dict)
    }
}

/// Result of a comparison: `format`, `profile`, `equivalent`,
/// `differences`, plus the normative/informative views and the summary.
#[pyclass(name = "ComparisonResult")]
pub struct ComparisonResult {
    format: String,
    profile: String,
    profile_definition: Option<String>,
    equivalent: bool,
    summary: String,
    differences: Vec<Py<Difference>>,
    normative: Vec<bool>,
}

fn comparison_result(py: Python<'_>, result: RsComparisonResult) -> PyResult<ComparisonResult> {
    let mut differences = Vec::with_capacity(result.differences.len());
    let mut normative = Vec::with_capacity(result.differences.len());
    for difference in &result.differences {
        normative.push(difference.normative);
        differences.push(Py::new(py, Difference::new(py, difference)?)?);
    }
    let summary = result.summary();
    Ok(ComparisonResult {
        format: result.format.as_str().to_owned(),
        profile: result.profile.as_str().to_owned(),
        profile_definition: result.profile_definition,
        equivalent: result.equivalent,
        summary,
        differences,
        normative,
    })
}

#[pymethods]
impl ComparisonResult {
    /// Compared format name.
    #[getter]
    fn format(&self) -> String {
        self.format.clone()
    }

    /// Profile name the comparison ran under.
    #[getter]
    fn profile(&self) -> String {
        self.profile.clone()
    }

    #[getter]
    fn profile_definition(&self) -> Option<String> {
        self.profile_definition.clone()
    }

    /// True when no normative difference exists.
    #[getter]
    fn equivalent(&self) -> bool {
        self.equivalent
    }

    /// Every difference, normative and informative.
    #[getter]
    fn differences(&self, py: Python<'_>) -> Vec<Py<Difference>> {
        self.differences.iter().map(|d| d.clone_ref(py)).collect()
    }

    /// Ruby Canon's one-line summary of the comparison.
    #[getter]
    fn summary(&self) -> String {
        self.summary.clone()
    }

    fn is_equivalent(&self) -> bool {
        self.equivalent
    }

    /// The differences that affect equivalence.
    fn normative_differences(&self, py: Python<'_>) -> Vec<Py<Difference>> {
        self.selected(py, true)
    }

    /// The differences tracked but excluded from equivalence.
    fn informative_differences(&self, py: Python<'_>) -> Vec<Py<Difference>> {
        self.selected(py, false)
    }

    /// The result as a plain dict (a JSON-serializable shape).
    fn to_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("format", &self.format)?;
        dict.set_item("profile", &self.profile)?;
        dict.set_item("profile_definition", self.profile_definition.as_deref())?;
        dict.set_item("equivalent", self.equivalent)?;
        dict.set_item("summary", &self.summary)?;
        let differences = PyList::empty(py);
        for difference in &self.differences {
            differences.append(difference.bind(py).call_method0("to_dict")?)?;
        }
        dict.set_item("differences", differences)?;
        Ok(dict)
    }

    fn __len__(&self) -> usize {
        self.differences.len()
    }

    fn __repr__(&self) -> String {
        format!(
            "<canon.ComparisonResult format={} profile={} equivalent={} differences={}>",
            self.format,
            self.profile,
            self.equivalent,
            self.differences.len()
        )
    }
}

impl ComparisonResult {
    fn selected(&self, py: Python<'_>, normative: bool) -> Vec<Py<Difference>> {
        self.differences
            .iter()
            .zip(&self.normative)
            .filter(|(_, flag)| **flag == normative)
            .map(|(difference, _)| difference.clone_ref(py))
            .collect()
    }
}

/// The canon-py package version.
#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The canonical form of `content` in `format` (C14N 1.1 for XML with
/// `with_comments`, RFC 8785 JCS for JSON, key-sorted YAML, the HTML
/// canonical form).
#[pyfunction]
#[pyo3(signature = (format, content, *, with_comments = false))]
fn canonical_form(
    format: &str,
    content: &Bound<'_, PyAny>,
    with_comments: bool,
) -> PyResult<String> {
    let text = content_text(content, "content")?;
    let options = CanonicalizeOptions { with_comments };
    rs_canonical_form_with(format_from(format)?, &text, &options).map_err(canon_err)
}

/// The canonical form as UTF-8 bytes.
#[pyfunction]
#[pyo3(signature = (format, content))]
fn canonical_bytes(format: &str, content: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    let text = content_text(content, "content")?;
    rs_canonical_bytes(format_from(format)?, &text).map_err(canon_err)
}

/// Lowercase SHA-256 hex of the canonical form.
#[pyfunction]
#[pyo3(signature = (format, content))]
fn canonical_digest(format: &str, content: &Bound<'_, PyAny>) -> PyResult<String> {
    let text = content_text(content, "content")?;
    rs_canonical_digest(format_from(format)?, &text).map_err(canon_err)
}

/// Ruby `Canon.format` parity: C14N for XML, the key-sorted YAML form,
/// Ruby's sorted pretty JSON for JSON (distinct from JCS), the HTML
/// canonical form.
#[pyfunction]
#[pyo3(signature = (format, content))]
fn ruby_canonical_form(format: &str, content: &Bound<'_, PyAny>) -> PyResult<String> {
    let text = content_text(content, "content")?;
    rs_ruby_canonical_form(format_from(format)?, &text).map_err(canon_err)
}

/// Ruby `Canon.digest` parity: lowercase SHA-256 hex of
/// `ruby_canonical_form`.
#[pyfunction]
#[pyo3(signature = (format, content))]
fn ruby_canonical_digest(format: &str, content: &Bound<'_, PyAny>) -> PyResult<String> {
    let text = content_text(content, "content")?;
    rs_ruby_canonical_digest(format_from(format)?, &text).map_err(canon_err)
}

/// RFC 8785 JCS canonicalization of JSON text. Refuses duplicate keys,
/// lone surrogates, integers beyond 2^53 and non-finite numbers.
#[pyfunction]
#[pyo3(signature = (content))]
fn jcs_canonicalize(content: &Bound<'_, PyAny>) -> PyResult<String> {
    let text = content_text(content, "content")?;
    rs_jcs_canonicalize(&text).map_err(canon_err)
}

/// True when `first` and `second` are canonically equivalent under the
/// `profile` (the format's default when omitted).
#[pyfunction]
#[pyo3(signature = (format, first, second, *, profile = "default"))]
fn equivalent(
    format: &str,
    first: &Bound<'_, PyAny>,
    second: &Bound<'_, PyAny>,
    profile: &str,
) -> PyResult<bool> {
    let first = content_text(first, "first")?;
    let second = content_text(second, "second")?;
    equivalent_with_profile(
        format_from(format)?,
        &first,
        &second,
        profile_from(profile)?,
    )
    .map_err(canon_err)
}

/// The structured comparison of `first` and `second` under `profile`.
#[pyfunction]
#[pyo3(signature = (format, first, second, *, profile = "default"))]
fn diff(
    py: Python<'_>,
    format: &str,
    first: &Bound<'_, PyAny>,
    second: &Bound<'_, PyAny>,
    profile: &str,
) -> PyResult<ComparisonResult> {
    let first = content_text(first, "first")?;
    let second = content_text(second, "second")?;
    let result = diff_with_profile(
        format_from(format)?,
        &first,
        &second,
        profile_from(profile)?,
    )
    .map_err(canon_err)?;
    comparison_result(py, result)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Difference>()?;
    m.add_class::<ComparisonResult>()?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_form, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_digest, m)?)?;
    m.add_function(wrap_pyfunction!(ruby_canonical_form, m)?)?;
    m.add_function(wrap_pyfunction!(ruby_canonical_digest, m)?)?;
    m.add_function(wrap_pyfunction!(jcs_canonicalize, m)?)?;
    m.add_function(wrap_pyfunction!(equivalent, m)?)?;
    m.add_function(wrap_pyfunction!(diff, m)?)?;
    Ok(())
}
