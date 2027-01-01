//! canon._native — the Python runtime of the canon contract.
//!
//! A thin PyO3 shell over the [`canon_rs`] crate (canon-rs, published on
//! crates.io): the canonical forms (Inclusive C14N 1.1 for XML, RFC 8785
//! JCS for JSON, Psych-byte YAML, the HTML canonical form), the canonical
//! SHA-256 digests, the streaming canonical digest and canonical writer,
//! the canonical-equivalence comparison with structured differences, the
//! semantic tree diff (signature-based matching producing INSERT /
//! DELETE / UPDATE / MOVE operations), the standard patch formats
//! (RFC 6902 JSON Patch, RFC 7396 JSON Merge Patch, RFC 5261 XML
//! Patch), the structural three-way merge, deterministic CBOR
//! (RFC 8949 Section 4.2.1) and RDF Dataset Canonicalization 1.0
//! (RDFC-1.0 for N-Quads) live in Rust and are bound here, never
//! re-ported. Every conversion is Python-object shaping; every canon-rs
//! failure is the contract's typed error raised as `ValueError`.

use canon_rs::merge::{merge as rs_merge, MergeResult as RsMergeResult};
use canon_rs::patch::{self as rs_patch, PatchValue};
use canon_rs::{
    canonical_bytes as rs_canonical_bytes, canonical_digest as rs_canonical_digest,
    canonical_form_with as rs_canonical_form_with,
    cbor_canonical_digest as rs_cbor_canonical_digest,
    cbor_canonical_form as rs_cbor_canonical_form, cbor_diff as rs_cbor_diff,
    cbor_equivalent as rs_cbor_equivalent, diff_with_options, diff_with_profile,
    equivalent_with_options, equivalent_with_profile, jcs_canonicalize as rs_jcs_canonicalize,
    rdfc_canonical_digest as rs_rdfc_canonical_digest, rdfc_canonicalize as rs_rdfc_canonicalize,
    rdfc_diff as rs_rdfc_diff, rdfc_equivalent as rs_rdfc_equivalent,
    ruby_canonical_digest as rs_ruby_canonical_digest,
    ruby_canonical_form as rs_ruby_canonical_form,
    semantic_diff_json_with_options as rs_semantic_diff_json_with_options,
    semantic_diff_with_options as rs_semantic_diff_with_options,
    semantic_equivalent_with_options as rs_semantic_equivalent_with_options, AttributeOrder,
    AttributeValues, CanonicalStream as RsCanonicalStream, CanonicalizeOptions, CommentsBehavior,
    CompareOptions, ComparisonResult as RsComparisonResult, CustomMatchOptions, DiffValue,
    Difference as RsDifference, DigestStream as RsDigestStream, ElementPosition, Error, Format,
    JsonMatchOptions, JsonNumber, JsonValue, KeyOrderBehavior, MatchBy, NamespacePrefix, Profile,
    ProfileDefinition as RsProfileDefinition, SemanticDiffOptions,
    SemanticDiffResult as RsSemanticDiffResult, SemanticDifference as RsSemanticDifference,
    TextBehavior, TomlMatchOptions, XmlMatchOptions, YamlMatchOptions,
};
use pyo3::conversion::IntoPyObjectExt;
use pyo3::exceptions::{PyOSError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyByteArray, PyByteArrayMethods, PyBytes, PyDict, PyList, PyString};

/// Chunk size of the streaming read loops: the Ruby
/// `Canon::Digest::DEFAULT_CHUNK_SIZE` (64 KiB).
const DEFAULT_CHUNK_SIZE: usize = 65_536;

fn canon_err(error: Error) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// Format name (`"xml"`, `"json"`, `"yaml"`, `"string"`, `"html"`,
/// `"html4"`, `"html5"`; case-insensitive) — unknown names are refused.
fn format_from(name: &str) -> PyResult<Format> {
    // canon-rs 0.1.13 added the TOML format; the Python TOML wrappers are
    // tracked separately (moxml/canon-py#20), so the binding keeps refusing
    // "toml" loudly until they land.
    if name.eq_ignore_ascii_case("toml") {
        return Err(PyValueError::new_err(
            "Unsupported format: toml (Python TOML wrappers are tracked in moxml/canon-py#20)",
        ));
    }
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
        DiffValue::Null => Ok(py.None()),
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
        None => Ok(py.None()),
    }
}

/// A canon-rs JSON value as a Python object: None/bool/int/float/str,
/// lists for arrays, dicts for objects (the semantic result shape).
fn json_value(py: Python<'_>, value: &JsonValue) -> PyResult<Py<PyAny>> {
    match value {
        JsonValue::Null => Ok(py.None()),
        JsonValue::Bool(flag) => (*flag).into_py_any(py),
        JsonValue::Number(JsonNumber::Int(number)) => (*number).into_py_any(py),
        JsonValue::Number(JsonNumber::Float(number)) => (*number).into_py_any(py),
        JsonValue::String(text) => text.as_str().into_py_any(py),
        JsonValue::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(json_value(py, item)?)?;
            }
            list.into_py_any(py)
        }
        JsonValue::Object(entries) => {
            let dict = PyDict::new(py);
            for (key, item) in entries {
                dict.set_item(key.as_str(), json_value(py, item)?)?;
            }
            dict.into_py_any(py)
        }
    }
}

/// One member of a canon-rs JSON object as a Python object (None when
/// absent).
fn json_member(py: Python<'_>, value: &JsonValue, key: &str) -> PyResult<Py<PyAny>> {
    match value.get(key) {
        Some(member) => json_value(py, member),
        None => Ok(py.None()),
    }
}

/// An attribute list as a Python dict (document order preserved), or
/// None when that side is absent.
fn attributes_object(
    py: Python<'_>,
    attributes: Option<&[(String, String)]>,
) -> PyResult<Py<PyAny>> {
    let Some(attributes) = attributes else {
        return Ok(py.None());
    };
    let dict = PyDict::new(py);
    for (key, value) in attributes {
        dict.set_item(key.as_str(), value.as_str())?;
    }
    dict.into_py_any(py)
}

/// A patch-layer value as a Python object: null/bool/int/float/str,
/// lists for sequences, dicts for mappings (a YAML non-string key uses
/// its pointer-token spelling, matching canon-rs's JSON shape).
fn patch_value(py: Python<'_>, value: &PatchValue) -> PyResult<Py<PyAny>> {
    match value {
        PatchValue::Null => Ok(py.None()),
        PatchValue::Bool(b) => (*b).into_py_any(py),
        PatchValue::Int(i) => (*i).into_py_any(py),
        PatchValue::Float(f) => (*f).into_py_any(py),
        PatchValue::String(s)
        | PatchValue::Date(s)
        | PatchValue::Symbol(s)
        | PatchValue::Datetime(s) => s.as_str().into_py_any(py),
        PatchValue::Sequence(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(patch_value(py, item)?)?;
            }
            list.into_py_any(py)
        }
        PatchValue::Mapping(entries) => {
            let dict = PyDict::new(py);
            for (key, item) in entries {
                let token = match key {
                    PatchValue::String(text) => text.clone(),
                    other => other.ruby_to_s(),
                };
                dict.set_item(token, patch_value(py, item)?)?;
            }
            dict.into_py_any(py)
        }
    }
}

fn optional_patch_value(py: Python<'_>, value: Option<&PatchValue>) -> PyResult<Py<PyAny>> {
    match value {
        Some(value) => patch_value(py, value),
        None => Ok(py.None()),
    }
}

/// A merge result as a Python dict: `merged`, `clean`, and `conflicts`
/// (each `path`, `reason`, `base`, `ours`, `theirs`; absent values are
/// `None`).
fn merge_result<'py>(py: Python<'py>, result: &RsMergeResult) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("merged", result.merged.as_str())?;
    dict.set_item("clean", result.clean)?;
    let conflicts = PyList::empty(py);
    for conflict in &result.conflicts {
        let entry = PyDict::new(py);
        entry.set_item("path", conflict.path.as_str())?;
        entry.set_item("reason", conflict.reason.as_str())?;
        entry.set_item("base", optional_patch_value(py, conflict.base.as_ref())?)?;
        entry.set_item("ours", optional_patch_value(py, conflict.ours.as_ref())?)?;
        entry.set_item(
            "theirs",
            optional_patch_value(py, conflict.theirs.as_ref())?,
        )?;
        conflicts.append(entry)?;
    }
    dict.set_item("conflicts", conflicts)?;
    Ok(dict)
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

/// The eight semantic operation types (Ruby `Operation::TYPES`).
const OPERATION_TYPES: [&str; 8] = [
    "insert",
    "delete",
    "update",
    "move",
    "merge",
    "split",
    "upgrade",
    "downgrade",
];

/// One difference in a semantic tree diff (Ruby Canon's semantic
/// `DiffNode` shape): `path`, `dimension`, `reason`, `normative`,
/// `serialized_before`, `serialized_after`, `attributes_before`,
/// `attributes_after`.
#[pyclass(name = "SemanticDifference")]
pub struct SemanticDifference {
    #[pyo3(get)]
    path: Option<String>,
    #[pyo3(get)]
    dimension: String,
    #[pyo3(get)]
    reason: String,
    #[pyo3(get)]
    normative: bool,
    #[pyo3(get)]
    serialized_before: Option<String>,
    #[pyo3(get)]
    serialized_after: Option<String>,
    #[pyo3(get)]
    attributes_before: Py<PyAny>,
    #[pyo3(get)]
    attributes_after: Py<PyAny>,
}

impl SemanticDifference {
    fn new(py: Python<'_>, difference: &RsSemanticDifference) -> PyResult<Self> {
        Ok(SemanticDifference {
            path: difference.path.clone(),
            dimension: difference.dimension.clone(),
            reason: difference.reason.clone(),
            normative: difference.normative,
            serialized_before: difference.serialized_before.clone(),
            serialized_after: difference.serialized_after.clone(),
            attributes_before: attributes_object(py, difference.attributes_before.as_deref())?,
            attributes_after: attributes_object(py, difference.attributes_after.as_deref())?,
        })
    }
}

#[pymethods]
impl SemanticDifference {
    fn __repr__(&self) -> String {
        format!(
            "<canon.SemanticDifference dimension={} normative={}>",
            self.dimension, self.normative
        )
    }

    /// The difference as a plain dict (the Ruby semantic result shape).
    fn to_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("path", self.path.as_deref())?;
        dict.set_item("dimension", &self.dimension)?;
        dict.set_item("reason", &self.reason)?;
        dict.set_item("normative", self.normative)?;
        dict.set_item("serialized_before", self.serialized_before.as_deref())?;
        dict.set_item("serialized_after", self.serialized_after.as_deref())?;
        dict.set_item("attributes_before", self.attributes_before.bind(py))?;
        dict.set_item("attributes_after", self.attributes_after.bind(py))?;
        Ok(dict)
    }
}

/// Result of a semantic tree diff: `format`, `profile`, `equivalent`,
/// `summary`, `differences` (`SemanticDifference`s), `operations` and
/// `matches` (dicts), `statistics` and `matcher` (dicts), plus the
/// normative/informative views and `to_dict()`.
#[pyclass(name = "SemanticDiffResult")]
pub struct SemanticDiffResult {
    format: String,
    profile: String,
    profile_definition: Option<String>,
    equivalent: bool,
    summary: String,
    differences: Vec<Py<SemanticDifference>>,
    json: JsonValue,
}

fn semantic_result(py: Python<'_>, result: RsSemanticDiffResult) -> PyResult<SemanticDiffResult> {
    let mut differences = Vec::with_capacity(result.differences.len());
    for difference in &result.differences {
        differences.push(Py::new(py, SemanticDifference::new(py, difference)?)?);
    }
    let summary = result.summary();
    let json = result.to_json_value();
    Ok(SemanticDiffResult {
        format: result.format.as_str().to_owned(),
        profile: result.profile.as_str().to_owned(),
        profile_definition: result.profile_definition,
        equivalent: result.equivalent,
        summary,
        differences,
        json,
    })
}

#[pymethods]
impl SemanticDiffResult {
    /// Compared format name.
    #[getter]
    fn format(&self) -> String {
        self.format.clone()
    }

    /// Profile name the diff ran under.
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

    /// Ruby Canon's one-line summary of the diff.
    #[getter]
    fn summary(&self) -> String {
        self.summary.clone()
    }

    /// Every semantic difference, normative and informative.
    #[getter]
    fn differences(&self, py: Python<'_>) -> Vec<Py<SemanticDifference>> {
        self.differences.iter().map(|d| d.clone_ref(py)).collect()
    }

    /// Detected semantic operations as dicts (`type` is `insert`,
    /// `delete`, `update`, `move`, `merge`, `split`, `upgrade` or
    /// `downgrade`, with the operation's populated fields).
    #[getter]
    fn operations(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        json_member(py, &self.json, "operations")
    }

    /// Matching statistics (Ruby `tree_diff_statistics` keys).
    #[getter]
    fn statistics(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        json_member(py, &self.json, "statistics")
    }

    /// Matched node pairs (`a`, `b`, `a_label`, `b_label`).
    #[getter]
    fn matches(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        json_member(py, &self.json, "matches")
    }

    /// canon-rs matcher phase counters (`keyed_matches`, `lcs_matches`,
    /// `move_matches`, `rename_matches`).
    #[getter]
    fn matcher(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        json_member(py, &self.json, "matcher")
    }

    fn is_equivalent(&self) -> bool {
        self.equivalent
    }

    /// The differences that affect equivalence.
    fn normative_differences(&self, py: Python<'_>) -> Vec<Py<SemanticDifference>> {
        self.selected(py, true)
    }

    /// The differences tracked but excluded from equivalence.
    fn informative_differences(&self, py: Python<'_>) -> Vec<Py<SemanticDifference>> {
        self.selected(py, false)
    }

    /// Operations of `kind` (`"insert"`, `"delete"`, `"update"`,
    /// `"move"`, `"merge"`, `"split"`, `"upgrade"` or `"downgrade"`).
    fn operations_of(&self, py: Python<'_>, kind: &str) -> PyResult<Py<PyAny>> {
        if !OPERATION_TYPES.contains(&kind) {
            return Err(PyValueError::new_err(format!(
                "unknown operation type '{kind}' (expected insert, delete, update, move, merge, split, upgrade or downgrade)"
            )));
        }
        let list = PyList::empty(py);
        if let Some(JsonValue::Array(operations)) = self.json.get("operations") {
            for operation in operations {
                let matches = matches!(
                    operation.get("type"),
                    Some(JsonValue::String(label)) if label == kind
                );
                if matches {
                    list.append(json_value(py, operation)?)?;
                }
            }
        }
        list.into_py_any(py)
    }

    /// The result as a plain dict (the Ruby semantic result shape:
    /// `format`, `algorithm`, `profile`, `profile_definition`,
    /// `equivalent`, `summary`, `differences`, `operations`,
    /// `statistics`, `matches`, `matcher`).
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        json_value(py, &self.json)
    }

    fn __len__(&self) -> usize {
        self.differences.len()
    }

    fn __repr__(&self) -> String {
        format!(
            "<canon.SemanticDiffResult format={} profile={} equivalent={} differences={}>",
            self.format,
            self.profile,
            self.equivalent,
            self.differences.len()
        )
    }
}

impl SemanticDiffResult {
    fn selected(&self, py: Python<'_>, normative: bool) -> Vec<Py<SemanticDifference>> {
        self.differences
            .iter()
            .filter(|difference| difference.borrow(py).normative == normative)
            .map(|difference| difference.clone_ref(py))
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

/// XML/HTML per-dimension match option names (the `match` dict keys):
/// the fields of canon-rs `XmlMatchOptions`.
const XML_MATCH_OPTIONS: [&str; 7] = [
    "attribute_order",
    "attribute_values",
    "canonicalize_first",
    "comments",
    "element_position",
    "namespace_prefix",
    "text_content",
];

fn unknown_match_option(option: &str, expected: &[&str]) -> PyErr {
    PyValueError::new_err(format!(
        "unknown match option '{option}' (expected {})",
        expected.join(", ")
    ))
}

fn invalid_match_value(key: &str, value: &str, expected: &str) -> PyErr {
    PyValueError::new_err(format!(
        "invalid value '{value}' for match option '{key}' (expected {expected})"
    ))
}

/// The preset XML/HTML match options for `profile`. The HTML formats'
/// default profile differs from XML's (canon-rs `html::match_options`):
/// text is normalized and element position and comments are ignored.
fn xml_profile_match_options(format: Format, profile: Profile) -> XmlMatchOptions {
    let mut options = XmlMatchOptions::from_profile(profile);
    if matches!(format, Format::Html | Format::Html4 | Format::Html5) && profile == Profile::Default
    {
        options.text_content = TextBehavior::Normalize;
        options.element_position = ElementPosition::Ignore;
        options.comments = CommentsBehavior::Ignore;
    }
    options
}

/// Applies the XML/HTML `match` dict over `options`.
fn apply_xml_match_options(
    options: &mut XmlMatchOptions,
    match_options: &Bound<'_, PyDict>,
) -> PyResult<()> {
    for (key, value) in match_options.iter() {
        let key: String = key.extract()?;
        if key == "canonicalize_first" {
            if value.cast::<PyBool>().is_err() {
                return Err(PyTypeError::new_err(
                    "match option 'canonicalize_first' must be a bool",
                ));
            }
            options.canonicalize_first = value.extract()?;
            continue;
        }
        let value: String = value.extract()?;
        match key.as_str() {
            "comments" => {
                options.comments = match value.as_str() {
                    "strict" => CommentsBehavior::Strict,
                    "ignore" => CommentsBehavior::Ignore,
                    other => return Err(invalid_match_value(&key, other, "strict or ignore")),
                };
            }
            "attribute_order" => {
                options.attribute_order = match value.as_str() {
                    "strict" => AttributeOrder::Strict,
                    "ignore" => AttributeOrder::Ignore,
                    other => return Err(invalid_match_value(&key, other, "strict or ignore")),
                };
            }
            "attribute_values" => {
                options.attribute_values = match value.as_str() {
                    "strict" => AttributeValues::Strict,
                    "normalize" => AttributeValues::Normalize,
                    other => return Err(invalid_match_value(&key, other, "strict or normalize")),
                };
            }
            "text_content" => {
                options.text_content = match value.as_str() {
                    "strict" => TextBehavior::Strict,
                    "normalize" => TextBehavior::Normalize,
                    other => return Err(invalid_match_value(&key, other, "strict or normalize")),
                };
            }
            "element_position" => {
                options.element_position = match value.as_str() {
                    "strict" => ElementPosition::Strict,
                    "ignore" => ElementPosition::Ignore,
                    other => return Err(invalid_match_value(&key, other, "strict or ignore")),
                };
            }
            "namespace_prefix" => {
                options.namespace_prefix = match value.as_str() {
                    "significant" => NamespacePrefix::Significant,
                    "ignore" => NamespacePrefix::Ignore,
                    other => return Err(invalid_match_value(&key, other, "significant or ignore")),
                };
            }
            other => return Err(unknown_match_option(other, &XML_MATCH_OPTIONS)),
        }
    }
    Ok(())
}

/// The JSON/YAML `match` dict's `key_order` behavior, if given.
fn key_order_match_option(match_options: &Bound<'_, PyDict>) -> PyResult<Option<KeyOrderBehavior>> {
    let mut key_order = None;
    for (key, value) in match_options.iter() {
        let key: String = key.extract()?;
        match key.as_str() {
            "key_order" => {
                let value: String = value.extract()?;
                key_order = Some(match value.as_str() {
                    "strict" => KeyOrderBehavior::Strict,
                    "ignore" => KeyOrderBehavior::Ignore,
                    other => return Err(invalid_match_value(&key, other, "strict or ignore")),
                });
            }
            other => return Err(unknown_match_option(other, &["key_order"])),
        }
    }
    Ok(key_order)
}

/// Per-dimension match options for `format` over the preset `profile`
/// (Ruby Canon's `match:` hash merged over the resolved profile): the
/// canon-rs `CustomMatchOptions` for the format.
fn custom_match_options(
    format: Format,
    profile: Profile,
    match_options: Option<&Bound<'_, PyDict>>,
) -> PyResult<CustomMatchOptions> {
    match format {
        Format::Xml | Format::Html | Format::Html4 | Format::Html5 => {
            let mut xml = xml_profile_match_options(format, profile);
            if let Some(match_options) = match_options {
                apply_xml_match_options(&mut xml, match_options)?;
            }
            Ok(CustomMatchOptions::Xml(xml))
        }
        Format::Json => {
            let mut json = JsonMatchOptions::from_profile(profile).map_err(canon_err)?;
            if let Some(Some(key_order)) = match_options.map(key_order_match_option).transpose()? {
                json.key_order = key_order;
            }
            Ok(CustomMatchOptions::Json(json))
        }
        Format::Yaml => {
            let mut yaml = YamlMatchOptions::from_profile(profile).map_err(canon_err)?;
            if let Some(Some(key_order)) = match_options.map(key_order_match_option).transpose()? {
                yaml.key_order = key_order;
            }
            Ok(CustomMatchOptions::Yaml(yaml))
        }
        Format::Toml => {
            let mut toml = TomlMatchOptions::from_profile(profile).map_err(canon_err)?;
            if let Some(Some(key_order)) = match_options.map(key_order_match_option).transpose()? {
                toml.key_order = key_order;
            }
            Ok(CustomMatchOptions::Toml(toml))
        }
        Format::String => Err(PyValueError::new_err(
            "match options are not supported for the string format",
        )),
    }
}

/// The effective per-dimension options of `options` as a Python dict.
fn match_options_object<'py>(
    py: Python<'py>,
    options: CustomMatchOptions,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    match options {
        CustomMatchOptions::Xml(xml) => {
            dict.set_item(
                "text_content",
                match xml.text_content {
                    TextBehavior::Strict => "strict",
                    TextBehavior::Normalize => "normalize",
                },
            )?;
            dict.set_item(
                "attribute_values",
                match xml.attribute_values {
                    AttributeValues::Strict => "strict",
                    AttributeValues::Normalize => "normalize",
                },
            )?;
            dict.set_item(
                "attribute_order",
                match xml.attribute_order {
                    AttributeOrder::Strict => "strict",
                    AttributeOrder::Ignore => "ignore",
                },
            )?;
            dict.set_item(
                "element_position",
                match xml.element_position {
                    ElementPosition::Strict => "strict",
                    ElementPosition::Ignore => "ignore",
                },
            )?;
            dict.set_item(
                "comments",
                match xml.comments {
                    CommentsBehavior::Strict => "strict",
                    CommentsBehavior::Ignore => "ignore",
                },
            )?;
            dict.set_item(
                "namespace_prefix",
                match xml.namespace_prefix {
                    NamespacePrefix::Significant => "significant",
                    NamespacePrefix::Ignore => "ignore",
                },
            )?;
            dict.set_item("canonicalize_first", xml.canonicalize_first)?;
        }
        CustomMatchOptions::Json(json) => {
            dict.set_item(
                "key_order",
                match json.key_order {
                    KeyOrderBehavior::Strict => "strict",
                    KeyOrderBehavior::Ignore => "ignore",
                },
            )?;
        }
        CustomMatchOptions::Yaml(yaml) => {
            dict.set_item(
                "key_order",
                match yaml.key_order {
                    KeyOrderBehavior::Strict => "strict",
                    KeyOrderBehavior::Ignore => "ignore",
                },
            )?;
        }
        CustomMatchOptions::Toml(toml) => {
            dict.set_item(
                "key_order",
                match toml.key_order {
                    KeyOrderBehavior::Strict => "strict",
                    KeyOrderBehavior::Ignore => "ignore",
                },
            )?;
        }
    }
    Ok(dict)
}

/// A named custom match profile: a name plus the per-dimension options
/// it resolves to over the format's default profile (Ruby Canon's
/// `define_profile`; canon-rs `ProfileDefinition`).
#[pyclass(name = "ProfileDefinition")]
pub struct ProfileDefinition {
    name: String,
    format: Format,
    definition: RsProfileDefinition,
}

impl ProfileDefinition {
    fn check_format(&self, format: Format) -> PyResult<()> {
        if format != self.format {
            return Err(PyValueError::new_err(format!(
                "profile definition '{}' is for {}, not {}",
                self.name,
                self.format.as_str(),
                format.as_str()
            )));
        }
        Ok(())
    }
}

#[pymethods]
impl ProfileDefinition {
    #[new]
    #[pyo3(signature = (name, *, format = "xml", r#match = None))]
    fn new(name: &str, format: &str, r#match: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let format = format_from(format)?;
        if format == Format::String {
            return Err(PyValueError::new_err(
                "profile definitions cannot be defined for the string format",
            ));
        }
        let options = custom_match_options(format, Profile::Default, r#match)?;
        Ok(ProfileDefinition {
            name: name.to_owned(),
            format,
            definition: RsProfileDefinition::new(name, options),
        })
    }

    /// The profile's name.
    #[getter]
    fn name(&self) -> &str {
        &self.name
    }

    /// The format the profile definition was built for.
    #[getter]
    fn format(&self) -> &'static str {
        self.format.as_str()
    }

    /// The profile's effective per-dimension match options.
    #[getter]
    fn options<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        match_options_object(py, self.definition.options())
    }

    /// The structured comparison of `first` and `second` under this
    /// profile definition.
    #[pyo3(signature = (format, first, second))]
    fn diff(
        &self,
        py: Python<'_>,
        format: &str,
        first: &Bound<'_, PyAny>,
        second: &Bound<'_, PyAny>,
    ) -> PyResult<ComparisonResult> {
        let format = format_from(format)?;
        self.check_format(format)?;
        let first = content_text(first, "first")?;
        let second = content_text(second, "second")?;
        let result = self
            .definition
            .diff(format, &first, &second)
            .map_err(canon_err)?;
        comparison_result(py, result)
    }

    /// True when `first` and `second` are equivalent under this profile
    /// definition.
    #[pyo3(signature = (format, first, second))]
    fn equivalent(
        &self,
        format: &str,
        first: &Bound<'_, PyAny>,
        second: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        let format = format_from(format)?;
        self.check_format(format)?;
        let first = content_text(first, "first")?;
        let second = content_text(second, "second")?;
        self.definition
            .equivalent(format, &first, &second)
            .map_err(canon_err)
    }

    fn to_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("name", &self.name)?;
        dict.set_item("format", self.format.as_str())?;
        dict.set_item("options", self.options(py)?)?;
        Ok(dict)
    }

    fn __repr__(&self) -> String {
        format!(
            "<canon.ProfileDefinition name={} format={}>",
            self.name,
            self.format.as_str()
        )
    }
}

fn profile_name(profile: &Bound<'_, PyAny>) -> PyResult<String> {
    profile.extract::<String>().map_err(|_| {
        PyTypeError::new_err("profile must be a profile name or a canon.ProfileDefinition")
    })
}

fn definition_match_conflict() -> PyErr {
    PyValueError::new_err(
        "match options cannot be combined with a ProfileDefinition profile (the definition already carries its options)",
    )
}

/// The comparison lane selected by the `profile` and `match` keywords.
enum ComparisonSetup {
    Preset {
        profile: Profile,
        custom: Option<CustomMatchOptions>,
    },
    Definition(RsProfileDefinition),
}

fn comparison_setup(
    format: Format,
    profile: Option<&Bound<'_, PyAny>>,
    match_options: Option<&Bound<'_, PyDict>>,
) -> PyResult<ComparisonSetup> {
    let Some(profile) = profile else {
        let custom = match match_options {
            Some(match_options) => Some(custom_match_options(
                format,
                Profile::Default,
                Some(match_options),
            )?),
            None => None,
        };
        return Ok(ComparisonSetup::Preset {
            profile: Profile::Default,
            custom,
        });
    };
    if let Ok(definition) = profile.cast::<ProfileDefinition>() {
        if match_options.is_some() {
            return Err(definition_match_conflict());
        }
        let definition = definition.borrow();
        definition.check_format(format)?;
        return Ok(ComparisonSetup::Definition(definition.definition.clone()));
    }
    let preset = profile_from(&profile_name(profile)?)?;
    let custom = match match_options {
        Some(match_options) => Some(custom_match_options(format, preset, Some(match_options))?),
        None => None,
    };
    Ok(ComparisonSetup::Preset {
        profile: preset,
        custom,
    })
}

/// True when `first` and `second` are canonically equivalent under
/// `profile` — a preset profile name or a `canon.ProfileDefinition` (the
/// format's default profile when omitted) — with optional per-dimension
/// `match` options merged over the profile (`XmlMatchOptions` dimensions
/// for XML/HTML, `key_order` for JSON and YAML).
#[pyfunction]
#[pyo3(signature = (format, first, second, *, profile = None, r#match = None))]
fn equivalent(
    format: &str,
    first: &Bound<'_, PyAny>,
    second: &Bound<'_, PyAny>,
    profile: Option<&Bound<'_, PyAny>>,
    r#match: Option<&Bound<'_, PyDict>>,
) -> PyResult<bool> {
    let format = format_from(format)?;
    let first = content_text(first, "first")?;
    let second = content_text(second, "second")?;
    match comparison_setup(format, profile, r#match)? {
        ComparisonSetup::Definition(definition) => definition
            .equivalent(format, &first, &second)
            .map_err(canon_err),
        ComparisonSetup::Preset { profile, custom } => match custom {
            Some(custom) => {
                let options = CompareOptions {
                    profile,
                    custom: Some(custom),
                };
                equivalent_with_options(format, &first, &second, &options).map_err(canon_err)
            }
            None => equivalent_with_profile(format, &first, &second, profile).map_err(canon_err),
        },
    }
}

/// The structured comparison of `first` and `second` under `profile` — a
/// preset profile name or a `canon.ProfileDefinition` (the format's
/// default profile when omitted) — with optional per-dimension `match`
/// options merged over the profile (`XmlMatchOptions` dimensions for
/// XML/HTML, `key_order` for JSON and YAML).
#[pyfunction]
#[pyo3(signature = (format, first, second, *, profile = None, r#match = None))]
fn diff(
    py: Python<'_>,
    format: &str,
    first: &Bound<'_, PyAny>,
    second: &Bound<'_, PyAny>,
    profile: Option<&Bound<'_, PyAny>>,
    r#match: Option<&Bound<'_, PyDict>>,
) -> PyResult<ComparisonResult> {
    let format = format_from(format)?;
    let first = content_text(first, "first")?;
    let second = content_text(second, "second")?;
    let result = match comparison_setup(format, profile, r#match)? {
        ComparisonSetup::Definition(definition) => definition
            .diff(format, &first, &second)
            .map_err(canon_err)?,
        ComparisonSetup::Preset { profile, custom } => match custom {
            Some(custom) => {
                let options = CompareOptions {
                    profile,
                    custom: Some(custom),
                };
                diff_with_options(format, &first, &second, &options).map_err(canon_err)?
            }
            None => diff_with_profile(format, &first, &second, profile).map_err(canon_err)?,
        },
    };
    comparison_result(py, result)
}

/// Parses the semantic-diff keyword options into canon-rs
/// `SemanticDiffOptions`.
#[allow(clippy::too_many_arguments)]
fn semantic_options(
    format: Format,
    profile: &str,
    similarity_threshold: f64,
    hash_matching: bool,
    similarity_matching: bool,
    propagation: bool,
    match_by: Option<&str>,
    rename_detection: bool,
    rename_threshold: f64,
    move_matching: bool,
    max_node_count: i64,
    match_options: Option<&Bound<'_, PyDict>>,
) -> PyResult<SemanticDiffOptions> {
    if max_node_count < 0 {
        return Err(PyValueError::new_err("max_node_count must be at least 0"));
    }
    let profile = profile_from(profile)?;
    let mut options = SemanticDiffOptions {
        profile,
        similarity_threshold,
        hash_matching,
        similarity_matching,
        propagation,
        rename_detection,
        rename_threshold,
        move_matching,
        max_node_count: max_node_count as usize,
        ..SemanticDiffOptions::default()
    };
    if let Some(spec) = match_by {
        options.match_by = Some(MatchBy::parse(format, spec));
    }
    if let Some(match_options) = match_options {
        if matches!(format, Format::Json | Format::Yaml | Format::String) {
            return Err(PyValueError::new_err(
                "match options are only supported for XML and HTML semantic diffs",
            ));
        }
        options.custom = Some(custom_match_options(format, profile, Some(match_options))?);
    }
    Ok(options)
}

/// The semantic tree diff of `first` and `second` in `format` (XML,
/// JSON, YAML or HTML): signature and subtree-hash matching reporting
/// INSERT / DELETE / UPDATE / MOVE operations and Ruby Canon's semantic
/// DiffNodes.
///
/// Keyword options: `profile`; `similarity_threshold` (default 0.95,
/// similarity must be strictly greater); `hash_matching`,
/// `similarity_matching`, `propagation` (default True); `match_by` (XML
/// attribute name or JSON/YAML field path); `rename_detection` (default
/// False) with `rename_threshold` (default 0.9); `move_matching`
/// (default False); `max_node_count` (default 100000, 0 disables the
/// check); `match` (XML/HTML per-dimension match options: `comments`,
/// `attribute_order`, `attribute_values`, `text_content`,
/// `element_position`, `namespace_prefix`, `canonicalize_first`).
#[pyfunction]
#[pyo3(signature = (
    format,
    first,
    second,
    *,
    profile = "default",
    similarity_threshold = 0.95,
    hash_matching = true,
    similarity_matching = true,
    propagation = true,
    match_by = None,
    rename_detection = false,
    rename_threshold = 0.9,
    move_matching = false,
    max_node_count = 100_000,
    r#match = None,
))]
#[allow(clippy::too_many_arguments)]
fn semantic_diff(
    py: Python<'_>,
    format: &str,
    first: &Bound<'_, PyAny>,
    second: &Bound<'_, PyAny>,
    profile: &str,
    similarity_threshold: f64,
    hash_matching: bool,
    similarity_matching: bool,
    propagation: bool,
    match_by: Option<&str>,
    rename_detection: bool,
    rename_threshold: f64,
    move_matching: bool,
    max_node_count: i64,
    r#match: Option<&Bound<'_, PyDict>>,
) -> PyResult<SemanticDiffResult> {
    let format = format_from(format)?;
    let first = content_text(first, "first")?;
    let second = content_text(second, "second")?;
    let options = semantic_options(
        format,
        profile,
        similarity_threshold,
        hash_matching,
        similarity_matching,
        propagation,
        match_by,
        rename_detection,
        rename_threshold,
        move_matching,
        max_node_count,
        r#match,
    )?;
    let result =
        rs_semantic_diff_with_options(format, &first, &second, &options).map_err(canon_err)?;
    semantic_result(py, result)
}

/// The semantic tree diff as compact JSON text (the Ruby semantic
/// result shape: `format`, `algorithm`, `profile`, `profile_definition`,
/// `equivalent`, `summary`, `differences`, `operations`, `statistics`,
/// `matches`, `matcher`). Takes the same keyword options as
/// `semantic_diff`.
#[pyfunction]
#[pyo3(signature = (
    format,
    first,
    second,
    *,
    profile = "default",
    similarity_threshold = 0.95,
    hash_matching = true,
    similarity_matching = true,
    propagation = true,
    match_by = None,
    rename_detection = false,
    rename_threshold = 0.9,
    move_matching = false,
    max_node_count = 100_000,
    r#match = None,
))]
#[allow(clippy::too_many_arguments)]
fn semantic_diff_json(
    format: &str,
    first: &Bound<'_, PyAny>,
    second: &Bound<'_, PyAny>,
    profile: &str,
    similarity_threshold: f64,
    hash_matching: bool,
    similarity_matching: bool,
    propagation: bool,
    match_by: Option<&str>,
    rename_detection: bool,
    rename_threshold: f64,
    move_matching: bool,
    max_node_count: i64,
    r#match: Option<&Bound<'_, PyDict>>,
) -> PyResult<String> {
    let format = format_from(format)?;
    let first = content_text(first, "first")?;
    let second = content_text(second, "second")?;
    let options = semantic_options(
        format,
        profile,
        similarity_threshold,
        hash_matching,
        similarity_matching,
        propagation,
        match_by,
        rename_detection,
        rename_threshold,
        move_matching,
        max_node_count,
        r#match,
    )?;
    rs_semantic_diff_json_with_options(format, &first, &second, &options).map_err(canon_err)
}

/// True when `first` and `second` are semantically equivalent in
/// `format` under the given options. Takes the same keyword options as
/// `semantic_diff`.
#[pyfunction]
#[pyo3(signature = (
    format,
    first,
    second,
    *,
    profile = "default",
    similarity_threshold = 0.95,
    hash_matching = true,
    similarity_matching = true,
    propagation = true,
    match_by = None,
    rename_detection = false,
    rename_threshold = 0.9,
    move_matching = false,
    max_node_count = 100_000,
    r#match = None,
))]
#[allow(clippy::too_many_arguments)]
fn semantic_equivalent(
    format: &str,
    first: &Bound<'_, PyAny>,
    second: &Bound<'_, PyAny>,
    profile: &str,
    similarity_threshold: f64,
    hash_matching: bool,
    similarity_matching: bool,
    propagation: bool,
    match_by: Option<&str>,
    rename_detection: bool,
    rename_threshold: f64,
    move_matching: bool,
    max_node_count: i64,
    r#match: Option<&Bound<'_, PyDict>>,
) -> PyResult<bool> {
    let format = format_from(format)?;
    let first = content_text(first, "first")?;
    let second = content_text(second, "second")?;
    let options = semantic_options(
        format,
        profile,
        similarity_threshold,
        hash_matching,
        similarity_matching,
        propagation,
        match_by,
        rename_detection,
        rename_threshold,
        move_matching,
        max_node_count,
        r#match,
    )?;
    rs_semantic_equivalent_with_options(format, &first, &second, &options).map_err(canon_err)
}

/// Generate a patch document taking `a` to `b` in `format` (`"json"`,
/// `"yaml"` or `"xml"`): RFC 6902 JSON Patch operations as compact JSON
/// text for JSON and YAML, an RFC 5261 `<diff>` document for XML.
#[pyfunction]
#[pyo3(signature = (a, b, *, format = "json"))]
fn patch(a: &Bound<'_, PyAny>, b: &Bound<'_, PyAny>, format: &str) -> PyResult<String> {
    let from = content_text(a, "a")?;
    let to = content_text(b, "b")?;
    let generated = rs_patch::generate(&from, &to, format_from(format)?).map_err(canon_err)?;
    generated.to_text(false).map_err(canon_err)
}

/// Apply a patch document to `doc` in `format` and return the patched
/// document in the format's canonical form.
///
/// `patch` is a JSON operations document for JSON/YAML, or an RFC 5261
/// `<diff>` document for XML.
#[pyfunction]
#[pyo3(signature = (doc, patch, *, format = "json"))]
fn apply_patch(doc: &Bound<'_, PyAny>, patch: &Bound<'_, PyAny>, format: &str) -> PyResult<String> {
    let document = content_text(doc, "doc")?;
    let operations = content_text(patch, "patch")?;
    rs_patch::apply(&document, &operations, format_from(format)?).map_err(canon_err)
}

/// Apply an RFC 7396 JSON Merge Patch to `target` in `format` and
/// return the canonical form of the patched document.
#[pyfunction]
#[pyo3(signature = (target, patch, *, format = "json"))]
fn merge_patch(
    target: &Bound<'_, PyAny>,
    patch: &Bound<'_, PyAny>,
    format: &str,
) -> PyResult<String> {
    let target_text = content_text(target, "target")?;
    let patch_text = content_text(patch, "patch")?;
    rs_patch::merge_patch(&target_text, &patch_text, format_from(format)?).map_err(canon_err)
}

/// Generate the RFC 7396 merge patch taking `source` to `target` in
/// `format`, as compact JSON text. Refuses a target carrying a `null`
/// member (RFC 7396 cannot represent it: `null` is the delete operator).
#[pyfunction]
#[pyo3(signature = (source, target, *, format = "json"))]
fn merge_generate(
    source: &Bound<'_, PyAny>,
    target: &Bound<'_, PyAny>,
    format: &str,
) -> PyResult<String> {
    let from = content_text(source, "source")?;
    let to = content_text(target, "target")?;
    rs_patch::merge_generate(&from, &to, format_from(format)?)
        .and_then(|value| value.to_json())
        .map_err(canon_err)
}

/// Structurally merge `base`, `ours` and `theirs` in `format` (`"json"`
/// or `"yaml"`; XML and HTML are refused).
///
/// Returns a dict: `merged` (the merged document in the format's
/// canonical form), `clean` (True when there are no conflicts), and
/// `conflicts` (a list of dicts with `path`, `reason`, `base`, `ours`,
/// `theirs`; absent values are None; `reason` is one of `"value"`,
/// `"add_add"`, `"modify_delete"`, `"sequence_overlap"`). On a
/// conflicted merge the best-effort document keeps `ours` at each
/// conflict and applies every non-conflicting `theirs` change.
#[pyfunction]
#[pyo3(signature = (base, ours, theirs, *, format = "json"))]
fn merge<'py>(
    py: Python<'py>,
    base: &Bound<'_, PyAny>,
    ours: &Bound<'_, PyAny>,
    theirs: &Bound<'_, PyAny>,
    format: &str,
) -> PyResult<Bound<'py, PyDict>> {
    let base_text = content_text(base, "base")?;
    let ours_text = content_text(ours, "ours")?;
    let theirs_text = content_text(theirs, "theirs")?;
    let result =
        rs_merge(format_from(format)?, &base_text, &ours_text, &theirs_text).map_err(canon_err)?;
    merge_result(py, &result)
}

/// Validates the `chunk_size` argument (a positive integer).
fn chunk_size_from(chunk_size: i64) -> PyResult<usize> {
    if chunk_size < 1 {
        return Err(PyValueError::new_err("chunk_size must be at least 1"));
    }
    Ok(chunk_size as usize)
}

/// Feeds the document from `source` to `on_chunk` in pieces of at most
/// `chunk_size` bytes.
///
/// `source` is a binary file-like object (`read(chunk_size)` returning
/// `bytes`), or the document content as `bytes`, `bytearray` or `str`
/// (UTF-8). A reader returning `str` (a text-mode file) is refused with
/// `TypeError`.
fn read_chunks(
    source: &Bound<'_, PyAny>,
    chunk_size: usize,
    name: &str,
    mut on_chunk: impl FnMut(&[u8]) -> PyResult<()>,
) -> PyResult<()> {
    if let Ok(text) = source.cast::<PyString>() {
        let text = text.to_str()?;
        for piece in text.as_bytes().chunks(chunk_size) {
            on_chunk(piece)?;
        }
        return Ok(());
    }
    if let Ok(bytes) = source.cast::<PyBytes>() {
        for piece in bytes.as_bytes().chunks(chunk_size) {
            on_chunk(piece)?;
        }
        return Ok(());
    }
    if let Ok(bytearray) = source.cast::<PyByteArray>() {
        let data = bytearray.to_vec();
        for piece in data.chunks(chunk_size) {
            on_chunk(piece)?;
        }
        return Ok(());
    }
    if source.hasattr("read")? {
        let read = source.getattr("read")?;
        loop {
            let chunk = read.call1((chunk_size,))?;
            if !chunk.is_truthy()? {
                break;
            }
            if let Ok(bytes) = chunk.cast::<PyBytes>() {
                on_chunk(bytes.as_bytes())?;
            } else if let Ok(bytearray) = chunk.cast::<PyByteArray>() {
                let data = bytearray.to_vec();
                on_chunk(&data)?;
            } else if chunk.cast::<PyString>().is_ok() {
                return Err(PyTypeError::new_err(format!(
                    "{name}.read() returned str; open it in binary mode (read() must return bytes)"
                )));
            } else {
                return Err(PyTypeError::new_err(format!(
                    "{name}.read() must return bytes"
                )));
            }
        }
        return Ok(());
    }
    Err(PyTypeError::new_err(format!(
        "{name} must be a binary file-like object (with read()), or bytes/str content"
    )))
}

/// Writes `data` to `writer` (a binary file-like object or a
/// `bytearray`), looping over partial `write()` results.
fn write_all(py: Python<'_>, writer: &Bound<'_, PyAny>, data: &[u8]) -> PyResult<()> {
    if data.is_empty() {
        return Ok(());
    }
    if let Ok(bytearray) = writer.cast::<PyByteArray>() {
        bytearray.call_method1("extend", (PyBytes::new(py, data),))?;
        return Ok(());
    }
    let mut offset = 0;
    while offset < data.len() {
        let written = writer.call_method1("write", (PyBytes::new(py, &data[offset..]),))?;
        if written.is_none() {
            return Ok(());
        }
        let count: isize = written.extract().map_err(|_| {
            PyTypeError::new_err("writer.write() must return the number of bytes written or None")
        })?;
        if count < 0 {
            return Err(PyOSError::new_err(
                "writer.write() returned a negative count",
            ));
        }
        if count == 0 {
            return Err(PyOSError::new_err("writer.write() wrote no bytes"));
        }
        offset += count as usize;
    }
    Ok(())
}

/// Validates the writer argument before any canonical bytes arrive.
fn check_writer(writer: &Bound<'_, PyAny>) -> PyResult<()> {
    if writer.cast::<PyByteArray>().is_ok() || writer.hasattr("write")? {
        return Ok(());
    }
    Err(PyTypeError::new_err(
        "writer must be a binary file-like object (with write()) or a bytearray",
    ))
}

/// Runs `body` with `path` opened through Python's `open(path, mode)`,
/// closing the file afterwards. `path` is validated with `os.fspath`
/// (`str`, `bytes` or `os.PathLike`); open failures surface the Python
/// exception `open` raised (e.g. `FileNotFoundError`).
fn with_open_file<'py>(
    py: Python<'py>,
    path: &Bound<'py, PyAny>,
    mode: &str,
    body: impl FnOnce(&Bound<'py, PyAny>) -> PyResult<()>,
) -> PyResult<()> {
    let fspath = py.import("os")?.call_method1("fspath", (path,))?;
    let builtins = py.import("builtins")?;
    let file = builtins.call_method1("open", (fspath, mode))?;
    let result = body(&file);
    let closed = file.call_method0("close");
    match (result, closed) {
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(_)) => Ok(()),
    }
}

/// Streaming canonical digest: hash the canonical form in `format` while
/// the document is read in chunks, never holding the whole document.
///
/// `file_like` is a binary file-like object whose `read(chunk_size)`
/// returns `bytes`, or the document content as `bytes`, `bytearray` or
/// `str` (UTF-8). Reads are `chunk_size` bytes at a time (default
/// `DEFAULT_CHUNK_SIZE`, 64 KiB — the Ruby
/// `Canon::Digest::DEFAULT_CHUNK_SIZE`).
///
/// The digest equals `canonical_digest(format, whole)` for XML, YAML and
/// HTML; for JSON it is the JCS digest (the streaming JSON writer emits
/// RFC 8785 JCS, as `canonical_form("json", ...)` does). Reader failures
/// surface the exception `read()` raised; canon-rs refusals (malformed
/// input, unsupported format, relative namespace URI, duplicate JSON key,
/// ...) are `ValueError`.
#[pyfunction]
#[pyo3(signature = (file_like, format, *, chunk_size = 65_536))]
fn digest_io(file_like: &Bound<'_, PyAny>, format: &str, chunk_size: i64) -> PyResult<String> {
    let fmt = format_from(format)?;
    let chunk_size = chunk_size_from(chunk_size)?;
    let mut stream = RsDigestStream::new(fmt).map_err(canon_err)?;
    read_chunks(file_like, chunk_size, "file_like", |chunk| {
        stream.update(chunk).map_err(canon_err)
    })?;
    stream.finish().map_err(canon_err)
}

/// Streaming canonical digest of a file path: opens `path` in binary mode
/// and returns the streaming digest of its content (see `digest_io` for
/// the semantics and refusals). `path` is a `str`, `bytes` or
/// `os.PathLike`.
#[pyfunction]
#[pyo3(signature = (path, format, *, chunk_size = 65_536))]
fn digest_file<'py>(
    py: Python<'py>,
    path: &Bound<'py, PyAny>,
    format: &str,
    chunk_size: i64,
) -> PyResult<String> {
    let fmt = format_from(format)?;
    let chunk_size = chunk_size_from(chunk_size)?;
    let mut stream = RsDigestStream::new(fmt).map_err(canon_err)?;
    with_open_file(py, path, "rb", |file| {
        read_chunks(file, chunk_size, "file", |chunk| {
            stream.update(chunk).map_err(canon_err)
        })
    })?;
    stream.finish().map_err(canon_err)
}

/// Streaming canonical writer: canonicalize the document read from
/// `reader` in `format` and write the canonical bytes to `writer`,
/// never holding the whole document.
///
/// `reader` is a binary file-like object (`read(n)` returning `bytes`) or
/// the document content as `bytes`, `bytearray` or `str` (UTF-8);
/// `writer` is a binary file-like object (`write(bytes)`) or a
/// `bytearray` to extend. Reads are `chunk_size` bytes at a time (default
/// `DEFAULT_CHUNK_SIZE`, 64 KiB). The written bytes equal
/// `canonical_form(format, whole)` (with `with_comments=True` retaining
/// XML comments); a writer exposing `flush()` is flushed. Returns None.
/// Reader/writer failures surface the exception `read`/`write` raised;
/// canon-rs refusals are `ValueError`.
#[pyfunction]
#[pyo3(signature = (reader, writer, format, *, chunk_size = 65_536, with_comments = false))]
fn canonicalize_io<'py>(
    py: Python<'py>,
    reader: &Bound<'py, PyAny>,
    writer: &Bound<'py, PyAny>,
    format: &str,
    chunk_size: i64,
    with_comments: bool,
) -> PyResult<()> {
    let fmt = format_from(format)?;
    let chunk_size = chunk_size_from(chunk_size)?;
    let options = CanonicalizeOptions { with_comments };
    let mut stream = RsCanonicalStream::new_with(fmt, &options).map_err(canon_err)?;
    check_writer(writer)?;
    read_chunks(reader, chunk_size, "reader", |chunk| {
        let out = stream.update(chunk).map_err(canon_err)?;
        write_all(py, writer, &out)
    })?;
    let tail = stream.finish().map_err(canon_err)?;
    write_all(py, writer, &tail)?;
    if writer.hasattr("flush")? {
        writer.call_method0("flush")?;
    }
    Ok(())
}

/// Streaming canonical writer to file paths: canonicalize the document
/// read from `src_path` and write the canonical bytes to `dst_path`
/// (created or truncated), never holding the whole document. Paths are
/// `str`, `bytes` or `os.PathLike`. See `canonicalize_io` for the
/// semantics and refusals.
#[pyfunction]
#[pyo3(signature = (src_path, dst_path, format, *, chunk_size = 65_536, with_comments = false))]
fn canonicalize_file<'py>(
    py: Python<'py>,
    src_path: &Bound<'py, PyAny>,
    dst_path: &Bound<'py, PyAny>,
    format: &str,
    chunk_size: i64,
    with_comments: bool,
) -> PyResult<()> {
    let fmt = format_from(format)?;
    let chunk_size = chunk_size_from(chunk_size)?;
    let options = CanonicalizeOptions { with_comments };
    let mut stream = RsCanonicalStream::new_with(fmt, &options).map_err(canon_err)?;
    with_open_file(py, src_path, "rb", move |src| {
        with_open_file(py, dst_path, "wb", move |dst| {
            read_chunks(src, chunk_size, "src_path", |chunk| {
                let out = stream.update(chunk).map_err(canon_err)?;
                write_all(py, dst, &out)
            })?;
            let tail = stream.finish().map_err(canon_err)?;
            write_all(py, dst, &tail)
        })
    })
}

// -- deterministic CBOR (RFC 8949 Section 4.2.1) ---------------------------

/// Binary document: accepts `bytes` or `bytearray`.
fn binary_input(input: &Bound<'_, PyAny>, name: &str) -> PyResult<Vec<u8>> {
    if let Ok(bytes) = input.cast::<PyBytes>() {
        return Ok(bytes.as_bytes().to_vec());
    }
    if let Ok(bytearray) = input.cast::<PyByteArray>() {
        return Ok(bytearray.to_vec());
    }
    Err(PyTypeError::new_err(format!(
        "{name} must be bytes or bytearray"
    )))
}

/// The RFC 8949 Section 4.2.1 deterministic encoding of any well-formed
/// CBOR `input` (definite or indefinite length, preferred or
/// non-preferred serialization): the shortest-form re-encoding, with
/// map keys sorted by their deterministic encodings, floats in their
/// shortest binary16/32/64 form (every NaN canonical `f97e00`) and
/// definite lengths only.
///
/// Refuses malformed CBOR, duplicate map keys and input past the nesting
/// depth (128) or node count (1,000,000) limits with `ValueError`.
#[pyfunction]
#[pyo3(signature = (input))]
fn cbor_canonical_form<'py>(
    py: Python<'py>,
    input: &Bound<'_, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let bytes = binary_input(input, "input")?;
    let canonical = rs_cbor_canonical_form(&bytes).map_err(canon_err)?;
    Ok(PyBytes::new(py, &canonical))
}

/// Lowercase SHA-256 hex of the deterministic CBOR encoding of `input`.
#[pyfunction]
#[pyo3(signature = (input))]
fn cbor_canonical_digest(input: &Bound<'_, PyAny>) -> PyResult<String> {
    let bytes = binary_input(input, "input")?;
    rs_cbor_canonical_digest(&bytes).map_err(canon_err)
}

/// True when two CBOR documents share one canonical form: maps compare
/// key-order-insensitively, all NaNs are equal, `-0.0` and `+0.0` are
/// distinct, and integers and floats are different types.
#[pyfunction]
#[pyo3(signature = (first, second))]
fn cbor_equivalent(first: &Bound<'_, PyAny>, second: &Bound<'_, PyAny>) -> PyResult<bool> {
    let first = binary_input(first, "first")?;
    let second = binary_input(second, "second")?;
    rs_cbor_equivalent(&first, &second).map_err(canon_err)
}

/// Structured comparison of two CBOR documents over the data model:
/// a dict with `equivalent` and `differences` (each a dict with `path`,
/// `kind` — `missing_node`, `extra_node`, `type_mismatch` or
/// `value_mismatch` — `message`, `value_a`, `value_b`; absent items are
/// None).
#[pyfunction]
#[pyo3(signature = (first, second))]
fn cbor_diff<'py>(
    py: Python<'py>,
    first: &Bound<'_, PyAny>,
    second: &Bound<'_, PyAny>,
) -> PyResult<Bound<'py, PyDict>> {
    let first = binary_input(first, "first")?;
    let second = binary_input(second, "second")?;
    let result = rs_cbor_diff(&first, &second).map_err(canon_err)?;
    let differences = PyList::empty(py);
    for difference in &result.differences {
        let entry = PyDict::new(py);
        entry.set_item("path", difference.path.as_str())?;
        entry.set_item("kind", difference.kind.as_str())?;
        entry.set_item("message", difference.message.as_str())?;
        entry.set_item("value_a", difference.value_a.as_deref())?;
        entry.set_item("value_b", difference.value_b.as_deref())?;
        differences.append(entry)?;
    }
    let dict = PyDict::new(py);
    dict.set_item("equivalent", result.equivalent)?;
    dict.set_item("differences", differences)?;
    Ok(dict)
}

// -- RDF Dataset Canonicalization 1.0 (RDFC-1.0) ---------------------------

/// The W3C RDF Dataset Canonicalization 1.0 canonical N-Quads form of
/// `input`: canonical blank node labels (`_:c14n0`, `_:c14n1`, ...),
/// canonical N-Quads escaping and statements sorted into code point
/// order, one per line ending ` .\n`.
///
/// Refuses malformed N-Quads, datasets that exhaust the Hash N-Degree
/// Quads work budget (the dataset poisoning defense) and input past the
/// quad count (1,000,000) or recursion depth (512) limits with
/// `ValueError`.
#[pyfunction]
#[pyo3(signature = (input))]
fn rdfc_canonicalize(input: &Bound<'_, PyAny>) -> PyResult<String> {
    let text = content_text(input, "input")?;
    rs_rdfc_canonicalize(&text).map_err(canon_err)
}

/// Lowercase SHA-256 hex of the canonical N-Quads form of `input`.
#[pyfunction]
#[pyo3(signature = (input))]
fn rdfc_canonical_digest(input: &Bound<'_, PyAny>) -> PyResult<String> {
    let text = content_text(input, "input")?;
    rs_rdfc_canonical_digest(&text).map_err(canon_err)
}

/// True when two N-Quads documents describe equivalent RDF datasets
/// (same canonical N-Quads form: blank node labels are renamed
/// canonically; every other term must match term-for-term).
#[pyfunction]
#[pyo3(signature = (first, second))]
fn rdfc_equivalent(first: &Bound<'_, PyAny>, second: &Bound<'_, PyAny>) -> PyResult<bool> {
    let first = content_text(first, "first")?;
    let second = content_text(second, "second")?;
    rs_rdfc_equivalent(&first, &second).map_err(canon_err)
}

/// Structured comparison of two N-Quads documents over their canonical
/// forms: a dict with `equivalent` and `differences` (each a dict with
/// `graph` — `""` for the default graph, otherwise the canonical graph
/// term — `kind` — `missing_quad` or `extra_quad` — `message` and
/// `statement`).
#[pyfunction]
#[pyo3(signature = (first, second))]
fn rdfc_diff<'py>(
    py: Python<'py>,
    first: &Bound<'_, PyAny>,
    second: &Bound<'_, PyAny>,
) -> PyResult<Bound<'py, PyDict>> {
    let first = content_text(first, "first")?;
    let second = content_text(second, "second")?;
    let result = rs_rdfc_diff(&first, &second).map_err(canon_err)?;
    let differences = PyList::empty(py);
    for difference in &result.differences {
        let entry = PyDict::new(py);
        entry.set_item("graph", difference.graph.as_str())?;
        entry.set_item("kind", difference.kind.as_str())?;
        entry.set_item("message", difference.message.as_str())?;
        entry.set_item("statement", difference.statement.as_str())?;
        differences.append(entry)?;
    }
    let dict = PyDict::new(py);
    dict.set_item("equivalent", result.equivalent)?;
    dict.set_item("differences", differences)?;
    Ok(dict)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Difference>()?;
    m.add_class::<ComparisonResult>()?;
    m.add_class::<ProfileDefinition>()?;
    m.add_class::<SemanticDifference>()?;
    m.add_class::<SemanticDiffResult>()?;
    m.add("DEFAULT_CHUNK_SIZE", DEFAULT_CHUNK_SIZE)?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_form, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_digest, m)?)?;
    m.add_function(wrap_pyfunction!(ruby_canonical_form, m)?)?;
    m.add_function(wrap_pyfunction!(ruby_canonical_digest, m)?)?;
    m.add_function(wrap_pyfunction!(jcs_canonicalize, m)?)?;
    m.add_function(wrap_pyfunction!(equivalent, m)?)?;
    m.add_function(wrap_pyfunction!(diff, m)?)?;
    m.add_function(wrap_pyfunction!(semantic_diff, m)?)?;
    m.add_function(wrap_pyfunction!(semantic_diff_json, m)?)?;
    m.add_function(wrap_pyfunction!(semantic_equivalent, m)?)?;
    m.add_function(wrap_pyfunction!(patch, m)?)?;
    m.add_function(wrap_pyfunction!(apply_patch, m)?)?;
    m.add_function(wrap_pyfunction!(merge_patch, m)?)?;
    m.add_function(wrap_pyfunction!(merge_generate, m)?)?;
    m.add_function(wrap_pyfunction!(merge, m)?)?;
    m.add_function(wrap_pyfunction!(cbor_canonical_form, m)?)?;
    m.add_function(wrap_pyfunction!(cbor_canonical_digest, m)?)?;
    m.add_function(wrap_pyfunction!(cbor_equivalent, m)?)?;
    m.add_function(wrap_pyfunction!(cbor_diff, m)?)?;
    m.add_function(wrap_pyfunction!(rdfc_canonicalize, m)?)?;
    m.add_function(wrap_pyfunction!(rdfc_canonical_digest, m)?)?;
    m.add_function(wrap_pyfunction!(rdfc_equivalent, m)?)?;
    m.add_function(wrap_pyfunction!(rdfc_diff, m)?)?;
    m.add_function(wrap_pyfunction!(digest_io, m)?)?;
    m.add_function(wrap_pyfunction!(digest_file, m)?)?;
    m.add_function(wrap_pyfunction!(canonicalize_io, m)?)?;
    m.add_function(wrap_pyfunction!(canonicalize_file, m)?)?;
    Ok(())
}
