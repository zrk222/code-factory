use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PySet};
use regex::{RegexSet, RegexSetBuilder};
use std::cell::Cell;

const REGEX_SIZE_LIMIT: usize = 4 * 1024 * 1024;

#[pyclass(frozen)]
struct CompiledPatterns {
    patterns: RegexSet,
}

#[pymethods]
impl CompiledPatterns {
    #[new]
    fn new(patterns: Vec<String>) -> PyResult<Self> {
        let patterns = RegexSetBuilder::new(patterns)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|error| PyValueError::new_err(error.to_string()))?;
        Ok(Self { patterns })
    }

    fn matching_lines(&self, lines: Vec<String>) -> Vec<usize> {
        lines
            .iter()
            .enumerate()
            .filter_map(|(index, line)| {
                (!line.is_ascii() || self.patterns.is_match(line)).then_some(index)
            })
            .collect()
    }
}

thread_local! {
    static COMPATIBILITY_ACTIVE: Cell<bool> = const { Cell::new(false) };
}

#[pyfunction]
#[pyo3(signature = (root, exclude=None))]
fn scan_tree_py(
    py: Python<'_>,
    root: String,
    exclude: Option<Vec<String>>,
) -> PyResult<Py<PyDict>> {
    COMPATIBILITY_ACTIVE.with(|active| {
        if active.replace(true) {
            return Err(PyRuntimeError::new_err(
                "scan_tree_py requires the canonical Python sensor scanner with CompiledPatterns support",
            ));
        }
        let result = (|| {
            let path = py.import("pathlib")?.getattr("Path")?.call1((root,))?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("engine", "rust")?;
            if let Some(exclude) = exclude {
                kwargs.set_item("exclude", PySet::new(py, exclude)?)?;
            }
            let report = py
                .import("factoryline.security_sensors.core")?
                .getattr("scan_tree")?
                .call((path,), Some(&kwargs))?;
            Ok(report.cast_into::<PyDict>()?.unbind())
        })();
        active.set(false);
        result
    })
}

#[pymodule]
fn sensors_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CompiledPatterns>()?;
    m.add_function(wrap_pyfunction!(scan_tree_py, m)?)?;
    m.add("ENGINE", "sensors-rs")?;
    Ok(())
}
