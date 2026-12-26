use pyo3::prelude::*;
use pyo3::types::PyModule;
use serde::Serialize;
use slowql_lib::config::Config;
use slowql_lib::engine::Engine;

fn result_to_python(py: Python<'_>, result: impl Serialize) -> PyResult<Py<PyAny>> {
    let json = serde_json::to_string(&result)
        .map_err(|error| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(error.to_string()))?;
    let json_module = PyModule::import(py, "json")?;
    Ok(json_module.call_method1("loads", (json,))?.unbind())
}

#[pyclass]
struct SlowQL {
    engine: Engine,
}

#[pymethods]
impl SlowQL {
    #[new]
    #[pyo3(signature = (dialect=None))]
    fn new(dialect: Option<String>) -> PyResult<Self> {
        let mut config = Config::default();
        config.analysis.dialect = dialect;
        Ok(Self {
            engine: Engine::new(config),
        })
    }

    fn analyze(&self, py: Python<'_>, sql: &str) -> PyResult<Py<PyAny>> {
        if sql.trim().is_empty() {
            return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
                "sql must not be empty",
            ));
        }
        let result = self.engine.analyze(sql, None, None);
        result_to_python(py, result)
    }
}

#[pyfunction]
#[pyo3(signature = (sql, dialect=None))]
fn analyze(py: Python<'_>, sql: &str, dialect: Option<String>) -> PyResult<Py<PyAny>> {
    if sql.trim().is_empty() {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "sql must not be empty",
        ));
    }
    let mut config = Config::default();
    config.analysis.dialect = dialect;
    let result = Engine::new(config).analyze(sql, None, None);
    result_to_python(py, result)
}

#[pymodule]
fn slowql(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(analyze, module)?)?;
    module.add_class::<SlowQL>()?;
    Ok(())
}
