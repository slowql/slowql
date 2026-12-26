import json
import shutil
import subprocess
from pathlib import Path

import slowql


def test_direct_rust_engine_equivalence():
    cargo = shutil.which("cargo")
    if cargo is None:
        raise AssertionError("cargo is required for Rust/Python equivalence test")
    repository = Path(__file__).resolve().parents[4]
    completed = subprocess.run(
        [cargo, "run", "--quiet", "--manifest-path",
         str(repository / "bindings/python/tests/rust_equivalence/Cargo.toml")],
        check=True,
        capture_output=True,
        text=True,
    )
    rust_result = json.loads(completed.stdout)
    python_results = (
        slowql.analyze("SELECT * FROM users", dialect="postgresql"),
        slowql.SlowQL(dialect="postgresql").analyze("SELECT * FROM users"),
    )
    for result in (rust_result, *python_results):
        result["statistics"].pop("analysis_time_ms", None)
        result["statistics"].pop("parse_time_ms", None)
        result.pop("timestamp", None)
    for python_result in python_results:
        assert python_result == rust_result
