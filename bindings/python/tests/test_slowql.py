import slowql


RESULT_FIELDS = {
    "issues",
    "statistics",
    "dialect",
    "queries",
    "timestamp",
    "version",
    "suppressed_count",
}


def test_module_default():
    result = slowql.analyze("SELECT * FROM users")
    assert isinstance(result, dict)
    assert RESULT_FIELDS <= result.keys()


def test_module_dialect():
    result = slowql.analyze("SELECT * FROM users", dialect="postgresql")
    assert result["dialect"] == "postgresql"


def test_class_default():
    result = slowql.SlowQL().analyze("SELECT * FROM users")
    assert RESULT_FIELDS <= result.keys()


def test_class_dialect():
    result = slowql.SlowQL(dialect="postgresql").analyze("SELECT * FROM users")
    assert result["dialect"] == "postgresql"


def test_interfaces_consistent():
    sql = "SELECT * FROM users"
    assert slowql.analyze(sql, dialect="postgresql")["dialect"] == \
        slowql.SlowQL(dialect="postgresql").analyze(sql)["dialect"]


def test_empty_and_whitespace_sql():
    for sql in ("", " ", "\n\t"):
        try:
            slowql.analyze(sql)
        except ValueError:
            pass
        else:
            raise AssertionError("empty SQL should raise ValueError")


def test_invalid_argument_types():
    for call in (
        lambda: slowql.analyze(123),
        lambda: slowql.analyze("SELECT 1", dialect=123),
        lambda: slowql.SlowQL(dialect=123),
    ):
        try:
            call()
        except (TypeError, ValueError):
            pass
        else:
            raise AssertionError("invalid argument should raise TypeError or ValueError")
