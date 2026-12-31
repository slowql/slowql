# SlowQL Python SDK

Python bindings for the SlowQL Rust SQL analysis engine.

SlowQL analyzes SQL queries locally and returns structured analysis results without requiring a database connection.

## Installation

    python -m pip install slowql

Requires Python 3.12, 3.13, or 3.14.

## Quick start

    import slowql

    result = slowql.analyze("SELECT * FROM users")

    print(result["issues"])
    print(result["statistics"])

## Specify a SQL dialect

    result = slowql.analyze(
        "SELECT * FROM users",
        dialect="postgresql",
    )

## Reuse an analyzer instance

    import slowql

    analyzer = slowql.SlowQL(dialect="postgresql")
    result = analyzer.analyze("SELECT * FROM users")

## API

### slowql.analyze(sql, dialect=None)

Analyze SQL and return a dictionary containing:

- issues
- statistics
- dialect
- queries
- timestamp
- version
- suppressed_count

### slowql.SlowQL(dialect=None)

Create a reusable analyzer instance. Call analyzer.analyze(sql) to analyze SQL.

### Errors

Empty or whitespace-only SQL raises ValueError.
Invalid argument types raise TypeError.

## License

AGPL-3.0-or-later.
