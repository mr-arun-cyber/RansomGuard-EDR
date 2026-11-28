"""Pytest configuration.

`stress_test.py` is a standalone manual harness (it takes a `ctx` object and is
invoked via `python tests/stress_test.py`), not a pytest module. Keep pytest
from collecting its functions.
"""

collect_ignore = ["stress_test.py"]
