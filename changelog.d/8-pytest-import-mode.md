none

pytest runs with `--import-mode=importlib`, so test files in different folders may share a base name, and `pythonpath` lists `tests/unit`, so a helper package there imports by its own name (`from support.helpers import ...`). The `dev` extra adds `setuptools>=70.1` for the offline wheel build in `tests/unit/test_packaging.py`. Part of #8.
