"""The rules for the packages that a project depends on.

- `registry.py` asks PyPI and npm if each package exists, and how old it is.
- `osv.py` asks OSV if a version has known vulnerabilities.
- `dependencies.py` reads the files that declare the packages.
"""
