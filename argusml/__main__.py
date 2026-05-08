"""Make `python -m argusml` work.

Python looks for ``<package>/__main__.py`` when the package is invoked
with ``-m``; without this file the interpreter errors with "argusml is
a package and cannot be directly executed". The console-script
``argusml`` registered in pyproject.toml uses ``argusml.main:run``
directly and works regardless.
"""

from .main import run

run()
