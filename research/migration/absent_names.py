"""pytest plugin: let unchanged test files import names that a migration removed.
   QS_ABSENT=jwt.algorithms:RSAAlgorithm,ECAlgorithm python -m pytest -p absent_names tests
Any use of such a name raises, so tests that need it fail and all other tests of the file run."""
import importlib, os
class _Meta(type):
    def __getattr__(cls, name): raise RuntimeError(f"{cls.__name__} was removed by the migration")
    def __call__(cls, *a, **k): raise RuntimeError(f"{cls.__name__} was removed by the migration")
module, names = os.environ["QS_ABSENT"].split(":")
for name in names.split(","):
    if not hasattr(importlib.import_module(module), name): setattr(importlib.import_module(module), name, _Meta(name, (), {}))
