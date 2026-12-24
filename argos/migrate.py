"""Brings a saved document to the schema of this version. Pure: no I/O, and the argument is not changed.

Changing the schema: raise Config.schema_version from N to N+1 and add STEPS[N], a function that edits the
document in place. A step that was ever released is never edited or removed: any old backup must still load.
"""
import copy
from typing import Any, Callable, Dict

from .model import Config

LATEST: int = Config.__fields__["schema_version"].default
STEPS: Dict[int, Callable[[Dict[str, Any]], None]] = {}


def migrate(document: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(document, dict):
        raise ValueError("a configuração não está no formato esperado")
    version = document.get("schema_version", 1)
    if type(version) is not int or version < 1:      # bool is an int
        raise ValueError("a configuração tem um número de formato inválido")
    if version > LATEST:
        raise ValueError("esta configuração é de uma versão mais nova do ARGOS, atualize o ARGOS antes de usá-la")
    document = copy.deepcopy(document)
    for n in range(version, LATEST):
        STEPS[n](document)
        document["schema_version"] = n + 1
    return document
