"""Define-time check of a function descriptor (SPEC.md 2.5, 10.2; spec-0.5.0): the name, the descriptor (section 7),
and the rule that a rooted function may not read an unrooted one (E_UNROOTED_INPUT). Define's codes are never a
verification result, and a verifier does not run this."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from . import _lexical as lx
from . import _model
from ._errors import fail
from ._json import jcs_bytes
from ._verify import load


@dataclass(frozen=True)
class FunctionDefinition:
    """The result of :func:`check_define`: the canonical bytes of the descriptor (JCS, section 7) and its function
    hash (SHA-256 of those bytes, lowercase hex)."""

    canonical: bytes
    fn_hash: str


def check_define(name: str, descriptor: Any) -> FunctionDefinition:
    """Check a function descriptor as define would (2.5, 10.2), in this order, reporting the first failure:
    the name (a full function name, 2.3: ``E_CANON_NAME``); the descriptor (section 7, with its codes); then, when
    the name is rooted, the first of its ``inputs`` under an unrooted host (``E_UNROOTED_INPUT``).

    ``descriptor`` is a parsed object or JSON text/bytes (strict, 6.1). Raises :class:`DatumeshError`; a name that
    is not a str raises TypeError.
    """
    if not isinstance(name, str):
        raise TypeError(f"name must be a str, not {type(name).__name__}")
    lx.check_function_name(name, "name")
    d = load(descriptor)
    _model.validate_function(d)
    if not lx.is_unrooted_host(lx.host_of(name)):
        for i, dependency in enumerate(d["inputs"]):
            if lx.is_unrooted_host(lx.host_of(dependency)):
                fail("E_UNROOTED_INPUT", f"the rooted function {name} reads the unrooted function {dependency}",
                     f"$.inputs[{i}]")
    canonical = jcs_bytes(d)
    return FunctionDefinition(canonical, hashlib.sha256(canonical).hexdigest())
