"""Error type and the error codes of SPEC.md 10.2."""

from __future__ import annotations

from typing import NoReturn, Optional

#: Every error code SPEC.md 10.2 defines, in the order of its table. The sixteen after ``E_FOREIGN_UNAVAILABLE``
#: were added by spec-0.5.0: define and write codes, class codes, key codes, ``E_SHORT_ID_AMBIGUOUS`` and
#: ``E_DESCRIBE``; the last two, ``E_WHATIF_UNSUPPORTED`` and ``E_WHATIF_NO_SOLUTION``, were added by spec-0.6.0
#: and are the table's last rows. None of them is a verification result. Two, ``E_EVAL_UNAVAILABLE`` and
#: ``E_INPUT_SUPERSEDED``, are not failures: :func:`verify` reports them with success (SPEC 10.1 step 7.6).
#: The last five (spec-0.4.1, spec-0.4.2 and spec-0.4.3) are not verification results: ``E_JOB_UNKNOWN``,
#: ``E_SLICE_AT_CELL`` and ``E_NAME_UNBOUND`` are a mesh's answers about a request, in an envelope (5.5),
#: ``E_MESH_DOC`` a result of cross-mesh resolution (9.6), and ``E_FOREIGN_UNAVAILABLE`` a mesh's or resolver's
#: answer, in an ``error`` envelope with HTTP 502, that a foreign mesh could not be reached (5.5).
#: spec-0.7.1: ``E_LISTED_ELSEWHERE`` (a mesh's not_covered answer for a name it lists from another mesh, 5.5),
#: ``E_FILES_DOC`` (a host of plain files' document, index file or catalogue that fails, 9.10: a resolution code,
#: never a verification result) and ``E_KEY_NOT_HELD`` (the body of a convenience route's 404, carried by no
#: protocol envelope, 5.6).
#: spec-0.7.3: ``E_CANON_INTEGER``, ``E_CANON_YEAR`` and ``E_CANON_MONTH`` (3.8, 3.9), appended at the end (10.2 lists
#: them among the canonical codes; as in datumesh-core 0.4.0 they come last, so the indexes of the earlier codes do
#: not move).
ERROR_CODES: tuple[str, ...] = (
    "E_PARSE_JSON",
    "E_PARSE_DUPLICATE_KEY",
    "E_PARSE_URI",
    "E_SCHEMA",
    "E_CANON_NAME",
    "E_CANON_ARG_NAME",
    "E_CANON_ARG_DUPLICATE",
    "E_CANON_ARG_ORDER",
    "E_CANON_PERCENT",
    "E_CANON_TYPE",
    "E_CANON_NUMBER",
    "E_CANON_UNIT",
    "E_CANON_DATE",
    "E_CANON_INSTANT",
    "E_CANON_STRING",
    "E_CANON_BLOB",
    "E_CANON_HEX",
    "E_CANON_LICENCE",
    "E_CANON_SET",
    "E_CANON_LIMIT",
    "E_SLICE",
    "E_PUBLISHER_MISMATCH",
    "E_VALID_MISMATCH",
    "E_TIME_ORDER",
    "E_ARG_UNKNOWN",
    "E_ARG_MISSING",
    "E_KEY_UNAVAILABLE",
    "E_KEY_DOC",
    "E_KEY_UNKNOWN",
    "E_KEY_NOT_VALID",
    "E_SIGNATURE",
    "E_FN_UNAVAILABLE",
    "E_FN_HASH_MISMATCH",
    "E_ARG_TYPE",
    "E_RETURN_TYPE",
    "E_INPUT_UNAVAILABLE",
    "E_INPUT_INVALID",
    "E_INPUT_UNDECLARED",
    "E_SLICE_MEMBER",
    "E_VALUE_MISMATCH",
    "E_EVAL_UNAVAILABLE",
    "E_INPUT_SUPERSEDED",
    "E_BLOB_MISMATCH",
    "E_ENVELOPE",
    "E_JOB_UNKNOWN",
    "E_MESH_DOC",
    "E_SLICE_AT_CELL",
    "E_NAME_UNBOUND",
    "E_FOREIGN_UNAVAILABLE",
    "E_UNROOTED_INPUT",
    "E_NAMESPACE_SUSPENDED",
    "E_CLASS_MEMBER",
    "E_CLASS_PARENT",
    "E_CLASS_INHERIT",
    "E_CLASS_OVERRIDE",
    "E_CLASS_FINAL",
    "E_CLASS_METHOD",
    "E_CLASS_INTERFACE",
    "E_CLASS_OWNER",
    "E_KEY_NORMALISATION",
    "E_KEY_ENCODING",
    "E_SHORT_ID_AMBIGUOUS",
    "E_DESCRIBE",
    "E_WHATIF_UNSUPPORTED",
    "E_WHATIF_NO_SOLUTION",
    "E_LISTED_ELSEWHERE",
    "E_FILES_DOC",
    "E_KEY_NOT_HELD",
    "E_CANON_INTEGER",
    "E_CANON_YEAR",
    "E_CANON_MONTH",
)


#: The codes :func:`verify` reports with success, at level ``signed`` (SPEC 10.1 step 7.6, 10.2).
SUCCESS_CODES: tuple[str, ...] = ("E_EVAL_UNAVAILABLE", "E_INPUT_SUPERSEDED")

#: The formula evaluation faults a ``not_covered`` envelope may carry as ``fault`` (SPEC 5.5, 15.11). They
#: are not verification codes: no :class:`DatumeshError` has one.
FAULT_CODES: tuple[str, ...] = ("E_FORMULA_DIV_ZERO", "E_FORMULA_DOMAIN", "E_FORMULA_RANGE", "E_FORMULA_EMPTY",
                                "E_FORMULA_ABSENT", "E_FORMULA_FUTURE", "E_FORMULA_KEY",
                                "E_FORMULA_DISPATCH_KEY")


#: The ``detail`` an ``error`` envelope carries with ``E_FOREIGN_UNAVAILABLE``, and only with it (SPEC 5.5,
#: spec-0.4.3): why the foreign mesh could not be reached.
FOREIGN_DETAILS: tuple[str, ...] = ("offline", "network", "dns", "tls", "timeout", "refused")


class DatumeshError(ValueError):
    """An input broke a rule of the Datumesh specification.

    ``code`` is one of :data:`ERROR_CODES`; ``path`` locates the offending
    member (a JSON path such as ``$.cell.args.base.value``, or ``uri.path`` /
    ``uri.query.<name>`` for cell URIs), or is ``None``.
    """

    code: str
    path: Optional[str]
    detail: str

    def __init__(self, code: str, detail: str = "", path: Optional[str] = None) -> None:
        if code not in ERROR_CODES:
            raise AssertionError(f"unknown error code {code!r}")
        self.code = code
        self.detail = detail
        self.path = path
        where = f" at {path}" if path else ""
        super().__init__(f"{code}{where}: {detail}" if detail else f"{code}{where}")


def fail(code: str, detail: str, path: Optional[str] = None) -> NoReturn:
    raise DatumeshError(code, detail, path)
