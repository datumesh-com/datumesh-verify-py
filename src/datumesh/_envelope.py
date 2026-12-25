"""Response envelopes (SPEC.md 5.5), slice pages (5.6) and batches (5.7): the mesh's unsigned statements
around receipts."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, NoReturn, Optional, Sequence, Tuple, Union

from . import _lexical as lx
from . import _model
from . import _units
from ._errors import ERROR_CODES, FAULT_CODES, FOREIGN_DETAILS, DatumeshError, fail
from ._json import jcs_bytes, number_tree, numbers_of, parse_json
from ._keys import _Source, key_sources
from ._verify import _signed

#: spec-0.5.0 (16.7): the kinds of a ``resolved`` resolution (5.5).
#: The kinds of a ``resolved`` resolution (5.5, 16.7). ``chain`` (spec-0.7.0, K10) is one per link of a chained call.
RESOLUTION_KINDS: Tuple[str, ...] = ("alias", "default", "lookup", "method", "chain")
#: spec-0.5.0 (5.5): the members that carry what a short call resolved and which class a name shadows; allowed
#: on the outcomes that answer with a cell or refuse it, not on rate_limited, bad_request or pending.
SHORT_CALL_MEMBERS: Tuple[str, ...] = ("resolved", "shadows")

#: outcome -> (HTTP statuses, required members, optional members), SPEC 5.5. ``scenario`` (spec-0.6.0, 5.9) is the
#: answer to a request with overrides; ``cycle`` (spec-0.6.0, 15.12) an error's path of calls.
OUTCOMES: Dict[str, Tuple[range, Tuple[str, ...], Tuple[str, ...]]] = {
    "ok": (range(200, 201), ("receipt", "trust"),
           ("superseded_by", "reason", "fn_hash") + SHORT_CALL_MEMBERS),
    "stale": (range(200, 201), ("receipt", "trust", "age_seconds"),
              ("superseded_by", "reason", "fn_hash") + SHORT_CALL_MEMBERS),
    # since spec-0.7.0: a withdrawal (8.1) as receipt, with trust and reason; a label's answer (16.7) as reason alone
    # since spec-0.7.1 (5.5): with E_LISTED_ELSEWHERE, mesh and name, both required
    "not_covered": (range(404, 405), (), ("fault", "error", "fn_hash", "mesh", "name", "receipt", "reason", "trust")
                    + SHORT_CALL_MEMBERS),
    "unlicensed": (range(403, 404), (), ("fn_hash",) + SHORT_CALL_MEMBERS),
    "payment_required": (range(402, 403), ("quote",), ("fn_hash",) + SHORT_CALL_MEMBERS),
    "rate_limited": (range(429, 430), ("retry_after_seconds",), ("fn_hash",)),
    "bad_request": (range(400, 401), ("error",), ("fn_hash",)),
    "error": (range(500, 600), ("error",), ("cycle", "detail", "fn_hash") + SHORT_CALL_MEMBERS),  # detail: 0.4.3
    "pending": (range(202, 203), ("estimate_seconds", "job", "poll", "request"), ()),  # spec-0.4.1
    "scenario": (range(200, 201), ("scenario",), ("fn_hash", "resolved")),  # spec-0.6.0 (5.9)
}
#: spec-0.6.0 (5.9, 10.2): the codes of a whatif request. E_WHATIF_UNSUPPORTED is a bad_request's, when the request had
#: solve; E_WHATIF_NO_SOLUTION the fault of a not_covered envelope, when it had solve. No error envelope carries either.
#: E_SLICE_MEMBER (spec-0.7.0, 5.9) is a bad_request's: a members override that also has add or remove, or a member that
#: is not a member of its slice.
WHATIF_UNSUPPORTED = "E_WHATIF_UNSUPPORTED"
WHATIF_NO_SOLUTION = "E_WHATIF_NO_SOLUTION"
SLICE_MEMBER = "E_SLICE_MEMBER"
#: spec-0.6.0 (15.12): the fixes a cycle admits, in their order.
CYCLE_FIXES: Tuple[str, ...] = ("asof", "lag", "step", "solver")
#: A page of the slice endpoint (SPEC 5.6, spec-0.4.2): an ``ok`` with these members instead.
PAGE_MEMBERS: Tuple[Tuple[str, ...], Tuple[str, ...]] = (("members", "slice"),
                                                         ("next", "fn_hash", "omitted") + SHORT_CALL_MEMBERS)
#: The code of a slice endpoint's ``bad_request`` for a slice of a computed function whose cells cannot be listed
#: (5.6, the class layer, provisional): a formula code (15.11), so not in ``ERROR_CODES``; it may carry ``detail``.
UNBOUNDED = "E_FORMULA_UNBOUNDED"
#: Codes a bad_request may carry: the codes parse can raise (SPEC 5.4, 5.5), E_CANON_HEX (a pin) and
#: E_SLICE_AT_CELL since spec-0.4.2, E_SHORT_ID_AMBIGUOUS since spec-0.5.0 (16.8), and since spec-0.5.0 (5.8, 10.2)
#: E_KEY_NORMALISATION and E_KEY_ENCODING for a call's key, and since spec-0.7.3 (5.5, 3.8, 3.9) E_CANON_INTEGER,
#: E_CANON_YEAR and E_CANON_MONTH. E_JOB_UNKNOWN too, bound to a job URL in step 5.
BAD_REQUEST_CODES = frozenset((
    "E_PARSE_URI", "E_CANON_NAME", "E_CANON_ARG_NAME", "E_CANON_ARG_DUPLICATE", "E_CANON_ARG_ORDER",
    "E_CANON_PERCENT", "E_CANON_TYPE", "E_CANON_NUMBER", "E_CANON_DATE", "E_CANON_INSTANT", "E_CANON_STRING",
    "E_CANON_BLOB", "E_CANON_LIMIT", "E_ARG_UNKNOWN", "E_ARG_MISSING", "E_CANON_HEX", "E_SLICE_AT_CELL",
    "E_SHORT_ID_AMBIGUOUS", "E_KEY_NORMALISATION", "E_KEY_ENCODING",
    "E_CANON_INTEGER", "E_CANON_YEAR", "E_CANON_MONTH"))
#: Codes an error may carry: every code of SPEC 10.2 but the ones the spec refuses in it (5.5, 6d5633e): E_ENVELOPE
#: and E_DESCRIBE (client codes), the request codes E_JOB_UNKNOWN (spec-0.4.1), E_SLICE_AT_CELL and E_NAME_UNBOUND
#: (spec-0.4.2), E_UNROOTED_INPUT, E_NAMESPACE_SUSPENDED and E_SHORT_ID_AMBIGUOUS (spec-0.5.0), the key codes
#: E_KEY_NORMALISATION and E_KEY_ENCODING (spec-0.5.0: a bad_request's codes, in a call), and the eight class codes
#: (spec-0.5.0: define's codes, never a read's answer), E_LISTED_ELSEWHERE (spec-0.7.1: a not_covered's code) and
#: E_KEY_NOT_HELD (spec-0.7.1: the body of a convenience route, no envelope's). E_FILES_DOC may be carried (5.5).
ERROR_OUTCOME_CODES = frozenset(c for c in ERROR_CODES
                                if c not in ("E_ENVELOPE", "E_DESCRIBE", "E_JOB_UNKNOWN", "E_SLICE_AT_CELL",
                                             "E_NAME_UNBOUND", "E_UNROOTED_INPUT", "E_NAMESPACE_SUSPENDED",
                                             "E_SHORT_ID_AMBIGUOUS", "E_KEY_NORMALISATION", "E_KEY_ENCODING",
                                             "E_WHATIF_UNSUPPORTED", "E_WHATIF_NO_SOLUTION",
                                             "E_LISTED_ELSEWHERE", "E_KEY_NOT_HELD")
                                and not c.startswith("E_CLASS_"))
#: The codes a not_covered envelope may carry as ``error`` (5.5): E_NAME_UNBOUND, since spec-0.5.0 the
#: E_NAMESPACE_SUSPENDED of a refused cross-mesh import (9.9), and since spec-0.7.1 E_LISTED_ELSEWHERE, with ``mesh``
#: and ``name`` (both required; no other envelope carries them).
NOT_COVERED_CODES = frozenset(("E_NAME_UNBOUND", "E_NAMESPACE_SUSPENDED", "E_LISTED_ELSEWHERE"))
#: spec-0.7.1 (S1, 5.5): the code of a listed name, and the members that carry it with the name (its mesh and name).
LISTED_ELSEWHERE = "E_LISTED_ELSEWHERE"
#: The outcomes that refuse a whole batch (SPEC 5.7).
REFUSALS = ("unlicensed", "payment_required", "rate_limited", "bad_request", "error")
_INTEGER = re.compile(r"0|[1-9][0-9]*")
JOB = re.compile(r"[0-9a-f]{32,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_URL_REST = re.compile(r"[!-~]+")
LIMIT_POLL = 512
LIMIT_NEXT = 512
#: The trust values (SPEC 5.5); ``computed`` since spec-0.4.2; ``relayed`` since spec-0.6.0.
TRUST = ("primary", "verified", "unverified", "computed", "relayed")
MAX_SECONDS = 2 ** 53 - 1
#: spec-0.4.3: a foreign mesh could not be reached; an ``error`` envelope's code, with ``detail``, at HTTP 502.
FOREIGN = "E_FOREIGN_UNAVAILABLE"
FOREIGN_STATUS = 502


@dataclass(frozen=True)
class Scenario:
    """A scenario (SPEC 5.9, spec-0.6.0): the value a cell would have under overrides. It is a statement of what-if,
    not of fact: it is never signed, stored or served as the cell's value, so it has no trust, no receipt and no hash,
    and it is not a :class:`VerifyResult` or an :class:`EnvelopeResult`.

    ``cell`` is the cell asked (a dict, 4.4); ``type`` and ``value`` its result under the overrides; ``asof`` the
    instant evaluated as of; ``overrides`` the request's overrides, canonical (value overrides as
    ``{"cell", "value"}``, slice overrides as ``{"slice", "add", "remove"}`` or, since spec-0.7.0, as
    ``{"slice", "members"}``), sorted by id; ``solved``, present
    exactly when the request had ``solve``, is ``{"vary": <cell>, "value": <number>}``, the value found.
    """

    cell: Dict[str, Any]
    type: str
    value: Union[str, bool]
    asof: str
    overrides: List[Dict[str, Any]]
    solved: Optional[Dict[str, Any]] = None


@dataclass(frozen=True)
class MemberResult:
    """One member of a slice page (SPEC 5.6, spec-0.4.2): its outcome (``ok`` or ``stale``), trust label and
    receipt hash."""

    outcome: str
    trust: str
    receipt_hash: str


@dataclass(frozen=True)
class EnvelopeResult:
    """The outcome of :func:`check_envelope`.

    ``ok``: the envelope is well formed, its status matches, and its receipt (if any)
    is signature-valid and labelled correctly. ``code``: ``"OK"`` or the first failing
    error code. When ok: ``outcome`` is the envelope's outcome, and ``trust`` and
    ``receipt_hash`` are the trust label and the receipt hash when the envelope carries
    a receipt (else None). When not ok, all three are None. ``detail``: human-readable
    text. ``path``: where the failure is (``status``, or a JSON path such as
    ``$.receipt.sig``), or None. ``fault`` (spec-0.4.0): for a ``not_covered``
    envelope, the formula evaluation fault it carries (one of ``FAULT_CODES``): the
    cell is computed and its evaluation faulted, so it has no value, which is not
    missing data; else None. ``job``, ``estimate_seconds`` and ``poll`` (spec-0.4.1):
    for a ``pending`` envelope, the job id, the mesh's estimate in seconds and the URL
    to poll; else None. Since spec-0.4.2: ``fn_hash``, the function hash the envelope
    echoes (or None); ``error``, the code an ``error``, ``bad_request`` or ``not_covered``
    envelope carries (``E_NAME_UNBOUND`` for the last); and for a page of the slice
    endpoint, ``members`` (a :class:`MemberResult` per member, in order) and ``next``.
    ``error_detail`` (spec-0.4.3): with ``E_FOREIGN_UNAVAILABLE``, the envelope's ``detail`` (one of
    ``FOREIGN_DETAILS``: why the foreign mesh could not be reached); else None. (``detail`` is this result's
    human-readable text, as before.) Since spec-0.6.0: ``scenario``, a :class:`Scenario` for a ``scenario`` outcome
    (the answer to a request with ``overrides``; never with a receipt, so ``trust`` and ``receipt_hash`` are None);
    ``cycle``, the ``path`` and ``fixes`` of an ``error`` with ``E_EVAL_UNAVAILABLE``; else None.
    """

    ok: bool
    code: str
    outcome: Optional[str]
    trust: Optional[str]
    receipt_hash: Optional[str]
    detail: str
    path: Optional[str]
    fault: Optional[str] = None
    job: Optional[str] = None
    estimate_seconds: Optional[int] = None
    poll: Optional[str] = None
    fn_hash: Optional[str] = None
    error: Optional[str] = None
    members: Tuple[MemberResult, ...] = ()
    next: Optional[str] = None
    error_detail: Optional[str] = None
    resolved: Optional[Dict[str, Any]] = None
    shadows: Optional[Dict[str, Any]] = None
    #: spec-0.6.0: the scenario of a ``scenario`` outcome (else None); never with a receipt or a trust.
    scenario: Optional[Scenario] = None
    #: spec-0.6.0: the cycle of an ``error`` with E_EVAL_UNAVAILABLE (``path``, ``fixes``), else None.
    cycle: Optional[Dict[str, Any]] = None
    #: spec-0.7.0: the ``reason`` a withdrawal's not_covered gives (its ``withdrawn`` text), or a label's, or a
    #: superseded receipt's; else None.
    reason: Optional[str] = None
    #: spec-0.7.1 (5.5): with E_LISTED_ELSEWHERE, the ``mesh`` (the origin of the name's host) and ``name`` (the
    #: listed full function name) of a not_covered envelope; else None.
    mesh: Optional[str] = None
    name: Optional[str] = None


@dataclass(frozen=True)
class BatchResult:
    """The outcome of :func:`check_batch` (SPEC 5.7, spec-0.4.2).

    ``ok``: the response passed as a whole. ``code``: ``"OK"`` or the whole response's first failure.
    For a 200 response, ``items`` has one :class:`EnvelopeResult` per request, in order; each is ok or
    reports its own failure, which does not fail the others; ``outcome`` is None. For a refusal of the
    whole batch, ``outcome`` is its outcome and ``items`` is empty. ``detail`` and ``path`` as for an
    envelope.
    """

    ok: bool
    code: str
    outcome: Optional[str]
    items: Tuple[EnvelopeResult, ...]
    detail: str
    path: Optional[str]


@dataclass(frozen=True)
class _Request:
    kind: str  # "cell", "slice", or "none" (a refusal of a whole batch: nothing to bind)
    target: Optional[str] = None  # cell_id or slice_id
    asof: Optional[str] = None
    job: Optional[str] = None
    fn_hash: Optional[str] = None
    mesh: Optional[str] = None
    after: Optional[Dict[str, Any]] = None
    extra: Dict[str, Any] = field(default_factory=dict)
    overrides: Optional[List[Any]] = None  # spec-0.6.0: present exactly for a whatif request (5.9)
    solve: Optional[str] = None  # spec-0.6.0: the vary cell id, when the whatif request had solve


def _bad(detail: str, path: str) -> NoReturn:
    fail("E_ENVELOPE", detail, path)


def _seconds(v: Any, text: Optional[str], path: str) -> None:
    """An integer member (SPEC 5.5): a JSON number written 0 or [1-9][0-9]*, at most 2^53 - 1.
    ``text`` is the number's source text (None when the value is not a JSON number)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or text is None:
        _bad("a whole number of seconds (a JSON number)", path)
    if not _INTEGER.fullmatch(text):
        _bad("an integer member is written 0 or [1-9][0-9]*: no sign, fraction or exponent", path)
    if len(text) > 16 or int(text) > MAX_SECONDS:
        _bad(f"at most {MAX_SECONDS} seconds", path)


def _omitted(v: Any, tree: Any, path: str) -> None:
    """A page's ``omitted`` (5.6, the class layer, provisional): exactly ``count`` and ``reasons``; each reason a code
    of 10.2, a fault or an outcome that carries no receipt, with a count of at least 1; ``count`` the sum of the reasons,
    at least 1 (``omitted`` is absent when nothing was left out). ``tree`` holds the numbers' source text."""
    if not isinstance(v, dict) or set(v) != {"count", "reasons"} or not isinstance(v["reasons"], dict):
        _bad("omitted has exactly count and reasons, an object", path)
    t = tree if isinstance(tree, dict) else {}
    total = 0
    for k in sorted(v["reasons"]):
        known = k in ERROR_CODES or k in FAULT_CODES or (k in OUTCOMES and k not in ("ok", "stale", "scenario"))
        if not known:
            _bad(f"{k!r} is not a code or an outcome a cell left out can have", f"{path}.reasons")
        total += _whole(v["reasons"][k], (t.get("reasons") or {}).get(k) if isinstance(t.get("reasons"), dict) else None,
                        f"{path}.reasons.{k}")
    n = _whole(v["count"], t.get("count"), f"{path}.count")
    if n != total:
        _bad("count is the sum of the reasons", f"{path}.count")


def _whole(v: Any, text: Optional[str], path: str) -> int:
    """An integer of at least 1 and at most 2^53 - 1, written 0 or [1-9][0-9]* (5.5), as its source text says."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or text is None or not _INTEGER.fullmatch(str(text)):
        _bad("a whole number of at least 1, written without sign, fraction or exponent", path)
    n = int(str(text))
    if n < 1 or n > MAX_SECONDS:
        _bad(f"from 1 to {MAX_SECONDS}", path)
    return n


def _quote(q: Any, path: str) -> None:
    if not isinstance(q, dict) or set(q) != {"amount", "authorise", "currency"}:
        _bad("quote has exactly amount, authorise and currency", path)
    amount, authorise, currency = q["amount"], q["authorise"], q["currency"]
    if not (isinstance(amount, str) and lx.is_number(amount) and len(amount) <= lx.LIMIT_NUMBER
            and not amount.startswith("-") and amount != "0"):
        _bad("amount is a canonical decimal (SPEC 3.1) greater than zero", f"{path}.amount")
    try:
        if not isinstance(authorise, str):
            raise DatumeshError("E_CANON_LICENCE", "not a string")
        if not authorise.startswith("https://"):
            raise DatumeshError("E_CANON_LICENCE", "not https://")
        lx.check_licence(authorise, None)
    except DatumeshError:
        _bad("authorise is an https:// URL in the form of a licence URL (SPEC 8.1)", f"{path}.authorise")
    if not isinstance(currency, str) or currency not in _units.CURRENCIES:
        _bad("currency is a currency code from units.md", f"{path}.currency")


def _url_host(v: Any, limit: int, name: str, path: str) -> str:
    """``https://``, a DNS name, then a path (``/`` and printable ASCII), at most ``limit`` characters.
    Returns the host."""
    if not isinstance(v, str) or len(v) > limit or not v.startswith("https://") or not _URL_REST.fullmatch(v[8:]):
        _bad(f"{name} is https:// followed by printable ASCII, at most {limit} characters", path)
    host, slash, _ = v[8:].partition("/")
    try:
        lx.check_dns_name(host, path)
    except DatumeshError:
        _bad(f"{name}'s host (between https:// and the next /) is a DNS name (SPEC 2.1): no port, userinfo, "
             "IP address or query", path)
    if not slash:
        _bad(f"{name} has a path after its host", path)
    return host


def _service_url(v: Any, limit: int, name: str, path: str, mesh: Optional[str]) -> Optional[str]:
    """A ``poll`` or ``next`` (SPEC 5.5, 5.6): https on a DNS name, then a path; since spec-0.5.0 also a loopback
    URL (9.6), and only when the request names an unrooted mesh (``mesh``). Returns the host of an https URL, or
    None for a loopback one."""
    if isinstance(v, str) and v.startswith("http://"):
        if mesh is None or not lx.is_unrooted_host(mesh):
            _bad(f"{name} is a loopback URL only when the request names an unrooted mesh", path)
        origin = lx.loopback_origin(v)
        if origin is None or len(v) > limit or not _URL_REST.fullmatch(v[7:]):
            _bad(f"{name} is a loopback URL (http://127.0.0.1, [::1] or localhost) at most {limit} characters", path)
        return None
    return _url_host(v, limit, name, path)


def _shape_resolved(v: Any, path: str) -> None:
    """``resolved`` (SPEC 5.5, 16.7, spec-0.5.0): exactly ``call`` (a non-empty string), ``resolutions`` (an array of
    ``{from, kind, to}``, a ``lookup`` also ``asof``) and optionally ``aliases_tx`` (an instant)."""
    if not isinstance(v, dict) or not {"call", "resolutions"} <= set(v) <= {"call", "resolutions", "aliases_tx"}:
        _bad("resolved has exactly call, resolutions and optionally aliases_tx", path)
    if not isinstance(v["call"], str) or v["call"] == "":
        _bad("resolved.call is a non-empty string: the full canonical call", f"{path}.call")
    if not isinstance(v["resolutions"], list):
        _bad("resolved.resolutions is an array", f"{path}.resolutions")
    for i, r in enumerate(v["resolutions"]):
        rp = f"{path}.resolutions[{i}]"
        if not isinstance(r, dict):
            _bad("a resolution is an object", rp)
        is_lookup = r.get("kind") in ("lookup", "chain")  # a chain's resolution has asof too (spec-0.7.0, 5.5)
        allowed = {"from", "kind", "to"} | ({"asof"} if is_lookup else set())
        if set(r) != allowed:
            _bad("a resolution has exactly from, kind and to, and asof when it is a lookup", rp)
        for k in ("from", "kind", "to"):
            if not isinstance(r[k], str):
                _bad(f"resolution {k} is a string", f"{rp}.{k}")
        if r["kind"] not in RESOLUTION_KINDS:
            _bad(f"resolution kind is one of {', '.join(RESOLUTION_KINDS)}", f"{rp}.kind")
        if is_lookup:
            try:
                if not isinstance(r["asof"], str):
                    raise DatumeshError("E_CANON_INSTANT", "not a string")
                lx.check_instant(r["asof"], None)
            except DatumeshError:
                _bad("a lookup resolution's asof is an instant", f"{rp}.asof")
    if "aliases_tx" in v:
        try:
            if not isinstance(v["aliases_tx"], str):
                raise DatumeshError("E_CANON_INSTANT", "not a string")
            lx.check_instant(v["aliases_tx"], None)
        except DatumeshError:
            _bad("resolved.aliases_tx is an instant", f"{path}.aliases_tx")


def _shape_shadows(v: Any, path: str) -> None:
    """``shadows`` (SPEC 16.9, spec-0.5.0): exactly ``class`` (a full class name) and ``reference`` (a class hash)."""
    if not isinstance(v, dict) or set(v) != {"class", "reference"}:
        _bad("shadows has exactly class and reference", path)
    try:
        if not isinstance(v["class"], str):
            raise DatumeshError("E_CANON_NAME", "not a string")
        lx.check_function_name(v["class"], None)
    except DatumeshError:
        _bad("shadows.class is a full class name", f"{path}.class")
    if not isinstance(v["reference"], str) or not _HEX64.fullmatch(v["reference"]):
        _bad("shadows.reference is a class hash: 64 lowercase hex digits", f"{path}.reference")


_CALL_CALLEE = re.compile(r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+(?:/[a-z][a-z0-9_]*)+(?:@[0-9a-f]{64})?")
_CALL_NAME = re.compile(r"[a-z][a-z0-9_]*")
_CALL_TOKEN = re.compile(r"[A-Za-z0-9_.:+\-]+")


def _call_args(text: str) -> Optional[List[str]]:
    """The argument names of a call's argument list (the text between the parentheses), each ``name: value``
    with a quoted string (``""`` for a quote) or an unquoted token, in the text's order; None when the text is no
    such list. Quotes are not checked beyond their balance: the values are the dialect's (5.8)."""
    out: List[str] = []
    i, n = 0, len(text)
    if n == 0:
        return out
    while True:
        m = _CALL_NAME.match(text, i)
        if m is None or not text.startswith(": ", m.end()):
            return None
        out.append(m.group(0))
        i = m.end() + 2
        if i < n and text[i] == '"':
            j = i + 1
            while True:
                if j >= n:
                    return None
                if text[j] == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        j += 2
                        continue
                    break
                j += 1
            i = j + 1
        else:
            t = _CALL_TOKEN.match(text, i)
            if t is None:
                return None
            i = t.end()
        if i == n:
            return out
        if not text.startswith(", ", i):
            return None
        i += 2


def _is_call(text: Any) -> bool:
    """A canonical call string (SPEC 5.8, spec-0.6.0 15.12): a callee (a qualified name, optionally pinned), then
    its arguments in parentheses, every one labelled, the labels in ascending order, each once."""
    if not isinstance(text, str):
        return False
    head, paren, rest = text.partition("(")
    if not paren or not rest.endswith(")") or _CALL_CALLEE.fullmatch(head) is None:
        return False
    names = _call_args(rest[:-1])
    return names is not None and names == sorted(set(names)) and len(names) == len(set(names))


def _cycle(v: Any, path: str) -> None:
    """``cycle`` (SPEC 5.5, 15.12, spec-0.6.0): exactly ``path`` (at least two canonical calls, the first and the last
    equal) and ``fixes`` (a non-empty array of distinct fixes, in the order asof, lag, step, solver)."""
    if not isinstance(v, dict) or set(v) != {"path", "fixes"}:
        _bad("cycle has exactly path and fixes", path)
    p = v["path"]
    if not isinstance(p, list) or len(p) < 2 or not all(_is_call(c) for c in p) or p[0] != p[-1]:
        _bad("cycle.path is at least two canonical calls, the first and the last equal", f"{path}.path")
    f = v["fixes"]
    if not isinstance(f, list) or not f or not all(isinstance(x, str) and x in CYCLE_FIXES for x in f):
        _bad("cycle.fixes is a non-empty array of asof, lag, step and solver", f"{path}.fixes")
    order = [CYCLE_FIXES.index(x) for x in f]
    if order != sorted(set(order)):
        _bad("cycle.fixes are distinct, in the order asof, lag, step, solver", f"{path}.fixes")


def _listed_name(name: Any, mesh: Any, path: str) -> None:
    """spec-0.7.1 (S1, 5.5): ``name`` is a full function name (2.3) and ``mesh`` the origin of its host, or a loopback
    origin of an unrooted host (9.6)."""
    try:
        if not isinstance(name, str):
            raise DatumeshError("E_CANON_NAME", "not a string")
        lx.check_function_name(name, None)
    except DatumeshError:
        _bad("name is a full function name (2.3)", f"{path}.name")
    if not lx.listed_mesh_ok(mesh, name):
        _bad("mesh is the origin of the listed name's host, https://<host> (a loopback origin for an unrooted host)",
             f"{path}.mesh")


def _members(env: Any, numbers: Dict[str, str], path: str, at_slice: bool, member: bool = False,
             mesh: Optional[str] = None, solve: bool = False, tree: Any = None) -> Dict[str, Any]:
    """Step 2: the members against the table and rules of SPEC 5.5 (and 5.6 at the slice endpoint, where
    ``ok`` is a page; ``member``: a page's member, an ``ok`` or ``stale`` envelope). ``numbers`` holds the
    source text of the top-level members that are JSON numbers. ``solve``: the request had solve (spec-0.6.0, 5.9)."""
    if not isinstance(env, dict):
        _bad("an envelope is a JSON object", path)
    if "outcome" not in env:
        _bad("missing member 'outcome'", path)
    outcome = env["outcome"]
    if not isinstance(outcome, str) or outcome not in OUTCOMES:
        _bad(f"outcome is one of {', '.join(OUTCOMES)}", f"{path}.outcome")
    if member and outcome not in ("ok", "stale"):
        _bad("a slice member is an ok or stale envelope", path)
    if at_slice and not member and outcome in ("stale", "pending", "scenario"):
        _bad(f"{outcome} is not an answer of the slice endpoint", f"{path}.outcome")
    if at_slice and not member and outcome == "ok":
        required, optional = PAGE_MEMBERS
    else:
        _, required, optional = OUTCOMES[outcome]
    unbounded = at_slice and not member and outcome == "bad_request" and env.get("error") == UNBOUNDED
    allowed = {"outcome", *required, *optional, *(("detail",) if unbounded else ())}
    for name in sorted(env):
        if name not in allowed:
            _bad(f"member {name!r} is not allowed with outcome {outcome!r}", f"{path}.{name}")
    for name in sorted(required):
        if name not in env:
            _bad(f"outcome {outcome!r} requires member {name!r}", path)
    if "reason" in env and "superseded_by" not in env and outcome != "not_covered":
        _bad("reason is only present with superseded_by, or with not_covered (5.5, 16.7)", f"{path}.reason")
    if "fault" in env and "error" in env:
        _bad("not_covered carries fault or error, not both", f"{path}.error")
    if outcome == "not_covered":  # spec-0.7.0 (R1, 5.5): a withdrawal with its trust, or a label's reason alone
        if ("receipt" in env) != ("trust" in env):
            _bad("not_covered carries receipt and trust together, or neither", path)
        if "receipt" in env:
            if not isinstance(env["receipt"], dict) or "withdrawn" not in env["receipt"]:
                _bad("not_covered carries a withdrawal as its receipt (8.1), or none", f"{path}.receipt")
            if "reason" not in env or "fault" in env or "error" in env:
                _bad("a withdrawal in not_covered carries reason, and neither fault nor error", f"{path}.receipt")
        elif "reason" in env and ("fault" in env or "error" in env):
            _bad("a label's not_covered (16.7) carries reason alone, neither fault nor error", f"{path}.reason")
    if not unbounded and (env.get("error") == FOREIGN) != ("detail" in env):  # spec-0.4.3
        _bad("detail is present exactly when error is E_FOREIGN_UNAVAILABLE", f"{path}.detail")
    if "cycle" in env and env.get("error") != "E_EVAL_UNAVAILABLE":  # spec-0.6.0 (15.12)
        _bad("cycle is present only with E_EVAL_UNAVAILABLE", f"{path}.cycle")
    # spec-0.7.1 (S1, 5.5): mesh and name are present exactly with E_LISTED_ELSEWHERE, and then both
    if (env.get("error") == LISTED_ELSEWHERE) != ("mesh" in env) or ("mesh" in env) != ("name" in env):
        _bad("mesh and name are present exactly with E_LISTED_ELSEWHERE, and then both", f"{path}.mesh")
    if "name" in env:
        _listed_name(env["name"], env["mesh"], path)
    for name in sorted(env):  # JCS order (all names are ASCII)
        v, p = env[name], f"{path}.{name}"
        if name in ("age_seconds", "retry_after_seconds", "estimate_seconds"):
            _seconds(v, numbers.get(name), p)
        elif name == "detail" and unbounded:  # 5.6: what to do, a string of at most 1024 bytes (3.5)
            try:
                if not isinstance(v, str):
                    raise DatumeshError("E_CANON_STRING", "not a string")
                lx.check_text(v, None, lx.LIMIT_STRING)
            except DatumeshError as e:
                _bad(f"detail is a string under the rules of SPEC 3.5 ({e.code})", p)
        elif name == "omitted":
            _omitted(v, tree.get("omitted") if isinstance(tree, dict) else None, p)
        elif name == "detail":
            if not isinstance(v, str) or v not in FOREIGN_DETAILS:
                _bad(f"detail is one of {', '.join(FOREIGN_DETAILS)}", p)
        elif name == "error":
            if outcome == "bad_request":
                # spec-0.7.0 (5.9): a members override that is malformed, or a member not of its slice
                allowed_codes = BAD_REQUEST_CODES | {"E_JOB_UNKNOWN", SLICE_MEMBER}
                if at_slice and not member:  # 5.6, the class layer
                    allowed_codes = allowed_codes | {UNBOUNDED}
                if solve:  # spec-0.6.0 (5.9): a solve the mesh does not offer
                    allowed_codes = allowed_codes | {WHATIF_UNSUPPORTED}
            elif outcome == "not_covered":
                allowed_codes = NOT_COVERED_CODES
            else:
                allowed_codes = ERROR_OUTCOME_CODES
            if not isinstance(v, str) or v not in allowed_codes:
                _bad(f"{outcome} does not carry error {v!r} (SPEC 5.5)", p)
        elif name in ("mesh", "name"):  # spec-0.7.1: checked above, with the name
            pass
        elif name == "fn_hash":
            if not isinstance(v, str) or not _HEX64.fullmatch(v):
                _bad("fn_hash is 64 lowercase hex digits", p)
        elif name == "job":
            if not isinstance(v, str) or not JOB.fullmatch(v):
                _bad("job is 32 to 64 lowercase hex digits", p)
        elif name == "poll":
            _service_url(v, LIMIT_POLL, "poll", p, mesh)
            if not v.endswith("/jobs/" + str(env.get("job"))):
                _bad("poll ends /jobs/<job> with this envelope's job", p)
        elif name == "next":
            _service_url(v, LIMIT_NEXT, "next", p, mesh)
        elif name == "resolved":
            _shape_resolved(v, p)
        elif name == "shadows":
            _shape_shadows(v, p)
        elif name == "request":
            _echoed_request(v, p)
        elif name == "fault":
            # spec-0.6.0: E_WHATIF_NO_SOLUTION, a request fault, only with solve (5.9, 10.2)
            faults = FAULT_CODES + ((WHATIF_NO_SOLUTION,) if solve else ())
            if not isinstance(v, str) or v not in faults:
                _bad(f"fault is a formula evaluation fault: one of {', '.join(faults)}", p)
        elif name == "cycle":
            _cycle(v, p)
        elif name == "scenario":
            if not isinstance(v, dict):  # its members are checked against the request (5.9), not here
                _bad("scenario is an object", p)
        elif name == "quote":
            _quote(v, p)
        elif name == "reason":  # a superseded receipt's, a withdrawal's (its text) or a label's (16.7)
            try:
                if not isinstance(v, str) or v == "":
                    raise DatumeshError("E_CANON_STRING", "not a non-empty string")
                lx.check_text(v, None, lx.LIMIT_SUMMARY)
            except DatumeshError as e:
                _bad(f"reason is a non-empty string under the rules of SPEC 3.5 ({e.code})", p)
        elif name == "receipt":
            if not isinstance(v, dict):
                _bad("receipt is a receipt object", p)
        elif name == "slice":
            if not isinstance(v, dict):
                _bad("slice is a slice object", p)
        elif name == "superseded_by":
            if not isinstance(v, str):
                _bad("superseded_by is a receipt hash", p)
            try:
                lx.check_hex(v, 64, p)
            except DatumeshError:
                _bad("superseded_by is a receipt hash: 64 lowercase hex digits", p)
        elif name == "trust":
            if not isinstance(v, str) or v not in TRUST:
                _bad(f"trust is one of {', '.join(TRUST)}", p)
    out: Dict[str, Any] = env
    return out


def _echoed_request(v: Any, path: str) -> None:
    """A pending envelope's ``request``: exactly ``cell_id`` (64 lowercase hex), an optional ``asof`` (an
    instant) and since spec-0.4.2 an optional ``fn_hash`` (the pin)."""
    if not isinstance(v, dict) or "cell_id" not in v or not set(v) <= {"cell_id", "asof", "fn_hash"}:
        _bad("request has exactly cell_id and, when the request carried them, asof and fn_hash", path)
    for k in sorted(v):
        if not isinstance(v[k], str):
            _bad(f"request.{k} is a string", path)
    try:
        lx.check_hex(v["cell_id"], 64, None)
        if "asof" in v:
            lx.check_instant(v["asof"], None)
        if "fn_hash" in v:
            lx.check_hex(v["fn_hash"], 64, None)
    except DatumeshError as e:
        _bad(f"request.cell_id and request.fn_hash are 64 lowercase hex digits and request.asof an instant "
             f"({e.code})", path)


def _is_primary(r: Dict[str, Any]) -> bool:
    """SPEC 5.5 (spec-0.6.0): the host of computed_by is the host of cell.ns, inputs is empty, and there is no
    source."""
    return (r["computed_by"].partition("#")[0] == lx.host_of(r["cell"]["ns"]) and not r["inputs"]
            and "source" not in r)


def _is_relayed(r: Dict[str, Any]) -> bool:
    """SPEC 5.5 (spec-0.6.0): the host of computed_by is the host of cell.ns, inputs is empty, and there is a
    source: the publisher signs a value taken from another party."""
    return (r["computed_by"].partition("#")[0] == lx.host_of(r["cell"]["ns"]) and not r["inputs"]
            and "source" in r)


def _check_trust(trust: str, r: Dict[str, Any], mesh: Optional[str], path: str) -> None:
    """Step 6 (SPEC 5.5): primary exactly when the receipt is primary, relayed exactly when it is relayed
    (spec-0.6.0); computed, verified and unverified only for a receipt that is neither; with the mesh asked known,
    computed exactly when that mesh signed it."""
    primary, relayed = _is_primary(r), _is_relayed(r)
    if (trust == "primary") != primary:
        _bad("trust is primary exactly when the signer's host is the namespace's host, there are no inputs and no "
             "source", path)
    if (trust == "relayed") != relayed:
        _bad("trust is relayed exactly when the signer's host is the namespace's host, there are no inputs and "
             "there is a source", path)
    if not primary and not relayed and mesh is not None:
        signer = r["computed_by"].partition("#")[0]
        if (trust == "computed") != (signer == mesh):
            _bad("with the mesh asked known, trust is computed exactly when that mesh signed a receipt that is neither "
                 "primary nor relayed; verified and unverified are another signer's", path)


def _verify_receipt(v: Dict[str, Any], sources: Tuple[_Source, ...], path: str) -> Tuple[Dict[str, Any], str]:
    try:
        return _signed(v, sources)
    except DatumeshError as e:
        p = e.path
        if p is not None and p.startswith("$"):
            p = path + p[1:]
        raise DatumeshError(e.code, e.detail, p) from None


_REQUEST_HELP = ('request is {"cell_id", "asof"?, "job"?, "fn_hash"?, "mesh"?, "overrides"?, "solve"?}, or for the '
                 'slice endpoint {"slice_id", "asof"?, "fn_hash"?, "mesh"?, "after"?}')


def _id(v: Any) -> str:
    """The id of a cell or slice object: SHA-256 of its canonical bytes (4.4)."""
    return hashlib.sha256(jcs_bytes(v)).hexdigest()


def _override(o: Any) -> str:
    """One override of a whatif request or scenario (SPEC 5.9, spec-0.6.0, spec-0.7.0), checked by its shape and its
    members' forms: ``{"cell", "value"}``, ``{"slice", "add", "remove"}`` or, since spec-0.7.0 (R3), ``{"slice",
    "members"}``, which replaces the slice's whole member set; its members are sorted by cell id, each once.
    Returns its id (the cell's or the slice's). Raises DatumeshError."""
    if not isinstance(o, dict):
        raise DatumeshError("E_SCHEMA", "an override is an object", None)
    if set(o) == {"cell", "value"}:
        _model.validate_cell(o["cell"], "cell")
        _model.validate_scalar(o["value"], "value")
        return _id(o["cell"])
    if set(o) == {"slice", "members"}:
        _model.validate_slice(o["slice"], "slice")
        if not isinstance(o["members"], list):
            raise DatumeshError("E_SCHEMA", "members is an array of {cell, value}", None)
        for m in o["members"]:
            if not isinstance(m, dict) or set(m) != {"cell", "value"}:
                raise DatumeshError("E_SCHEMA", "a member is {cell, value}", None)
            _model.validate_cell(m["cell"], "members")
            _model.validate_scalar(m["value"], "members")
        ids = [_id(m["cell"]) for m in o["members"]]
        if ids != sorted(ids) or len(set(ids)) != len(ids):
            raise DatumeshError("E_CANON_SET", "the members of a slice override are sorted by cell id, each once", None)
        return _id(o["slice"])
    if set(o) == {"slice", "add", "remove"}:
        _model.validate_slice(o["slice"], "slice")
        if not isinstance(o["add"], list) or not isinstance(o["remove"], list):
            raise DatumeshError("E_SCHEMA", "add and remove are arrays", None)
        for a in o["add"]:
            if not isinstance(a, dict) or set(a) != {"cell", "value"}:
                raise DatumeshError("E_SCHEMA", "an added member is {cell, value}", None)
            _model.validate_cell(a["cell"], "add")
            _model.validate_scalar(a["value"], "add")
        for c in o["remove"]:
            _model.validate_cell(c, "remove")
        return _id(o["slice"])
    raise DatumeshError("E_SCHEMA", "an override is {cell, value} or {slice, add, remove}", None)


def _check_request(request: Any) -> _Request:
    """A request description (SPEC 5.5, 5.6). A malformed one is the caller's error: TypeError or ValueError."""
    if not isinstance(request, Mapping):
        raise TypeError(_REQUEST_HELP)
    if "slice_id" in request:
        kind, target_name, allowed = "slice", "slice_id", {"slice_id", "asof", "fn_hash", "mesh", "after"}
    else:
        kind, target_name = "cell", "cell_id"
        allowed = {"cell_id", "asof", "job", "fn_hash", "mesh", "overrides", "solve"}  # the last two: 0.6.0
    if target_name not in request or not set(request) <= allowed:
        raise ValueError(_REQUEST_HELP)
    for k in sorted(set(request) - {"after", "overrides"}):
        if k == "solve" and "overrides" not in request:
            raise ValueError("solve needs overrides, which may be empty when solve is present (5.9)")
        if not isinstance(request[k], str):
            raise TypeError(f"request {k} is a string")
    target, asof, job = request[target_name], request.get("asof"), request.get("job")
    fn_hash, mesh, after = request.get("fn_hash"), request.get("mesh"), request.get("after")
    try:
        lx.check_hex(target, 64, f"request.{target_name}")
        if asof is not None:
            lx.check_instant(asof, "request.asof")
        if fn_hash is not None:
            lx.check_hex(fn_hash, 64, "request.fn_hash")
        if mesh is not None:
            lx.check_dns_name(mesh, "request.mesh")
        if "after" in request:
            # an object whose values are typed scalars (fc870ab); its names are compared, not checked
            if not isinstance(after, dict):
                raise ValueError("request after is an object from open argument names to typed scalars")
            for name in sorted(after, key=str):
                _model.validate_scalar(after[name], f"request.after.{name}")
    except DatumeshError as e:
        raise ValueError(f"invalid request: {e}") from None
    if job is not None and not JOB.fullmatch(job):
        raise ValueError("invalid request: job is 32 to 64 lowercase hex digits")
    overrides: Optional[List[Any]] = None
    solve: Optional[str] = None
    if "overrides" in request:  # spec-0.6.0 (5.9): a whatif request
        overrides = request["overrides"]
        if not isinstance(overrides, list):
            raise TypeError("request overrides is an array of overrides (5.9)")
        if len(overrides) > 64:
            raise ValueError("request overrides has at most 64 overrides (5.9)")
        if not overrides and "solve" not in request:
            raise ValueError("request overrides is empty without solve: only a solve may have none (5.9)")
        try:  # each override well formed (5.9), and the overrides sorted by id, each once (spec-0.6.0, 5.5)
            ids = [_override(o) for o in overrides]
            _sorted_ids(ids, "request.overrides")
        except DatumeshError as e:
            raise ValueError(f"invalid request overrides: {e}") from None
    if "solve" in request:
        solve = request["solve"]
        try:
            lx.check_hex(solve, 64, "request.solve")
        except DatumeshError:
            raise ValueError("invalid request: solve is the vary cell id, 64 lowercase hex digits") from None
    return _Request(kind, target, asof, job, fn_hash, mesh, after, overrides=overrides, solve=solve)


def _key(slice_obj: Dict[str, Any], args: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
    """A member's key (SPEC 15.13): its open (or ranged) arguments in ascending name order, each in its
    type's order (booleans false before true). None when ``args`` lacks one of them or has another type."""
    out: List[Any] = []
    sargs = slice_obj["args"] if "args" in slice_obj else {}
    for name in _model._sorted(sargs):
        s = sargs[name]
        if s != _model.SLICE and "value" in s:
            continue
        a = args.get(name)
        if not isinstance(a, dict) or "type" not in a or "value" not in a:
            return None
        t = a["type"]
        if s != _model.SLICE and t != s.get("type"):
            return None
        out.append((t, a["value"] if t == "boolean" else lx.order_key(t, a["value"])))
    return tuple(out)


def _sorted_ids(ids: List[str], path: str) -> None:
    """Overrides, and the members of a slice override, are sorted by id and each once (5.9): a scenario's are
    checked so; a request's are compared with them."""
    if ids != sorted(ids) or len(set(ids)) != len(ids):
        _bad("the overrides (and the added and removed members of a slice) are sorted by id, each once (5.9)", path)


def _check_scenario_overrides(ov: Any, path: str) -> None:
    """A scenario's overrides, as the request's are: each is an override (5.9), sorted by id, each once; the
    add and remove members of a slice override are sorted by cell id, each once (a members override's in _override)."""
    if not isinstance(ov, list):
        _bad("overrides is an array", path)
    ids: List[str] = []
    for i, o in enumerate(ov):
        op = f"{path}[{i}]"
        try:
            ids.append(_override(o))
        except DatumeshError:
            _bad("an override is {cell, value} or {slice, add, remove} in canonical form (5.9)", op)
        if isinstance(o, dict) and "add" in o:  # the add and remove form (a members override's are sorted in _override)
            _sorted_ids([_id(a["cell"]) for a in o["add"]], f"{op}.add")
            _sorted_ids([_id(c) for c in o["remove"]], f"{op}.remove")
    _sorted_ids(ids, path)


def _check_scenario(env: Dict[str, Any], req: _Request, path: str) -> Scenario:
    """The client's check of a scenario (SPEC 5.9, spec-0.6.0), at step 5: its cell is the one requested, its asof
    is the one sent (when one was), its overrides are the request's (canonical JSON), and ``solved`` is present
    exactly when the request had solve, its vary the one asked. Every failure is E_ENVELOPE."""
    sp = f"{path}.scenario"
    s = env["scenario"]
    members = {"asof", "cell", "overrides", "type", "value"}
    if not isinstance(s, dict) or not members <= set(s) <= members | {"solved"}:
        _bad("scenario has exactly cell, type, value, asof and overrides, and solved when the request had solve", sp)
    if ("solved" in s) != (req.solve is not None):
        _bad("solved is present exactly when the request had solve", f"{sp}.solved")
    cell = s["cell"]
    try:
        _model.validate_cell(cell, f"{sp}.cell")
    except DatumeshError:
        _bad("scenario.cell is a cell (4.4)", f"{sp}.cell")
    if _id(cell) != req.target:
        _bad("scenario.cell is not the cell requested", f"{sp}.cell")
    if "fn_hash" in env and env["fn_hash"] != cell["fn_hash"]:
        _bad("fn_hash echoes another function than the scenario's cell", f"{path}.fn_hash")
    try:
        if not isinstance(s["type"], str):
            raise DatumeshError("E_CANON_TYPE", "not a type name")
        lx.check_typed_value(s["type"], s["value"], None, None)
    except DatumeshError:
        _bad("scenario's type and value are a typed scalar (3)", sp)
    if not isinstance(s["asof"], str):
        _bad("scenario.asof is an instant", f"{sp}.asof")
    try:
        lx.check_instant(s["asof"], None)
    except DatumeshError:
        _bad("scenario.asof is an instant", f"{sp}.asof")
    if req.asof is not None and s["asof"] != req.asof:
        _bad("scenario.asof is not the asof requested", f"{sp}.asof")
    _check_scenario_overrides(s["overrides"], f"{sp}.overrides")
    if req.overrides is not None and jcs_bytes(s["overrides"]) != jcs_bytes(req.overrides):
        _bad("scenario.overrides is not the request's overrides", f"{sp}.overrides")
    solved: Optional[Dict[str, Any]] = None
    if "solved" in s:
        sv = s["solved"]
        if not isinstance(sv, dict) or set(sv) != {"vary", "value"}:
            _bad("solved has exactly vary and value", f"{sp}.solved")
        try:
            _model.validate_cell(sv["vary"], f"{sp}.solved.vary")
            _model.validate_scalar(sv["value"], f"{sp}.solved.value")
        except DatumeshError:
            _bad("solved.vary is a cell and solved.value a typed scalar", f"{sp}.solved")
        if sv["value"]["type"] != "number":
            _bad("solved.value is a number", f"{sp}.solved.value")
        if _id(sv["vary"]) != req.solve:
            _bad("solved.vary is the cell the request asked to vary", f"{sp}.solved.vary")
        solved = sv
    return Scenario(cell=cell, type=s["type"], value=s["value"], asof=s["asof"],
                    overrides=list(s["overrides"]), solved=solved)


def _check_parsed(status: Any, env_v: Any, tree: Any, sources: Tuple[_Source, ...], req: _Request,
                  path: str = "$", outcomes: Optional[Tuple[str, ...]] = None,
                  batch_item: bool = False) -> EnvelopeResult:
    """Steps 2-6 of SPEC 5.5 (and 5.6 at the slice endpoint) on a parsed envelope. Raises DatumeshError.
    ``batch_item`` (5.7): an item of a batch, where a scenario is never served (5.9)."""
    at_slice = req.kind == "slice"
    whatif = req.overrides is not None  # spec-0.6.0 (5.9)
    env = _members(env_v, numbers_of(tree), path, at_slice, mesh=req.mesh, solve=req.solve is not None, tree=tree)
    outcome = env["outcome"]
    page = at_slice and outcome == "ok"
    if page and not isinstance(env["members"], list):
        _bad("members is an array of envelopes", f"{path}.members")
    if outcomes is not None and outcome not in outcomes:
        _bad("a batch is refused whole only by a refusal outcome", f"{path}.outcome")
    if isinstance(status, bool) or not isinstance(status, int) or status not in OUTCOMES[outcome][0]:
        _bad(f"HTTP status {status!r} does not match outcome {outcome!r}", "status" if path == "$" else path)
    if env.get("error") == FOREIGN and status != FOREIGN_STATUS:  # spec-0.4.3
        _bad(f"E_FOREIGN_UNAVAILABLE is answered with HTTP {FOREIGN_STATUS}, not {status}",
             "status" if path == "$" else path)
    # spec-0.6.0 (5.9): a scenario answers a whatif request only, never in a batch; with overrides, ok, stale and
    # pending are not answers
    if outcome == "scenario":
        if not whatif:
            _bad("a scenario answers a request with overrides (5.9)", f"{path}.outcome")
        if batch_item:
            _bad("a scenario is never served in a batch (5.9)", f"{path}.outcome")
    elif whatif and outcome in ("ok", "stale", "pending"):
        _bad(f"with overrides in the request, {outcome} is not an answer (5.9)", f"{path}.outcome")
    # step 3a (SPEC 5.5, a468606): what the request decides without the receipt, in this order
    if env.get("error") == "E_JOB_UNKNOWN" and req.job is None:
        _bad("E_JOB_UNKNOWN answers a job URL only, not a /cell request", f"{path}.error")
    if req.fn_hash is not None and req.kind != "none":
        if "fn_hash" in env and env["fn_hash"] != req.fn_hash:
            _bad("fn_hash echoes another function than the one pinned", f"{path}.fn_hash")
        if "fn_hash" not in env and outcome not in ("rate_limited", "bad_request", "pending"):
            _bad("an envelope answering a pinned request echoes its fn_hash", f"{path}.fn_hash")
    if outcome == "pending" and req.kind == "cell":
        echo = env["request"]
        if echo["cell_id"] != req.target or echo.get("asof") != req.asof or echo.get("fn_hash") != req.fn_hash:
            _bad("the pending envelope echoes another request (cell_id; asof and fn_hash present exactly when "
                 "requested, and equal)", f"{path}.request")
        if req.job is not None and env["job"] != req.job:
            _bad("the pending envelope is for another job than the one polled", f"{path}.job")
    if outcome == "pending" and req.mesh is not None and env["poll"].startswith("https://") \
            and _url_host(env["poll"], LIMIT_POLL, "poll", "") != req.mesh:
        _bad("poll is on another host than the mesh asked", f"{path}.poll")
    trust: Optional[str] = None
    h: Optional[str] = None
    r: Optional[Dict[str, Any]] = None
    if "receipt" in env:  # step 4
        r, h = _verify_receipt(env["receipt"], sources, f"{path}.receipt")
        # spec-0.7.0 (8.1): a withdrawal is not_covered, with its text as the reason; no other outcome has one
        if outcome in ("ok", "stale") and "withdrawn" in r:
            _bad("a withdrawal is answered not_covered, never ok or stale (8.1)", f"{path}.receipt")
        if outcome == "not_covered" and env["reason"] != r["withdrawn"]:
            _bad("reason is the withdrawal's withdrawn text", f"{path}.reason")
    if outcome == "scenario":  # step 5 for a whatif request (5.9): the scenario is the answer; no receipt
        scenario = _check_scenario(env, req, path)
        return EnvelopeResult(True, "OK", outcome, None, None, "well-formed envelope; a scenario, never a fact",
                              None, fn_hash=env.get("fn_hash"), resolved=env.get("resolved"), scenario=scenario)
    # step 5: the answer answers the request
    if req.kind == "cell" and r is not None:
        if hashlib.sha256(jcs_bytes(r["cell"])).hexdigest() != req.target:
            _bad("the receipt's cell is not the cell requested", f"{path}.receipt.cell")
        # ok and stale alike: the receipt's asof at or before the requested one (D31); none requested: any
        if req.asof is not None and r["asof"] > req.asof:
            _bad(f"the {outcome} receipt answers as of {r['asof']}, after the requested {req.asof}",
                 f"{path}.receipt.asof")
    # step 6: trust, then the fn_hash echo against the receipt (spec-0.4.2), then superseded_by
    if r is not None:
        trust = env["trust"]
        _check_trust(trust, r, req.mesh, f"{path}.trust")
        if "fn_hash" in env and env["fn_hash"] != r["cell"]["fn_hash"]:
            _bad("fn_hash echoes another function than the receipt's", f"{path}.fn_hash")
        if env.get("superseded_by") == h:
            _bad("superseded_by is the receipt's own hash", f"{path}.superseded_by")
    members: Tuple[MemberResult, ...] = ()
    if page:
        members = _check_page(env, tree, sources, req, path)
    fault, error = env.get("fault"), env.get("error")
    detail = "well-formed envelope" + ("; receipt signature-valid" if h else "") + (
        f"; evaluation fault {fault}" if fault else "") + (f"; job {env['job']}" if outcome == "pending" else "") + (
        f"; a page of {len(members)} members" if page else "") + (
        f"; foreign mesh unavailable ({env['detail']})" if "detail" in env else "")
    if outcome == "pending":
        return EnvelopeResult(True, "OK", outcome, None, None, detail, None, None, env["job"],
                              int(numbers_of(tree)["estimate_seconds"]), env["poll"])
    return EnvelopeResult(True, "OK", outcome, trust, h, detail, None, fault, None, None, None, env.get("fn_hash"),
                          error, members, env.get("next"), env.get("detail"),
                          resolved=env.get("resolved"), shadows=env.get("shadows"), cycle=env.get("cycle"),
                          reason=env.get("reason"), mesh=env.get("mesh"), name=env.get("name"))


def _check_page(env: Dict[str, Any], tree: Any, sources: Tuple[_Source, ...], req: _Request,
                path: str) -> Tuple[MemberResult, ...]:
    """Steps 2-3 of SPEC 5.6 (fc870ab): the page's binding, then each member completely, its shape and receipt
    included, before the next member."""
    sl = env["slice"]
    if hashlib.sha256(jcs_bytes(sl)).hexdigest() != req.target:
        _bad("the page is of another slice than the one requested", f"{path}.slice")
    try:
        _model.validate_slice(sl, f"{path}.slice")
    except DatumeshError as e:
        _bad(f"slice is a slice object ({e.code})", f"{path}.slice")
    slice_hash = sl["cell"]["fn_hash"] if _model.is_version_slice(sl) else sl["fn_hash"]
    if "fn_hash" in env and env["fn_hash"] != slice_hash:
        _bad("fn_hash echoes another function than the slice's", f"{path}.fn_hash")
    if "next" in env and req.mesh is not None and env["next"].startswith("https://") \
            and _url_host(env["next"], LIMIT_NEXT, "next", "") != req.mesh:
        _bad("next is on another host than the mesh asked", f"{path}.next")
    previous: Optional[Tuple[Any, ...]] = None
    if req.after is not None:
        previous = _key(sl, req.after)
        if previous is None:
            _bad("after does not name the slice's open arguments with their types", "request.after")
    out: List[MemberResult] = []
    trees = tree.get("members") if isinstance(tree, dict) else None
    for i, m in enumerate(env["members"]):
        mp = f"{path}.members[{i}]"
        mt = trees[i] if isinstance(trees, list) and i < len(trees) else None
        _members(m, numbers_of(mt), mp, True, member=True, mesh=req.mesh)
        r, h = _verify_receipt(m["receipt"], sources, f"{mp}.receipt")
        if "withdrawn" in r:  # spec-0.7.0 (R1, 5.6): a withdrawn cell is not a member of the page
            _bad("a withdrawn cell is not a member of a slice page (5.6, 8.1)", f"{mp}.receipt")
        why = _model.member_of(sl, r)
        if why is not None:
            _bad(f"the member is not a cell of the slice: {why}", f"{mp}.receipt.cell")
        if req.asof is not None and r["asof"] > req.asof:
            _bad(f"the member answers as of {r['asof']}, after the requested {req.asof}", f"{mp}.receipt.asof")
        _check_trust(m["trust"], r, req.mesh, f"{mp}.trust")
        if "fn_hash" in m and m["fn_hash"] != r["cell"]["fn_hash"]:
            _bad("fn_hash echoes another function than the receipt's", f"{mp}.fn_hash")
        if m.get("superseded_by") == h:
            _bad("superseded_by is the receipt's own hash", f"{mp}.superseded_by")
        key = _key(sl, r["cell"]["args"])
        if key is None or (previous is not None and [t for t, _ in key] != [t for t, _ in previous]):
            _bad("a member's key and the cursor or the previous member's key have other types", mp)
        if previous is not None and not key > previous:
            _bad("members are in strictly ascending key order, after the cursor", mp)
        previous = key
        out.append(MemberResult(m["outcome"], m["trust"], h))
    return tuple(out)


def check_envelope(status: Any, body: Union[str, bytes, bytearray, memoryview], keys: Any,
                   request: Mapping[str, Any]) -> EnvelopeResult:
    """Check a mesh's response (SPEC 5.5): the HTTP ``status`` and the ``body`` (JSON text or bytes)
    against the ``request`` it answers.

    ``request`` is ``{"cell_id": <hex>, "asof": <instant>, "job": <id>, "fn_hash": <hex>, "mesh": <host>,
    "overrides": [...], "solve": <hex>}``, the last two for a whatif request (SPEC 5.9, spec-0.6.0: ``overrides`` may be
    empty only with ``solve``, and ``solve`` is the vary cell id):
    the cell id (SPEC 4.4) of the cell requested, that is the cell its URI denotes with
    the ``fn_hash`` you resolved (or pinned); the ``asof`` of the request, omitted when
    the request had none; ``job`` when polling (below); ``fn_hash`` (spec-0.4.2) when the
    request was pinned; and ``mesh`` (spec-0.4.2), optionally, the host you sent the
    request to. For the slice endpoint (SPEC 5.6) it is ``{"slice_id", "asof"?,
    "fn_hash"?, "mesh"?, "after"?}``, ``after`` the key of the last member already
    received (open argument name to typed scalar).

    Steps, first failure reported: strict JSON (6.1); members against the table
    of 5.5 (``E_ENVELOPE``); the status matches the outcome (``E_ENVELOPE``); an
    embedded receipt is verified through step 6 of 10.1 with ``keys`` (the forms
    :func:`verify` takes) and keeps that procedure's codes; the receipt answers
    the request: same cell id, and when an ``asof`` was requested a receipt
    ``asof`` at or before it, for ``ok`` and ``stale`` alike (``E_ENVELOPE``); the
    ``fn_hash`` echo (a pinned request's answers carry the pin, except
    ``rate_limited``, ``bad_request`` and ``pending``; with a receipt it is the
    receipt's); then ``trust`` against the receipt (``primary`` exactly when the
    signer's host is the namespace's host and there are no inputs; with ``mesh``,
    ``computed`` exactly when that host signed it), ``superseded_by`` not the
    receipt's own hash, and with ``mesh`` a ``poll`` on it (``E_ENVELOPE``).
    Without ``mesh``, comparing ``computed`` and ``poll`` with the host asked is
    your own check, to make before relying on them.

    Whatif (spec-0.6.0): with ``overrides`` in the request the answer is a ``scenario`` (checked at step 5 against
    the request: its cell, asof, overrides and ``solved``), and ``ok``, ``stale`` and ``pending`` are refused.

    Jobs (spec-0.4.1): a ``pending`` envelope (202) echoes the request; its
    ``request`` must equal ``request`` (the same ``cell_id``, ``asof`` and ``fn_hash``
    present exactly when requested, and equal). When polling a job, pass the ORIGINAL
    request with ``"job": <the job polled>``: a ``pending`` answer must then carry
    that job, a ``bad_request`` may carry ``E_JOB_UNKNOWN`` (without ``job`` it is
    ``E_ENVELOPE``), and any other answer is bound to the original ``cell_id`` and
    ``asof`` as above, never to the job URL.

    Slice pages (SPEC 5.6): an ``ok`` answer is a page (``slice``, ``members``,
    ``next``); every member is an ``ok`` or ``stale`` envelope whose receipt verifies
    (10.1's codes), is a cell of the slice, answers as of the requested ``asof`` or
    before, is labelled by the trust rules, and has a key after the previous member's
    and after ``after``. ``stale`` and ``pending`` are not answers there.

    Never raises for an invalid envelope; raises TypeError for a body that is not
    text or bytes, keys of an unsupported type or a request that is not a mapping,
    and ValueError for a malformed request. Uses no network.
    """
    if not isinstance(body, (str, bytes, bytearray, memoryview)):
        raise TypeError(f"body must be JSON text or bytes, not {type(body).__name__}")
    sources = key_sources(keys)
    req = _check_request(request)
    try:
        parsed = parse_json(body)
        return _check_parsed(status, parsed, number_tree(body), sources, req)
    except DatumeshError as e:
        return EnvelopeResult(False, e.code, None, None, None, e.detail, e.path)


def check_batch(status: Any, body: Union[str, bytes, bytearray, memoryview], keys: Any,
                requests: Sequence[Mapping[str, Any]]) -> BatchResult:
    """Check a mesh's answer to a batch (SPEC 5.7, spec-0.4.2): ``POST <cells>`` with one request per item.

    ``requests`` is the list of request descriptions, as :func:`check_envelope` takes them, one per request
    sent, in order. A 200 answer is an array with exactly one item per request, each exactly ``{"envelope",
    "status"}`` with ``status`` an integer 100-599 (else the whole answer fails, ``E_ENVELOPE``); each item is
    then checked as an envelope, with its own status, against its own request, and reported in its place in
    ``items``: a failing item does not fail the others. Any other status is a refusal of the whole batch:
    one envelope of outcome ``unlicensed``, ``payment_required``, ``rate_limited``, ``bad_request`` or
    ``error``, with nothing to bind. Never raises for an invalid answer; TypeError or ValueError for
    malformed arguments, as for :func:`check_envelope`. Uses no network.
    """
    if not isinstance(body, (str, bytes, bytearray, memoryview)):
        raise TypeError(f"body must be JSON text or bytes, not {type(body).__name__}")
    if not isinstance(requests, (list, tuple)):
        raise TypeError("requests is a list of request descriptions, one per request in the batch")
    reqs = [_check_request(r) for r in requests]
    sources = key_sources(keys)
    try:
        parsed = parse_json(body)
        tree = number_tree(body)
        if not (isinstance(status, int) and not isinstance(status, bool) and status == 200):
            res = _check_parsed(status, parsed, tree, sources, _Request("none"), outcomes=REFUSALS)
            return BatchResult(True, "OK", res.outcome, (), f"the batch refused whole: {res.outcome}", None)
        if not isinstance(parsed, list) or len(parsed) != len(reqs):
            _bad("a batch response is an array with one item per request", "$")
        for i, item in enumerate(parsed):
            p = f"$[{i}]"
            if not isinstance(item, dict) or set(item) != {"envelope", "status"}:
                _bad("an item is exactly {envelope, status}", p)
            text = numbers_of(tree[i]).get("status")
            st = item["status"]
            if (isinstance(st, bool) or not isinstance(st, (int, float)) or text is None
                    or not _INTEGER.fullmatch(text) or not 100 <= int(text) <= 599):
                _bad("an item's status is an HTTP status code, an integer 100-599", f"{p}.status")
        items: List[EnvelopeResult] = []
        for i, (item, req) in enumerate(zip(parsed, reqs)):
            try:
                env_tree = tree[i]["envelope"]
                st = int(numbers_of(tree[i])["status"])
                items.append(_check_parsed(st, item["envelope"], env_tree, sources, req, f"$[{i}].envelope",
                                           batch_item=True))
            except DatumeshError as e:
                items.append(EnvelopeResult(False, e.code, None, None, None, e.detail, e.path))
        failed = sum(1 for x in items if not x.ok)
        return BatchResult(True, "OK", None, tuple(items), f"{len(items)} items, {failed} failing", None)
    except DatumeshError as e:
        return BatchResult(False, e.code, None, (), e.detail, e.path)
