"""Describe answers (SPEC.md 16.8, spec-0.5.0): a check of a mesh's answer about a class or an object against its
own statements and against the classes the caller holds. A failure is E_DESCRIBE, a client's code, never a
verification result. Strict-JSON failures keep their own codes."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple, Union

from . import _lexical as lx
from . import _model
from ._classes import class_hash, validate_class
from ._errors import DatumeshError
from ._json import NumberText, jcs_bytes, number_tree
from ._normalisation import check_key_normalisation
from ._objectkey import format_key, object_json, parse_key
from ._verify import load

CLASS_MEMBERS = ("class", "class_hash", "descriptor", "kind", "methods")
METHOD_MEMBERS = ("args", "fn", "fn_hash", "returns")
#: spec-0.6.0 (16.8): a method entry and a function answer may carry these; ``tests`` and ``source`` since spec-0.6.0.
METHOD_OPTIONAL = ("description", "source", "tests")
FUNCTION_MEMBERS = ("args", "fn", "fn_hash", "kind", "returns")
FUNCTION_OPTIONAL = ("description", "publisher", "source", "tests")
#: spec-0.6.1 (16.8): a class answer and a function answer may carry ``publisher``, the host of their name's namespace.
CLASS_OPTIONAL = ("publisher",)
OBJECT_MEMBERS = ("call", "kind", "methods", "object", "object_id", "short_id")
DESCRIPTION_LIMIT = 1024
TEST_MEMBERS = ("branches", "count", "counterexamples", "covered")
SOURCE_MEMBERS = ("name", "relayed_by", "takeover")
_INTEGER = re.compile(r"0|[1-9][0-9]*")


@dataclass(frozen=True)
class DescribeResult:
    """The outcome of :func:`check_describe`. ``ok`` and ``code`` (``"OK"``, ``"E_DESCRIBE"``, ``"E_PARSE_JSON"`` or
    ``"E_PARSE_DUPLICATE_KEY"``); ``detail`` says what failed; ``path`` where; ``kind`` (``"class"``, ``"object"``
    or, since spec-0.6.0, ``"function"``) when the answer is ok, else None."""

    ok: bool
    code: str
    detail: str
    path: Optional[str]
    kind: Optional[str]


class _Bad(Exception):
    def __init__(self, detail: str, path: Optional[str] = None) -> None:
        super().__init__(detail)
        self.detail = detail
        self.path = path


def _exact(a: Dict[str, Any], required: Tuple[str, ...], optional: Tuple[str, ...], what: str) -> None:
    missing = [m for m in required if m not in a]
    extra = [m for m in a if m not in required and m not in optional]
    if missing or extra:
        raise _Bad(f"{what} has exactly the members {', '.join(required)}"
                   + (f" and optionally {', '.join(optional)}" if optional else "")
                   + (f"; missing {', '.join(missing)}" if missing else "")
                   + (f"; not allowed {', '.join(sorted(extra))}" if extra else ""), what)


def _hex64(v: Any, path: str) -> str:
    if not isinstance(v, str):
        raise _Bad("a hash is a string", path)
    try:
        lx.check_hex(v, 64, path)
    except DatumeshError:
        raise _Bad("a hash is 64 lowercase hex digits", path) from None
    out: str = v
    return out


def _class_name(v: Any, path: str) -> str:
    if not isinstance(v, str):
        raise _Bad("a class name is a string", path)
    try:
        lx.check_function_name(v, path)
    except DatumeshError:
        raise _Bad("a class name is a full name (2.3)", path) from None
    return v


def _description(v: Any, path: str) -> None:
    if not isinstance(v, str):
        raise _Bad("a description is a string", path)
    try:
        if v == "":
            raise DatumeshError("E_CANON_STRING", "empty")
        lx.check_text(v, path, DESCRIPTION_LIMIT)
    except DatumeshError:
        raise _Bad(f"a description is a sentence of 3.5, at least one character and at most {DESCRIPTION_LIMIT} "
                   "bytes", path) from None


def _node(tree: Any, *keys: str) -> Any:
    for k in keys:
        if not isinstance(tree, dict):
            return None
        tree = tree.get(k)
    return tree


def _literal(tree: Any, *keys: str) -> Optional[str]:
    """The source text of the number at ``keys`` of ``tree`` (``number_tree`` of the answer's text), None when the
    answer was given parsed (then an integer is a Python int), "" when what is there is not a number."""
    if tree is None:
        return None
    node = _node(tree, *keys)
    return str(node) if isinstance(node, NumberText) else ""


def _tests(v: Any, tree: Any, keys: Tuple[str, ...], path: str) -> None:
    """``tests`` (SPEC 16.8, spec-0.6.0): exactly four integers (5.5's integer rule: ``1.0`` and ``1e0`` are not
    integers), ``covered`` at most ``branches``."""
    if not isinstance(v, dict) or set(v) != set(TEST_MEMBERS):
        raise _Bad("tests has exactly branches, count, counterexamples and covered", path)
    for name in TEST_MEMBERS:
        lit = _literal(tree, *keys, "tests", name)
        x = v[name]
        if lit is None:
            ok = type(x) is int and x >= 0
        else:
            ok = bool(_INTEGER.fullmatch(lit))
        if not ok:
            raise _Bad("a test count is a non-negative integer (5.5)", f"{path}.{name}")
    if v["covered"] > v["branches"]:
        raise _Bad("covered is at most branches", f"{path}.covered")


def _relay_source(v: Any, path: str) -> None:
    """``source`` (SPEC 16.8, spec-0.6.0): exactly name (the source's DNS name), relayed_by (the mesh's own host) and
    takeover (an https URL), all three required."""
    if not isinstance(v, dict) or set(v) != set(SOURCE_MEMBERS):
        raise _Bad("source has exactly name, relayed_by and takeover", path)
    for member in ("name", "relayed_by"):
        _dns(v[member], f"{path}.{member}", "source's name and relayed_by are DNS names (2.1)")
    try:
        lx.check_https_url(v["takeover"], f"{path}.takeover")
    except DatumeshError:
        raise _Bad("source's takeover is an https URL", f"{path}.takeover") from None


def _dns(v: Any, path: str, what: str) -> None:
    if not isinstance(v, str):
        raise _Bad(what, path)
    try:
        lx.check_dns_name(v, path)
    except DatumeshError:
        raise _Bad(what, path) from None


def _publisher(v: Any, path: str, host: str) -> None:
    """``publisher`` (SPEC 16.8, spec-0.6.1): a DNS name (2.1), and exactly the host of the answer's namespace. A
    domain inside a name is not the publisher: a later segment is a label only (2.3)."""
    _dns(v, path, "a publisher is a DNS name (2.1)")
    if v != host:
        raise _Bad("a publisher is the host of the namespace of class or fn (2.3)", path)


def _held_classes(classes: Mapping[str, Any]) -> Dict[str, Tuple[str, Dict[str, Any]]]:
    """The held class descriptors by their class hash: (name, flattened descriptor). A held descriptor that is not a
    valid class descriptor is not held."""
    out: Dict[str, Tuple[str, Dict[str, Any]]] = {}
    for name, desc in classes.items():
        try:
            d = load(desc)
            validate_class(d)
        except DatumeshError:
            continue
        out[hashlib.sha256(jcs_bytes(d)).hexdigest()] = (name, d)
    return out


def _held_functions(functions: Optional[Iterable[Any]]) -> Dict[str, Dict[str, Any]]:
    """The method function descriptors the caller holds, by their function hash (16.8 step 6). A held descriptor
    that is not a valid function descriptor is not held. ``functions`` is an iterable of descriptors (dicts or
    JSON text or bytes), or None."""
    out: Dict[str, Dict[str, Any]] = {}
    if functions is None:
        return out
    for fd in functions:
        try:
            d = load(fd)
            _model.validate_function(d)
        except DatumeshError:
            continue
        out[hashlib.sha256(jcs_bytes(d)).hexdigest()] = d
    return out


def _class_answer(a: Dict[str, Any], held: Dict[str, Tuple[str, Dict[str, Any]]],
                  functions: Dict[str, Dict[str, Any]], tree: Any = None) -> None:
    _exact(a, CLASS_MEMBERS, CLASS_OPTIONAL, "a class answer")
    name = _class_name(a["class"], "class")
    if "publisher" in a:
        _publisher(a["publisher"], "publisher", lx.host_of(name))
    h = _hex64(a["class_hash"], "class_hash")
    desc = a["descriptor"]
    if not isinstance(desc, dict):
        raise _Bad("the descriptor is an object", "descriptor")
    try:
        validate_class(desc)
    except DatumeshError:
        raise _Bad("the descriptor is a class descriptor (16.1)", "descriptor") from None
    if class_hash(desc) != h:
        raise _Bad("class_hash is the hash of the descriptor", "class_hash")
    methods = a["methods"]
    if not isinstance(methods, dict):
        raise _Bad("methods is an object", "methods")
    if set(methods) != set(desc["methods"]):
        raise _Bad("methods has exactly the methods of the descriptor", "methods")
    for m in methods:
        entry = methods[m]
        mp = f"methods.{m}"
        if not isinstance(entry, dict):
            raise _Bad("a method entry is an object", mp)
        _exact(entry, METHOD_MEMBERS, METHOD_OPTIONAL, mp)
        if entry["fn"] != f"{name}/{m}":
            raise _Bad("a method's fn is <class>/<method>", f"{mp}.fn")
        if entry["fn_hash"] != desc["methods"][m]:
            raise _Bad("a method's fn_hash is the descriptor's", f"{mp}.fn_hash")
        if not isinstance(entry["args"], dict):
            raise _Bad("args is an object", f"{mp}.args")
        if not isinstance(entry["returns"], (str, dict)):
            raise _Bad("returns is a type", f"{mp}.returns")
        if "description" in entry:
            _description(entry["description"], f"{mp}.description")
        if "tests" in entry:
            _tests(entry["tests"], tree, ("methods", m), f"{mp}.tests")
        if "source" in entry:
            _relay_source(entry["source"], f"{mp}.source")
    # step 5 and 6: against the held class (found by its hash), and the method functions held by fn_hash
    if h in held:
        _, held_desc = held[h]
        class_keys = set(held_desc["keys"])
        for m in methods:
            entry = methods[m]
            fd = functions.get(entry["fn_hash"])
            if fd is None:  # a method whose function is not held is unchecked
                continue
            sig = fd["signature"]
            expected_args = {k: v for k, v in sig["args"].items() if k not in class_keys}
            if entry["args"] != expected_args:
                raise _Bad("args are the function's arguments after the class keys", f"methods.{m}.args")
            if entry["returns"] != sig["returns"]:
                raise _Bad("returns is the function's returns", f"methods.{m}.returns")


def _value_ok(v: Any, path: str) -> None:
    """A key's value in an object's JSON is a typed scalar (16.5, section 3); a class-typed key is a string."""
    try:
        _model.validate_scalar(v, path)
    except DatumeshError:
        raise _Bad("a key is a typed scalar", path) from None


def _key_value_against(decl: Dict[str, Any], v: Dict[str, Any], path: str) -> None:
    """Step 5 for one key of a held class: the value has the key's type; a class-typed key holds the encoding of an
    object of that class (16.5); a string key is canonical under its key_normalisation (16.4)."""
    if "class" in decl:
        if v["type"] != "string":
            raise _Bad("a class-typed key holds the string encoding of an object", path)
        try:
            decoded = parse_key(v["value"])
        except DatumeshError:
            raise _Bad("a class-typed key holds a key encoding (16.5)", path) from None
        if decoded["class"] != decl["class"]:
            raise _Bad("a class-typed key holds an object of its class", path)
        return
    if v["type"] != decl["type"]:
        raise _Bad("a key's value has the key's type", path)
    if decl["type"] == "string":
        try:
            check_key_normalisation(decl.get("key_normalisation", "none"), v["value"])
        except DatumeshError:
            raise _Bad("a string key is canonical under its key_normalisation (16.4)", path) from None


def _call_literal(v: Dict[str, Any]) -> str:
    if "class" in v:
        return format_key(v)
    t, value = v["type"], v["value"]
    if t == "boolean":
        return "true" if value else "false"
    if t == "string":
        quoted: str = '"' + value.replace('"', '""') + '"'
        return quoted
    out: str = value
    return out


def _function_answer(a: Dict[str, Any], functions: Dict[str, Dict[str, Any]], tree: Any = None) -> None:
    """A function answer (SPEC 16.8, spec-0.6.0): exactly kind, fn, fn_hash, args and returns, and optionally
    description, tests and source. With its descriptor held (found by fn_hash), args (all of them) and returns are
    the descriptor's signature's (step 6)."""
    _exact(a, FUNCTION_MEMBERS, FUNCTION_OPTIONAL, "a function answer")
    if not isinstance(a["fn"], str):
        raise _Bad("fn is a function name (2.3)", "fn")
    try:
        lx.check_function_name(a["fn"], "fn")
    except DatumeshError:
        raise _Bad("fn is a function name (2.3)", "fn") from None
    if "publisher" in a:
        _publisher(a["publisher"], "publisher", lx.host_of(a["fn"]))
    fh = _hex64(a["fn_hash"], "fn_hash")
    if not isinstance(a["args"], dict):
        raise _Bad("args is an object", "args")
    if not isinstance(a["returns"], (str, dict)):
        raise _Bad("returns is a type", "returns")
    sig = {"args": a["args"], "returns": a["returns"]}
    try:
        _model._signature_structure(sig, "signature")
    except DatumeshError:
        raise _Bad("args and returns are a signature's (7)", "args") from None
    for name, decl in a["args"].items():
        if decl["type"] not in lx.TYPES:
            raise _Bad("an argument's type is a type name", f"args.{name}.type")
    returns_type = a["returns"] if isinstance(a["returns"], str) else a["returns"].get("type")
    if returns_type not in lx.TYPES or returns_type == "number" and isinstance(a["returns"], str):
        raise _Bad("returns is a type name, a number with its unit", "returns")
    if "description" in a:
        _description(a["description"], "description")
    if "tests" in a:
        _tests(a["tests"], tree, (), "tests")
    if "source" in a:
        _relay_source(a["source"], "source")
    if fh in functions:
        fs = functions[fh]["signature"]
        if a["args"] != fs["args"]:
            raise _Bad("args are the function's arguments, all of them", "args")
        if a["returns"] != fs["returns"]:
            raise _Bad("returns is the function's returns", "returns")


def _object_answer(a: Dict[str, Any], held: Dict[str, Tuple[str, Dict[str, Any]]]) -> None:
    _exact(a, OBJECT_MEMBERS, ("same_as",), "an object answer")
    obj = a["object"]
    if not isinstance(obj, dict):
        raise _Bad("object is an object", "object")
    _exact(obj, ("class", "class_hash", "keys"), (), "object")
    name = _class_name(obj["class"], "object.class")
    h = _hex64(obj["class_hash"], "object.class_hash")
    keys = obj["keys"]
    if not isinstance(keys, dict):
        raise _Bad("keys is an object", "object.keys")
    for k in keys:
        try:
            lx.check_arg_name(k, f"object.keys.{k}")
        except DatumeshError:
            raise _Bad("a key name is an argument name", f"object.keys.{k}") from None
        _value_ok(keys[k], f"object.keys.{k}")
    oid = _hex64(a["object_id"], "object_id")
    if oid != hashlib.sha256(jcs_bytes(obj)).hexdigest():
        raise _Bad("object_id is the hash of the object", "object_id")
    if not isinstance(a["short_id"], str) or a["short_id"] != oid[:12]:
        raise _Bad("short_id is the first 12 digits of object_id", "short_id")
    if not isinstance(a["call"], str) or a["call"] != name + "(" + ", ".join(
            f"{k}: {_call_literal(keys[k])}" for k in sorted(keys)) + ")":
        raise _Bad("call is the class name and every key labelled in ascending order", "call")
    methods = a["methods"]
    if not isinstance(methods, list) or not all(isinstance(m, str) for m in methods):
        raise _Bad("methods is an array of method names", "methods")
    for m in methods:
        try:
            lx.check_name(m, "methods")
        except DatumeshError:
            raise _Bad("a method name is a name (2.2)", "methods") from None
    if sorted(set(methods)) != methods or len(set(methods)) != len(methods):
        raise _Bad("methods are ascending, each once", "methods")
    if h in held:
        _, desc = held[h]
        if set(keys) != set(desc["keys"]):
            raise _Bad("the object's keys are its class's", "object.keys")
        for k in keys:
            _key_value_against(desc["keys"][k], keys[k], f"object.keys.{k}")
        if methods != sorted(desc["methods"]):
            raise _Bad("the object's methods are its class's", "methods")
    if "same_as" in a:
        same = a["same_as"]
        if not isinstance(same, list) or not same:
            raise _Bad("same_as is a non-empty array of object keys", "same_as")
        for i, text in enumerate(same):
            try:
                if not isinstance(text, str):
                    raise DatumeshError("E_KEY_ENCODING", "not a string")
                parse_key(text)
            except DatumeshError:
                raise _Bad("same_as holds object keys (16.5)", f"same_as[{i}]") from None
        if same != sorted(set(same)) or len(set(same)) != len(same):
            raise _Bad("same_as is ascending and unique", "same_as")


def check_describe(answer: Union[str, bytes, Mapping[str, Any]], classes: Mapping[str, Any],
                   functions: Optional[Iterable[Any]] = None) -> DescribeResult:
    """Check a describe answer (16.8) for a class or an object, against its own statements and against what the
    caller holds: ``answer`` is JSON text or bytes (strict, 6.1) or a parsed object; ``classes`` maps class names to
    the class descriptors the caller holds (dicts or JSON text); a held class is found by its hash, never by name.
    ``functions`` (optional) is an iterable of the method function descriptors the caller holds (dicts or JSON text
    or bytes), found by their function hash: step 6 checks each method's args and returns against them. Without
    them, args and returns are not checked.

    Returns a :class:`DescribeResult`; never raises for an invalid answer. Misuse (a ``classes`` that is not a
    mapping, ``functions`` that is not an iterable) raises TypeError.
    """
    if not isinstance(classes, Mapping):
        raise TypeError(f"classes is a mapping from class names to descriptors, not {type(classes).__name__}")
    held = _held_classes(classes)
    fns = _held_functions(functions)
    try:
        data = load(answer)
        if not isinstance(data, dict):
            raise _Bad("an answer is an object")
        # the source text of the numbers, when the answer is text: 1.0 and 1e0 are not integers (16.8)
        tree = number_tree(answer) if isinstance(answer, (str, bytes, bytearray, memoryview)) else None
        kind = data.get("kind")
        if kind == "class":
            _class_answer(data, held, fns, tree)
            return DescribeResult(True, "OK", "a class answer: its descriptor, hash and methods agree", None, "class")
        if kind == "object":
            _object_answer(data, held)
            return DescribeResult(True, "OK", "an object answer: its key, ids, call and methods agree", None,
                                  "object")
        if kind == "function":
            _function_answer(data, fns, tree)
            return DescribeResult(True, "OK", "a function answer: its signature agrees with the held descriptor, if "
                                  "one is held", None, "function")
        raise _Bad("kind is class, object or function", "kind")
    except _Bad as b:
        return DescribeResult(False, "E_DESCRIBE", b.detail, b.path, None)
    except DatumeshError as e:
        if e.code in ("E_PARSE_JSON", "E_PARSE_DUPLICATE_KEY"):
            return DescribeResult(False, e.code, e.detail, e.path, None)
        return DescribeResult(False, "E_DESCRIBE", e.detail, e.path, None)
