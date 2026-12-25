"""Classes (SPEC.md 16.1, 16.2; spec-0.5.0): the class descriptor and its check, define with flattening, and the
class hash. A class is a key tuple and the functions about it as methods; a method is an ordinary function whose
first arguments are the class keys in class order. Define is pure: it takes the functions and the flattened
classes it needs as arguments (found by their hashes) and returns the flattened descriptor, its canonical bytes
and its hash. Nothing here reads the mesh, a binding or the network."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from . import _lexical as lx
from . import _model
from . import _units
from ._errors import DatumeshError, fail
from ._json import jcs_bytes
from ._verify import load

#: The members of a class descriptor (16.1): the required ones, and the optional ones (absent, never empty).
REQUIRED = ("keys", "methods", "order", "steward")
OPTIONAL = ("extent", "final", "implements", "inverse", "lookup", "maps", "open", "parent")
#: A ``maps`` entry and a steward's ``process`` are printable ASCII (16.1, 8.1).
_MAP = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:[!-~]+")
_PRINTABLE = re.compile(r"[!-~]+")
_ARG_EXTENT_NAMES = ("exists", "keys")
#: The members of a class's ``extent``: since the class layer (16.1, provisional) also ``from``, method names.
_EXTENT_MEMBERS = ("exists", "keys", "from")
#: The prefix of the method names reserved for the methods define makes for ``super`` (16.3, the class layer).
RESERVED_PREFIX = "super_"
_CLASS_KEY_TYPES = ("boolean", "date", "instant", "number", "string")


# ---------------------------------------------------------------- step 2 of 16.1: structure (E_SCHEMA)


def _structure(v: Any, path: str) -> None:
    _model.require_object(v, path, REQUIRED, OPTIONAL)
    keys = v["keys"]
    if not isinstance(keys, dict):
        fail("E_SCHEMA", "keys is an object", f"{path}.keys")
    for name in keys:
        p = f"{path}.keys.{name}"
        decl = keys[name]
        if isinstance(decl, dict) and "class" in decl:
            _model.require_object(decl, p, ("class",))
            _model.require_string(decl["class"], f"{p}.class", "class")
            continue
        _model.require_object(decl, p, ("type",), ("unit", "key_normalisation"))
        _model.require_string(decl["type"], f"{p}.type", "type")
        if "unit" in decl:
            _units.check_unit_shape(decl["unit"], f"{p}.unit")
        if "key_normalisation" in decl:
            _model.require_string(decl["key_normalisation"], f"{p}.key_normalisation", "key_normalisation")
    _model._string_array_structure(v["order"], f"{path}.order")
    _string_map(v["methods"], f"{path}.methods")
    steward = _model.require_object(v["steward"], f"{path}.steward", ("namespace", "process"))
    _model.require_string(steward["namespace"], f"{path}.steward.namespace", "namespace")
    _model.require_string(steward["process"], f"{path}.steward.process", "process")
    if "parent" in v:
        _model.require_string(v["parent"], f"{path}.parent", "parent")
    if "final" in v and v["final"] is not True:
        fail("E_SCHEMA", "final is true when present", f"{path}.final")
    for name in ("open", "maps", "inverse", "implements"):
        if name in v:
            _nonempty_strings(v[name], f"{path}.{name}")
    if "lookup" in v:
        _model.require_string(v["lookup"], f"{path}.lookup", "lookup")
    if "extent" in v:
        ext = v["extent"]
        if not isinstance(ext, dict) or not ext or not set(ext) <= set(_EXTENT_MEMBERS):
            fail("E_SCHEMA", "extent has exists, keys and from (at least one), each a function hash, or for from"
                 " a non-empty array of method names", f"{path}.extent")
        for name in ext:
            if name == "from":
                _nonempty_strings(ext[name], f"{path}.extent.from")
            else:
                _model.require_string(ext[name], f"{path}.extent.{name}", name)


def _string_map(v: Any, path: str) -> None:
    if not isinstance(v, dict):
        fail("E_SCHEMA", "expected an object", path)
    for name in v:
        _model.require_string(v[name], f"{path}.{name}", name)


def _nonempty_strings(v: Any, path: str) -> None:
    if not isinstance(v, list) or not v:
        fail("E_SCHEMA", "expected a non-empty array of strings", path)
    _model._string_array_structure(v, path)


# ---------------------------------------------------------------- step 2 of 16.1: canonical form


def _keys_canonical(keys: Dict[str, Any], path: str) -> None:
    if len(keys) > lx.LIMIT_ARGS:
        fail("E_CANON_LIMIT", f"more than {lx.LIMIT_ARGS} keys", path)
    for name in _model._sorted(keys):
        p = f"{path}.{name}"
        lx.check_arg_name(name, p)
        decl = keys[name]
        if "class" in decl:
            lx.check_function_name(decl["class"], f"{p}.class")
            continue
        t = decl["type"]
        if t not in _CLASS_KEY_TYPES:
            fail("E_CANON_TYPE", f"a class key is a boolean, date, instant, number or string, not {t!r}",
                 f"{p}.type")
        if t == "number":
            if "unit" not in decl:
                fail("E_CANON_UNIT", "a number key declares its unit", p)
            _units.check_unit(decl["unit"], {}, f"{p}.unit")
        elif "unit" in decl:
            fail("E_CANON_UNIT", "only number keys have a unit", f"{p}.unit")
        if t == "string":
            if "key_normalisation" not in decl:
                fail("E_CLASS_MEMBER", "a string key declares its key_normalisation (none is written 'none')", p)
            if decl["key_normalisation"] not in lx.CLASS_KEY_RULES:  # label_fold is a label's, never a key's (16.1)
                fail("E_CLASS_MEMBER", "key_normalisation is a rule of 16.4", f"{p}.key_normalisation")
        elif "key_normalisation" in decl:
            fail("E_CLASS_MEMBER", "only a string key has a key_normalisation", f"{p}.key_normalisation")


def _set_of(v: List[str], path: str) -> None:
    """Strictly ascending (E_CANON_SET)."""
    _model._set_order(v, path)


def _canonical(v: Dict[str, Any], path: str, check_refs: bool) -> None:
    keys, methods = v["keys"], v["methods"]
    _keys_canonical(keys, f"{path}.keys")
    order = v["order"]
    if len(set(order)) != len(order) or set(order) != set(keys):
        fail("E_CANON_SET", "order lists every key exactly once, and nothing else", f"{path}.order")
    for name in _model._sorted(methods):
        mp = f"{path}.methods.{name}"
        lx.check_name(name, mp)
        lx.check_hex(methods[name], 64, mp)
    steward = v["steward"]
    lx.check_namespace(steward["namespace"], f"{path}.steward.namespace")
    process = steward["process"]
    if not (process.startswith("https://") and len(process) <= lx.LIMIT_LICENCE_URL and _PRINTABLE.fullmatch(process[8:])):
        fail("E_CLASS_MEMBER", "the steward's process is an https URL (8.1)", f"{path}.steward.process")
    if "parent" in v:
        lx.check_hex(v["parent"], 64, f"{path}.parent")
    if "open" in v:
        if "final" not in v:
            fail("E_CLASS_MEMBER", "open is only with final", f"{path}.open")
        _set_of(v["open"], f"{path}.open")
        if check_refs:
            for name in v["open"]:
                if name not in methods:
                    fail("E_CLASS_MEMBER", f"open names {name!r}, which is no method", f"{path}.open")
    if "maps" in v:
        for i, m in enumerate(v["maps"]):
            if len(m) > lx.LIMIT_LICENCE_URL or not _MAP.fullmatch(m):
                fail("E_CLASS_MEMBER", "maps holds URIs: a scheme and printable ASCII, at most 512 characters",
                     f"{path}.maps[{i}]")
        _set_of(v["maps"], f"{path}.maps")
    if "inverse" in v:
        for attr in v["inverse"]:
            lx.check_name(attr, f"{path}.inverse")
        _set_of(v["inverse"], f"{path}.inverse")
        if check_refs:
            for attr in v["inverse"]:
                if f"by_{attr}" not in methods:
                    fail("E_CLASS_MEMBER", f"inverse {attr!r} needs the method by_{attr}", f"{path}.inverse")
    if "lookup" in v and check_refs and v["lookup"] not in methods:
        fail("E_CLASS_MEMBER", "lookup names a method of the class", f"{path}.lookup")
    if "extent" in v:
        for name in _model._sorted(v["extent"]):
            if name != "from":
                lx.check_hex(v["extent"][name], 64, f"{path}.extent.{name}")
        if "from" in v["extent"]:  # the class layer (16.1, provisional)
            p = f"{path}.extent.from"
            for m in v["extent"]["from"]:
                lx.check_name(m, p)
            _set_of(v["extent"]["from"], p)
            if "keys" in v["extent"]:
                fail("E_CLASS_MEMBER", "from and keys are two lists of the same objects", p)
            if check_refs:  # a class with a parent may name an inherited method: define looks at the flattened ones
                for m in v["extent"]["from"]:
                    if m not in methods:
                        fail("E_CLASS_MEMBER", f"from names a method of the class: {m!r}", p)
    if "implements" in v:
        for i, h in enumerate(v["implements"]):
            lx.check_hex(h, 64, f"{path}.implements[{i}]")
        _set_of(v["implements"], f"{path}.implements")


def validate_class(v: Any, path: str = "$", *, check_refs: bool = True) -> None:
    """A class descriptor (16.1): its structure over the whole descriptor (E_SCHEMA), then its members in 16.1's
    order. ``check_refs``: whether ``open``, ``inverse`` and ``lookup`` must name methods of the class (true for a
    flattened descriptor; define checks the written one before it has flattened the parent's methods in)."""
    _structure(v, path)
    _canonical(v, path, check_refs)


# ---------------------------------------------------------------- hashing and the public canonical form


def class_hash(descriptor: Any) -> str:
    """The class hash (16.1): SHA-256 of the canonical bytes of a flattened class descriptor, in lowercase hex.
    The descriptor is validated first; the class name is not part of it."""
    out: str = hashlib.sha256(jcs_bytes(_checked(descriptor))).hexdigest()
    return out


def _checked(descriptor: Any) -> Dict[str, Any]:
    d = load(descriptor)
    validate_class(d)
    out: Dict[str, Any] = d
    return out


def _hash_of(v: Any) -> str:
    out: str = hashlib.sha256(jcs_bytes(v)).hexdigest()
    return out


# ---------------------------------------------------------------- define (16.2)


@dataclass(frozen=True)
class ClassDefinition:
    """The result of :func:`define_class`: the flattened descriptor (a dict), its canonical bytes (JCS of the
    flattened descriptor) and the class hash (SHA-256 of the canonical bytes)."""

    flattened: Dict[str, Any]
    canonical: bytes
    class_hash: str


def _index_functions(functions: Iterable[Any]) -> Dict[str, Dict[str, Any]]:
    """The function descriptors supplied, by the hash of their JCS bytes (the function hash, when they are
    canonical). Each is checked where a method, an extent or an interface uses it."""
    out: Dict[str, Dict[str, Any]] = {}
    for f in functions:
        d = load(f)
        out[_hash_of(d)] = d
    return out


def _valid_function(fn: Dict[str, Any], code: str, what: str) -> Dict[str, Any]:
    """The function as a descriptor (7); one that is not is the code ``code`` at the use that found it."""
    try:
        _model.validate_function(fn)
    except DatumeshError:
        fail(code, f"{what} is not a function descriptor", what)
    return fn


def _index_classes(classes: Iterable[Any]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for c in classes:
        try:
            d = load(c)
            validate_class(d)
        except DatumeshError:
            continue
        out[_hash_of(d)] = d
    return out


def _owned(name: str, definer: str) -> bool:
    ns = name.rpartition("/")[0]
    return ns == definer or ns.startswith(definer + "/")


def _key_matches(decl: Dict[str, Any], arg: Dict[str, Any]) -> bool:
    """A method's argument carries the class key's declaration (16.2 step 6): the same type, the unit of a number,
    exactly the key's key_normalisation for a string (absent meaning none, D92), and for a class-typed key a string
    argument declaring that class."""
    if "class" in decl:
        return arg.get("type") == "string" and arg.get("classes") == [decl["class"]]
    if "classes" in arg or arg.get("type") != decl["type"]:
        return False
    if decl["type"] == "number":
        same_unit: bool = arg.get("unit") == decl.get("unit")
        return same_unit
    if decl["type"] == "string":
        same: bool = arg.get("key_normalisation", "none") == decl["key_normalisation"]
        return same
    return True


def _object_return(sig: Dict[str, Any]) -> Optional[List[str]]:
    """The class list of a returned object key ``{"type": "string", "classes": [...]}``, or None."""
    r = sig.get("returns")
    if isinstance(r, dict) and r.get("type") == "string" and "classes" in r:
        out: List[str] = r["classes"]
        return out
    return None


def _keys_of_method(name: str, flat: Dict[str, Any], parent: Optional[Dict[str, Any]]) -> List[str]:
    """The key names a method takes first (16.2 step 6): the parent's keys for a method the parent declared,
    overridden or not, else all of the class's keys."""
    if parent is not None and name in parent["methods"]:
        out: List[str] = parent["order"]
        return out
    out = flat["order"]
    return out


def _check_lookup(fn: Dict[str, Any], cls: str) -> None:
    sig = fn["signature"]
    args = sig["args"]
    label = args.get("label")
    ok = (sig.get("order") == ["label"] and list(args) == ["label"] and isinstance(label, dict)
          and label.get("type") == "string" and label.get("valid") is False and "classes" not in label
          and _object_return(sig) == [cls] and set(sig["returns"]) == {"type", "classes"})
    if not ok:
        fail("E_CLASS_MEMBER", "a lookup method takes exactly one string argument label and returns a key of this "
             "class", "lookup")


def _check_method(name: str, fn: Dict[str, Any], cls: str, flat: Dict[str, Any],
                  parent: Optional[Dict[str, Any]]) -> None:
    sig = fn["signature"]
    if "order" not in sig:
        fail("E_CLASS_METHOD", f"method {name!r} has no order", f"methods.{name}")
    keys = _keys_of_method(name, flat, parent)
    if sig["order"][:len(keys)] != keys:
        fail("E_CLASS_METHOD", f"method {name!r} takes the class keys first, in class order", f"methods.{name}")
    for k in keys:
        if not _key_matches(flat["keys"][k], sig["args"][k]):
            fail("E_CLASS_METHOD", f"method {name!r} declares key {k!r} as the class does", f"methods.{name}")
    classes = _object_return(sig)
    if name == "same_as" and (classes is None or cls in classes):
        fail("E_CLASS_METHOD", "same_as returns a key of another class", f"methods.{name}")
    if name.startswith("by_") and name[3:] in flat.get("inverse", []) and classes != [cls]:
        fail("E_CLASS_METHOD", f"{name} returns a key of this class", f"methods.{name}")


def _check_extent(fn: Dict[str, Any], flat: Dict[str, Any], key: str) -> None:
    """16.1: exists and keys take exactly the class keys, in class order, and return a boolean. Only the types of
    the keys are the class's: the rules of 16.4 bind methods (D92), not the extent's functions."""
    sig = fn["signature"]
    order = flat["order"]
    if sig.get("order") != order or set(sig["args"]) != set(order) or sig["returns"] != "boolean":
        fail("E_CLASS_MEMBER", f"extent {key} takes exactly the class keys, in order, and returns a boolean",
             f"extent.{key}")
    for k in order:
        decl = flat["keys"][k]
        if sig["args"][k].get("type") != ("string" if "class" in decl else decl["type"]):
            fail("E_CLASS_MEMBER", f"extent {key} declares key {k!r} with the class's type", f"extent.{key}")


def _check_interface(iface: Dict[str, Any], ih: str, fns: Dict[str, Dict[str, Any]], flat: Dict[str, Any],
                     parent: Optional[Dict[str, Any]]) -> None:
    if iface["keys"]:
        fail("E_CLASS_INTERFACE", "an interface is keyless", "implements")
    for m in _model._sorted(iface["methods"]):
        wanted = fns.get(iface["methods"][m])
        if wanted is None or m not in flat["methods"]:
            fail("E_CLASS_INTERFACE", f"the class has the interface's method {m!r} with its function", "implements")
        _valid_function(wanted, "E_CLASS_INTERFACE", f"interface method {m!r}")
        have = _valid_function(fns[flat["methods"][m]], "E_CLASS_INTERFACE", f"method {m!r}")["signature"]
        n = len(_keys_of_method(m, flat, parent))
        rest_order = have["order"][n:] if "order" in have else None
        rest_args = {k: v for k, v in have["args"].items() if k not in have.get("order", [])[:n]}
        wsig = wanted["signature"]
        if rest_order != wsig.get("order", []) or rest_args != wsig["args"] or have["returns"] != wsig["returns"]:
            fail("E_CLASS_INTERFACE", f"the method {m!r} has the interface's signature once the keys are taken away",
                 "implements")


def define_class(name: str, descriptor: Any, *, functions: Iterable[Any] = (), classes: Iterable[Any] = (),
                 definer: Optional[str] = None, generated: Iterable[str] = ()) -> ClassDefinition:
    """Define a class (SPEC 16.2): check it, flatten it onto its parent, check the flattened descriptor, and return
    the flattened descriptor, its canonical bytes and its class hash.

    ``name``: the class name (a full name, 2.3). ``descriptor``: the descriptor as its author writes it, a parsed
    object or JSON text (strict, 6.1). ``functions``: the function descriptors the methods use (dicts or JSON text),
    found by their function hashes; ``classes``: the flattened descriptors of the parent and of any interface,
    found by their class hashes. ``definer``: the namespace that defines the class; without one (``None``) there is
    no owner check. ``generated``: the names of the ``super_`` methods the caller made for this class (16.3, the class
    layer, provisional); any other method name of the class as written beginning with ``super_`` is ``E_CLASS_MEMBER``.

    Raises :class:`DatumeshError` with the first failure of 16.2's order (the codes of 10.2). Misuse (a name, a
    definer or a descriptor of the wrong Python type) raises TypeError.
    """
    if not isinstance(name, str):
        raise TypeError(f"name must be a str, not {type(name).__name__}")
    if definer is not None and not isinstance(definer, str):
        raise TypeError(f"definer must be a str, not {type(definer).__name__}")
    # 1. the name, and its owner
    lx.check_function_name(name, "name")
    if definer is not None and not _owned(name, definer):
        fail("E_CLASS_OWNER", f"{definer!r} defines classes under itself only", "name")
    # 2. the descriptor as written
    own = load(descriptor)
    if not isinstance(own, dict):
        fail("E_SCHEMA", "a class descriptor is an object", "$")
    validate_class(own, check_refs=False)
    made = set(generated)
    for m in _model._sorted(own["methods"]):  # 16.3: super_ names are define's own
        if m.startswith(RESERVED_PREFIX) and m not in made:
            fail("E_CLASS_MEMBER", f"{m!r}: names beginning with super_ are reserved for the methods define makes",
                 f"methods.{m}")
    fns = _index_functions(functions)
    cls = _index_classes(classes)
    # 3. the parent, and inheritance
    parent: Optional[Dict[str, Any]] = None
    if "parent" in own:
        parent = cls.get(own["parent"])
        if parent is None:
            fail("E_CLASS_PARENT", "the parent's class descriptor is not known", "parent")
        if set(own["keys"]) & set(parent["keys"]):
            fail("E_CLASS_INHERIT", "a subclass does not declare a parent's key again", "keys")
    # 4. overrides
    if parent is not None:
        for m in _model._sorted(own["methods"]):
            h = own["methods"][m]
            if m in parent["methods"] and parent["methods"][m] != h:
                if parent.get("final") and m not in parent.get("open", []):
                    fail("E_CLASS_FINAL", f"{m!r} is not open in the final parent", f"methods.{m}")
                pf, nf = fns.get(parent["methods"][m]), fns.get(h)
                if pf is not None and nf is not None and pf["signature"] != nf["signature"]:
                    fail("E_CLASS_OVERRIDE", f"{m!r} keeps the overridden method's signature", f"methods.{m}")
    flat = _flatten(own, parent)
    # 5. the flattened descriptor
    validate_class(flat)
    # 6. methods, in JCS order of names
    for m in _model._sorted(flat["methods"]):
        h = flat["methods"][m]
        fn = fns.get(h)
        if fn is None:
            fail("E_CLASS_METHOD", f"method {m!r} has no function descriptor for its hash", f"methods.{m}")
        if m == flat.get("lookup"):
            _check_lookup(fn, name)
            _valid_function(fn, "E_CLASS_MEMBER", f"lookup {m!r}")
        else:
            _check_method(m, _valid_function(fn, "E_CLASS_METHOD", f"method {m!r}"), name, flat, parent)
    # 7. extent functions
    for key in _ARG_EXTENT_NAMES:
        if key in flat.get("extent", {}):
            h = flat["extent"][key]
            if h not in fns:
                fail("E_CLASS_MEMBER", f"extent {key} has no function descriptor for its hash", f"extent.{key}")
            _check_extent(_valid_function(fns[h], "E_CLASS_MEMBER", f"extent {key}"), flat, key)
    for m in flat.get("extent", {}).get("from", []):  # the class layer (16.1): the methods its list is made from
        fn = fns.get(flat["methods"].get(m, ""))
        if fn is None or m == flat.get("lookup"):
            fail("E_CLASS_MEMBER", f"extent.from: {m!r} is a method of the class that is not the lookup", "extent.from")
        sig = _valid_function(fn, "E_CLASS_MEMBER", f"extent.from {m!r}")["signature"]
        if fn["code"]["lang"] != "stored" or sig.get("order") != flat["order"] \
                or not all(_key_matches(flat["keys"][k], sig["args"][k]) for k in flat["order"]):
            fail("E_CLASS_MEMBER", f"extent.from: {m!r} is a stored method that takes exactly the class keys",
                 "extent.from")
    # 8. interfaces
    for ih in flat.get("implements", []):
        iface = cls.get(ih)
        if iface is None:
            fail("E_CLASS_INTERFACE", "an implemented interface is not known", "implements")
        _check_interface(iface, ih, fns, flat, parent)
    canonical = jcs_bytes(flat)
    return ClassDefinition(flat, canonical, hashlib.sha256(canonical).hexdigest())


def _flatten(own: Dict[str, Any], parent: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The flattened descriptor (16.2 step 3): keys, order and methods from the parent and then the class's own;
    implements the union; the other members the class's own. Parent-less classes flatten to themselves."""
    flat: Dict[str, Any] = {}
    if parent is None:
        flat.update(own)
        return flat
    flat["keys"] = {**parent["keys"], **own["keys"]}
    flat["order"] = list(parent["order"]) + list(own["order"])
    # The parent's super_ methods stay the parent's (16.3, the class layer): each class makes its own.
    flat["methods"] = {**{m: h for m, h in parent["methods"].items() if not m.startswith(RESERVED_PREFIX)},
                       **own["methods"]}
    flat["steward"] = own["steward"]
    flat["parent"] = own["parent"]
    for name in OPTIONAL:
        if name in own and name not in ("parent", "implements"):
            flat[name] = own[name]
    implements = set(parent.get("implements", [])) | set(own.get("implements", []))
    if implements:
        flat["implements"] = sorted(implements)
    return flat


__all__: Tuple[str, ...] = ("ClassDefinition", "class_hash", "define_class", "validate_class")
