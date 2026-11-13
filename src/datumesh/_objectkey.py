"""Object keys (SPEC.md 16.5, spec-0.5.0): the key encoding of an object as one canonical string, its decoded form,
the object JSON, the object id and the short id. An object is never stored; its key encoding is a string value."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, Mapping, Tuple, Union

from . import _lexical as lx
from ._errors import DatumeshError, fail
from ._json import jcs_bytes

_NUMBER = re.compile(r"-?[0-9]+(?:\.[0-9]+)?")
_INSTANT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
#: The 1024-byte limit (16.5): the whole encoding, as UTF-8, and so every string value inside it.
_STRING_LIMIT = lx.LIMIT_STRING

Decoded = Dict[str, Any]


def _bad(detail: str, at: int) -> DatumeshError:
    return DatumeshError("E_KEY_ENCODING", f"{detail} (at character {at})")


class _Parser:
    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def end_of_value(self) -> None:
        if self.peek() not in (",", ")"):
            raise _bad("a value is followed by a comma or the closing parenthesis", self.i)

    def encoding(self) -> Decoded:
        """class-name "(" [ name ":" value *( "," name ":" value ) ] ")" with the names strictly ascending."""
        j = self.s.find("(", self.i)
        if j < 0:
            raise _bad("an object is a class name and its keys in parentheses", self.i)
        name = self.s[self.i:j]
        try:
            lx.check_function_name(name, None)
        except DatumeshError:
            raise _bad(f"{name!r} is not a full class name", self.i) from None
        self.i = j + 1
        keys: Dict[str, Any] = {}
        if self.peek() == ")":
            self.i += 1
            return {"class": name, "keys": keys}
        previous = None
        while True:
            k = self.s.find(":", self.i)
            if k < 0:
                raise _bad("a key is a name and a colon", self.i)
            arg = self.s[self.i:k]
            try:
                lx.check_arg_name(arg, None)
            except DatumeshError:
                raise _bad(f"{arg!r} is not an argument name", self.i) from None
            if previous is not None and not arg > previous:
                raise _bad("the names are strictly ascending, each once", self.i)
            self.i = k + 1
            keys[arg] = self.value()
            previous = arg
            c = self.peek()
            self.i += 1
            if c == ")":
                return {"class": name, "keys": keys}
            if c != ",":
                raise _bad("a key is followed by a comma or the closing parenthesis", self.i - 1)

    def value(self) -> Dict[str, Any]:
        s, i = self.s, self.i
        if self.peek() == '"':
            return self.string()
        for word, value in (("true", True), ("false", False)):
            if s.startswith(word, i) and s[i + len(word):i + len(word) + 1] in (",", ")"):
                self.i = i + len(word)
                return {"type": "boolean", "value": value}
        for pattern, kind, check in ((_INSTANT, "instant", lx.check_instant), (_DATE, "date", lx.check_date),
                                     (_NUMBER, "number", lx.check_number)):
            m = pattern.match(s, i)
            if m is not None and s[m.end():m.end() + 1] in (",", ")"):
                try:
                    check(m.group(), None)
                except DatumeshError:
                    raise _bad(f"not a canonical {kind}", i) from None
                self.i = m.end()
                return {"type": kind, "value": m.group()}
        return self.encoding()

    def string(self) -> Dict[str, Any]:
        s = self.s
        i = self.i + 1
        out = []
        while True:
            if i >= len(s):
                raise _bad("a string is closed by a double quote", self.i)
            ch = s[i]
            if ch == '"':
                if s[i + 1:i + 2] == '"':
                    out.append('"')
                    i += 2
                    continue
                break
            out.append(ch)
            i += 1
        value = "".join(out)
        try:
            lx.check_text(value, None, _STRING_LIMIT)
        except DatumeshError:
            raise _bad("a string is canonical (3.5) and at most 1024 bytes", self.i) from None
        self.i = i + 1
        self.end_of_value()
        return {"type": "string", "value": value}


def parse_key(text: str) -> Decoded:
    """Decode an object's key encoding (16.5): ``{"class": <class name>, "keys": {name: <typed scalar> or nested
    decoded object}}``. Anything that is not exactly the canonical encoding of what it decodes to is E_KEY_ENCODING.
    A text that is not a string is a TypeError."""
    if not isinstance(text, str):
        raise TypeError(f"the key encoding is a str, not {type(text).__name__}")
    if len(text.encode("utf-8", "surrogatepass")) > _STRING_LIMIT:
        raise _bad(f"the encoding is longer than {_STRING_LIMIT} bytes", 0)
    p = _Parser(text)
    out = p.encoding()
    if p.i != len(text):
        raise _bad("text follows the object", p.i)
    return out


def _format_value(v: Mapping[str, Any]) -> str:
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


def format_key(decoded: Mapping[str, Any]) -> str:
    """The key encoding of a decoded object (the inverse of :func:`parse_key`): names in ascending order."""
    keys = decoded["keys"]
    body = ",".join(f"{n}:{_format_value(keys[n])}" for n in sorted(keys))
    return f"{decoded['class']}({body})"


def _decoded(key: Union[str, Mapping[str, Any]]) -> Decoded:
    if isinstance(key, str):
        return parse_key(key)
    if isinstance(key, Mapping):
        out: Decoded = dict(key)
        return out
    raise TypeError(f"the key is a key encoding (str) or its decoded form (a dict), not {type(key).__name__}")


def _class_hash_arg(class_hash: Any) -> str:
    if not isinstance(class_hash, str):
        raise TypeError(f"class_hash is a str, not {type(class_hash).__name__}")
    lx.check_hex(class_hash, 64, "class_hash")
    return class_hash


def _typed_scalar(v: Any) -> Dict[str, Any]:
    """A key's value in the object JSON (16.5): a typed scalar. A class-typed key is the typed string scalar of its
    own key encoding, never a nested object."""
    if isinstance(v, Mapping) and "class" in v:
        return {"type": "string", "value": format_key(v)}
    out: Dict[str, Any] = dict(v)
    return out


def object_json(key: Union[str, Mapping[str, Any]], class_hash: str) -> bytes:
    """The object JSON (16.5): JCS of ``{"class", "class_hash", "keys"}``, every key bound and every value a typed
    scalar (a class-typed key as its encoding, a string). ``key`` is a key encoding or its decoded form;
    ``class_hash`` 64 lowercase hex digits (E_CANON_HEX)."""
    d = _decoded(key)
    h = _class_hash_arg(class_hash)
    keys = {n: _typed_scalar(v) for n, v in d["keys"].items()}
    return jcs_bytes({"class": d["class"], "class_hash": h, "keys": keys})


def object_id(key: Union[str, Mapping[str, Any]], class_hash: str) -> str:
    """The object id (16.5): SHA-256 of the object JSON, in lowercase hex."""
    out: str = hashlib.sha256(object_json(key, class_hash)).hexdigest()
    return out


def short_id(identifier: str) -> str:
    """The short id (16.8): the first 12 hex digits of a 64-digit cell or object id. Any other text is E_CANON_HEX."""
    if not isinstance(identifier, str):
        raise TypeError(f"identifier is a str, not {type(identifier).__name__}")
    lx.check_hex(identifier, 64, "identifier")
    return identifier[:12]


__all__: Tuple[str, ...] = ("format_key", "object_id", "object_json", "parse_key", "short_id")
