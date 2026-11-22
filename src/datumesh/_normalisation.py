"""Key normalisation (SPEC.md 16.4, spec-0.5.0): a pure check of a string key value under one rule of the closed
list. A value that is not canonical is rejected, never repaired."""

from __future__ import annotations

import re
from typing import Callable, Dict

from . import _lexical as lx
from ._casefold15 import CASEFOLD
from ._errors import fail
from ._unicode import is_space_or_format, nfc

_ARABIC_BAD = frozenset(
    list(range(0x0610, 0x061B)) + list(range(0x064B, 0x0660)) + [0x0670] + list(range(0x06D6, 0x06DD))
    + list(range(0x06DF, 0x06E9)) + list(range(0x06EA, 0x06EE)) + [0x0640])
_HEBREW_KEEP = frozenset((0x05BE, 0x05C0, 0x05C3, 0x05C6))
_HEBREW_BAD = frozenset(cp for cp in range(0x0591, 0x05C8) if cp not in _HEBREW_KEEP)


def _upper_ascii(text: str) -> bool:
    return all(0x21 <= ord(ch) <= 0x7E and not ("a" <= ch <= "z") for ch in text)


def _nfc_strict(text: str) -> bool:
    """No format character (Cf) and no White_Space character other than U+0020; no leading, trailing or repeated
    U+0020. The controls and U+0085 are 3.5's (checked before), so only the Unicode spaces are left here."""
    if text.startswith(" ") or text.endswith(" ") or "  " in text:
        return False
    for ch in text:
        cp = ord(ch)
        if cp != 0x20 and is_space_or_format(cp):
            return False
    return True


def _arabic_skeleton(text: str) -> bool:
    return not any(ord(ch) in _ARABIC_BAD for ch in text)


def _hebrew_consonantal(text: str) -> bool:
    return not any(ord(ch) in _HEBREW_BAD for ch in text)


def _greek_unaccented(text: str) -> bool:
    from ._unicode import _decompose  # the package's own decomposition (Unicode 15.1), as NFD

    return not any(0x0300 <= cp <= 0x036F for cp in _decompose(text))


#: The White_Space characters of Unicode 15.1 that a label's fold collapses (16.4 label_fold), with the ASCII ones.
_WHITE_RUN = re.compile("[\t\n\x0b\x0c\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+")


def _casefold(text: str) -> str:
    """Full case folding under Unicode 15.1 (the table of :mod:`._casefold15`), not the runtime's casefold."""
    out = []
    for ch in text:
        folded = CASEFOLD.get(ord(ch))
        out.append(ch if folded is None else "".join(chr(c) for c in folded))
    return "".join(out)


def fold_label(text: str) -> str:
    """The folding of a label (16.4, K8): Unicode default case folding, then NFC, each run of White_Space one U+0020,
    and no leading or trailing U+0020. A request's label is folded by the mesh (16.7); a stored one is canonical when
    it equals its own folding. Not for keys, which are refused and never repaired."""
    return _WHITE_RUN.sub(" ", nfc(_casefold(text))).strip(" ")


def _label_fold(text: str) -> bool:
    return fold_label(text) == text


_RULES: Dict[str, Callable[[str], bool]] = {
    "label_fold": _label_fold,
    "upper_ascii": _upper_ascii,
    "nfc_strict": _nfc_strict,
    "arabic_skeleton": _arabic_skeleton,
    "hebrew_consonantal": _hebrew_consonantal,
    "greek_unaccented": _greek_unaccented,
}


def check_key_normalisation(rule: str, text: str) -> None:
    """SPEC 16.4: raise ``DatumeshError("E_KEY_NORMALISATION")`` unless ``text`` is canonical under ``rule``.

    The value is first a string value (3.5) under every rule, with 3.5's codes (``E_CANON_STRING``,
    ``E_CANON_LIMIT``). ``none`` then accepts any such string, the empty string included. Every other rule
    rejects the empty string, then its own characters. An unknown rule is a ValueError and a rule or text that is
    not a string a TypeError: misuse of the function, not an ``E_*`` code.
    """
    if not isinstance(rule, str):
        raise TypeError(f"rule must be a str, not {type(rule).__name__}")
    if not isinstance(text, str):
        raise TypeError(f"text must be a str, not {type(text).__name__}")
    if rule not in lx.KEY_NORMALISATIONS:
        raise ValueError(f"unknown key normalisation {rule!r}: one of {', '.join(lx.KEY_NORMALISATIONS)}")
    lx.check_string(text, None)  # 3.5 first, whatever the rule (16.4)
    if rule == "none":
        return
    if text == "":
        fail("E_KEY_NORMALISATION", f"not canonical under {rule}: the empty string", None)
    if not _RULES[rule](text):
        fail("E_KEY_NORMALISATION", f"not canonical under {rule}", None)
