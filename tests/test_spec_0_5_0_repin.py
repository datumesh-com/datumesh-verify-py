"""The re-pin of spec-0.5.0 from 7bed002 to 6d5633e (CONTRACT-0.5.0-libs-repin.md), points 1-8. No vector of the
spec changed; 40 are new, and eight points of the text say one thing where it had been open. Each test class
below is one point; the expected codes come from the spec text at 6d5633e (SPEC.md 5.5, 5.8, 7, 10.2, 11,
16.1, 16.4, 16.5, 16.8), and the new vectors cross-check them (tools/canon.py was run, as a black box, on the
hand-built cases that no vector poses).

New API, additive (IMPL-NOTES-0.5.0.md, "Re-pin to 6d5633e"): ``check_describe(answer, classes, functions=None)``
takes the method functions' descriptors the caller holds (the third argument, also ``functions=``).
"""

from __future__ import annotations

import copy
import json
import unicodedata
import unittest
from typing import Any, Dict, List, Optional, Tuple

from util import env_keys, vectors_of

import datumesh
import test_spec_0_5_0 as base
from test_spec_0_5_0 import REQ, check_table, code_of, env_code, jcs_text, mutated, refresh, sha, vector

CLASS_CODES = tuple(c for c in datumesh.ERROR_CODES if c.startswith("E_CLASS_"))
#: The codes an `error` envelope may not carry (5.5): exactly these, and no other code of 10.2 (6d5633e).
NOT_IN_ERROR = ("E_ENVELOPE", "E_DESCRIBE", "E_JOB_UNKNOWN", "E_SLICE_AT_CELL", "E_NAME_UNBOUND",
                "E_SHORT_ID_AMBIGUOUS", "E_KEY_NORMALISATION", "E_KEY_ENCODING", "E_UNROOTED_INPUT",
                "E_NAMESPACE_SUSPENDED", "E_WHATIF_UNSUPPORTED", "E_WHATIF_NO_SOLUTION") + CLASS_CODES + (  # 0.6.0 (5.9)
    "E_LISTED_ELSEWHERE", "E_KEY_NOT_HELD")  # spec-0.7.1 (5.5): a not_covered code, and a convenience-route code


# ---------------------------------------------------------------------------------------------------------------
# 1. E_KEY_NORMALISATION and E_KEY_ENCODING are bad_request codes (5.5, 5.8, 10.2); the exact list for `error`

class RequestCodesTest(unittest.TestCase):
    def test_the_eight_class_codes(self) -> None:
        self.assertEqual(len(CLASS_CODES), 8)

    def test_key_codes_in_a_bad_request(self) -> None:
        for code in ("E_KEY_NORMALISATION", "E_KEY_ENCODING"):
            with self.subTest(code):
                res = datumesh.check_envelope(400, json.dumps({"outcome": "bad_request", "error": code}), [], REQ)
                self.assertTrue(res.ok, res)
                self.assertEqual((res.outcome, res.error), ("bad_request", code))
                # a bad_request is 400, and the code is not for the other outcomes
                self.assertEqual(env_code({"outcome": "bad_request", "error": code}, 500), "E_ENVELOPE")
                self.assertEqual(env_code({"outcome": "bad_request", "error": code}, 404), "E_ENVELOPE")
                self.assertEqual(env_code({"outcome": "not_covered", "error": code}, 404), "E_ENVELOPE")

    def test_key_codes_are_never_in_an_error_envelope(self) -> None:
        for code in ("E_KEY_NORMALISATION", "E_KEY_ENCODING"):
            with self.subTest(code):
                self.assertEqual(env_code({"outcome": "error", "error": code}, 500), "E_ENVELOPE")

    def test_older_bad_request_codes_stay(self) -> None:
        for code in ("E_PARSE_URI", "E_SLICE_AT_CELL", "E_SHORT_ID_AMBIGUOUS"):
            with self.subTest(code):
                self.assertEqual(env_code({"outcome": "bad_request", "error": code}, 400), "OK")

    def test_the_vectors(self) -> None:
        ids = ("envelope/bad-request-key-encoding", "envelope/bad-request-key-normalisation",
               "invalid/envelope-key-encoding-in-error", "invalid/envelope-key-normalisation-in-error")
        for vid in ids:
            v = vector(vid)
            with self.subTest(vid):
                res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
                self.assertEqual((res.ok, res.code), (v["valid"], "OK" if v["valid"] else v["error"]))


class ErrorEnvelopeCodesTest(unittest.TestCase):
    """2: an `error` envelope may carry any code of 10.2 except exactly the listed ones."""

    def test_the_refused_codes(self) -> None:
        for code in NOT_IN_ERROR:
            with self.subTest(code):
                self.assertEqual(env_code({"outcome": "error", "error": code}, 500), "E_ENVELOPE")

    def test_every_other_code_that_has_no_other_rule_is_allowed(self) -> None:
        # E_FOREIGN_UNAVAILABLE has its own rule (502 and a detail) and is left out; the rest of 10.2 is allowed
        for code in datumesh.ERROR_CODES:
            if code in NOT_IN_ERROR or code == "E_FOREIGN_UNAVAILABLE":
                continue
            with self.subTest(code):
                self.assertEqual(env_code({"outcome": "error", "error": code}, 500), "OK")

    def test_the_vectors(self) -> None:
        for vid in ("invalid/envelope-class-code-in-error", "invalid/envelope-describe-in-error"):
            v = vector(vid)
            with self.subTest(vid):
                res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
                self.assertEqual((res.ok, res.code), (False, "E_ENVELOPE"))


# ---------------------------------------------------------------------------------------------------------------
# 3. 16.4: every rule first checks the value as a string value by 3.5

#: Unicode 15.1 White_Space other than U+0020 that 3.5 lets through: nfc_strict refuses them itself.
NFC_STRICT_SPACES = [" ", " "] + [chr(c) for c in range(0x2002, 0x200B)] + [
    " ", " ", " ", " ", "　"]
#: White_Space that 3.5 refuses first: the controls, and U+2000 and U+2001, which are not NFC.
REFUSED_BY_3_5 = [chr(c) for c in range(0x09, 0x0E)] + ["\u0085", " ", " "]


class KeyValueIsAStringFirstTest(unittest.TestCase):
    def check(self, rule: str, text: str) -> Optional[str]:
        return code_of(datumesh.check_key_normalisation, rule, text)

    def test_controls_are_e_canon_string_under_every_rule(self) -> None:
        for rule in datumesh.KEY_NORMALISATIONS:
            for label, text in (("tab", "a\tb"), ("line feed", "a\nb"), ("NUL", "a\x00b"), ("DEL", "a\x7fb"),
                                ("C1", "a\x85b"), ("carriage return", "a\rb")):
                with self.subTest(rule=rule, text=label):
                    self.assertEqual(self.check(rule, text), "E_CANON_STRING")

    def test_not_nfc_is_e_canon_string_under_every_rule(self) -> None:
        for rule in datumesh.KEY_NORMALISATIONS:
            for text in ("é", "ä", "Å"):  # the last is Angstrom, whose NFC is U+00C5
                with self.subTest(rule=rule, text=text):
                    self.assertFalse(unicodedata.is_normalized("NFC", text))
                    self.assertEqual(self.check(rule, text), "E_CANON_STRING")

    def test_unassigned_is_e_canon_string_under_every_rule(self) -> None:
        for rule in datumesh.KEY_NORMALISATIONS:
            with self.subTest(rule=rule):
                self.assertEqual(self.check(rule, "a͸b"), "E_CANON_STRING")  # U+0378: unassigned in 15.1

    def test_too_long_is_e_canon_limit_under_every_rule(self) -> None:
        for rule in datumesh.KEY_NORMALISATIONS:
            with self.subTest(rule=rule):
                self.assertEqual(self.check(rule, "A" * 1025), "E_CANON_LIMIT")
                self.assertEqual(self.check(rule, "É" * 513), "E_CANON_LIMIT")  # 1026 bytes
        self.assertIsNone(self.check("none", "A" * 1024))
        self.assertIsNone(self.check("upper_ascii", "A" * 1024))

    def test_string_checks_come_before_the_rule(self) -> None:
        # an empty-rule fault and a 3.5 fault together: 3.5's code (`eur\t` is neither upper_ascii nor a string)
        self.assertEqual(self.check("upper_ascii", "eur\t"), "E_CANON_STRING")
        self.assertEqual(self.check("upper_ascii", "eur"), "E_KEY_NORMALISATION")
        self.assertEqual(self.check("nfc_strict", "a  b\t"), "E_CANON_STRING")

    def test_none_accepts_the_empty_string_and_any_string_valid_by_3_5(self) -> None:
        for text in ("", " ", "  x  ", " ", "​", " ", "a b", "UPPER lower", "א", "\U0001f600"):
            with self.subTest(text=text):
                self.assertIsNone(self.check("none", text))

    def test_every_other_rule_rejects_the_empty_string(self) -> None:
        for rule in datumesh.KEY_NORMALISATIONS:
            if rule != "none":
                with self.subTest(rule):
                    self.assertEqual(self.check(rule, ""), "E_KEY_NORMALISATION")

    def test_nfc_strict_refuses_the_white_space_characters(self) -> None:
        for ch in NFC_STRICT_SPACES:
            for text in (f"a{ch}b", f"{ch}a", f"a{ch}", ch):
                with self.subTest(char=f"U+{ord(ch):04X}", text=text):
                    self.assertEqual(self.check("nfc_strict", text), "E_KEY_NORMALISATION")

    def test_nfc_strict_white_space_that_3_5_refuses_first(self) -> None:
        for ch in REFUSED_BY_3_5:
            with self.subTest(char=f"U+{ord(ch):04X}"):
                self.assertEqual(self.check("nfc_strict", f"a{ch}b"), "E_CANON_STRING")

    def test_nfc_strict_u0020_stays_but_not_leading_trailing_or_repeated(self) -> None:
        self.assertIsNone(self.check("nfc_strict", "a b c"))
        for text in (" a", "a ", "a  b", " "):
            with self.subTest(text=text):
                self.assertEqual(self.check("nfc_strict", text), "E_KEY_NORMALISATION")

    def test_nfc_strict_other_unicode_still_fine(self) -> None:
        for text in ("אב", "ü", "\U0001f600", "a·b", "a-b", "a‐b"):
            with self.subTest(text=text):
                self.assertIsNone(self.check("nfc_strict", text))

    def test_nfc_strict_format_characters(self) -> None:
        for ch in ("­", "​", "‍", "﻿", "⁠"):
            with self.subTest(char=f"U+{ord(ch):04X}"):
                self.assertEqual(self.check("nfc_strict", f"a{ch}b"), "E_KEY_NORMALISATION")

    def test_the_old_table_rows_that_changed(self) -> None:
        for rule, text, _ in base.CANON_STRING_ROWS:
            with self.subTest(rule=rule, text=ascii(text)):
                self.assertEqual(self.check(rule, text), "E_CANON_STRING")

    def test_the_new_vectors(self) -> None:
        ids = {"normalisation/none-empty": None,
               "invalid/normalisation-none-tab": "E_CANON_STRING",
               "invalid/normalisation-none-newline": "E_CANON_STRING",
               "invalid/normalisation-none-nul": "E_CANON_STRING",
               "invalid/normalisation-none-nfd": "E_CANON_STRING",
               "invalid/normalisation-nfc-strict-nbsp": "E_KEY_NORMALISATION",
               "invalid/normalisation-upper-ascii-empty": "E_KEY_NORMALISATION"}
        for vid, code in ids.items():
            v = vector(vid)
            with self.subTest(vid):
                self.assertEqual(v.get("error"), code)
                self.assertEqual(self.check(v["rule"], v["text"]), code)

    def test_key_vectors_with_3_5_codes(self) -> None:
        # key-string-control and key-string-nfd: in an encoding, a failure to decode (point 7)
        for vid in ("invalid/key-string-control", "invalid/key-string-nfd"):
            with self.subTest(vid):
                self.assertEqual(code_of(datumesh.parse_key, vector(vid)["input"]), "E_KEY_ENCODING")


# ---------------------------------------------------------------------------------------------------------------
# 4. An unknown rule; an empty `classes`

class UnknownRuleTest(unittest.TestCase):
    def test_class_key_unknown_rule_is_e_class_member(self) -> None:
        for rule in ("lower_ascii", "UPPER_ASCII", "", "upper-ascii", " none", "None"):
            with self.subTest(rule=rule):
                d = base.cdesc(keys={"k": {"type": "string", "key_normalisation": rule}}, order=["k"])
                self.assertEqual(base.class_code(d), "E_CLASS_MEMBER")

    def test_class_key_none_is_a_rule(self) -> None:
        d = base.cdesc(keys={"k": {"type": "string", "key_normalisation": "none"}}, order=["k"])
        self.assertIsNone(base.class_code(d))

    def test_function_argument_unknown_rule_is_e_schema(self) -> None:
        for rule in ("lower_ascii", "UPPER_ASCII", "", "upper-ascii", "none", "NONE"):
            with self.subTest(rule=rule):
                self.assertEqual(base.fn_code({"k": base.s_arg(key_normalisation=rule)}), "E_SCHEMA")

    def test_structure_first_on_any_type(self) -> None:
        for decl in (base.UNIT1, base.D_VALID, {"type": "boolean", "valid": False},
                     {"type": "instant", "valid": True}, base.s_arg(classes=[base.CLASS_A])):
            for rule in ("none", "lower_ascii"):
                with self.subTest(decl=decl, rule=rule):
                    self.assertEqual(base.fn_code({"k": dict(decl, key_normalisation=rule)}), "E_SCHEMA")

    def test_a_real_rule_on_a_declaration_that_may_not_carry_one_is_e_canon_type(self) -> None:
        for decl in (base.UNIT1, base.D_VALID, {"type": "boolean", "valid": False}, {"type": "instant", "valid": True},
                     base.s_arg(classes=[base.CLASS_A])):
            for rule in base.RULES:
                with self.subTest(decl=decl, rule=rule):
                    self.assertEqual(base.fn_code({"k": dict(decl, key_normalisation=rule)}), "E_CANON_TYPE")

    def test_empty_classes_is_e_canon_set(self) -> None:
        self.assertEqual(base.fn_code({"k": base.s_arg(classes=[])}), "E_CANON_SET")
        self.assertEqual(base.fn_code({}, {"type": "string", "classes": []}), "E_CANON_SET")
        self.assertEqual(base.fn_code({"k": {"type": "string", "valid": True, "classes": []}}), "E_CANON_SET")

    def test_the_vectors(self) -> None:
        ids = ("invalid/function-classes-empty", "invalid/function-key-normalisation-none-number",
               "invalid/function-key-normalisation-unknown", "invalid/function-returns-classes-empty",
               "invalid/class-lookup-keys-only")
        for vid in ids:
            v = vector(vid)
            with self.subTest(vid):
                if v["kind"] == "function":
                    self.assertEqual(code_of(datumesh.canonicalize, v["input"], "function"), v["error"])
                else:
                    env = v["env"]
                    self.assertEqual(code_of(datumesh.define_class, v["name"], v["input"],
                                             functions=env["functions"], classes=env["classes"],
                                             definer=env["definer"]), v["error"])


# ---------------------------------------------------------------------------------------------------------------
# 5. The describe check: six steps (16.8)

FX = "rates.example.org/fx_pair"
CLASS_FUNCTIONS = vector("describe/class-functions")
GOOD_SAME_AS = ['bible.example.org/passage(osis:"Gen.1.1")', 'bible.example.org/passage(osis:"Gen.1.2")']


def cf_answer() -> Dict[str, Any]:
    out: Dict[str, Any] = json.loads(CLASS_FUNCTIONS["input"])
    return out


def describe(answer: Any, held: Any, functions: Any = None) -> Any:
    text = answer if isinstance(answer, (str, bytes)) else json.dumps(answer)
    if functions is None:
        return datumesh.check_describe(text, held)
    return datumesh.check_describe(text, held, functions)


def describe_ok(answer: Any, held: Any, functions: Any = None) -> bool:
    return bool(describe(answer, held, functions).ok)


def fn_hash_of(fd: Any) -> str:
    return str(datumesh.function_hash(fd))


class DescribeStepsTest(unittest.TestCase):
    def test_1_parse_codes_are_their_own(self) -> None:
        for text, code in (("{", "E_PARSE_JSON"), ('{"kind":"class","kind":"class"}', "E_PARSE_DUPLICATE_KEY"),
                           ('{"a":{"b":1,"b":2}}', "E_PARSE_DUPLICATE_KEY")):
            for held in ({}, base.HELD):
                with self.subTest(text=text, held=bool(held)):
                    res = datumesh.check_describe(text, held)
                    self.assertEqual((res.ok, res.code), (False, code))

    def test_1_parse_vectors(self) -> None:
        for vid in ("invalid/describe-not-json", "invalid/describe-duplicate-member"):
            v = vector(vid)
            with self.subTest(vid):
                res = datumesh.check_describe(v["input"], v["classes"])
                self.assertEqual((res.ok, res.code), (False, v["error"]))
                self.assertNotEqual(v["error"], "E_DESCRIBE") if vid.endswith("member") else None

    def test_2_shape_a_member_of_the_wrong_json_type_is_e_describe_and_never_a_crash(self) -> None:
        wrong = (True, 1, None, [], {}, 1.5)
        a = base.class_answer()
        method = next(iter(a["methods"]))
        class_paths = [("class",), ("class_hash",), ("descriptor",), ("methods",), ("methods", method),
                       ("methods", method, "fn"), ("methods", method, "fn_hash"), ("methods", method, "args"), ("kind",)]
        o = base.object_answer()
        object_paths = [("object",), ("object_id",), ("short_id",), ("call",), ("methods",), ("methods", 0),
                        ("same_as",), ("same_as", 0), ("object", "class"), ("object", "class_hash"),
                        ("object", "keys")]
        for answer, paths in ((a, class_paths), (o, object_paths)):
            for path in paths:
                for value in wrong:
                    if value == answer_at(answer, path) or (path[-1] == "args" and value == {}):
                        continue
                    with self.subTest(kind=answer["kind"], path=path, value=value):
                        res = datumesh.check_describe(json.dumps(mutated(answer, path, value)), base.HELD)
                        self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_2_description_is_1_to_1024_bytes_valid_by_3_5(self) -> None:
        a = base.class_answer()
        method = next(iter(a["methods"]))
        table: List[Tuple[Any, ...]] = [
            ("empty", "", "E_DESCRIBE"), ("one byte", "x", None), ("1024 bytes", "x" * 1024, None),
            ("1025 bytes", "x" * 1025, "E_DESCRIBE"), ("512 two-byte letters", "é" * 512, None),
            ("513 two-byte letters", "é" * 513, "E_DESCRIBE"), ("a tab", "a\tb", "E_DESCRIBE"),
            ("a line feed", "a\nb", "E_DESCRIBE"), ("not NFC", "é", "E_DESCRIBE"),
            ("unassigned", "͸", "E_DESCRIBE"), ("not a string", 1, "E_DESCRIBE"),
        ]
        for label, value, expected in table:
            with self.subTest(label):
                res = datumesh.check_describe(json.dumps(mutated(a, ("methods", method, "description"), value)),
                                              base.HELD)
                self.assertEqual(None if res.ok else res.code, expected)

    def test_2_description_empty_vector(self) -> None:
        v = vector("invalid/describe-description-empty")
        res = datumesh.check_describe(v["input"], v["classes"])
        self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_2_same_as_is_ascending_unique_and_not_empty(self) -> None:
        o = base.object_answer()
        a, b = GOOD_SAME_AS
        table: List[Tuple[Any, ...]] = [
            ("one", [a], None), ("two, ascending", [a, b], None),
            ("two, descending", [b, a], "E_DESCRIBE"), ("repeated", [a, a], "E_DESCRIBE"),
            ("repeated after another", [a, b, a], "E_DESCRIBE"), ("empty", [], "E_DESCRIBE"),
        ]
        for label, value, expected in table:
            with self.subTest(label):
                res = datumesh.check_describe(json.dumps(mutated(o, ("same_as",), value)), base.HELD)
                self.assertEqual(None if res.ok else res.code, expected)
                res = datumesh.check_describe(json.dumps(mutated(o, ("same_as",), value)), {})  # holding nothing
                self.assertEqual(None if res.ok else res.code, expected)

    def test_2_same_as_vectors(self) -> None:
        for vid in ("invalid/describe-same-as-duplicate", "invalid/describe-same-as-unsorted"):
            v = vector(vid)
            with self.subTest(vid):
                res = datumesh.check_describe(v["input"], v["classes"])
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_2_object_methods_are_ascending_and_unique(self) -> None:
        o = base.object_answer()
        for label, value in (("descending", ["text", "next", "consonantal"]),
                             ("repeated", ["consonantal", "consonantal", "next", "text"])):
            with self.subTest(label):
                self.assertFalse(describe_ok(mutated(o, ("methods",), value), {}))

    def test_3_consistency_needs_nothing_held(self) -> None:
        a, o = base.class_answer(), base.object_answer()
        self.assertTrue(describe_ok(a, {}) and describe_ok(o, {}))
        method = next(iter(a["methods"]))
        for label, answer in (
                ("a class hash that is not the descriptor's", mutated(a, ("class_hash",), "ab" * 32)),
                ("an fn_hash that is not the descriptor's", mutated(a, ("methods", method, "fn_hash"), "ab" * 32)),
                ("an fn that is not <class>/<method>", mutated(a, ("methods", method, "fn"), FX + "/other")),
                ("an object id that is not the object's", mutated(o, ("object_id",), "ab" * 32)),
                ("a short id that is not the id's", mutated(o, ("short_id",), "0" * 12)),
                ("a call that is not the object's", mutated(o, ("call",), "x.example.org/c()"))):
            with self.subTest(label):
                self.assertFalse(describe_ok(answer, {}))

    def test_4_the_held_class_is_found_by_class_hash_never_by_name(self) -> None:
        a = base.class_answer()
        h = a["class_hash"]
        held = base.HELD[a["class"]]
        # held under a name that is not the answer's: still the held class (its descriptor matches)
        self.assertTrue(describe_ok(a, {"x.example.org/other": held}))
        # an answer for another version of the class: the held class of the same name is not the held class
        other = copy.deepcopy(held)
        other["order"] = list(reversed(other["order"]))
        self.assertNotEqual(datumesh.class_hash(other), h)
        self.assertTrue(describe_ok(a, {a["class"]: other}))
        # the held descriptors' keys are not names to compare with: an empty or odd name does no harm
        self.assertTrue(describe_ok(a, {"": held}))

    def test_4_an_object_is_compared_with_the_class_of_its_hash_not_its_name(self) -> None:
        o = base.object_answer()
        bad = refresh(mutated(o, ("object", "keys", "verse")))  # a key fewer than the class has
        h = o["object"]["class_hash"]
        verse = base.HELD[base.VERSE]
        self.assertEqual(datumesh.class_hash(verse), h)
        # held under another name: found by hash, so the missing key is found
        self.assertFalse(describe_ok(bad, {"x.example.org/other": verse}))
        # a class of the answer's own name but another hash is not it: nothing to compare with
        other = copy.deepcopy(verse)
        other["keys"] = dict(other["keys"], extra={"type": "boolean"})
        other["order"] = sorted(other["keys"])
        self.assertNotEqual(datumesh.class_hash(other), h)
        self.assertTrue(describe_ok(bad, {base.VERSE: other}))
        # the object names a hash that nothing held has: only its internal consistency is checked
        stranger = refresh(mutated(bad, ("object", "class_hash"), "ab" * 32))
        self.assertTrue(describe_ok(stranger, base.HELD))
        self.assertTrue(describe_ok(stranger, {base.VERSE: verse}))

    def test_4_not_held_vector(self) -> None:
        v = vector("describe/object-not-held")
        res = datumesh.check_describe(v["input"], v["classes"])
        self.assertEqual((res.ok, res.code), (True, "OK"))

    def test_5_an_object_against_the_held_class(self) -> None:
        o = base.object_answer()
        # a key's name, type and normalisation, and the methods, with the class held
        for label, answer in (
                ("a key fewer", refresh(mutated(o, ("object", "keys", "verse")))),
                ("a key more", refresh(mutated(o, ("object", "keys", "extra"), {"type": "boolean", "value": True}))),
                ("a key of the wrong type", refresh(mutated(o, ("object", "keys", "chapter"),
                                                           {"type": "string", "value": "1"}))),
                ("methods that are not the class's", mutated(o, ("methods",), ["consonantal", "next"]))):
            with self.subTest(label):
                self.assertFalse(describe_ok(answer, base.HELD))

    def test_5_a_string_key_is_canonical_under_its_normalisation(self) -> None:
        name = FX
        h = datumesh.class_hash(base.HELD[name])
        methods = sorted(base.HELD[name]["methods"])

        def answer(key: str) -> Dict[str, Any]:
            oid = datumesh.object_id(key, h)
            return {"kind": "object", "object": json.loads(datumesh.object_json(key, h)), "object_id": oid,
                    "short_id": oid[:12], "methods": methods,
                    "call": name + "(" + ", ".join(
                        f"{k}: " + json.dumps(v["value"]) for k, v in sorted(datumesh.parse_key(key)["keys"].items())
                    ) + ")"}

        self.assertTrue(describe_ok(answer(name + '(base:"EUR",quote:"USD")'), base.HELD))
        self.assertFalse(describe_ok(answer(name + '(base:"eur",quote:"USD")'), base.HELD))
        self.assertFalse(describe_ok(answer(name + '(base:"",quote:"USD")'), base.HELD))
        # with the class not held, nothing says "eur" is not canonical
        self.assertTrue(describe_ok(answer(name + '(base:"eur",quote:"USD")'), {}))

    def test_5_vectors(self) -> None:
        for vid in ("invalid/describe-object-key-names", "invalid/describe-object-key-normalisation",
                    "invalid/describe-object-key-type", "invalid/describe-object-not-held-call",
                    "invalid/describe-class-not-string"):
            v = vector(vid)
            with self.subTest(vid):
                res = datumesh.check_describe(v["input"], v.get("classes") or {}, v.get("functions"))
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_6_functions_are_an_optional_third_argument(self) -> None:
        a = cf_answer()
        held, functions = CLASS_FUNCTIONS["classes"], CLASS_FUNCTIONS["functions"]
        res = datumesh.check_describe(CLASS_FUNCTIONS["input"], held, functions)
        self.assertEqual((res.ok, res.code, res.kind), (True, "OK", "class"))
        res = datumesh.check_describe(CLASS_FUNCTIONS["input"], held, functions=functions)
        self.assertEqual((res.ok, res.code), (True, "OK"))
        # without them, args and returns are not checked (and nothing else changes)
        self.assertTrue(datumesh.check_describe(CLASS_FUNCTIONS["input"], held).ok)
        self.assertTrue(datumesh.check_describe(CLASS_FUNCTIONS["input"], held, None).ok)
        self.assertTrue(datumesh.check_describe(CLASS_FUNCTIONS["input"], held, []).ok)
        # the descriptors may be dicts or JSON text, in any container
        for forms in ([json.dumps(f) for f in functions], tuple(functions), [json.dumps(f).encode() for f in functions]):
            with self.subTest(type(forms[0]).__name__):
                self.assertTrue(datumesh.check_describe(CLASS_FUNCTIONS["input"], held, forms).ok)
        self.assertEqual(sorted(a["methods"]), sorted(held[a["class"]]["methods"]))
        for m in a["methods"].values():  # each method's function is held, by its hash
            self.assertIn(m["fn_hash"], {fn_hash_of(f) for f in functions})

    def test_6_args_and_returns_are_the_functions_args_after_the_keys(self) -> None:
        a = cf_answer()
        held, functions = CLASS_FUNCTIONS["classes"], CLASS_FUNCTIONS["functions"]
        for method, m in a["methods"].items():
            changes: List[Tuple[str, Tuple[Any, ...], Any]] = [
                ("an argument more", ("methods", method, "args", "extra"), {"type": "boolean", "valid": False}),
                ("a class key among the args", ("methods", method, "args", "base"),
                 {"type": "string", "valid": False, "key_normalisation": "upper_ascii"}),
                ("other returns", ("methods", method, "returns"), {"type": "boolean"}),
            ]
            if m["args"]:
                first = next(iter(m["args"]))
                changes.append(("an argument fewer", ("methods", method, "args", first), DROP))
                changes.append(("another type", ("methods", method, "args", first, "type"), "boolean"))
            for label, path, value in changes:
                answer = mutated(a, path, value)
                with self.subTest(method=method, change=label):
                    self.assertEqual(describe(answer, held).code, "OK")  # not held: unchecked
                    res = describe(answer, held, functions)
                    self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_6_a_method_whose_function_is_not_held_is_unchecked(self) -> None:
        a = cf_answer()
        held, functions = CLASS_FUNCTIONS["classes"], CLASS_FUNCTIONS["functions"]
        by_hash = {fn_hash_of(f): f for f in functions}
        for method, m in a["methods"].items():
            others = [f for h, f in by_hash.items() if h != m["fn_hash"]]
            answer = mutated(a, ("methods", method, "returns"), {"type": "boolean"})
            with self.subTest(method=method):
                self.assertTrue(describe_ok(answer, held, others))
                self.assertFalse(describe_ok(answer, held, [by_hash[m["fn_hash"]]]))

    def test_6_functions_of_a_class_not_held_change_nothing(self) -> None:
        a = cf_answer()
        functions = CLASS_FUNCTIONS["functions"]
        answer = mutated(a, ("methods", next(iter(a["methods"])), "returns"), {"type": "boolean"})
        self.assertTrue(describe_ok(answer, {}, functions))  # steps 1-3 only: the class is not held

    def test_6_an_object_answer_does_not_use_the_functions(self) -> None:
        self.assertTrue(describe_ok(base.object_answer(), base.HELD, CLASS_FUNCTIONS["functions"]))

    def test_6_functions_that_are_not_descriptors_are_misuse_not_a_describe_failure(self) -> None:
        with self.assertRaises((TypeError, ValueError)):
            datumesh.check_describe(CLASS_FUNCTIONS["input"], CLASS_FUNCTIONS["classes"], 5)  # type: ignore[arg-type]

    def test_6_vectors(self) -> None:
        for vid in ("describe/class-functions", "describe/class-args-unchecked", "invalid/describe-class-args",
                    "invalid/describe-class-returns"):
            v = vector(vid)
            with self.subTest(vid):
                res = datumesh.check_describe(v["input"], v.get("classes") or {}, v.get("functions"))
                self.assertEqual((res.ok, res.code), (v["valid"], "OK" if v["valid"] else v["error"]))

    def test_every_describe_vector_with_its_functions(self) -> None:
        vs = vectors_of("describe")
        self.assertEqual(len(vs), 156)  # 24 + 22 of spec-0.6.0 + 19 of spec-0.6.1 + 78 of the classes round and the 0.7 round (datumesh-spec-cr 8ca67ea) + 13 of spec-0.7.1 (0edfd28)
        for v in vs:
            with self.subTest(v["id"]):
                res = datumesh.check_describe(v["input"], v.get("classes") or {}, v.get("functions"))
                self.assertEqual((res.ok, res.code), (v["valid"], "OK" if v["valid"] else v["error"]))
                self.assertEqual(res.kind is None, not v["valid"])


DROP = base.DROP


def answer_at(answer: Any, path: Tuple[Any, ...]) -> Any:
    node = answer
    for p in path:
        node = node[p]
    return node


# ---------------------------------------------------------------------------------------------------------------
# 6. A class-typed key in the object JSON; nested object ids

class NestedObjectTest(unittest.TestCase):
    V = vector("key/nested-object")

    def test_the_object_json_holds_the_typed_string_scalar_of_the_encoding(self) -> None:
        v = self.V
        text = datumesh.object_json(v["input"], v["class_hash"]).decode()
        self.assertEqual(json.loads(text), v["object"])
        self.assertEqual(text, jcs_text(v["object"]))
        keys = json.loads(text)["keys"]
        self.assertEqual(keys["base"], {"type": "string", "value": 'iso.example.org/currency(code:"EUR")'})
        self.assertEqual(keys["quote"], {"type": "string", "value": 'iso.example.org/currency(code:"USD")'})

    def test_the_object_id(self) -> None:
        v = self.V
        self.assertEqual(datumesh.object_id(v["input"], v["class_hash"]), v["object_id"])
        self.assertEqual(v["object_id"], sha(jcs_text(v["object"]).encode()))
        self.assertEqual(datumesh.object_id(datumesh.parse_key(v["input"]), v["class_hash"]), v["object_id"])
        self.assertEqual(v["object_id"], "fcb2180650816aab6614bc0fd855fdec3301e41eab5a6bbcea0970f3cb7a590a")

    def test_decoded_is_the_parse_and_not_an_object(self) -> None:
        v = self.V
        self.assertEqual(datumesh.parse_key(v["input"]), v["decoded"])
        self.assertNotIn("class_hash", v["decoded"])
        self.assertEqual(datumesh.format_key(v["decoded"]), v["input"])

    def test_a_three_level_key(self) -> None:
        inner = 'c.example.org/c(n:1)'
        mid = f'b.example.org/b(c:{inner})'
        outer = f'a.example.org/a(b:{mid},s:"x")'
        h = "ab" * 32
        obj = json.loads(datumesh.object_json(outer, h))
        # only the outermost level is the object; the nested key is its encoding, whole, as a string
        self.assertEqual(obj, {"class": "a.example.org/a", "class_hash": h, "keys": {
            "b": {"type": "string", "value": mid}, "s": {"type": "string", "value": "x"}}})
        self.assertEqual(datumesh.object_id(outer, h), sha(jcs_text(obj).encode()))

    def test_quotes_in_a_nested_string_are_doubled_once_in_the_encoding(self) -> None:
        key = 'a.example.org/a(b:b.example.org/b(s:"say ""hi"""))'
        obj = json.loads(datumesh.object_json(key, "ab" * 32))
        self.assertEqual(obj["keys"]["b"], {"type": "string", "value": 'b.example.org/b(s:"say ""hi""")'})

    def test_describe_checks_the_nested_key_as_a_string(self) -> None:
        v = vector("describe/object-class-typed-key")
        res = datumesh.check_describe(v["input"], v["classes"])
        self.assertEqual((res.ok, res.code), (True, "OK"))
        a = json.loads(v["input"])
        # the nested key as an object, not a typed scalar: refused
        nested = datumesh.parse_key(a["object"]["keys"]["base"]["value"])
        bad = mutated(a, ("object", "keys", "base"), nested)
        self.assertFalse(describe_ok(refresh(bad), v["classes"]))
        self.assertFalse(describe_ok(refresh(bad), {}))
        # the nested key not an encoding of an object of the key's class: refused (the class is held)
        for value in ("not a key", 'other.example.org/x(code:"EUR")', 'iso.example.org/currency(code:"EUR") '):
            with self.subTest(value):
                bad = mutated(a, ("object", "keys", "base"), {"type": "string", "value": value})
                self.assertFalse(describe_ok(refresh(bad), v["classes"]))
        # the call form is the quoted encoding: the unquoted one is refused
        self.assertFalse(describe_ok(mutated(a, ("call",), 'rates.example.org/ccy_pair(base: iso.example.org/'
                                                           'currency(code:"EUR"), quote: iso.example.org/'
                                                           'currency(code:"USD"))'), v["classes"]))

    def test_the_key_vectors_with_a_class_hash(self) -> None:
        n = 0
        for v in vectors_of("key", True):
            if "class_hash" in v:
                n += 1
                with self.subTest(v["id"]):
                    self.assertEqual(json.loads(datumesh.object_json(v["input"], v["class_hash"])), v["object"])
                    self.assertEqual(datumesh.object_id(v["input"], v["class_hash"]), v["object_id"])
                    self.assertEqual(datumesh.parse_key(v["input"]), v["decoded"])
        self.assertGreaterEqual(n, 1)  # key/nested-object


# ---------------------------------------------------------------------------------------------------------------
# 7. A key encoding: at most 1024 bytes as a whole; every decoding failure is E_KEY_ENCODING

def enc_s(n: int, ch: str = "x") -> str:
    return 'a.example.org/k(s:"' + ch * n + '")'


class KeyEncodingLimitTest(unittest.TestCase):
    def test_the_limit_is_the_whole_encoding_in_bytes(self) -> None:
        self.assertEqual(len(enc_s(1003).encode()), 1024)
        self.assertIsNone(code_of(datumesh.parse_key, enc_s(1003)))
        self.assertEqual(code_of(datumesh.parse_key, enc_s(1004)), "E_KEY_ENCODING")
        self.assertEqual(code_of(datumesh.parse_key, enc_s(1100)), "E_KEY_ENCODING")

    def test_bytes_not_characters(self) -> None:
        s = 'é' * 500 + "xxx"  # 1003 bytes
        key = 'a.example.org/k(s:"' + s + '")'
        self.assertEqual(len(key.encode()), 1024)
        self.assertEqual(len(key), 524)
        self.assertIsNone(code_of(datumesh.parse_key, key))
        self.assertEqual(code_of(datumesh.parse_key, key + ""), None)
        self.assertEqual(code_of(datumesh.parse_key, 'a.example.org/k(s:"' + s + "x" + '")'), "E_KEY_ENCODING")
        self.assertEqual(code_of(datumesh.parse_key, 'a.example.org/k(s:"' + "é" * 502 + '")'), "E_KEY_ENCODING")

    def test_the_whole_bounds_each_string_inside(self) -> None:
        # a nested encoding: each inner key is far below 1024 bytes, the whole is not
        inner = 'b.example.org/c(s:"' + "x" * 400 + '")'
        key = f"a.example.org/a(p:{inner},q:{inner},r:{inner})"
        self.assertGreater(len(key.encode()), 1024)
        self.assertLess(len(inner.encode()), 1024)
        self.assertEqual(code_of(datumesh.parse_key, key), "E_KEY_ENCODING")
        two = f"a.example.org/a(p:{inner},q:{inner})"
        self.assertLess(len(two.encode()), 1024)
        self.assertIsNone(code_of(datumesh.parse_key, two))

    def test_at_the_limit_vectors(self) -> None:
        v = vector("key/at-limit")
        self.assertEqual(len(v["input"].encode()), 1024)
        self.assertEqual(datumesh.parse_key(v["input"]), v["decoded"])
        self.assertEqual(datumesh.format_key(v["decoded"]), v["input"])
        w = vector("invalid/key-too-long")
        self.assertGreater(len(w["input"].encode()), 1024)
        self.assertEqual(code_of(datumesh.parse_key, w["input"]), "E_KEY_ENCODING")

    def test_the_limit_applies_to_the_whole_in_object_json_too(self) -> None:
        self.assertEqual(code_of(datumesh.object_json, enc_s(1004), "ab" * 32), "E_KEY_ENCODING")
        self.assertEqual(code_of(datumesh.object_id, enc_s(1004), "ab" * 32), "E_KEY_ENCODING")
        self.assertIsNone(code_of(datumesh.object_id, enc_s(1003), "ab" * 32))


class KeyEncodingFailuresTest(unittest.TestCase):
    CASES: List[Tuple[str, str]] = [
        ("a date that is not a calendar day", "a.example.org/k(d:2024-02-30)"),
        ("29 February of a common year", "a.example.org/k(d:2023-02-29)"),
        ("month 13", "a.example.org/k(d:2024-13-01)"),
        ("day 00", "a.example.org/k(d:2024-01-00)"),
        ("an instant that is not a real time", "a.example.org/k(i:2024-01-01T25:00:00.000000Z)"),
        ("an instant on 30 February", "a.example.org/k(i:2024-02-30T00:00:00.000000Z)"),
        ("an instant with minute 60", "a.example.org/k(i:2024-01-01T00:60:00.000000Z)"),
        ("an instant that is not in its lexical form", "a.example.org/k(i:2024-01-01T00:00:00Z)"),
        ("a number with a leading zero", "a.example.org/k(n:01)"),
        ("a number with a plus sign", "a.example.org/k(n:+1)"),
        ("a number with an exponent", "a.example.org/k(n:1e3)"),
        ("a string with a tab", 'a.example.org/k(s:"a\tb")'),
        ("a string with a line feed", 'a.example.org/k(s:"a\nb")'),
        ("a string with NUL", 'a.example.org/k(s:"a\x00b")'),
        ("a string that is not NFC", 'a.example.org/k(s:"é")'),
        ("a string with an unassigned code point", 'a.example.org/k(s:"͸")'),
        ("a control character outside a string", "a.example.org/k(n:1,\tm:2)"),
        ("a trailing line feed", "a.example.org/k(n:1)\n"),
        ("text after the closing parenthesis", "a.example.org/k(n:1)x"),
        ("a key named twice", "a.example.org/k(n:1,n:2)"),
        ("keys out of order", "a.example.org/k(b:1,a:2)"),
        ("a space after the comma", "a.example.org/k(a:1, b:2)"),
        ("an unquoted string", "a.example.org/k(s:abc)"),
        ("an empty text", ""),
        ("a nested key with a bad date", "a.example.org/k(c:b.example.org/c(d:2024-02-30))"),
        ("a nested key with a control character", 'a.example.org/k(c:b.example.org/c(s:"a\tb"))'),
    ]

    def test_every_failure_to_decode_is_e_key_encoding(self) -> None:
        for label, text in self.CASES:
            with self.subTest(label):
                self.assertEqual(code_of(datumesh.parse_key, text), "E_KEY_ENCODING")

    def test_valid_neighbours(self) -> None:
        for text in ("a.example.org/k(d:2024-02-29)", "a.example.org/k(i:2024-01-01T23:59:59.999999Z)",
                     "a.example.org/k(n:0)", 'a.example.org/k(s:"")', 'a.example.org/k(s:"é")'):
            with self.subTest(text):
                self.assertIsNone(code_of(datumesh.parse_key, text))

    def test_the_object_functions_give_the_same_code(self) -> None:
        for label, text in self.CASES:
            with self.subTest(label):
                self.assertEqual(code_of(datumesh.object_id, text, "ab" * 32), "E_KEY_ENCODING")

    def test_the_vectors(self) -> None:
        for vid in ("invalid/key-date-calendar", "invalid/key-string-control", "invalid/key-string-nfd",
                    "invalid/key-too-long"):
            v = vector(vid)
            with self.subTest(vid):
                self.assertEqual(v["error"], "E_KEY_ENCODING")
                self.assertEqual(code_of(datumesh.parse_key, v["input"]), "E_KEY_ENCODING")

    def test_every_key_vector(self) -> None:
        vs = vectors_of("key")
        self.assertEqual(len(vs), 17)
        for v in vs:
            with self.subTest(v["id"]):
                if v["valid"]:
                    self.assertEqual(datumesh.parse_key(v["input"]), v["decoded"])
                    if "class_hash" in v:
                        self.assertEqual(datumesh.object_id(v["input"], v["class_hash"]), v["object_id"])
                else:
                    self.assertEqual(code_of(datumesh.parse_key, v["input"]), v["error"])


# ---------------------------------------------------------------------------------------------------------------
# 8. The short id of a malformed id is E_CANON_HEX

class ShortIdTest(unittest.TestCase):
    def test_malformed_ids(self) -> None:
        good = "0123456789abcdef" * 4
        self.assertEqual(datumesh.short_id(good), "0123456789ab")
        table = [
            ("empty", ""), ("63 digits", good[:-1]), ("65 digits", good + "0"), ("a short id", good[:12]),
            ("capitals", good.upper()), ("one capital", "A" + good[1:]), ("not hex", "g" * 64),
            ("a trailing line feed", good + "\n"), ("a leading space", " " + good[:-1]),
            ("a trailing space", good[:-1] + " "), ("fullwidth digits", "０" * 64),
            ("arabic-indic digits", "٠" * 64), ("a prefix of 0x", "0x" + good[:-2]),
            ("a dash", good[:31] + "-" + good[32:]),
        ]
        for label, text in table:
            with self.subTest(label):
                self.assertEqual(code_of(datumesh.short_id, text), "E_CANON_HEX")

    def test_the_code_is_a_datumesh_error_with_that_code(self) -> None:
        with self.assertRaises(datumesh.DatumeshError) as cm:
            datumesh.short_id("xyz")
        self.assertEqual(cm.exception.code, "E_CANON_HEX")
        self.assertNotEqual(cm.exception.code, "E_DESCRIBE")

    def test_a_describe_answer_with_a_bad_id_is_e_describe(self) -> None:
        # "in a describe answer a bad id is E_DESCRIBE" (16.8)
        o = base.object_answer()
        for bad in ("X" * 64, o["object_id"].upper(), o["object_id"][:-1]):
            with self.subTest(bad):
                res = datumesh.check_describe(json.dumps(mutated(o, ("object_id",), bad)), {})
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))


if __name__ == "__main__":
    unittest.main()
