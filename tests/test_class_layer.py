"""The class layer (SPEC 7, 16.1, 16.3, 5.5, 5.6, 11; provisional): what a verifier library gains.

* 7: an argument declaration may carry ``view`` whose only value is ``true`` (``E_SCHEMA`` otherwise); it is part of the
  canonical form and so of the function hash. No existing hash changes.
* 16.1: ``extent.from``, an array of the class's method names, ascending and unique, at least one; each a stored
  function that takes exactly the class keys. ``from`` and ``keys`` are not used together (``E_CLASS_MEMBER``), and a
  name that is not such a method is ``E_CLASS_MEMBER``; unsorted is ``E_CANON_SET``. The class vectors of this round
  have no ``env.definer`` (``define_class`` takes it as optional: no owner check without it).
* 16.3: a method name beginning with ``super_`` is ``E_CLASS_MEMBER`` in a class as its author writes it, unless it
  is named in ``generated`` (the methods define made); a subclass does not inherit the parent's ``super_`` methods.
* 5.6: a page of the slice endpoint may carry ``omitted`` (``count``, ``reasons``); the slice endpoint's
  ``bad_request`` may carry ``E_FORMULA_UNBOUNDED`` and an optional ``detail`` (at most 1024 bytes).
* 11: the runner skips the kind ``subclass`` with a reason, and runs a class vector with no ``env.definer``.
* 16.8: ``linked_from`` and ``rebuilt_from`` in a class answer are members no describe answer defines: ignored.
* 10.1 step 7.4: a receipt whose ``type`` is not the function's declared return type is ``E_RETURN_TYPE``.

The vectors of this round are copied into tests/fixtures/class_layer (the spec submodule of this checkout is empty
and the round is not vendored): ``<vector id with / as __>.json``. Written before the implementation: the tests that
need it fail until the library supports the class layer.

API assumed (names provisional): ``define_class(name, descriptor, functions=, classes=, definer=None,
generated=())``; ``check_envelope`` and ``check_describe`` as released; the runner's ``SKIP_REASONS`` has ``subclass``.
"""

# RELEASED TESTS THAT MOVE WHEN THE SPEC RELEASE WITH THESE VECTORS IS TAKEN IN (they stay unchanged until then; the
# runner lines of tools/run_vectors.py, ~L83 SKIP_REASONS and ~L226 definer, are the implementer's):
#   - tests/util.py: SKIPPED_KINDS gains `subclass`;
#   - tests/test_conformance.py: the vector counts per kind (class, function, envelope, describe, ...), the
#     skipped-kinds total, and the kind list in test_every_kind_known.

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import unittest
from typing import Any, Dict, List, Optional

from util import FIXTURES, ROOT, env_keys, recompute_of, runner

import datumesh

FX = FIXTURES / "class_layer"


def fixture(vid: str) -> Dict[str, Any]:
    data: Dict[str, Any] = json.loads((FX / (vid.replace("/", "__") + ".json")).read_text(encoding="utf-8"))
    return data


def code_of(thunk: Any) -> str:
    try:
        thunk()
    except datumesh.DatumeshError as e:
        return str(e.code)
    return "OK"


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------------------------------------------
# 7: the view mark

DATE = '{"type":"date","valid":true}'
DATE_VIEW = '{"type":"date","valid":true,"view":true}'
COMPANY = '{"type":"string","valid":false}'


def descriptor(date_member: str, company_member: str = COMPANY) -> str:
    return ('{"code":{"body":"","lang":"stored"},"inputs":[],"signature":{"args":{"company":' + company_member
            + ',"date":' + date_member + '},"order":["company","date"],"returns":{"type":"number","unit":"1"}}}')


class ViewMarkTest(unittest.TestCase):
    def test_a_view_argument_is_accepted_and_is_in_the_canonical_form_and_the_hash(self) -> None:
        text = descriptor(DATE_VIEW)
        canon = datumesh.canonicalize(text, "function")
        self.assertEqual(canon.decode("utf-8"), text)  # members in JCS order: valid before view
        self.assertEqual(datumesh.function_hash(text), sha(text))
        self.assertEqual(datumesh.function_hash(json.loads(text)), sha(text))

    def test_the_mark_is_part_of_the_hash_and_which_argument_carries_it_matters(self) -> None:
        plain = datumesh.function_hash(descriptor(DATE))
        marked = datumesh.function_hash(descriptor(DATE_VIEW))
        other = datumesh.function_hash(descriptor(DATE, '{"type":"string","valid":false,"view":true}'))
        self.assertEqual(len({plain, marked, other}), 3)

    def test_the_mark_is_allowed_on_every_kind_of_argument(self) -> None:
        for decl in ('"type":"string","valid":false', '"type":"string","valid":true', '"type":"date","valid":true',
                     '"type":"instant","valid":true', '"type":"number","unit":"1","valid":false',
                     '"type":"boolean","valid":false',
                     '"type":"string","classes":["a.example.org/account"],"valid":false',
                     '"type":"string","key_normalisation":"upper_ascii","valid":false',
                     '"type":"date","valid":true,"default":"asof"', '"type":"string","default":"main","valid":false'):
            member = json.dumps(dict(json.loads("{" + decl + "}"), view=True), sort_keys=True, separators=(",", ":"))
            text = descriptor(member)
            with self.subTest(member):
                self.assertEqual(datumesh.canonicalize(text, "function").decode("utf-8"), text)

    def test_a_view_argument_may_have_a_default_as_well(self) -> None:
        both = datumesh.function_hash(descriptor('{"default":"asof","type":"date","valid":true,"view":true}'))
        only_default = datumesh.function_hash(descriptor('{"default":"asof","type":"date","valid":true}'))
        only_view = datumesh.function_hash(descriptor(DATE_VIEW))
        self.assertEqual(len({both, only_default, only_view}), 3)

    def test_a_formula_function_may_use_the_mark(self) -> None:
        text = ('{"code":{"body":"a.example.org/b(date: date)\\n","lang":"formula"},"inputs":["a.example.org/b"],'
                '"signature":{"args":{"date":{"type":"date","valid":true,"view":true}},"order":["date"],'
                '"returns":{"type":"number","unit":"1"}}}')
        self.assertEqual(datumesh.canonicalize(text, "function").decode("utf-8"), text)

    def test_the_vector_view_false_is_e_schema(self) -> None:
        v = fixture("invalid/function-layer-view-false")
        self.assertEqual(code_of(lambda: datumesh.canonicalize(v["input"], "function")), v["error"])
        self.assertEqual(v["error"], "E_SCHEMA")
        self.assertEqual(runner().run_vector(v), {"id": v["id"], "error": "E_SCHEMA"})

    def test_only_the_value_true_is_allowed(self) -> None:
        for bad in ("false", '"true"', '"view"', "1", "0", "null", "[]", "[true]", "{}", '{"view":true}'):
            with self.subTest(bad):
                text = descriptor('{"type":"date","valid":true,"view":' + bad + "}")
                self.assertEqual(code_of(lambda: datumesh.canonicalize(text, "function")), "E_SCHEMA")

    def test_the_mark_is_a_member_of_an_argument_and_of_nothing_else(self) -> None:
        on_returns = ('{"code":{"body":"","lang":"stored"},"inputs":[],"signature":{"args":{},'
                      '"returns":{"type":"number","unit":"1","view":true}}}')
        on_signature = ('{"code":{"body":"","lang":"stored"},"inputs":[],"signature":{"args":{},"returns":"string",'
                        '"view":true}}')
        on_top = '{"code":{"body":"","lang":"stored"},"inputs":[],"signature":{"args":{},"returns":"string"},"view":true}'
        for text in (on_returns, on_signature, on_top,
                     descriptor('{"type":"date","valid":true,"view":true,"lens":true}')):
            with self.subTest(text):
                self.assertEqual(code_of(lambda: datumesh.canonicalize(text, "function")), "E_SCHEMA")

    def test_no_existing_hash_changes(self) -> None:
        # Three of the spec's function vectors, with the hashes the vectors give.
        for text, h in (
            ('{"code":{"body":"","lang":"stored"},"inputs":[],"signature":{"args":{"base":{"type":"string","valid":false},'
             '"date":{"type":"date","valid":true},"quote":{"type":"string","valid":false}},"returns":{"type":"number",'
             '"unit":{"of":{"arg":"quote"},"per":{"arg":"base"}}}}}',
             "7b58ecb8fd23b644c87951d0bd609790ff547cbb23fed27186c669ce2ce0aa80"),
            ('{"code":{"body":"if n < 2 then n else math.example.net/fib(n: n - 1) + math.example.net/fib(n: n - 2)\\n",'
             '"lang":"formula"},"inputs":["math.example.net/fib"],"signature":{"args":{"n":{"type":"number","unit":"1",'
             '"valid":false}},"order":["n"],"returns":{"type":"number","unit":"1"}}}',
             "57d53ffeba8da488066cf64fd2d71e870dd661845e11cd2cee006145ab033516"),
            ('{"code":{"body":"","lang":"stored"},"inputs":[],"signature":{"args":{"kind":{"default":"main","type":"string",'
             '"valid":false},"subject":{"type":"string","valid":false}},"order":["subject","kind"],"returns":"string"}}',
             "77575d6379c49481ec759d06fbd200b5642858edf4a1d3ee76593671409beb2a"),
        ):
            with self.subTest(h):
                self.assertEqual(datumesh.function_hash(text), h)
                self.assertEqual(sha(text), h)


# ---------------------------------------------------------------------------------------------------------------
# 16.1: extent.from

VALID_FROM = ("class/layer-extent-from", "class/layer-extent-from-two", "class/layer-extent-not-inherited")
INVALID_FROM = (
    ("invalid/class-layer-extent-from-and-keys", "E_CLASS_MEMBER"),
    ("invalid/class-layer-extent-from-computed", "E_CLASS_MEMBER"),
    ("invalid/class-layer-extent-from-further-argument", "E_CLASS_MEMBER"),
    ("invalid/class-layer-extent-from-unknown", "E_CLASS_MEMBER"),
    ("invalid/class-layer-extent-from-unsorted", "E_CANON_SET"),
)


def define(v: Dict[str, Any], **extra: Any) -> Any:
    env = v.get("env") or {}
    return datumesh.define_class(v["name"], v["input"], functions=env.get("functions") or [],
                                 classes=env.get("classes") or [], **extra)


class ExtentFromTest(unittest.TestCase):
    def test_the_vectors_have_no_definer(self) -> None:
        for vid in VALID_FROM + tuple(i for i, _ in INVALID_FROM):
            self.assertNotIn("definer", fixture(vid)["env"], vid)

    def test_valid_vectors_define_to_the_flattened_descriptor_and_hash(self) -> None:
        for vid in VALID_FROM:
            v = fixture(vid)
            with self.subTest(vid):
                res = define(v)  # no definer: no owner check
                self.assertEqual(res.canonical.decode("utf-8"), v["flattened"])
                self.assertEqual(res.class_hash, v["class_hash"])
                self.assertEqual(datumesh.class_hash(v["flattened"]), v["class_hash"])

    def test_a_definer_gives_the_same_class(self) -> None:
        for vid in VALID_FROM:
            v = fixture(vid)
            with self.subTest(vid):
                res = define(v, definer="books.example.org")
                self.assertEqual((res.canonical.decode("utf-8"), res.class_hash), (v["flattened"], v["class_hash"]))

    def test_a_definer_of_another_namespace_is_still_the_owner_check(self) -> None:
        v = fixture("class/layer-extent-from")
        self.assertEqual(code_of(lambda: define(v, definer="other.example.org")), "E_CLASS_OWNER")

    def test_invalid_vectors_give_their_codes(self) -> None:
        for vid, code in INVALID_FROM:
            v = fixture(vid)
            with self.subTest(vid):
                self.assertEqual(v["error"], code)
                self.assertEqual(code_of(lambda: define(v)), code)

    def test_from_is_in_the_hash_and_a_class_without_it_keeps_its_hash(self) -> None:
        v = fixture("class/layer-extent-from")
        written = json.loads(v["input"])
        without = copy.deepcopy(written)
        del without["extent"]
        env = v["env"]
        a = datumesh.define_class(v["name"], written, functions=env["functions"], classes=env["classes"])
        b = datumesh.define_class(v["name"], without, functions=env["functions"], classes=env["classes"])
        self.assertNotEqual(a.class_hash, b.class_hash)
        self.assertNotIn("extent", json.loads(b.canonical))

    def test_from_is_the_classs_own_a_subclass_does_not_inherit_it(self) -> None:
        v = fixture("class/layer-extent-not-inherited")
        parent = next(c for c in v["env"]["classes"] if "extent" in c)
        self.assertEqual(json.loads(v["input"])["parent"], datumesh.class_hash(parent))
        self.assertNotIn("extent", json.loads(v["input"]))
        self.assertNotIn("extent", json.loads(v["flattened"]))  # the parent's list is not the subclass's

    def test_from_must_be_a_non_empty_array_of_names(self) -> None:
        v = fixture("class/layer-extent-from")
        env = v["env"]
        for bad in ([], "net", [1], ["net", "net"], [""], None):
            written = json.loads(v["input"])
            written["extent"] = {"from": bad}
            with self.subTest(repr(bad)):
                c = code_of(lambda: datumesh.define_class(v["name"], written, functions=env["functions"],
                                                          classes=env["classes"]))
                self.assertNotEqual(c, "OK")
                self.assertTrue(c.startswith("E_"), c)


# ---------------------------------------------------------------------------------------------------------------
# 16.3: super_ names

SUB = fixture("subclass/layer-super-three-levels")["env"]
P = SUB["classes"]["books.example.org/p"]
S = SUB["classes"]["books.example.org/s"]
FUNCTIONS = list(SUB["functions"].values())
STEWARD = {"namespace": "books.example.org", "process": "https://books.example.org/classes/change"}
B_HASH = P["methods"]["b"]


def written(methods: Dict[str, str], parent: Optional[str] = None) -> Dict[str, Any]:
    d: Dict[str, Any] = {"keys": {} if parent else {"x": {"key_normalisation": "none", "type": "string"}},
                         "methods": methods, "order": [] if parent else ["x"], "steward": STEWARD}
    if parent:
        d["parent"] = parent
    return d


class SuperReservedTest(unittest.TestCase):
    def test_the_fixture_classes_are_what_they_say(self) -> None:
        self.assertIn("super_a", S["methods"])
        self.assertNotIn("super_a", P["methods"])
        self.assertEqual(S["parent"], datumesh.class_hash(P))

    def test_a_super_name_as_written_is_e_class_member_with_and_without_a_parent(self) -> None:
        phash = datumesh.class_hash(P)
        for d, classes in ((written({"b": B_HASH, "super_x": B_HASH}), []),
                           (written({"super_a": B_HASH}, parent=phash), [P])):
            with self.subTest(sorted(d["methods"])):
                self.assertEqual(code_of(lambda: datumesh.define_class("books.example.org/s2", d, functions=FUNCTIONS,
                                                                       classes=classes)), "E_CLASS_MEMBER")

    def test_the_vector_of_kind_subclass_as_a_class_case(self) -> None:
        # invalid/subclass-layer-reserved-name is kind `subclass` (a draft with a formula); the class that results,
        # holding super_a as its author wrote it, is the class kind's case.
        v = fixture("invalid/subclass-layer-reserved-name")
        self.assertEqual((v["kind"], v["error"]), ("subclass", "E_CLASS_MEMBER"))
        parent = v["env"]["classes"]["books.example.org/p"]
        self.assertEqual(json.loads(v["input"])["parent"], datumesh.class_hash(parent))
        d = written({"super_a": B_HASH}, parent=json.loads(v["input"])["parent"])
        functions = list(v["env"]["functions"].values())
        self.assertEqual(code_of(lambda: datumesh.define_class(v["name"], d, functions=functions, classes=[parent])),
                         "E_CLASS_MEMBER")

    def test_names_that_only_contain_the_prefix_are_not_reserved(self) -> None:
        for name in ("supers", "my_super_a", "super"):
            with self.subTest(name):
                res = datumesh.define_class("books.example.org/p4", written({name: B_HASH}), functions=FUNCTIONS)
                self.assertIn(name, json.loads(res.canonical)["methods"])

    def test_a_generated_name_is_allowed_and_kept_in_the_class(self) -> None:
        phash = datumesh.class_hash(P)
        d = written({"b": B_HASH, "super_a": B_HASH}, parent=phash)
        res = datumesh.define_class("books.example.org/s3", d, functions=FUNCTIONS, classes=[P], generated=["super_a"])
        flat = json.loads(res.canonical)
        self.assertIn("super_a", flat["methods"])
        self.assertEqual(flat["methods"]["super_a"], B_HASH)

    def test_a_name_not_in_generated_is_still_refused(self) -> None:
        phash = datumesh.class_hash(P)
        d = written({"super_zz": B_HASH, "super_a": B_HASH}, parent=phash)
        self.assertEqual(code_of(lambda: datumesh.define_class("books.example.org/s4", d, functions=FUNCTIONS,
                                                               classes=[P], generated=["super_a"])), "E_CLASS_MEMBER")
        self.assertEqual(code_of(lambda: datumesh.define_class("books.example.org/s4", d, functions=FUNCTIONS,
                                                               classes=[P], generated=[])), "E_CLASS_MEMBER")

    def test_a_subclass_does_not_inherit_the_parents_super_methods(self) -> None:
        shash = datumesh.class_hash(S)
        d = written({}, parent=shash)
        res = datumesh.define_class("books.example.org/t", d, functions=FUNCTIONS, classes=[P, S])
        flat = json.loads(res.canonical)
        self.assertEqual(sorted(flat["methods"]), sorted(m for m in S["methods"] if not m.startswith("super_")))
        for m, h in flat["methods"].items():
            self.assertEqual(h, S["methods"][m], m)

    def test_flattening_leaves_super_methods_out_over_three_levels(self) -> None:
        # S holds super_a and super_super_a (made by define for S and T); U under T inherits neither.
        t = copy.deepcopy(S)
        t["methods"] = dict(S["methods"], super_super_a=B_HASH)
        t["parent"] = datumesh.class_hash(P)
        thash = datumesh.class_hash(t)
        res = datumesh.define_class("books.example.org/u", written({}, parent=thash), functions=FUNCTIONS,
                                    classes=[P, t])
        self.assertFalse([m for m in json.loads(res.canonical)["methods"] if m.startswith("super_")])

    def test_other_methods_are_inherited_and_overrides_checked_as_before(self) -> None:
        phash = datumesh.class_hash(P)
        res = datumesh.define_class("books.example.org/s5", written({}, parent=phash), functions=FUNCTIONS,
                                    classes=[P])
        self.assertEqual(json.loads(res.canonical)["methods"], P["methods"])


# ---------------------------------------------------------------------------------------------------------------
# 5.6: omitted, and E_FORMULA_UNBOUNDED at the slice endpoint

PAGE = fixture("envelope/slice-page")
LAST = fixture("envelope/slice-last-page")
PAGE_KEYS = env_keys(PAGE["keys"])
NEXT = json.loads(PAGE["input"])["next"]


def with_member(body: Dict[str, Any], **members: Any) -> Dict[str, Any]:
    out = copy.deepcopy(body)
    out.update(members)
    return out


def page_check(body: Any, v: Dict[str, Any] = PAGE, status: int = 200) -> Any:
    text = body if isinstance(body, str) else json.dumps(body)
    return datumesh.check_envelope(status, text, env_keys(v["keys"]), v["request"])


class OmittedTest(unittest.TestCase):
    def setUp(self) -> None:
        self.body = json.loads(PAGE["input"])

    def test_the_unmarked_pages_are_unchanged(self) -> None:
        for v in (PAGE, LAST):
            res = page_check(json.loads(v["input"]), v)
            self.assertEqual((res.ok, res.outcome), (True, "ok"), v["id"])

    def test_a_page_with_omitted_is_accepted(self) -> None:
        for o in ({"count": 2, "reasons": {"E_FORMULA_ABSENT": 1, "E_FORMULA_DIV_ZERO": 1}},
                  {"count": 3, "reasons": {"E_FORMULA_ABSENT": 1, "not_covered": 2}},  # an outcome of 5.5 as a reason
                  {"count": 1, "reasons": {"E_FORMULA_ABSENT": 1}}):
            with self.subTest(o):
                res = page_check(with_member(self.body, omitted=o))
                self.assertEqual((res.ok, res.code, res.outcome), (True, "OK", "ok"))
                self.assertEqual([m.outcome for m in res.members], ["ok", "ok"])
                self.assertEqual(res.next, NEXT)

    def test_a_last_page_with_omitted_is_accepted(self) -> None:
        body = with_member(json.loads(LAST["input"]), omitted={"count": 4, "reasons": {"E_FORMULA_ABSENT": 4}})
        self.assertTrue(page_check(body, LAST).ok)

    def test_a_page_with_no_member_and_a_next_is_accepted(self) -> None:
        body = with_member(self.body, members=[], omitted={"count": 4, "reasons": {"E_FORMULA_ABSENT": 4}})
        res = page_check(body)
        self.assertEqual((res.ok, res.code, len(res.members), res.next), (True, "OK", 0, NEXT))

    def test_every_malformed_omitted_is_e_envelope(self) -> None:
        raw = {
            "count 0": '{"count":0,"reasons":{"E_FORMULA_ABSENT":0}}',
            "count 0, no reasons": '{"count":0,"reasons":{}}',
            "count a string": '{"count":"2","reasons":{"E_FORMULA_ABSENT":2}}',
            "count not an integer": '{"count":1.5,"reasons":{"E_FORMULA_ABSENT":1}}',
            "count negative": '{"count":-1,"reasons":{"E_FORMULA_ABSENT":1}}',
            "reasons empty": '{"count":2,"reasons":{}}',
            "reasons missing": '{"count":2}',
            "count missing": '{"reasons":{"E_FORMULA_ABSENT":2}}',
            "reasons add up to less": '{"count":2,"reasons":{"E_FORMULA_ABSENT":1}}',
            "reasons add up to more": '{"count":2,"reasons":{"E_FORMULA_ABSENT":3}}',
            "a reason of 0": '{"count":2,"reasons":{"E_FORMULA_ABSENT":2,"E_FORMULA_DIV_ZERO":0}}',
            "a reason a string": '{"count":2,"reasons":{"E_FORMULA_ABSENT":"2"}}',
            "a reason not an integer": '{"count":2,"reasons":{"E_FORMULA_ABSENT":2.0}}',
            "reasons an array": '{"count":2,"reasons":[2]}',
            "another member": '{"count":2,"reasons":{"E_FORMULA_ABSENT":2},"total":12}',
            "a reason that is no code or outcome": '{"count":1,"reasons":{"E_NO_SUCH_CODE":1}}',
            "a reason that is a lowercase word": '{"count":1,"reasons":{"absent":1}}',
            "a reason that is an outcome with a receipt": '{"count":1,"reasons":{"ok":1}}',
            "omitted a number": "2",
            "omitted null": "null",
            "omitted an array": "[2]",
            "omitted a string": '"two"',
        }
        marker = '"@@RAW@@"'
        base = json.dumps(with_member(self.body, omitted="@@RAW@@"))
        self.assertIn(marker, base)
        for why, text in raw.items():
            with self.subTest(why):
                res = page_check(base.replace(marker, text))
                self.assertEqual((res.ok, res.code), (False, "E_ENVELOPE"))

    def test_omitted_beside_another_unknown_member_is_still_refused(self) -> None:
        body = with_member(self.body, omitted={"count": 1, "reasons": {"E_FORMULA_ABSENT": 1}}, total=12)
        self.assertEqual(page_check(body).code, "E_ENVELOPE")

    def test_omitted_on_an_answer_that_is_not_a_page_is_e_envelope(self) -> None:
        # a single cell's envelope has no page: `omitted` is no member of it
        cell_env = json.loads(PAGE["input"])["members"][0]
        request = {"cell_id": datumesh.cell_hash(cell_env["receipt"]["cell"]), "asof": PAGE["request"]["asof"]}
        self.assertTrue(datumesh.check_envelope(200, json.dumps(cell_env), PAGE_KEYS, request).ok)
        body = with_member(cell_env, omitted={"count": 1, "reasons": {"E_FORMULA_ABSENT": 1}})
        res = datumesh.check_envelope(200, json.dumps(body), PAGE_KEYS, request)
        self.assertEqual((res.ok, res.code), (False, "E_ENVELOPE"))


class UnboundedTest(unittest.TestCase):
    REQ = PAGE["request"]

    def check(self, body: Any, status: int = 400, request: Optional[Dict[str, Any]] = None) -> Any:
        return datumesh.check_envelope(status, body if isinstance(body, str) else json.dumps(body), PAGE_KEYS,
                                       request if request is not None else self.REQ)

    def test_bad_request_e_formula_unbounded_at_the_slice_endpoint(self) -> None:
        res = self.check({"outcome": "bad_request", "error": "E_FORMULA_UNBOUNDED"})
        self.assertEqual((res.ok, res.code, res.outcome, res.error), (True, "OK", "bad_request", "E_FORMULA_UNBOUNDED"))
        self.assertIsNone(res.receipt_hash)

    def test_with_a_detail(self) -> None:
        res = self.check({"outcome": "bad_request", "error": "E_FORMULA_UNBOUNDED",
                          "detail": "the argument line declares no extent"})
        self.assertEqual((res.ok, res.outcome, res.error), (True, "bad_request", "E_FORMULA_UNBOUNDED"))

    def test_the_detail_is_at_most_1024_bytes_a_string_of_3_5(self) -> None:
        def body(detail: Any) -> Dict[str, Any]:
            return {"outcome": "bad_request", "error": "E_FORMULA_UNBOUNDED", "detail": detail}
        self.assertTrue(self.check(body("x" * 1024)).ok)
        self.assertEqual(self.check(body("x" * 1025)).code, "E_ENVELOPE")
        self.assertEqual(self.check(body("é" * 513)).code, "E_ENVELOPE")  # 1026 bytes
        self.assertEqual(self.check(body(1)).code, "E_ENVELOPE")
        self.assertEqual(self.check(body(None)).code, "E_ENVELOPE")
        self.assertEqual(self.check(body("a\nb")).code, "E_ENVELOPE")  # a control character (3.5)

    def test_an_extra_member_is_refused(self) -> None:
        for extra in ({"reason": "x"}, {"mesh": "https://x"}, {"fault": "E_FORMULA_ABSENT"}):
            body = dict({"outcome": "bad_request", "error": "E_FORMULA_UNBOUNDED"}, **extra)
            with self.subTest(extra):
                self.assertEqual(self.check(body).code, "E_ENVELOPE")

    def test_the_status_is_400(self) -> None:
        body = {"outcome": "bad_request", "error": "E_FORMULA_UNBOUNDED"}
        for status in (200, 404, 500):
            with self.subTest(status):
                self.assertFalse(self.check(body, status).ok)

    def test_anywhere_but_the_slice_endpoint_is_e_envelope(self) -> None:
        body = {"outcome": "bad_request", "error": "E_FORMULA_UNBOUNDED"}
        cell_request = {"cell_id": "a" * 64, "asof": self.REQ["asof"]}
        self.assertEqual(self.check(body, 400, cell_request).code, "E_ENVELOPE")  # a cell request
        for other in ({"outcome": "error", "error": "E_FORMULA_UNBOUNDED"},
                      {"outcome": "not_covered", "error": "E_FORMULA_UNBOUNDED"},
                      {"outcome": "bad_request", "error": "E_FORMULA_UNBOUNDED", "fault": "E_FORMULA_ABSENT"}):
            for status in (400, 404, 500):
                with self.subTest((other["outcome"], status)):
                    self.assertFalse(self.check(other, status).ok)
        # inside a page, as a member's envelope
        page = json.loads(PAGE["input"])
        page["members"] = [dict(body)]
        self.assertFalse(page_check(page).ok)

    def test_other_bad_request_codes_of_the_slice_endpoint_are_as_before(self) -> None:
        res = self.check({"outcome": "bad_request", "error": "E_SLICE_AT_CELL"})
        self.assertEqual(res.error, "E_SLICE_AT_CELL")


# ---------------------------------------------------------------------------------------------------------------
# 11: the runner

class RunnerTest(unittest.TestCase):
    def test_the_kind_subclass_is_skipped_with_a_reason(self) -> None:
        r = runner()
        self.assertIn("subclass", r.SKIP_REASONS)
        self.assertTrue(r.SKIP_REASONS["subclass"].strip())
        v = fixture("subclass/layer-super-three-levels")
        self.assertEqual(r.run_vector(v), {"id": v["id"], "error": None, "skipped": "subclass"})
        v = fixture("invalid/subclass-layer-reserved-name")
        self.assertEqual(r.run_vector(v), {"id": v["id"], "error": None, "skipped": "subclass"})

    def test_the_runner_script_skips_the_kind_subclass_too(self) -> None:
        vs = [fixture("subclass/layer-final-opens-both"), fixture("class/layer-extent-from")]
        feed = "\n".join(json.dumps(v) for v in vs) + "\n"
        proc = subprocess.run([sys.executable, str(ROOT / "tools" / "run_vectors.py")], input=feed.encode(),
                              capture_output=True, check=True)
        lines: List[Dict[str, Any]] = [json.loads(x) for x in proc.stdout.decode().splitlines()]
        self.assertEqual(lines[0], {"id": vs[0]["id"], "error": None, "skipped": "subclass"})
        self.assertEqual(lines[1], {"id": vs[1]["id"], "error": None, "flattened": vs[1]["flattened"],
                                    "class_hash": vs[1]["class_hash"]})

    def test_a_class_vector_with_no_definer_runs(self) -> None:
        run = runner().run_vector
        for vid in VALID_FROM:
            v = fixture(vid)
            with self.subTest(vid):
                self.assertEqual(run(v), {"id": v["id"], "error": None, "flattened": v["flattened"],
                                          "class_hash": v["class_hash"]})
        for vid, code in INVALID_FROM:
            with self.subTest(vid):
                self.assertEqual(run(fixture(vid)), {"id": vid, "error": code})


# ---------------------------------------------------------------------------------------------------------------
# 16.8: members of a class answer that no describe answer defines

class UnknownMembersTest(unittest.TestCase):
    def setUp(self) -> None:
        self.v = fixture("describe/class-publisher")

    def check(self, answer: Any) -> Any:
        return datumesh.check_describe(answer, self.v.get("classes") or {}, self.v.get("functions"))

    def test_the_vector_itself_passes(self) -> None:
        self.assertTrue(self.check(self.v["input"]).ok)

    def test_linked_from_in_a_class_answer_is_ignored(self) -> None:
        a = json.loads(self.v["input"])
        a["linked_from"] = {"books.example.org/invoice": ["customer"]}
        res = self.check(a)
        self.assertEqual((res.ok, res.code), (True, "OK"))
        self.assertTrue(self.check(json.dumps(a)).ok)

    def test_rebuilt_from_in_a_class_answer_is_ignored(self) -> None:
        a = json.loads(self.v["input"])
        a["rebuilt_from"] = {"super_a": "books.example.org/p/a"}
        res = self.check(a)
        self.assertEqual((res.ok, res.code), (True, "OK"))
        self.assertTrue(self.check(json.dumps(a)).ok)

    def test_both_together_and_an_empty_value(self) -> None:
        a = json.loads(self.v["input"])
        a["rebuilt_from"] = {}
        a["linked_from"] = []
        self.assertTrue(self.check(a).ok)


# ---------------------------------------------------------------------------------------------------------------
# 10.1 step 7.4: the value's type

SN = fixture("receipt/stored-number")
SEED = bytes.fromhex(SN["keypair"]["seed"])


def resign(receipt: Dict[str, Any]) -> Dict[str, Any]:
    from nacl.signing import SigningKey
    r = {k: v for k, v in receipt.items() if k != "sig"}
    r["sig"] = SigningKey(SEED).sign(datumesh.jcs(r)).signature.hex()
    return r


class ReturnTypeTest(unittest.TestCase):
    def test_the_released_vector_is_e_return_type(self) -> None:
        v = fixture("invalid/receipt-return-type")
        res = datumesh.verify(v["input"], env_keys(v["keys"]), recompute_of(v))
        self.assertEqual((res.ok, res.code), (False, "E_RETURN_TYPE"))

    def test_a_signed_value_of_the_wrong_type_is_refused_at_step_7_4(self) -> None:
        receipt = json.loads(SN["input"])
        receipt["type"] = "string"
        receipt["value"] = "1.0892"
        rc = recompute_of(SN)
        res = datumesh.verify(json.dumps(resign(receipt)), env_keys(SN["keys"]), rc)
        self.assertEqual((res.ok, res.code), (False, "E_RETURN_TYPE"))
        # the unedited receipt recomputes
        ok = datumesh.verify(SN["input"], env_keys(SN["keys"]), rc)
        self.assertEqual((ok.ok, ok.level), (True, "recomputed"))

    def test_every_other_scalar_type_is_refused_for_a_number_function(self) -> None:
        for ty, value in (("string", "x"), ("boolean", True), ("date", "2024-03-15"), ("integer", "1")):
            receipt = json.loads(SN["input"])
            receipt["type"], receipt["value"] = ty, value
            with self.subTest(ty):
                res = datumesh.verify(json.dumps(resign(receipt)), env_keys(SN["keys"]), recompute_of(SN))
                self.assertFalse(res.ok)
                self.assertIn(res.code, ("E_RETURN_TYPE", "E_SCHEMA", "E_CANON_NUMBER", "E_CANON_DATE"))

    def _class_typed(self, classes: List[str], value: str) -> Any:
        desc = copy.deepcopy(SN["recompute"]["descriptor"])
        desc["signature"]["returns"] = {"type": "string", "classes": classes}
        receipt = json.loads(SN["input"])
        receipt["cell"]["fn_hash"] = datumesh.function_hash(desc)
        receipt["type"], receipt["value"] = "string", value
        rc = {"descriptor": desc, "inputs": {}, "value": {"type": "string", "value": value}}
        return datumesh.verify(json.dumps(resign(receipt)), env_keys(SN["keys"]), rc)

    def test_a_value_of_the_wrong_type_for_a_class_typed_function_is_e_return_type(self) -> None:
        # the function returns an object key (type string, classes); a number is not that type
        desc = copy.deepcopy(SN["recompute"]["descriptor"])
        desc["signature"]["returns"] = {"type": "string", "classes": ["books.example.org/invoice"]}
        receipt = json.loads(SN["input"])
        receipt["cell"]["fn_hash"] = datumesh.function_hash(desc)
        res = datumesh.verify(json.dumps(resign(receipt)), env_keys(SN["keys"]),
                              {"descriptor": desc, "inputs": {}, "value": {"type": "number", "value": "1.0892"}})
        self.assertEqual((res.ok, res.code), (False, "E_RETURN_TYPE"))

    def test_a_key_of_a_class_the_function_names_recomputes(self) -> None:
        res = self._class_typed(["books.example.org/invoice"], 'books.example.org/invoice(no:"A1")')
        self.assertEqual((res.ok, res.level), (True, "recomputed"))

    def test_a_key_of_another_class_is_the_meshs_to_refuse_not_step_7_4s(self) -> None:
        # READING TO CONFIRM (the coordinator's list says: refused at step 7.4). Step 7.4 compares `type` only
        # (SPEC 10.1); that the value is the key of one of the declared classes is a duty of the mesh that records the
        # value (8.1: E_KEY_ENCODING), "that the object exists is not checked". So a verifier recomputes this receipt.
        res = self._class_typed(["books.example.org/invoice"], 'books.example.org/credit_note(no:"A1")')
        self.assertEqual((res.ok, res.level), (True, "recomputed"))


# ---------------------------------------------------------------------------------------------------------------
# Receipts of figures worked out by a subclass's method with super in it (16.3): the verifier recomputes nothing of
# the formula itself: step 7 of 10.1 compares the evaluator's figure and checks the inputs' receipts.

class SuperReceiptTest(unittest.TestCase):
    def verify(self, vid: str) -> Any:
        v = fixture(vid)
        return v, datumesh.verify(v["input"], env_keys(v["keys"]), recompute_of(v))

    def test_s_balance_of_day_5_is_recomputed(self) -> None:
        v, res = self.verify("receipt/layer-super-computed")
        self.assertEqual((res.ok, res.code, res.level), (True, "OK", "recomputed"))
        self.assertEqual(json.loads(v["input"])["value"], "250")
        self.assertEqual(len(json.loads(v["input"])["inputs"]), 1)  # S/super_balance, by its receipt
        self.assertEqual(res.hash, v["sha256"])

    def test_the_parents_text_as_s_sees_it_is_recomputed_too(self) -> None:
        v, res = self.verify("receipt/layer-super-copy-computed")
        self.assertEqual((res.ok, res.code, res.level), (True, "OK", "recomputed"))
        self.assertEqual(json.loads(v["input"])["value"], "240")
        self.assertEqual(len(json.loads(v["input"])["inputs"]), 2)

    def test_the_input_of_balance_is_the_receipt_of_super_balance(self) -> None:
        a = fixture("receipt/layer-super-computed")
        b = fixture("receipt/layer-super-copy-computed")
        self.assertEqual(json.loads(b["input"])["cell"]["fn"], "super_balance")
        self.assertEqual(json.loads(a["input"])["inputs"], [datumesh.receipt_hash(b["input"])])

    def test_the_value_signed_again_with_260_is_refused_at_recomputation(self) -> None:
        v, res = self.verify("invalid/receipt-layer-super-value-mismatch")
        self.assertEqual(v["error"], "E_VALUE_MISMATCH")
        self.assertEqual((res.ok, res.code), (False, "E_VALUE_MISMATCH"))
        # signed, so without recomputation it verifies at level signed
        plain = datumesh.verify(v["input"], env_keys(v["keys"]))
        self.assertEqual((plain.ok, plain.level), (True, "signed"))

    def test_the_runner_gives_the_vectors_expected_outputs(self) -> None:
        run = runner().run_vector
        for vid in ("receipt/layer-super-computed", "receipt/layer-super-copy-computed"):
            v = fixture(vid)
            got = run(v)
            self.assertIsNone(got["error"], vid)
            self.assertEqual((got["sha256"], got["level"]), (v["sha256"], "recomputed"), vid)
        v = fixture("invalid/receipt-layer-super-value-mismatch")
        self.assertEqual(run(v), {"id": v["id"], "error": "E_VALUE_MISMATCH"})


if __name__ == "__main__":
    unittest.main()
