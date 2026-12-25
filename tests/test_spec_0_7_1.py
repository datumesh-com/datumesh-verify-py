"""spec-0.7.1 (datumesh-spec branch spec-0.7.1 at 0edfd28, not yet released): what a verifier library gains.

* 10.2 appends three codes, in this order: ``E_LISTED_ELSEWHERE``, ``E_FILES_DOC`` and ``E_KEY_NOT_HELD``.
* 5.5 (S1, D126): a ``not_covered`` envelope may carry ``error`` ``E_LISTED_ELSEWHERE`` with ``mesh`` and ``name``,
  both required, allowed with that code only; ``mesh`` is exactly the origin of ``name``'s host, ``https://<host>``,
  or, for an unrooted host (2.5), a loopback origin (9.6). A verifier treats it as ``E_NAME_UNBOUND``: a well-formed
  ``not_covered``. No ``error`` envelope carries ``E_LISTED_ELSEWHERE`` or ``E_KEY_NOT_HELD`` (5.5); ``E_FILES_DOC``
  is not among the codes 5.5 refuses there, so an ``error`` envelope may carry it, as it may ``E_MESH_DOC``.
* 16.8 and 9.6 (S2, D127): a function answer or a ``find`` result of a listed name carries ``listed`` (true),
  ``mesh``, ``publisher`` and ``last_seen`` (a date), together; ``mesh`` and ``last_seen`` are absent otherwise, and
  a class answer is never listed. A member of a class answer, a function answer or a ``find`` result that no describe
  answer or find result defines is ignored; one defined for another kind is still refused, and object and catalogue
  answers and the objects inside any answer keep their exact members.
* The kinds of a host of plain files and ``key-not-held`` are not this library's (tests/util.py SKIPPED_KINDS): the
  runner skips them with a reason, and every receipt in the new vectors still verifies by section 10 here.

The vectors are the reference (test_conformance runs them); these tests exercise the same rules through the API with
edited copies, so a library that only passes the vectors by shape still fails here. Written before the
implementation: they fail until the library supports spec-0.7.1. Expected results follow the spec text and were
checked against the reference tool (tools/canon.py, tools/files.py at 0edfd28) used as a black box.
"""

from __future__ import annotations

import copy
import json
import unittest
from typing import Any, Dict

from util import CONVENIENCE_KINDS, FILES_KINDS, FORMULA_KINDS, ROOT, env_keys, load_vectors, runner, vectors_of

import datumesh

NEW_CODES = ("E_LISTED_ELSEWHERE", "E_FILES_DOC", "E_KEY_NOT_HELD")


def vector(vid: str) -> Dict[str, Any]:
    v: Dict[str, Any] = json.loads((ROOT / "spec" / "vectors" / f"{vid}.json").read_text(encoding="utf-8"))
    return v


def without(obj: Dict[str, Any], *names: str) -> Dict[str, Any]:
    return {k: v for k, v in copy.deepcopy(obj).items() if k not in names}


# ---------------------------------------------------------------------------------------------------------------
# 10.2: the three codes

class CodesTest(unittest.TestCase):
    def test_appended_in_the_order_of_10_2(self) -> None:
        codes = datumesh.ERROR_CODES
        self.assertEqual(codes[-3:], NEW_CODES)
        self.assertEqual(codes[-5:-3], ("E_WHATIF_UNSUPPORTED", "E_WHATIF_NO_SOLUTION"))
        self.assertEqual(len(codes), 71)  # spec-0.7.3: three more, after E_CANON_DATE (10.2)

    def test_datumesh_error_accepts_them(self) -> None:
        for c in NEW_CODES:
            self.assertEqual(datumesh.DatumeshError(c).code, c)

    def test_none_is_a_success_or_fault_code(self) -> None:
        for c in NEW_CODES:
            self.assertNotIn(c, datumesh.SUCCESS_CODES)
            self.assertNotIn(c, datumesh.FAULT_CODES)


# ---------------------------------------------------------------------------------------------------------------
# 5.5: E_LISTED_ELSEWHERE, with mesh and name

LE = vector("envelope/not-covered-listed-elsewhere")
LEBODY = json.loads(LE["input"])  # name source.example.org/bank_rate, mesh https://source.example.org
LEKEYS = env_keys(LE["keys"])
LEREQ = LE["request"]
UNROOTED = json.loads(vector("envelope/not-covered-listed-elsewhere-unrooted")["input"])  # source.local.invalid


def env(body: Any, status: int = 404, request: Dict[str, Any] = LEREQ) -> Any:
    return datumesh.check_envelope(status, json.dumps(body), LEKEYS, request)


class ListedElsewhereTest(unittest.TestCase):
    def assertOk(self, body: Any, status: int = 404, request: Dict[str, Any] = LEREQ) -> Any:
        res = env(body, status, request)
        self.assertEqual((res.ok, res.code), (True, "OK"), res)
        return res

    def assertRefused(self, body: Any, status: int = 404, request: Dict[str, Any] = LEREQ) -> None:
        res = env(body, status, request)
        self.assertEqual((res.ok, res.code), (False, "E_ENVELOPE"), (body, status, res))

    def test_a_well_formed_not_covered(self) -> None:
        res = self.assertOk(LEBODY)
        self.assertEqual((res.outcome, res.error, res.trust, res.receipt_hash, res.fault),
                         ("not_covered", "E_LISTED_ELSEWHERE", None, None, None))

    def test_treated_as_e_name_unbound(self) -> None:
        listed = self.assertOk(LEBODY)
        unbound = self.assertOk({"outcome": "not_covered", "error": "E_NAME_UNBOUND"})
        for field in ("ok", "code", "outcome", "trust", "receipt_hash", "fault", "fn_hash", "path"):
            self.assertEqual(getattr(listed, field), getattr(unbound, field), field)

    def test_status_404_only(self) -> None:
        for status in (200, 400, 403, 500, 502):
            with self.subTest(status=status):
                self.assertRefused(LEBODY, status)

    def test_mesh_and_name_both_required(self) -> None:
        for names in (("mesh",), ("name",), ("mesh", "name")):
            with self.subTest(names):
                self.assertRefused(without(LEBODY, *names))

    def test_mesh_and_name_with_that_code_only(self) -> None:
        extra = {"mesh": LEBODY["mesh"], "name": LEBODY["name"]}
        for base, status in (({"outcome": "not_covered", "error": "E_NAME_UNBOUND"}, 404),
                             ({"outcome": "not_covered", "error": "E_NAMESPACE_SUSPENDED"}, 404),
                             ({"outcome": "not_covered"}, 404),
                             ({"outcome": "not_covered", "fault": "E_FORMULA_DIV_ZERO"}, 404),
                             ({"outcome": "error", "error": "E_EVAL_UNAVAILABLE"}, 500),
                             ({"outcome": "bad_request", "error": "E_PARSE_URI"}, 400),
                             ({"outcome": "unlicensed"}, 403),
                             ({"outcome": "rate_limited", "retry_after_seconds": 5}, 429)):
            with self.subTest(base):
                self.assertOk(base, status)  # the base is valid
                self.assertRefused(dict(base, **extra), status)
        # one of them alone, with another code
        for member in ("mesh", "name"):
            with self.subTest(member):
                self.assertRefused({"outcome": "not_covered", "error": "E_NAME_UNBOUND", member: LEBODY[member]})

    def test_never_an_error_or_bad_request_code(self) -> None:
        for outcome, status in (("error", 500), ("error", 502), ("bad_request", 400)):
            with self.subTest(outcome=outcome, status=status):
                self.assertRefused(dict(LEBODY, outcome=outcome), status)
                self.assertRefused({"outcome": outcome, "error": "E_LISTED_ELSEWHERE"}, status)

    def test_not_with_fault_or_a_receipt(self) -> None:
        self.assertRefused(dict(LEBODY, fault="E_FORMULA_DIV_ZERO"))
        self.assertEqual(env(json.loads(vector("invalid/envelope-listed-elsewhere-with-receipt")["input"])).code,
                         "E_ENVELOPE")

    def test_mesh_is_exactly_the_origin_of_the_names_host(self) -> None:
        for mesh in ("https://other.example.org", "https://source.example.org/", "https://source.example.org:443",
                     "https://source.example.org/bank_rate", "http://source.example.org", "HTTPS://source.example.org",
                     "https://SOURCE.example.org", "https://example.org", "https://www.source.example.org",
                     "http://127.0.0.1:8081", "http://localhost", "source.example.org", "", 5, None, ["x"]):
            with self.subTest(mesh=mesh):
                self.assertRefused(dict(LEBODY, mesh=mesh))

    def test_the_host_is_the_first_segment(self) -> None:
        # 2.3: a later DNS segment is a label only; the name's host publishes it
        name = "source.example.org/relay/ecb.europa.eu/fx_reference"
        self.assertOk(dict(LEBODY, name=name))
        self.assertRefused(dict(LEBODY, name=name, mesh="https://ecb.europa.eu"))

    def test_mesh_follows_the_name(self) -> None:
        self.assertOk(dict(LEBODY, name="other.example.net/bank_rate", mesh="https://other.example.net"))
        self.assertRefused(dict(LEBODY, name="other.example.net/bank_rate"))

    def test_an_unrooted_host_may_have_a_loopback_origin(self) -> None:
        self.assertOk(UNROOTED)
        for mesh in ("https://source.local.invalid", "http://127.0.0.1", "http://127.0.0.1:8081", "http://[::1]",
                     "http://[::1]:9", "http://localhost", "http://localhost:65535", "http://localhost:1"):
            with self.subTest(mesh=mesh):
                self.assertOk(dict(UNROOTED, mesh=mesh))
        for mesh in ("http://127.0.0.1:0", "http://127.0.0.1:08081", "http://127.0.0.1:65536", "http://LOCALHOST",
                     "http://127.0.0.2", "http://127.0.0.1:8081/", "https://localhost", "https://127.0.0.1",
                     "http://source.local.invalid", "https://other.local.invalid", "http://[0:0:0:0:0:0:0:1]"):
            with self.subTest(mesh=mesh):
                self.assertRefused(dict(UNROOTED, mesh=mesh))

    def test_name_is_a_full_function_name(self) -> None:
        for name in ("source.example.org", "Bank Rate", "source.example.org/Bank_Rate", "source.example.org/",
                     "/bank_rate", "", 7, None, {"fn": "bank_rate"}):
            with self.subTest(name=name):
                self.assertRefused(dict(LEBODY, name=name))

    def test_pin_echo_as_for_any_not_covered(self) -> None:
        v = vector("envelope/not-covered-listed-elsewhere-pinned")
        body, req = json.loads(v["input"]), v["request"]
        self.assertOk(body, request=req)
        self.assertRefused(without(body, "fn_hash"), request=req)
        self.assertRefused(dict(body, fn_hash="0" * 64), request=req)

    def test_at_the_slice_endpoint(self) -> None:
        v = vector("envelope/slice-listed-elsewhere")
        res = self.assertOk(json.loads(v["input"]), request=v["request"])
        self.assertEqual((res.outcome, res.error, res.members), ("not_covered", "E_LISTED_ELSEWHERE", ()))
        self.assertRefused(without(json.loads(v["input"]), "mesh"), request=v["request"])

    def test_a_batch_item(self) -> None:
        reqs = [LEREQ, LEREQ]
        items = [{"status": 404, "envelope": LEBODY},
                 {"status": 404, "envelope": without(LEBODY, "mesh")}]
        res = datumesh.check_batch(200, json.dumps(items), LEKEYS, reqs)
        self.assertTrue(res.ok, res)
        self.assertEqual([(i.ok, i.code, i.outcome) for i in res.items],
                         [(True, "OK", "not_covered"), (False, "E_ENVELOPE", None)])


# ---------------------------------------------------------------------------------------------------------------
# 5.5 and 5.6: E_KEY_NOT_HELD in no protocol envelope; E_FILES_DOC may be an error envelope's code

class OtherNewCodesInEnvelopesTest(unittest.TestCase):
    def test_key_not_held_in_no_protocol_envelope(self) -> None:
        for body, status in (({"outcome": "not_covered", "error": "E_KEY_NOT_HELD"}, 404),
                             ({"outcome": "error", "error": "E_KEY_NOT_HELD"}, 500),
                             ({"outcome": "bad_request", "error": "E_KEY_NOT_HELD"}, 400),
                             (json.loads(vector("key-not-held/body")["input"]), 404)):
            with self.subTest(body):
                self.assertEqual(env(body, status).code, "E_ENVELOPE")

    def test_files_doc_in_an_error_envelope(self) -> None:
        for status in (500, 502, 503):
            with self.subTest(status=status):
                res = env({"outcome": "error", "error": "E_FILES_DOC"}, status)
                self.assertEqual((res.ok, res.code, res.outcome, res.error), (True, "OK", "error", "E_FILES_DOC"))

    def test_files_doc_in_no_other_outcome(self) -> None:
        for body, status in (({"outcome": "not_covered", "error": "E_FILES_DOC"}, 404),
                             ({"outcome": "bad_request", "error": "E_FILES_DOC"}, 400)):
            with self.subTest(body):
                self.assertEqual(env(body, status).code, "E_ENVELOPE")

    def test_an_empty_slice_still_answers_a_key_not_held(self) -> None:
        v = vector("envelope/slice-empty-for-key-not-held")
        res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
        self.assertEqual((res.ok, res.outcome, res.members), (True, "ok", ()))


# ---------------------------------------------------------------------------------------------------------------
# 16.8: listed function answers

FL = vector("describe/function-listed")
FLANSWER = json.loads(FL["input"])
FLFNS = FL["functions"]
LISTED = ("listed", "mesh", "last_seen")


def describe(answer: Any, classes: Any = None, functions: Any = FLFNS) -> Any:
    return datumesh.check_describe(json.dumps(answer), classes or {}, functions)


class ListedFunctionAnswerTest(unittest.TestCase):
    def assertOk(self, answer: Any, **kw: Any) -> None:
        res = describe(answer, **kw)
        self.assertEqual((res.ok, res.code, res.kind), (True, "OK", "function"), (answer, res))

    def assertBad(self, answer: Any, **kw: Any) -> None:
        res = describe(answer, **kw)
        self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"), (answer, res))

    def test_listed(self) -> None:
        self.assertOk(FLANSWER)
        self.assertOk(FLANSWER, functions=None)
        self.assertOk(without(FLANSWER, *LISTED))  # the same name, held by the mesh

    def test_listed_is_true(self) -> None:
        for value in (False, "true", 1, None, [], {}):
            with self.subTest(value=value):
                self.assertBad(dict(FLANSWER, listed=value))

    def test_the_four_together(self) -> None:
        for member in ("listed", "mesh", "publisher", "last_seen"):
            with self.subTest(member):
                self.assertBad(without(FLANSWER, member))
        # mesh and last_seen are absent on a name the mesh holds
        held = without(FLANSWER, *LISTED)
        for member in ("mesh", "last_seen"):
            with self.subTest(member):
                self.assertBad(dict(held, **{member: FLANSWER[member]}))

    def test_mesh_is_the_origin_of_the_host_of_fn(self) -> None:
        for mesh in ("https://other.example.org", "https://source.example.org/", "http://source.example.org",
                     "https://source.example.org:443", "http://127.0.0.1:8081", "", 1):
            with self.subTest(mesh=mesh):
                self.assertBad(dict(FLANSWER, mesh=mesh))

    def test_an_unrooted_listed_name(self) -> None:
        a = dict(FLANSWER, fn="source.local.invalid/fx_rate", publisher="source.local.invalid")
        for mesh in ("https://source.local.invalid", "http://127.0.0.1:8081", "http://localhost"):
            with self.subTest(mesh=mesh):
                self.assertOk(dict(a, mesh=mesh))
        self.assertBad(dict(a, mesh="https://source.example.org"))

    def test_last_seen_is_a_date(self) -> None:
        for value in ("2026-11-30T12:00:00.000000Z", "2026-02-30", "2026-11-3", "30/11/2026", "", 20261130, None):
            with self.subTest(value=value):
                self.assertBad(dict(FLANSWER, last_seen=value))

    def test_publisher_is_the_host(self) -> None:
        self.assertBad(dict(FLANSWER, publisher="other.example.org"))

    def test_checked_against_the_held_descriptor_as_any(self) -> None:
        args = copy.deepcopy(FLANSWER["args"])
        args["quote"]["type"] = "date"
        self.assertBad(dict(FLANSWER, args=args))
        self.assertBad(without(FLANSWER, "fn_hash"))

    def test_a_class_answer_is_never_listed(self) -> None:
        v = vector("describe/class")
        cls = json.loads(v["input"])
        self.assertTrue(describe(cls, v["classes"], None).ok)
        for extra in ({"listed": True}, {"mesh": "https://rates.example.org"}, {"last_seen": "2026-11-30"},
                      {"listed": True, "mesh": "https://rates.example.org", "publisher": "rates.example.org",
                       "last_seen": "2026-11-30"}):
            with self.subTest(extra):
                res = describe(dict(cls, **extra), v["classes"], None)
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))


# ---------------------------------------------------------------------------------------------------------------
# 16.8: unknown members

UNKNOWN = {"x_rank": 3, "score": "0.93", "served_by": {"region": "eu", "nested": [1, {"a": True}]}, "zz": False}


class UnknownMembersTest(unittest.TestCase):
    def test_ignored_in_a_function_answer(self) -> None:
        for base in (FLANSWER, without(FLANSWER, *LISTED), without(FLANSWER, *LISTED, "publisher")):
            with self.subTest(sorted(base)):
                res = describe(dict(base, **UNKNOWN))
                self.assertEqual((res.ok, res.code, res.kind), (True, "OK", "function"), res)

    def test_ignored_in_a_class_answer(self) -> None:
        for vid in ("describe/class", "describe/class-publisher", "describe/class-facets", "describe/class-functions"):
            v = vector(vid)
            with self.subTest(vid):
                res = datumesh.check_describe(json.dumps(dict(json.loads(v["input"]), **UNKNOWN)), v["classes"],
                                              v.get("functions"))
                self.assertEqual((res.ok, res.code, res.kind), (True, "OK", "class"), res)

    def test_the_rest_is_still_checked(self) -> None:
        self.assertEqual(describe(dict(FLANSWER, fn_hash="ABC", **UNKNOWN)).code, "E_DESCRIBE")
        self.assertEqual(describe(dict(without(FLANSWER, "args"), **UNKNOWN)).code, "E_DESCRIBE")
        v = vector("describe/class")
        cls = json.loads(v["input"])
        res = datumesh.check_describe(json.dumps(dict(cls, class_hash="0" * 64, **UNKNOWN)), v["classes"])
        self.assertEqual(res.code, "E_DESCRIBE")

    def test_another_kinds_member_is_refused(self) -> None:
        v = vector("describe/class")
        cls = json.loads(v["input"])
        obj = json.loads(vector("describe/object")["input"])
        for member, value in (("class_hash", cls["class_hash"]), ("methods", {}), ("descriptor", cls["descriptor"]),
                              ("call", obj["call"]), ("object_id", obj["object_id"]), ("short_id", obj["short_id"]),
                              ("same_as", obj["same_as"]), ("domains", []), ("rule", "x"), ("host", "x"),
                              ("extensions", {}), ("resolved", {}), ("class", cls["class"]), ("object", {})):
            with self.subTest(function_answer_with=member):
                self.assertEqual(describe(dict(FLANSWER, **{member: value})).code, "E_DESCRIBE")
        for member, value in (("fn", "rates.example.org/fx_rate"), ("fn_hash", "0" * 64), ("args", {}),
                              ("returns", "string"), ("call", obj["call"]), ("short_id", obj["short_id"]),
                              ("domains", []), ("listed", True), ("source", {}), ("tests", {})):
            with self.subTest(class_answer_with=member):
                res = datumesh.check_describe(json.dumps(dict(cls, **{member: value})), v["classes"])
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_object_and_catalogue_answers_stay_exact(self) -> None:
        v = vector("describe/object")
        self.assertTrue(datumesh.check_describe(v["input"], v["classes"]).ok)
        res = datumesh.check_describe(json.dumps(dict(json.loads(v["input"]), x_rank=3)), v["classes"])
        self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))
        c = vector("describe/catalog")
        self.assertTrue(datumesh.check_describe(c["input"], c.get("classes") or {}).ok)
        res = datumesh.check_describe(json.dumps(dict(json.loads(c["input"]), x_rank=3)), c.get("classes") or {})
        self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_objects_inside_an_answer_stay_exact(self) -> None:
        v = vector("describe/class")
        cls = json.loads(v["input"])
        m = sorted(cls["methods"])[0]
        inner = copy.deepcopy(cls)
        inner["methods"][m]["x_rank"] = 3
        self.assertEqual(datumesh.check_describe(json.dumps(inner), v["classes"]).code, "E_DESCRIBE")
        fts = vector("describe/function-tests-source")
        a = json.loads(fts["input"])
        self.assertTrue(datumesh.check_describe(fts["input"], fts.get("classes") or {}, fts.get("functions")).ok)
        for member in ("tests", "source"):
            with self.subTest(member):
                b = copy.deepcopy(a)
                b[member]["x_rank"] = 3
                res = datumesh.check_describe(json.dumps(b), fts.get("classes") or {}, fts.get("functions"))
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))


# ---------------------------------------------------------------------------------------------------------------
# 9.6 and 16.8: listed find results

FR = json.loads(vector("describe/find-result-listed")["input"])


def find(result: Any) -> Any:
    return datumesh.check_find_result(json.dumps(result))


class ListedFindResultTest(unittest.TestCase):
    def assertOk(self, result: Any) -> None:
        res = find(result)
        self.assertEqual((res.ok, res.code), (True, "OK"), (result, res))

    def assertBad(self, result: Any) -> None:
        res = find(result)
        self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"), (result, res))

    def test_listed_and_held(self) -> None:
        self.assertOk(FR)
        self.assertOk(without(FR, *LISTED))
        self.assertOk(dict(FR, **UNKNOWN))

    def test_the_four_together(self) -> None:
        for member in ("listed", "mesh", "publisher", "last_seen"):
            with self.subTest(member):
                self.assertBad(without(FR, member))
        held = without(FR, *LISTED)
        for member in ("mesh", "last_seen"):
            with self.subTest(member):
                self.assertBad(dict(held, **{member: FR[member]}))

    def test_listed_is_true(self) -> None:
        for value in (False, "true", 1, None):
            with self.subTest(value=value):
                self.assertBad(dict(FR, listed=value))

    def test_a_listed_result_names_its_fn(self) -> None:
        self.assertBad(without(FR, "fn"))
        self.assertBad(dict(FR, fn=5))

    def test_mesh_and_last_seen(self) -> None:
        for mesh in ("https://other.example.org", "https://source.example.org/", "http://source.example.org",
                     "http://127.0.0.1:8081"):
            with self.subTest(mesh=mesh):
                self.assertBad(dict(FR, mesh=mesh))
        self.assertOk(dict(FR, fn="source.local.invalid/fx_rate", publisher="source.local.invalid",
                           mesh="http://127.0.0.1:8081"))
        for value in ("2026-11-30T00:00:00.000000Z", "2026-13-01", 20261130):
            with self.subTest(last_seen=value):
                self.assertBad(dict(FR, last_seen=value))


# ---------------------------------------------------------------------------------------------------------------
# The vector runner: the kinds that are not this library's are skipped, visibly, with a reason

class RunnerKindsTest(unittest.TestCase):
    def test_skip_reasons(self) -> None:
        mod = runner()
        reasons = mod.SKIP_REASONS
        # the class layer: an example of the kind `subclass` needs define, which a verifier does not have
        self.assertEqual(set(reasons), set(FORMULA_KINDS + FILES_KINDS + CONVENIENCE_KINDS + ("subclass",)))
        for kind, reason in reasons.items():
            self.assertIsInstance(reason, str, kind)
            self.assertTrue(reason.strip(), kind)
        for kind in FILES_KINDS + CONVENIENCE_KINDS:
            self.assertIn("tools/files.py", reasons[kind], kind)  # the reference checker of 9.10 and of 5.6's body
        self.assertEqual(tuple(mod.FILES_KINDS), FILES_KINDS)

    def test_a_skipped_vector_has_the_skip_line(self) -> None:
        run = runner().run_vector
        n = 0
        for v in load_vectors():
            if v["kind"] in FILES_KINDS + CONVENIENCE_KINDS:
                with self.subTest(v["id"]):
                    self.assertEqual(run(v), {"id": v["id"], "error": None, "skipped": v["kind"]})
                n += 1
        self.assertEqual(n, 118)


# ---------------------------------------------------------------------------------------------------------------
# Every receipt in the new vectors verifies by section 10 (spec 14: "Every receipt in them is signed with the vector
# keys of tools/gen_vectors.py and verifies by section 10 with its host's key document alone"). Verification is
# unchanged by spec-0.7.1 (F2.6): this test is a guard, and passes before the implementation as after it.

class NewVectorReceiptsTest(unittest.TestCase):
    def test_every_receipt_of_the_asof_pick_vectors(self) -> None:
        seen = 0
        ok = 0
        for v in vectors_of("asof-pick"):
            keys = env_keys(v["keys"])
            for h, text in v["receipts"].items():
                with self.subTest(v["id"], receipt=h[:12]):
                    res = datumesh.verify(text, keys)
                    seen += 1
                    if v.get("error") in ("E_SIGNATURE", "E_KEY_UNKNOWN"):
                        # the one receipt of these vectors is the failing one: section 10's code
                        self.assertEqual((res.ok, res.code), (False, v["error"]))
                        continue
                    self.assertEqual((res.ok, res.code, res.level), (True, "OK", "signed"), res)
                    self.assertEqual(res.hash, datumesh.receipt_hash(text))
                    receipt = json.loads(text)
                    self.assertEqual(res.key, receipt["computed_by"])
                    self.assertEqual(receipt["publisher"], v["host"])
                    if v["id"] != "invalid/asof-pick-receipt-other-hash":  # its host serves it under another hash
                        self.assertEqual(res.hash, h)
                    else:
                        self.assertNotEqual(res.hash, h)
                    if v["valid"] and v["picked"] == h:
                        self.assertEqual("withdrawn" in receipt, v["outcome"] == "not_covered", v["id"])
                    ok += 1
        self.assertEqual((seen, ok), (18, 16))

    def test_the_picked_receipt_is_served(self) -> None:
        for v in vectors_of("asof-pick", True):
            with self.subTest(v["id"]):
                if v["picked"] is None:
                    self.assertEqual(v["outcome"], "not_covered")
                else:
                    self.assertIn(v["picked"], v["receipts"])

    def test_the_envelope_receipts(self) -> None:
        # the new envelope vectors that carry a receipt, through check_envelope with their keys
        n = 0
        for vid in ("envelope/job-result-reused-for-named-asof",):
            v = vector(vid)
            res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
            self.assertEqual((res.ok, res.receipt_hash, res.trust), (True, v["receipt_hash"], v["trust"]))
            receipt = json.loads(v["input"])["receipt"]
            self.assertEqual(datumesh.verify(json.dumps(receipt), env_keys(v["keys"])).hash, v["receipt_hash"])
            n += 1
        self.assertEqual(n, 1)


if __name__ == "__main__":
    unittest.main()
