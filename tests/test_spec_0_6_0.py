"""spec-0.6.0 (build2-part1, spec commit 640898c; CONTRACT-build2-part1-libs.md, C1 to C7), tests first.

The vectors are final; the spec text is not, so the expected codes come from the vectors and the contract:

* C2: the receipt member ``source`` (checks in 10.1's member order, ``retrieved <= issued`` as E_TIME_ORDER) and
  the trust value ``relayed``;
* C5: request ``overrides`` and ``solve``, the ``scenario`` outcome, E_WHATIF_UNSUPPORTED and E_WHATIF_NO_SOLUTION,
  the mesh endpoint ``whatif``;
* C6: ``cycle`` in an ``error`` envelope with E_EVAL_UNAVAILABLE;
* C7: describe's ``tests`` and ``source``, and the function answer (``kind: "function"``).

C1 (no backdating), C3 (digit-led words: the formula dialect) and C4 (tests for public functions) are not verifier
code. ``call`` vectors stay skipped.

New API specified here (additive; IMPL-NOTES to follow):

* ``datumesh.Scenario``: a frozen dataclass with ``cell`` (dict), ``type`` (str), ``value`` (str), ``asof`` (str),
  ``overrides`` (a sequence of dicts) and ``solved`` (a dict or None), and nothing a verified receipt has: no
  ``ok``, ``code``, ``level``, ``hash``, ``key``, ``trust``, ``receipt_hash`` or ``sig``. It is not a
  ``VerifyResult`` or an ``EnvelopeResult``.
* ``EnvelopeResult.scenario``: a ``Scenario`` exactly when the outcome is ``scenario``, else None. A scenario
  result has ``trust`` None and ``receipt_hash`` None. ``EnvelopeResult.cycle``: the ``cycle`` object (a dict with
  ``path`` and ``fixes``) of an ``error`` envelope, else None.
* ``check_envelope``'s ``request`` takes ``overrides`` (the canonical array: a list) and ``solve`` (the vary cell id,
  64 lowercase hex digits); a malformed one raises TypeError or ValueError (the caller's error, 5.5).
* ``VerifyResult.source``: the receipt's ``source`` object (a dict), or None.
* ``datumesh.TRUST`` gains ``relayed`` as its fifth value; ``ERROR_CODES`` gains ``E_WHATIF_UNSUPPORTED`` and
  ``E_WHATIF_NO_SOLUTION``, appended in this order (the placement is an assumption of these tests, see
  DEFECTS); ``FAULT_CODES`` is unchanged (the eight formula faults; a not_covered envelope's ``fault`` may also be
  ``E_WHATIF_NO_SOLUTION``, with ``overrides`` in the request); ``MESH_ENDPOINTS`` gains ``whatif``.
* ``DescribeResult.kind`` is ``"function"`` for a function answer.
* ``datumesh.__version__ == "0.6.0"``, ``SPEC_VERSION == "spec-0.6.0"``.
"""

from __future__ import annotations

import collections
import copy
import dataclasses
import json
import pathlib
import re
import unittest
from typing import Any, Dict, List, Optional

from nacl.signing import SigningKey

from util import ROOT, env_keys, expected_output, load_vectors, runner, runner_output, vectors_of

import datumesh

DROP = object()


def vector(vid: str) -> Dict[str, Any]:
    v: Dict[str, Any] = json.loads((ROOT / "spec" / "vectors" / f"{vid}.json").read_text(encoding="utf-8"))
    return v


def new_vectors(kind: Optional[str] = None) -> List[Dict[str, Any]]:
    # spec-0.6.1 and spec-0.6.2 vectors are the next releases' (test_spec_0_6_1.py, test_spec_0_6_2.py), even where a
    # description cites spec-0.6.0
    return [v for v in load_vectors() if "spec-0.6.0" in v.get("description", "")
            and not v.get("description", "").startswith(("spec-0.6.1", "spec-0.6.2")) and (kind is None or v["kind"] == kind)]


def edit(obj: Any, path: Any, value: Any = DROP) -> Any:
    """A deep copy of ``obj`` with the member at ``path`` set (or dropped)."""
    out = copy.deepcopy(obj)
    node = out
    for p in path[:-1]:
        node = node[p]
    if value is DROP:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return out


# ---------------------------------------------------------------------------------------------------------------
# The vectors: every new vector of the kinds the library runs, through the API and through the runner

class NewVectorsTest(unittest.TestCase):
    def test_counts_of_new_vectors(self) -> None:
        counts = collections.Counter(v["kind"] for v in new_vectors())
        # spec-0.6.0 (640898c): 90 new vectors; 941d9b5 adds five envelope vectors: 95 new; spec-0.6.1 adds 142; spec-0.6.2 adds 159: 1870 in all;
        # the classes round and 0.7 round (datumesh-spec-cr 3fa35db) make 2139; spec-0.7.1 (0edfd28) adds 161: 2300; spec-0.7.3 (b3d2a22) adds 360: 2660
        self.assertEqual(sum(collections.Counter(v["kind"] for v in load_vectors()).values()), 2660)
        self.assertEqual(counts["receipt"], 16, counts)  # 2 valid, 14 invalid
        self.assertEqual(counts["envelope"], 41, counts)  # 36, and 5 more in 941d9b5
        self.assertEqual(counts["describe"], 22, counts)
        self.assertEqual(counts["mesh"], 5, counts)
        self.assertEqual(counts["call"], 11, counts)  # skipped by verifier libraries
        self.assertEqual(sum(counts.values()), 95, counts)

    def test_every_new_vector_in_process(self) -> None:
        run = runner().run_vector
        n = collections.Counter()
        for v in new_vectors():
            if v["kind"] == "call":
                continue
            with self.subTest(v["id"]):
                self.assertEqual(run(v), expected_output(v))
                n[v["kind"]] += 1
        self.assertEqual(dict(n), {"receipt": 16, "envelope": 41, "describe": 22, "mesh": 5})

    def test_call_vectors_stay_skipped(self) -> None:
        run = runner().run_vector
        calls = new_vectors("call")
        self.assertEqual(len(calls), 11)
        for v in calls:
            with self.subTest(v["id"]):
                self.assertEqual(run(v), {"id": v["id"], "error": None, "skipped": "call"})
                self.assertEqual(runner_output(v), {"id": v["id"], "error": None, "skipped": "call"})

    def test_new_receipt_vectors_through_verify(self) -> None:
        for v in new_vectors("receipt"):
            with self.subTest(v["id"]):
                res = datumesh.verify(v["input"], env_keys(v["keys"]))
                if v["valid"]:
                    self.assertEqual((res.ok, res.code, res.hash), (True, "OK", v["sha256"]))
                    self.assertEqual(datumesh.receipt_payload(v["input"]).decode(), v["canonical"])
                else:
                    self.assertEqual((res.ok, res.code, res.level, res.key), (False, v["error"], None, None))
                    self.assertEqual(res.source, None)

    def test_new_mesh_vectors_have_whatif(self) -> None:
        for v in new_vectors("mesh"):
            with self.subTest(v["id"]):
                env = v["env"]
                res = datumesh.resolve_mesh(v["host"], (200, env["keys"]["https"]["body"]),
                                            (200, env["mesh"]["https"]["body"]))
                self.assertEqual((res.ok, res.code), (v["valid"], "OK" if v["valid"] else v["error"]))
                if v["valid"]:
                    self.assertEqual(res.endpoints["whatif"], f"https://{v['host']}/whatif")

    def test_describe_vectors_with_their_functions(self) -> None:
        for v in new_vectors("describe"):
            with self.subTest(v["id"]):
                res = datumesh.check_describe(v["input"], v["classes"], v.get("functions"))
                self.assertEqual((res.ok, res.code), (v["valid"], "OK" if v["valid"] else v["error"]))
                kind = json.loads(v["input"]).get("kind") if v["valid"] else None
                self.assertEqual(res.kind, kind)


# ---------------------------------------------------------------------------------------------------------------
# Version, codes, constants

class SurfaceTest(unittest.TestCase):
    def test_versions(self) -> None:
        self.assertEqual(datumesh.__version__, "0.7.3")
        self.assertEqual(datumesh.SPEC_VERSION, "spec-0.7.3")
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(text, r'(?m)^version = "0\.7\.3"$')
        self.assertIn("spec-0.7.3", text)

    def test_trust_has_relayed_fifth(self) -> None:
        self.assertEqual(datumesh.TRUST, ("primary", "verified", "unverified", "computed", "relayed"))

    def test_error_codes_in_10_2_order(self) -> None:
        codes = datumesh.ERROR_CODES
        self.assertEqual(len(codes), 71)  # spec-0.7.1 appends three after the whatif codes; spec-0.7.3 puts three after E_CANON_DATE (10.2)
        self.assertEqual(codes[65:68], ("E_DESCRIBE", "E_WHATIF_UNSUPPORTED", "E_WHATIF_NO_SOLUTION"))
        self.assertEqual(len(set(codes)), len(codes))
        self.assertEqual(codes[:66][-1], "E_DESCRIBE")  # the 63 of spec-0.5.0 keep their order (with spec-0.7.3's three after E_CANON_DATE)
        self.assertEqual(codes[0], "E_PARSE_JSON")

    def test_new_codes_are_not_verification_results(self) -> None:
        # none of them is a code verify() can return: the receipt vectors never expect one, and the code of a
        # failed verify is never one of them
        for v in vectors_of("receipt", False):
            self.assertFalse(v["error"].startswith("E_WHATIF_"))
        # DatumeshError accepts them (they are in ERROR_CODES) ...
        for c in ("E_WHATIF_UNSUPPORTED", "E_WHATIF_NO_SOLUTION"):
            self.assertEqual(datumesh.DatumeshError(c).code, c)
        # FAULT_CODES stays the eight formula faults: E_WHATIF_NO_SOLUTION is a request fault (15.11), a code of
        # 10.2, which a not_covered envelope at whatif carries as its ``fault`` (see OutcomesWithOverridesTest)
        self.assertEqual(datumesh.FAULT_CODES, ("E_FORMULA_DIV_ZERO", "E_FORMULA_DOMAIN", "E_FORMULA_RANGE",
                                                    "E_FORMULA_EMPTY", "E_FORMULA_ABSENT", "E_FORMULA_FUTURE",
                                                    "E_FORMULA_KEY", "E_FORMULA_DISPATCH_KEY"))
        for c in ("E_WHATIF_UNSUPPORTED", "E_WHATIF_NO_SOLUTION"):
            self.assertNotIn(c, datumesh.FAULT_CODES)

    def test_public_names(self) -> None:
        self.assertIn("Scenario", datumesh.__all__)
        self.assertTrue(dataclasses.is_dataclass(datumesh.Scenario))
        self.assertIn("whatif", datumesh.MESH_ENDPOINTS)

    def test_documented(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for word in ("relayed", "scenario", "whatif", "cycle", "source"):
            self.assertIn(word, readme)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("0.6.0", changelog)
        # the release-notes line of C2, in substance
        self.assertRegex(changelog, r"(?s)unverifiable by clients on core < 0\.3\.9 or datumesh < 0\.6\.0")  # DEF-60
        self.assertRegex(changelog, r"every receipt signed before them verifies unchanged")


# ---------------------------------------------------------------------------------------------------------------
# C2: receipt `source`

RELAYED = vector("receipt/relayed-full")
SEED = bytes.fromhex(RELAYED["keypair"]["seed"])
RECEIPT = json.loads(RELAYED["input"])
KEYS = env_keys(RELAYED["keys"])
BANK = "bank.example.com"


def sign(receipt: Dict[str, Any]) -> str:
    r = {k: v for k, v in receipt.items() if k != "sig"}
    payload = datumesh.jcs(r)
    return json.dumps(dict(r, sig=SigningKey(SEED).sign(payload).signature.hex()))


def with_source(source: Any = DROP, **members: Any) -> Dict[str, Any]:
    """The relayed receipt, re-signed, with ``source`` replaced (or dropped) or its members changed."""
    r = copy.deepcopy(RECEIPT)
    if source is not DROP:
        r["source"] = source
    for k, v in members.items():
        if v is DROP:
            r["source"].pop(k, None)
        else:
            r["source"][k] = v
    return json.loads(sign(r))


def code(receipt: Dict[str, Any], keys: Any = KEYS) -> str:
    return str(datumesh.verify(json.dumps(receipt), keys).code)


class ReceiptSourceTest(unittest.TestCase):
    def test_the_vector_receipt_verifies_and_exposes_source(self) -> None:
        res = datumesh.verify(RELAYED["input"], KEYS)
        self.assertEqual((res.ok, res.code, res.hash), (True, "OK", RELAYED["sha256"]))
        self.assertEqual(res.source, RECEIPT["source"])
        # JSON text, bytes and a parsed object give one result
        self.assertEqual(datumesh.verify(RELAYED["input"].encode(), KEYS), res)
        self.assertEqual(datumesh.verify(RECEIPT, KEYS), res)

    def test_source_is_part_of_the_payload(self) -> None:
        self.assertIn('"source":{"name":"bank.example.com"', datumesh.receipt_payload(RELAYED["input"]).decode())
        self.assertEqual(datumesh.receipt_hash(RELAYED["input"]), RELAYED["sha256"])
        # a changed source member under the old signature is a bad signature, like any member
        for member, value in (("url", "https://bank.example.com/other.xml"), ("name", "other.example.com"),
                              ("retrieved", "2024-03-15T15:31:00.000000Z")):
            with self.subTest(member):
                bad = edit(RECEIPT, ("source", member), value)
                self.assertEqual(code(bad), "E_SIGNATURE")
        self.assertEqual(code(edit(RECEIPT, ("source",))), "E_SIGNATURE")  # dropped

    def test_a_receipt_without_source_has_none(self) -> None:
        v = vector("receipt/stored-number")
        res = datumesh.verify(v["input"], env_keys(v["keys"]))
        self.assertTrue(res.ok)
        self.assertIsNone(res.source)

    def test_required_members_only(self) -> None:
        v = vector("receipt/relayed-required")
        res = datumesh.verify(v["input"], env_keys(v["keys"]))
        self.assertTrue(res.ok, res)
        self.assertEqual(sorted(res.source or {}), ["name", "retrieved", "url"])
        for optional in ("sha256", "takeover"):
            with self.subTest(optional):
                self.assertEqual(code(with_source(**{optional: DROP})), "OK")

    def test_shape_codes(self) -> None:
        for label, source, want in (
                ("not an object: a string", "bank.example.com", "E_SCHEMA"),
                ("not an object: null", None, "E_SCHEMA"),
                ("not an object: an array", [], "E_SCHEMA"),
                ("empty", {}, "E_SCHEMA")):
            with self.subTest(label):
                self.assertEqual(code(with_source(source)), want)
        for member in ("name", "retrieved", "url"):
            with self.subTest("missing " + member):
                self.assertEqual(code(with_source(**{member: DROP})), "E_SCHEMA")
        with self.subTest("extra member"):
            self.assertEqual(code(with_source(extra="x")), "E_SCHEMA")
        for member, value in (("name", 5), ("url", 5), ("retrieved", 5), ("sha256", 5), ("takeover", 5),
                              ("name", None), ("sha256", None), ("takeover", None), ("url", ["https://a.example"])):
            with self.subTest(f"{member}={value!r}"):
                self.assertEqual(code(with_source(**{member: value})), "E_SCHEMA")

    def test_source_with_inputs_is_a_schema_error(self) -> None:
        # a computed receipt (inputs not empty) never has source
        v = vector("receipt/computed-input-equal-asof")
        r = json.loads(v["input"])
        self.assertTrue(r["inputs"])
        r["source"] = copy.deepcopy(RECEIPT["source"])
        seed = bytes.fromhex(v["keypair"]["seed"])
        body = {k: x for k, x in r.items() if k != "sig"}
        body["sig"] = SigningKey(seed).sign(datumesh.jcs(body)).signature.hex()
        res = datumesh.verify(json.dumps(body), env_keys(v["keys"]))
        self.assertEqual((res.ok, res.code), (False, "E_SCHEMA"))
        self.assertEqual(vector("invalid/receipt-source-with-inputs")["error"], "E_SCHEMA")

    def test_name(self) -> None:
        for bad in ("Bank.Example.com", "bank", "bank..example.com", "-bank.example.com", "bank.example.com.",
                    "bank example.com", "https://bank.example.com", "bank.example.com/x", "", "b" * 64 + ".example.com"):
            with self.subTest(bad):
                self.assertEqual(code(with_source(name=bad)), "E_CANON_NAME")
        # the publisher's own host: a publisher does not relay itself
        self.assertEqual(code(with_source(name=RECEIPT["cell"]["ns"])), "E_SCHEMA")
        self.assertEqual(code(with_source(name="eu.example.org")), "OK")

    def test_retrieved(self) -> None:
        for bad in ("2024-03-15", "2024-03-15T15:30:00Z", "2024-03-15T15:30:00.000Z", "2024-03-15t15:30:00.000000z",
                    "2024-13-15T15:30:00.000000Z", "yesterday"):
            with self.subTest(bad):
                self.assertEqual(code(with_source(retrieved=bad)), "E_CANON_INSTANT")
        issued = RECEIPT["issued"]
        self.assertEqual(code(with_source(retrieved=issued)), "OK")  # retrieved <= issued
        self.assertEqual(code(with_source(retrieved="2024-03-16T09:00:00.000001Z")), "E_TIME_ORDER")

    def test_sha256(self) -> None:
        h = RECEIPT["source"]["sha256"]
        for bad in (h.upper(), h[:-1], h + "0", "g" * 64, "", " " + h[1:]):
            with self.subTest(bad):
                self.assertEqual(code(with_source(sha256=bad)), "E_CANON_HEX")
        self.assertEqual(code(with_source(sha256="0" * 64)), "OK")

    def test_urls(self) -> None:
        for member in ("url", "takeover"):
            for bad in ("http://bank.example.com/x", "ftp://bank.example.com/x", "bank.example.com/x",
                        "https://bank.example.com/ x", "https://bank.example.com/é", "https://bank.example.com/\t"):
                with self.subTest(member=member, url=bad):
                    self.assertEqual(code(with_source(**{member: bad})), "E_CANON_LICENCE")
            with self.subTest(member=member, what="512 characters"):
                url = "https://bank.example.com/" + "a" * (512 - len("https://bank.example.com/"))
                self.assertEqual(len(url), 512)
                self.assertEqual(code(with_source(**{member: url})), "OK")
            with self.subTest(member=member, what="513 characters"):
                self.assertEqual(code(with_source(**{member: "https://bank.example.com/" + "a" * 488})),
                                 "E_CANON_LIMIT")

    def test_checks_run_in_member_order(self) -> None:
        # name, retrieved, sha256, takeover, url (10.1: at the place of the other members, in member order)
        bad = dict(name="Bad Name", retrieved="nope", sha256="XX", takeover="http://x",
                   url="https://" + "a" * 600)
        order = ("name", "retrieved", "sha256", "takeover", "url")
        want = {"name": "E_CANON_NAME", "retrieved": "E_CANON_INSTANT", "sha256": "E_CANON_HEX",
                "takeover": "E_CANON_LICENCE", "url": "E_CANON_LIMIT"}
        for i, first in enumerate(order):
            with self.subTest(first_bad=first):
                self.assertEqual(code(with_source(**{m: bad[m] for m in order[i:]})), want[first])

    def test_source_among_the_other_members(self) -> None:
        # source sits between publisher and summary in member order: the earlier member's code first, then source's,
        # then the later ones
        bad_source = {"name": "Bad Name"}
        r = copy.deepcopy(RECEIPT)
        r["source"].update(bad_source)
        later = dict(r, summary="")  # E_CANON_STRING at summary, after source
        self.assertEqual(code(json.loads(sign(later))), "E_CANON_NAME")
        earlier = dict(r, licence="not a licence")
        self.assertEqual(code(json.loads(sign(earlier))), "E_CANON_LICENCE")

    def test_time_rule_comes_after_the_other_8_2_rules(self) -> None:
        r = copy.deepcopy(RECEIPT)
        r["source"]["retrieved"] = "2024-03-16T09:00:00.000001Z"  # after issued: E_TIME_ORDER
        r["valid"] = {"date": {"type": "date", "value": "2024-03-14"}}  # not the cell's date: E_VALID_MISMATCH
        self.assertEqual(code(json.loads(sign(r))), "E_VALID_MISMATCH")

    def test_canonicalize_checks_source(self) -> None:
        self.assertEqual(datumesh.canonicalize(RELAYED["input"], "receipt").decode(),
                         json.dumps(json.loads(RELAYED["input"]), sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False))
        with self.assertRaises(datumesh.DatumeshError) as cm:
            datumesh.canonicalize(with_source(sha256="AB" * 32), "receipt")
        self.assertEqual(cm.exception.code, "E_CANON_HEX")
        self.assertEqual(cm.exception.path, "$.source.sha256")


# ---------------------------------------------------------------------------------------------------------------
# C2: trust `relayed` in envelope step 6

RELAYED_ENV = vector("envelope/relayed")


def env_result(body: Dict[str, Any], status: int, request: Dict[str, Any], keys: Any = None) -> Any:
    return datumesh.check_envelope(status, json.dumps(body), env_keys(RELAYED_ENV["keys"]) if keys is None else keys,
                                   request)


class RelayedTrustTest(unittest.TestCase):
    def test_vector(self) -> None:
        res = datumesh.check_envelope(RELAYED_ENV["status"], RELAYED_ENV["input"], env_keys(RELAYED_ENV["keys"]),
                                      RELAYED_ENV["request"])
        self.assertEqual((res.ok, res.code, res.outcome, res.trust), (True, "OK", "ok", "relayed"))
        self.assertEqual(res.receipt_hash, RELAYED_ENV["receipt_hash"])
        self.assertIsNone(res.scenario)

    def test_exactly_relayed_for_a_stored_receipt_with_source(self) -> None:
        body = json.loads(RELAYED_ENV["input"])
        req = RELAYED_ENV["request"]
        for trust in ("primary", "verified", "unverified", "computed"):
            with self.subTest(trust):
                res = env_result(dict(body, trust=trust), 200, req)
                self.assertEqual((res.ok, res.code), (False, "E_ENVELOPE"))
        # a receipt without source: relayed is wrong, primary right
        plain = vector("envelope/ok-primary")
        pbody = json.loads(plain["input"])
        keys = env_keys(plain["keys"])
        self.assertEqual(datumesh.check_envelope(200, json.dumps(pbody), keys, plain["request"]).trust, "primary")
        res = datumesh.check_envelope(200, json.dumps(dict(pbody, trust="relayed")), keys, plain["request"])
        self.assertEqual((res.ok, res.code), (False, "E_ENVELOPE"))

    def test_stale_carries_relayed_too(self) -> None:
        body = dict(json.loads(RELAYED_ENV["input"]), outcome="stale", age_seconds=3600)
        res = env_result(body, 200, RELAYED_ENV["request"])
        self.assertEqual((res.ok, res.outcome, res.trust), (True, "stale", "relayed"))
        self.assertEqual(env_result(dict(body, trust="primary"), 200, RELAYED_ENV["request"]).code, "E_ENVELOPE")

    def test_a_bad_source_in_the_receipt_fails_before_the_label(self) -> None:
        body = json.loads(RELAYED_ENV["input"])
        body["receipt"] = edit(body["receipt"], ("source", "sha256"), "AB" * 32)
        res = env_result(body, 200, RELAYED_ENV["request"])
        self.assertFalse(res.ok)
        self.assertEqual(res.code, "E_CANON_HEX")


# ---------------------------------------------------------------------------------------------------------------
# C5: request overrides and solve; the scenario outcome

SCENARIO = vector("envelope/scenario-value-override")
SLICE_SCENARIO = vector("envelope/scenario-slice-override")
SOLVED = vector("envelope/scenario-solved")
NO_ASOF = vector("envelope/scenario-no-asof-sent")
SKEYS = env_keys(SCENARIO["keys"])
SBODY = json.loads(SCENARIO["input"])
SREQ = SCENARIO["request"]


def scen(body: Any, request: Dict[str, Any] = SREQ, status: int = 200) -> Any:
    text = body if isinstance(body, (str, bytes)) else json.dumps(body)
    return datumesh.check_envelope(status, text, SKEYS, request)


class ScenarioResultTest(unittest.TestCase):
    def test_a_value_override_scenario(self) -> None:
        res = scen(SCENARIO["input"])
        self.assertEqual((res.ok, res.code, res.outcome), (True, "OK", "scenario"))
        s = res.scenario
        self.assertIsInstance(s, datumesh.Scenario)
        assert s is not None
        self.assertEqual(s.cell, SBODY["scenario"]["cell"])
        self.assertEqual((s.type, s.value, s.asof), (SBODY["scenario"]["type"], SBODY["scenario"]["value"],
                                                     SBODY["scenario"]["asof"]))
        self.assertEqual(list(s.overrides), SBODY["scenario"]["overrides"])
        self.assertIsNone(s.solved)
        self.assertEqual(SBODY["scenario"]["overrides"], SREQ["overrides"])  # the echo is the request's, canonical

    def test_a_scenario_is_never_a_receipt(self) -> None:
        res = scen(SCENARIO["input"])
        # the envelope result has no trust and no receipt hash: nothing a client could pass on as a fact
        self.assertEqual((res.trust, res.receipt_hash, res.fault, res.members), (None, None, None, ()))
        s = res.scenario
        self.assertNotIsInstance(s, datumesh.VerifyResult)
        self.assertNotIsInstance(s, datumesh.EnvelopeResult)
        for attr in ("ok", "code", "level", "hash", "key", "blob_checked", "trust", "receipt_hash", "sig",
                     "receipt", "outcome", "detail", "path"):
            with self.subTest(attr):
                self.assertFalse(hasattr(s, attr), attr)
        # and its class does not derive from, or share a type with, a verified result
        self.assertFalse(issubclass(datumesh.Scenario, (datumesh.VerifyResult, datumesh.EnvelopeResult)))
        self.assertEqual({f.name for f in dataclasses.fields(datumesh.Scenario)},
                         {"cell", "type", "value", "asof", "overrides", "solved"})
        with self.assertRaises(dataclasses.FrozenInstanceError):
            s.value = "1"  # type: ignore[misc,union-attr]

    def test_other_outcomes_have_no_scenario(self) -> None:
        for v in vectors_of("envelope", True):
            if "overrides" in v["request"] or v["request"].get("slice_id"):
                continue
            res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
            self.assertIsNone(res.scenario, v["id"])
            self.assertEqual(res.cycle, json.loads(v["input"]).get("cycle"), v["id"])  # the cycle vectors carry one

    def test_slice_override_scenario(self) -> None:
        res = datumesh.check_envelope(200, SLICE_SCENARIO["input"], env_keys(SLICE_SCENARIO["keys"]),
                                      SLICE_SCENARIO["request"])
        self.assertTrue(res.ok, res)
        assert res.scenario is not None
        ov = list(res.scenario.overrides)
        self.assertEqual(len(ov), 1)
        self.assertEqual(sorted(ov[0]), ["add", "remove", "slice"])

    def test_solved(self) -> None:
        res = datumesh.check_envelope(200, SOLVED["input"], env_keys(SOLVED["keys"]), SOLVED["request"])
        self.assertTrue(res.ok, res)
        assert res.scenario is not None
        body = json.loads(SOLVED["input"])["scenario"]
        self.assertEqual(res.scenario.solved, body["solved"])
        self.assertEqual(res.scenario.solved["value"], {"type": "number", "value": "1.2"})  # type: ignore[index]
        self.assertEqual(res.scenario.overrides, [] if isinstance(res.scenario.overrides, list) else ())

    def test_no_asof_sent_any_instant(self) -> None:
        res = datumesh.check_envelope(200, NO_ASOF["input"], env_keys(NO_ASOF["keys"]), NO_ASOF["request"])
        self.assertTrue(res.ok, res)
        self.assertEqual(res.scenario.asof, json.loads(NO_ASOF["input"])["scenario"]["asof"])  # type: ignore[union-attr]

    def test_input_forms(self) -> None:
        a = scen(SCENARIO["input"])
        self.assertEqual(scen(SCENARIO["input"].encode()), a)
        self.assertEqual(datumesh.check_envelope(200, SCENARIO["input"], SKEYS, dict(SREQ)), a)

    def test_fn_hash_echo(self) -> None:
        fn_hash = SBODY["scenario"]["cell"]["fn_hash"]
        res = scen(dict(SBODY, fn_hash=fn_hash))
        self.assertTrue(res.ok, res)
        self.assertEqual(res.fn_hash, fn_hash)
        self.assertEqual(scen(dict(SBODY, fn_hash="0" * 64)).code, "E_ENVELOPE")


class ScenarioRefusalsTest(unittest.TestCase):
    """The client's check at step 5 (C5): every failure is E_ENVELOPE."""

    def code(self, body: Any, request: Dict[str, Any] = SREQ, status: int = 200) -> str:
        return str(scen(body, request, status).code)

    def test_the_cell_asked(self) -> None:
        self.assertEqual(self.code(SBODY, dict(SREQ, cell_id="0" * 64)), "E_ENVELOPE")
        other = edit(SBODY, ("scenario", "cell", "args", "amount", "value"), "101")
        self.assertEqual(self.code(other), "E_ENVELOPE")

    def test_asof(self) -> None:
        self.assertEqual(self.code(edit(SBODY, ("scenario", "asof"), "2024-03-16T09:00:00.000001Z")), "E_ENVELOPE")
        self.assertEqual(self.code(edit(SBODY, ("scenario", "asof"), "2024-03-16")), "E_ENVELOPE")
        self.assertEqual(self.code(edit(SBODY, ("scenario", "asof"))), "E_ENVELOPE")

    def test_overrides_echo(self) -> None:
        self.assertEqual(self.code(edit(SBODY, ("scenario", "overrides", 0, "value", "value"), "0.91")), "E_ENVELOPE")
        self.assertEqual(self.code(edit(SBODY, ("scenario", "overrides"), SBODY["scenario"]["overrides"][:1])),
                         "E_ENVELOPE")
        self.assertEqual(self.code(edit(SBODY, ("scenario", "overrides"), [])), "E_ENVELOPE")
        reversed_ = list(reversed(SBODY["scenario"]["overrides"]))
        self.assertEqual(self.code(edit(SBODY, ("scenario", "overrides"), reversed_)), "E_ENVELOPE")
        # the request's override array differs from the echo
        self.assertEqual(self.code(SBODY, dict(SREQ, overrides=SREQ["overrides"][:1])), "E_ENVELOPE")

    def test_members(self) -> None:
        for member in ("cell", "type", "value", "asof", "overrides"):
            with self.subTest("missing " + member):
                self.assertEqual(self.code(edit(SBODY, ("scenario", member))), "E_ENVELOPE")
        self.assertEqual(self.code(edit(SBODY, ("scenario", "extra"), 1)), "E_ENVELOPE")
        self.assertEqual(self.code(dict(SBODY, scenario=[])), "E_ENVELOPE")
        self.assertEqual(self.code(dict(SBODY, scenario=None)), "E_ENVELOPE")
        self.assertEqual(self.code({"outcome": "scenario"}), "E_ENVELOPE")

    def test_members_of_the_envelope(self) -> None:
        for extra in ("receipt", "trust", "age_seconds", "error", "fault", "reason", "superseded_by"):
            with self.subTest(extra):
                self.assertEqual(self.code(dict(SBODY, **{extra: "x"})), "E_ENVELOPE")
        self.assertEqual(self.code(dict(SBODY, trust="primary", receipt={})), "E_ENVELOPE")

    def test_status(self) -> None:
        for status in (100, 201, 202, 203, 204, 301, 400, 402, 403, 404, 429, 500, 503):
            with self.subTest(status):
                self.assertEqual(self.code(SBODY, status=status), "E_ENVELOPE")
        self.assertEqual(self.code(SBODY, status=200), "OK")

    def test_scenario_without_overrides_in_the_request(self) -> None:
        req = {k: v for k, v in SREQ.items() if k != "overrides"}
        self.assertEqual(self.code(SBODY, req), "E_ENVELOPE")
        # not even with an empty array in the body: no overrides in the request, no scenario
        self.assertEqual(self.code(edit(SBODY, ("scenario", "overrides"), []), req), "E_ENVELOPE")

    def test_solved(self) -> None:
        sbody = json.loads(SOLVED["input"])
        sreq = SOLVED["request"]
        keys = env_keys(SOLVED["keys"])

        def solved_code(body: Any, request: Dict[str, Any] = sreq) -> str:
            return str(datumesh.check_envelope(200, json.dumps(body), keys, request).code)

        self.assertEqual(solved_code(sbody), "OK")
        self.assertEqual(solved_code(edit(sbody, ("scenario", "solved"))), "E_ENVELOPE")  # solve sent, no solved
        # overrides empty without solve: a malformed request, the caller's error (5.5, 5.9), not E_ENVELOPE
        with self.assertRaises((TypeError, ValueError)):
            solved_code(sbody, {k: v for k, v in sreq.items() if k != "solve"})
        self.assertEqual(solved_code(sbody, dict(sreq, solve="0" * 64)), "E_ENVELOPE")  # another vary
        self.assertEqual(solved_code(edit(sbody, ("scenario", "solved", "extra"), 1)), "E_ENVELOPE")
        self.assertEqual(solved_code(edit(sbody, ("scenario", "solved", "value"))), "E_ENVELOPE")
        self.assertEqual(solved_code(edit(sbody, ("scenario", "solved", "vary"))), "E_ENVELOPE")
        self.assertEqual(solved_code(edit(sbody, ("scenario", "solved", "value", "type"), "string")), "E_ENVELOPE")
        self.assertEqual(solved_code(edit(sbody, ("scenario", "solved", "value", "value"), "1.20")), "E_ENVELOPE")
        self.assertEqual(solved_code(edit(sbody, ("scenario", "solved"), [])), "E_ENVELOPE")

    def test_unsorted_slice_members(self) -> None:
        # a slice override sorts add and remove by cell id; two added cells, in the wrong order, are refused
        body = json.loads(SLICE_SCENARIO["input"])
        req = copy.deepcopy(SLICE_SCENARIO["request"])
        keys = env_keys(SLICE_SCENARIO["keys"])
        add0 = body["scenario"]["overrides"][0]["add"][0]
        add1 = copy.deepcopy(add0)
        add1["cell"]["args"]["date"]["value"] = "2024-03-19"
        add1["value"]["value"] = "1.3"
        pair = sorted([add0, add1], key=lambda a: datumesh.cell_hash(a["cell"]))
        for order, want in ((pair, "OK"), (list(reversed(pair)), "E_ENVELOPE")):
            b = edit(body, ("scenario", "overrides", 0, "add"), order)
            r = edit(req, ("overrides", 0, "add"), order)
            with self.subTest(want=want):
                self.assertEqual(datumesh.check_envelope(200, json.dumps(b), keys, r).code,
                                 "OK" if want == "OK" else "E_ENVELOPE")


class OutcomesWithOverridesTest(unittest.TestCase):
    """With ``overrides`` in the request: scenario is allowed, and ok, stale and pending are not (C5)."""

    def test_ok_stale_pending_are_refused(self) -> None:
        n = 0
        for v in vectors_of("envelope", True):
            if "spec-0.6.0" in v["description"] or v["outcome"] not in ("ok", "stale", "pending"):
                continue
            req = v["request"]
            if "slice_id" in req or "job" in req or "after" in req:
                continue
            with self.subTest(v["id"]):
                res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]),
                                              dict(req, overrides=SREQ["overrides"]))
                self.assertEqual((res.ok, res.code), (False, "E_ENVELOPE"))
                n += 1
        self.assertGreater(n, 20)

    def test_the_other_outcomes_stay_answers(self) -> None:
        seen = set()
        for v in vectors_of("envelope", True):
            if "spec-0.6.0" in v["description"] or v["outcome"] not in (
                    "not_covered", "unlicensed", "payment_required", "rate_limited", "bad_request", "error"):
                continue
            req = v["request"]
            if "slice_id" in req or "job" in req or "after" in req:
                continue
            with self.subTest(v["id"]):
                res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]),
                                              dict(req, overrides=SREQ["overrides"]))
                self.assertEqual((res.ok, res.code, res.outcome), (True, "OK", v["outcome"]))
                self.assertIsNone(res.scenario)
                seen.add(v["outcome"])
        self.assertEqual(seen, {"not_covered", "unlicensed", "payment_required", "rate_limited", "bad_request",
                                "error"})

    def test_the_whatif_codes(self) -> None:
        req = dict(SREQ, solve="f566f2838815a8649fe467b7a41876c5d2b4deca9afb974b8c50caafd4633ca5")

        def code_of(body: Dict[str, Any], status: int) -> Any:
            return datumesh.check_envelope(status, json.dumps(body), SKEYS, req)

        res = code_of({"outcome": "bad_request", "error": "E_WHATIF_UNSUPPORTED"}, 400)
        self.assertEqual((res.ok, res.outcome, res.error), (True, "bad_request", "E_WHATIF_UNSUPPORTED"))
        res = code_of({"outcome": "not_covered", "fault": "E_WHATIF_NO_SOLUTION"}, 404)
        self.assertEqual((res.ok, res.outcome, res.fault), (True, "not_covered", "E_WHATIF_NO_SOLUTION"))
        # each in its own place only
        for body, status in (({"outcome": "bad_request", "error": "E_WHATIF_NO_SOLUTION"}, 400),
                             ({"outcome": "not_covered", "fault": "E_WHATIF_UNSUPPORTED"}, 404),
                             ({"outcome": "not_covered", "error": "E_WHATIF_NO_SOLUTION"}, 404),
                             ({"outcome": "error", "error": "E_WHATIF_UNSUPPORTED"}, 500),
                             ({"outcome": "error", "error": "E_WHATIF_NO_SOLUTION"}, 500)):
            with self.subTest(body):
                self.assertEqual(code_of(body, status).code, "E_ENVELOPE")

    def test_a_scenario_is_not_served_in_a_batch(self) -> None:
        # /cells never serves a scenario (C5): an item of a 200 batch answering with one is E_ENVELOPE
        body = json.loads(SCENARIO["input"])
        req = {k: v for k, v in SREQ.items() if k != "overrides"}
        res = datumesh.check_batch(200, json.dumps([{"status": 200, "envelope": body}]), SKEYS, [req])
        self.assertEqual(len(res.items), 1)
        self.assertEqual((res.items[0].ok, res.items[0].code), (False, "E_ENVELOPE"))


class RequestDescriptionTest(unittest.TestCase):
    """A malformed request description is the caller's error (TypeError or ValueError, 5.5)."""

    def bad(self, **members: Any) -> None:
        req = dict(SREQ, **members)
        with self.assertRaises((TypeError, ValueError)):
            datumesh.check_envelope(200, SCENARIO["input"], SKEYS, req)

    def test_overrides(self) -> None:
        for value in ("x", 5, None, {}, ["x"], [5], [[]], [None], [{}], [{"cell": SREQ["overrides"][0]["cell"]}],
                      [{"value": {"type": "number", "value": "1"}}], "[]"):
            with self.subTest(overrides=value):
                self.bad(overrides=value)
        # spec-0.6.0 (5.5, 5.9): empty without solve, a repeated override, and more than 64 are the caller's error
        one = SREQ["overrides"][0]
        for value in ([], [one, one], [one] * 65):
            with self.subTest(overrides=len(value)):
                self.bad(overrides=value)

    def test_override_entries(self) -> None:
        good = SREQ["overrides"][0]
        for label, entry in (
                ("extra member", dict(good, extra=1)),
                ("cell and slice", dict(good, slice=good["cell"], add=[], remove=[])),
                ("cell not an object", dict(good, cell="x")),
                ("cell without ns", edit(good, ("cell", "ns"))),
                ("value not typed", dict(good, value="1.2")),
                ("value with a bad type", edit(good, ("value", "type"), "decimal")),
                ("slice without add", {"slice": good["cell"], "remove": []}),
                ("slice without remove", {"slice": good["cell"], "add": []}),
                ("add not an array", {"slice": good["cell"], "add": {}, "remove": []}),
                ("remove not an array", {"slice": good["cell"], "add": [], "remove": {}})):
            with self.subTest(label):
                self.bad(overrides=[entry])

    def test_solve(self) -> None:
        for value in (5, None, "", "F" * 64, "f" * 63, "f" * 65, "g" * 64, ["f" * 64], {"vary": "f" * 64}):
            with self.subTest(solve=value):
                self.bad(solve=value)

    def test_solve_with_overrides_is_a_request(self) -> None:
        sreq = dict(SOLVED["request"])
        res = datumesh.check_envelope(200, SOLVED["input"], env_keys(SOLVED["keys"]), sreq)
        self.assertTrue(res.ok, res)

    def test_a_request_without_overrides_is_unchanged(self) -> None:
        v = vector("envelope/ok-primary")
        self.assertTrue(datumesh.check_envelope(200, v["input"], env_keys(v["keys"]), v["request"]).ok)
        with self.assertRaises((TypeError, ValueError)):
            datumesh.check_envelope(200, v["input"], env_keys(v["keys"]), dict(v["request"], solve="f" * 64))


# ---------------------------------------------------------------------------------------------------------------
# C6: cycle

CYCLE = vector("envelope/error-cycle")
CBODY = json.loads(CYCLE["input"])


def cyc(body: Any, status: int = 503) -> Any:
    return datumesh.check_envelope(status, json.dumps(body), [], CYCLE["request"])


class CycleTest(unittest.TestCase):
    def test_the_vector(self) -> None:
        res = datumesh.check_envelope(CYCLE["status"], CYCLE["input"], env_keys(CYCLE["keys"]) if "keys" in CYCLE else [],
                                      CYCLE["request"])
        self.assertEqual((res.ok, res.code, res.outcome, res.error), (True, "OK", "error", "E_EVAL_UNAVAILABLE"))
        self.assertEqual(res.cycle, CBODY["cycle"])
        self.assertEqual(res.cycle["fixes"], ["asof", "lag"])  # type: ignore[index]
        self.assertIsNone(res.scenario)

    def test_the_other_valid_vectors(self) -> None:
        for vid, fixes in (("envelope/error-cycle-self", ["step"]),
                           ("envelope/error-cycle-all-fixes", ["asof", "lag", "step", "solver"])):
            v = vector(vid)
            with self.subTest(vid):
                res = datumesh.check_envelope(v["status"], v["input"], [], v["request"])
                self.assertTrue(res.ok, res)
                self.assertEqual(res.cycle["fixes"], fixes)  # type: ignore[index]

    def test_no_cycle_is_none(self) -> None:
        res = cyc({"outcome": "error", "error": "E_EVAL_UNAVAILABLE"})
        self.assertEqual((res.ok, res.cycle), (True, None))

    def test_path(self) -> None:
        a = CBODY["cycle"]["path"][0]
        b = CBODY["cycle"]["path"][1]
        c = 'calc.example.net/rollup(month: 2024-03-01, unit: "ops")'
        for label, path, ok in (
                ("two", [a, a], True),
                ("three", [a, b, a], True),
                ("four", [a, b, c, a], True),
                ("one", [a], False),
                ("empty", [], False),
                ("ends differ", [a, b], False),
                ("ends differ, three", [a, b, c], False),
                ("not strings", [a, 5, a], False),
                ("not an array", a, False),
                ("null", None, False),
                ("a string that is no call", [a, "budget", a], False),
                ("arguments out of order", ['calc.example.net/budget(unit: "ops", month: 2024-03-01)', a,
                                            'calc.example.net/budget(unit: "ops", month: 2024-03-01)'], False)):
            with self.subTest(label):
                body = edit(CBODY, ("cycle", "path"), path)
                self.assertEqual(cyc(body).ok, ok)
                if not ok:
                    self.assertEqual(cyc(body).code, "E_ENVELOPE")

    def test_fixes(self) -> None:
        for label, fixes, ok in (
                ("asof", ["asof"], True), ("lag", ["lag"], True), ("step", ["step"], True), ("solver", ["solver"], True),
                ("asof, step", ["asof", "step"], True), ("lag, solver", ["lag", "solver"], True),
                ("all", ["asof", "lag", "step", "solver"], True),
                ("empty", [], False), ("unknown", ["asof", "retry"], False), ("case", ["ASOF"], False),
                ("out of order", ["lag", "asof"], False), ("out of order, solver", ["solver", "step"], False),
                ("duplicate", ["asof", "asof"], False), ("not strings", [1], False), ("not an array", "asof", False),
                ("null", None, False)):
            with self.subTest(label):
                res = cyc(edit(CBODY, ("cycle", "fixes"), fixes))
                self.assertEqual(res.ok, ok, res)
                if not ok:
                    self.assertEqual(res.code, "E_ENVELOPE")

    def test_members_of_cycle(self) -> None:
        for member in ("path", "fixes"):
            self.assertEqual(cyc(edit(CBODY, ("cycle", member))).code, "E_ENVELOPE")
        self.assertEqual(cyc(edit(CBODY, ("cycle", "extra"), 1)).code, "E_ENVELOPE")
        for value in ([], "x", None, 5):
            self.assertEqual(cyc(dict(CBODY, cycle=value)).code, "E_ENVELOPE")

    def test_only_with_e_eval_unavailable_on_error(self) -> None:
        for err in (c for c in datumesh.ERROR_CODES if c not in ("E_EVAL_UNAVAILABLE",)):
            with self.subTest(err):
                self.assertEqual(cyc(dict(CBODY, error=err)).code, "E_ENVELOPE")
        for outcome, status, extra in (("not_covered", 404, {}), ("bad_request", 400, {"error": "E_PARSE_URI"}),
                                       ("unlicensed", 403, {}), ("rate_limited", 429, {"retry_after_seconds": 5})):
            with self.subTest(outcome):
                self.assertEqual(cyc(dict({"outcome": outcome, "cycle": CBODY["cycle"]}, **extra), status).code,
                                 "E_ENVELOPE")

    def test_with_the_other_error_members(self) -> None:
        # detail is E_FOREIGN_UNAVAILABLE's; fn_hash may be echoed; neither changes the cycle rule
        res = cyc(dict(CBODY, fn_hash="530e830d158955aa2fb938377b1b8e11a7858a26fed6fe4dd2bfcc53b16d4cc0"))
        self.assertEqual(res.cycle, CBODY["cycle"])

    def test_cycle_is_allowed_at_any_error_status(self) -> None:
        for status in (500, 501, 503, 599):
            self.assertTrue(cyc(CBODY, status).ok, status)
        self.assertEqual(cyc(CBODY, 200).code, "E_ENVELOPE")


# ---------------------------------------------------------------------------------------------------------------
# C5: mesh document

class MeshWhatifTest(unittest.TestCase):
    V = vector("mesh/whatif")

    def resolve(self, body: str, host: str = "mesh.example.org") -> Any:
        env = self.V["env"]
        return datumesh.resolve_mesh(host, (200, env["keys"]["https"]["body"]), (200, body))

    def body_with(self, whatif: Any) -> str:
        doc = json.loads(self.V["env"]["mesh"]["https"]["body"])
        if whatif is DROP:
            del doc["endpoints"]["whatif"]
        else:
            doc["endpoints"]["whatif"] = whatif
        return json.dumps(doc)

    def test_whatif_endpoint(self) -> None:
        res = self.resolve(self.body_with("https://mesh.example.org/whatif"))
        self.assertEqual((res.ok, res.code), (True, "OK"))
        self.assertEqual(res.endpoints["whatif"], "https://mesh.example.org/whatif")

    def test_optional(self) -> None:
        res = self.resolve(self.body_with(DROP))
        self.assertTrue(res.ok, res)
        self.assertNotIn("whatif", res.endpoints)

    def test_no_placeholders(self) -> None:
        for bad in ("https://mesh.example.org/whatif/{cell}", "https://mesh.example.org/{whatif}",
                    "https://mesh.example.org/whatif{", "https://mesh.example.org/whatif}",
                    "https://mesh.example.org/whatif/{}"):
            with self.subTest(bad):
                self.assertEqual(self.resolve(self.body_with(bad)).code, "E_MESH_DOC")

    def test_host_and_scheme(self) -> None:
        for bad in ("https://other.example.org/whatif", "http://mesh.example.org/whatif", "/whatif", 5, None, ""):
            with self.subTest(bad):
                self.assertEqual(self.resolve(self.body_with(bad)).code, "E_MESH_DOC")


# ---------------------------------------------------------------------------------------------------------------
# C7: describe

FN_HELD = vector("describe/function-held")
FN_ANSWER = json.loads(FN_HELD["input"])
FN_DESC = FN_HELD["functions"][0]
CLASS_TS = vector("describe/class-tests-source")
CLASS_ANSWER = json.loads(CLASS_TS["input"])
CLASSES = FN_HELD["classes"]


def fn_check(answer: Any, functions: Any = None, classes: Any = None) -> Any:
    return datumesh.check_describe(answer, CLASSES if classes is None else classes, functions)


class DescribeFunctionTest(unittest.TestCase):
    def test_a_function_answer(self) -> None:
        for functions in (None, [FN_DESC], [json.dumps(FN_DESC)], [json.dumps(FN_DESC).encode()]):
            with self.subTest(held=functions is not None):
                res = fn_check(FN_ANSWER, functions)
                self.assertIsInstance(res, datumesh.DescribeResult)
                self.assertEqual((res.ok, res.code, res.kind), (True, "OK", "function"))
        self.assertEqual(datumesh.function_hash(FN_DESC), FN_ANSWER["fn_hash"])

    def test_input_forms(self) -> None:
        for form in (FN_HELD["input"], FN_HELD["input"].encode(), FN_ANSWER):
            self.assertEqual(fn_check(form, [FN_DESC]).kind, "function")

    def test_minimal(self) -> None:
        v = vector("describe/function-minimal")
        a = json.loads(v["input"])
        self.assertEqual(sorted(a), ["args", "fn", "fn_hash", "kind", "returns"])
        self.assertEqual(fn_check(a).kind, "function")
        self.assertEqual(sorted(json.loads(vector("describe/function-tests-source")["input"])),
                         ["args", "description", "fn", "fn_hash", "kind", "returns", "source", "tests"])

    def test_members(self) -> None:
        for m in ("kind", "fn", "fn_hash", "args", "returns"):
            with self.subTest("missing " + m):
                res = fn_check(edit(FN_ANSWER, (m,)))
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))
        for extra in ("class", "methods", "object"):  # defined members of other answers stay refused
            with self.subTest("extra " + extra):
                self.assertEqual(fn_check(dict(FN_ANSWER, **{extra: 1})).code, "E_DESCRIBE")
        # since spec-0.7.1 (16.8) a member the client does not know is ignored
        self.assertTrue(fn_check(dict(FN_ANSWER, extra=1)).ok)
        # description is optional
        self.assertTrue(fn_check(edit(FN_ANSWER, ("description",))).ok)

    def test_fn_and_hash(self) -> None:
        for bad in ("fx_rate", "rates.example.org", "Rates.example.org/fx_rate", "rates.example.org/", 5, None,
                    "rates.example.org/fx rate"):
            with self.subTest(fn=bad):
                self.assertEqual(fn_check(edit(FN_ANSWER, ("fn",), bad)).code, "E_DESCRIBE")
        for bad in (FN_ANSWER["fn_hash"].upper(), FN_ANSWER["fn_hash"][:-1], FN_ANSWER["fn_hash"] + "0", 5, None,
                    "g" * 64):
            with self.subTest(fn_hash=bad):
                self.assertEqual(fn_check(edit(FN_ANSWER, ("fn_hash",), bad)).code, "E_DESCRIBE")

    def test_description(self) -> None:
        self.assertEqual(fn_check(edit(FN_ANSWER, ("description",), "")).code, "E_DESCRIBE")
        self.assertEqual(fn_check(edit(FN_ANSWER, ("description",), 5)).code, "E_DESCRIBE")
        self.assertTrue(fn_check(edit(FN_ANSWER, ("description",), "a" * 1024)).ok)
        self.assertEqual(fn_check(edit(FN_ANSWER, ("description",), "a" * 1025)).code, "E_DESCRIBE")
        self.assertEqual(fn_check(edit(FN_ANSWER, ("description",), "é" * 513)).code, "E_DESCRIBE")  # bytes, 3.5

    def test_against_the_held_descriptor(self) -> None:
        # args: all of the function's arguments, with types and units
        mutations = (
            ("an argument dropped", ("args", "date")),
            ("an argument's type", ("args", "base", "type"), "number"),
            ("an argument's validity", ("args", "date", "valid"), False),
            ("returns", ("returns",), {"type": "number", "unit": "1"}),
            ("returns type", ("returns", "type"), "string"),
        )
        for label, *m in mutations:
            with self.subTest(label):
                answer = edit(FN_ANSWER, *m)
                self.assertEqual(fn_check(answer, [FN_DESC]).code, "E_DESCRIBE")
        extra_arg = edit(FN_ANSWER, ("args", "extra"), {"type": "string", "valid": False})
        self.assertEqual(fn_check(extra_arg, [FN_DESC]).code, "E_DESCRIBE")
        # a held descriptor of another hash is not this function's
        other = edit(FN_DESC, ("signature", "returns"), "string")
        self.assertNotEqual(datumesh.function_hash(other), FN_ANSWER["fn_hash"])
        self.assertTrue(fn_check(FN_ANSWER, [other]).ok)

    def test_not_held_checks_shape_only(self) -> None:
        self.assertTrue(fn_check(edit(FN_ANSWER, ("args", "base", "type"), "number")).ok)
        self.assertEqual(fn_check(edit(FN_ANSWER, ("args", "base", "type"), "decimal")).code, "E_DESCRIBE")
        self.assertEqual(fn_check(edit(FN_ANSWER, ("args",), [])).code, "E_DESCRIBE")
        self.assertEqual(fn_check(edit(FN_ANSWER, ("returns",), "number")).code, "E_DESCRIBE")

    def test_the_class_kind_is_unchanged(self) -> None:
        self.assertEqual(fn_check(CLASS_TS["input"], None, CLASS_TS["classes"]).kind, "class")


class DescribeTestsAndSourceTest(unittest.TestCase):
    RATE = CLASS_ANSWER["methods"]["rate"]

    def with_rate(self, *change: Any) -> Dict[str, Any]:
        return edit(CLASS_ANSWER, ("methods", "rate") + tuple(change[0]), *change[1:])

    def check_class(self, answer: Any) -> Any:
        return datumesh.check_describe(answer, CLASS_TS["classes"], None)

    def test_valid_in_a_class_answer_and_a_function_answer(self) -> None:
        self.assertEqual(self.RATE["tests"], {"count": 7, "branches": 4, "covered": 3, "counterexamples": 0})
        self.assertEqual(self.check_class(CLASS_ANSWER).kind, "class")
        fa = json.loads(vector("describe/function-tests-source")["input"])
        self.assertEqual(fn_check(fa, [FN_DESC]).kind, "function")
        zero = vector("describe/class-tests-zero")
        self.assertTrue(datumesh.check_describe(zero["input"], zero["classes"]).ok)

    def test_tests_member(self) -> None:
        for label, value, ok in (
                ("covered equals branches", {"count": 1, "branches": 2, "covered": 2, "counterexamples": 0}, True),
                ("all zero", {"count": 0, "branches": 0, "covered": 0, "counterexamples": 0}, True),
                ("covered over branches", {"count": 1, "branches": 2, "covered": 3, "counterexamples": 0}, False),
                ("a decimal count", {"count": 1.0, "branches": 2, "covered": 1, "counterexamples": 0}, False),
                ("a bool", {"count": True, "branches": 2, "covered": 1, "counterexamples": 0}, False),
                ("a string", {"count": "1", "branches": 2, "covered": 1, "counterexamples": 0}, False),
                ("negative", {"count": -1, "branches": 2, "covered": 1, "counterexamples": 0}, False),
                ("negative counterexamples", {"count": 1, "branches": 2, "covered": 1, "counterexamples": -1}, False),
                ("missing member", {"count": 1, "branches": 2, "covered": 1}, False),
                ("extra member", {"count": 1, "branches": 2, "covered": 1, "counterexamples": 0, "x": 1}, False),
                ("not an object", [1, 2, 1, 0], False), ("null", None, False)):
            with self.subTest(label):
                res = self.check_class(self.with_rate(["tests"], value))
                self.assertEqual((res.ok, res.code), (True, "OK") if ok else (False, "E_DESCRIBE"))

    def test_tests_integers_in_text(self) -> None:
        text = datumesh.jcs(CLASS_ANSWER).decode()
        for lit in ("1.0", "7.0", "7e0", "1E1", "70e-1"):
            with self.subTest(lit):
                bad = text.replace('"count":7', f'"count":{lit}')
                self.assertNotEqual(bad, text)
                res = datumesh.check_describe(bad, CLASS_TS["classes"])
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_source_member(self) -> None:
        good = {"name": "bank.example.com", "relayed_by": "rates.example.org",
                "takeover": "https://bank.example.com/publish/takeover"}
        self.assertTrue(self.check_class(self.with_rate(["source"], good)).ok)
        for label, value in (
                ("missing takeover", {k: v for k, v in good.items() if k != "takeover"}),
                ("missing name", {k: v for k, v in good.items() if k != "name"}),
                ("missing relayed_by", {k: v for k, v in good.items() if k != "relayed_by"}),
                ("bad name", dict(good, name="Bank")),
                ("bad relayed_by", dict(good, relayed_by="Rates")),
                ("http takeover", dict(good, takeover="http://bank.example.com/publish/takeover")),
                ("extra member", dict(good, url="https://bank.example.com/x")),
                ("not an object", "bank.example.com"), ("null", None)):
            with self.subTest(label):
                res = self.check_class(self.with_rate(["source"], value))
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_both_optional(self) -> None:
        a = self.with_rate(["tests"])
        a = edit(a, ("methods", "rate", "source"))
        self.assertTrue(self.check_class(a).ok)


if __name__ == "__main__":
    unittest.main()
