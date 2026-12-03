"""spec-0.7.0 (draft; datumesh-spec-cr 8ca67ea): withdrawal as the null version (R1, 8.1, 5.5, 10.1), slice
``members`` in whatif request descriptions and the scenario echo (R3, 5.9), test case ids with ``members`` and
``withdrawn`` inputs (7.3), the classes round's ``label_fold`` (K8, 16.4), and the version strings.

The vectors are the reference; these tests exercise the same rules through the API with edited and re-signed
copies, so a library that only passes the vectors by shape still fails here. Written before the implementation:
they fail until the library supports the 0.7.0 rules.
"""

from __future__ import annotations

import copy
import hashlib
import json
import unittest
from typing import Any, Dict, Optional

from nacl.signing import SigningKey

from util import ROOT, env_keys

import datumesh

DROP = object()


def vector(vid: str) -> Dict[str, Any]:
    v: Dict[str, Any] = json.loads((ROOT / "spec" / "vectors" / f"{vid}.json").read_text(encoding="utf-8"))
    return v


def edit(obj: Any, path: Any, value: Any = DROP) -> Any:
    out = copy.deepcopy(obj)
    node = out
    for p in path[:-1]:
        node = node[p]
    if value is DROP:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return out


WR = vector("receipt/withdrawn-primary")
WRECEIPT = json.loads(WR["input"])
WKEYS = env_keys(WR["keys"])
SEED = WR["keypair"]["seed"]
NC = vector("envelope/not-covered-withdrawn")
NCBODY = json.loads(NC["input"])
NCKEYS = env_keys(NC["keys"])
NCREQ = NC["request"]


def resign(receipt: Dict[str, Any]) -> Dict[str, Any]:
    """The receipt with a fresh signature by the vector's publisher key (schema and key checks still apply)."""
    r = {k: v for k, v in receipt.items() if k != "sig"}
    payload = datumesh.jcs(r)  # not receipt_payload: that validates, and some tests sign invalid forms
    r["sig"] = SigningKey(bytes.fromhex(SEED)).sign(payload).signature.hex()
    return r


def check_receipt(receipt: Any) -> Any:
    return datumesh.verify(json.dumps(receipt), WKEYS)


def nc(body: Any, request: Dict[str, Any] = NCREQ, keys: Any = NCKEYS, status: int = 404) -> Any:
    return datumesh.check_envelope(status, json.dumps(body), keys, request)


class VersionTest(unittest.TestCase):
    def test_version_strings(self) -> None:
        self.assertEqual(datumesh.SPEC_VERSION, "spec-0.7.0")
        self.assertEqual(datumesh.__version__, "0.7.0")


class WithdrawalReceiptTest(unittest.TestCase):
    def test_signed_withdrawal_verifies(self) -> None:
        res = check_receipt(WRECEIPT)
        self.assertEqual((res.ok, res.code, res.level), (True, "OK", "signed"))
        self.assertEqual(res.hash, WR["sha256"])

    def test_payload_is_the_canonical_form_with_withdrawn(self) -> None:
        self.assertEqual(datumesh.receipt_payload(WR["input"]).decode(), WR["canonical"])
        self.assertEqual(datumesh.receipt_hash(WR["input"]), WR["sha256"])

    def test_resigned_copy_verifies(self) -> None:
        # the helper itself: a re-signed unchanged receipt is the vector's
        self.assertEqual(resign(WRECEIPT)["sig"], WRECEIPT["sig"])
        self.assertTrue(check_receipt(resign(edit(WRECEIPT, ("withdrawn",), "Superseded by a corrected publication."))).ok)

    def test_reason_limits(self) -> None:
        # 1024 bytes is the summary limit; 1025 is E_CANON_LIMIT (and a multi-byte character counts by bytes)
        self.assertTrue(check_receipt(resign(edit(WRECEIPT, ("withdrawn",), "a" * 1024))).ok)
        self.assertEqual(check_receipt(resign(edit(WRECEIPT, ("withdrawn",), "a" * 1025))).code, "E_CANON_LIMIT")
        self.assertTrue(check_receipt(resign(edit(WRECEIPT, ("withdrawn",), "é" * 512))).ok)
        self.assertEqual(check_receipt(resign(edit(WRECEIPT, ("withdrawn",), "é" * 513))).code, "E_CANON_LIMIT")

    def test_reason_string_rules(self) -> None:
        for text, code in (("", "E_SCHEMA"), ("a\nb", "E_CANON_STRING"), ("é", "E_CANON_STRING"),
                           ("a\u0000b", "E_CANON_STRING")):
            with self.subTest(text=text):
                self.assertEqual(check_receipt(resign(edit(WRECEIPT, ("withdrawn",), text))).code, code)
        for bad in (None, 1, True, ["x"], {"a": "b"}):
            with self.subTest(bad=bad):
                self.assertEqual(check_receipt(resign(edit(WRECEIPT, ("withdrawn",), bad))).code, "E_SCHEMA")

    def test_value_and_withdrawn_exclude_each_other(self) -> None:
        both = dict(WRECEIPT, type="number", value="1.1")
        self.assertEqual(check_receipt(resign(both)).code, "E_SCHEMA")
        self.assertEqual(check_receipt(resign(dict(WRECEIPT, type="number"))).code, "E_SCHEMA")
        self.assertEqual(check_receipt(resign(dict(WRECEIPT, value="1.1"))).code, "E_SCHEMA")
        self.assertEqual(check_receipt(resign(edit(WRECEIPT, ("withdrawn",)))).code, "E_SCHEMA")

    def test_withdrawal_has_no_inputs(self) -> None:
        r = edit(WRECEIPT, ("inputs",), ["a" * 64])
        self.assertEqual(check_receipt(resign(r)).code, "E_SCHEMA")

    def test_stored_receipt_checks_still_apply(self) -> None:
        self.assertEqual(check_receipt(edit(WRECEIPT, ("withdrawn",), "Another reason, same signature.")).code,
                         "E_SIGNATURE")
        self.assertEqual(check_receipt(resign(edit(WRECEIPT, ("publisher",), "other.example.org"))).code,
                         "E_PUBLISHER_MISMATCH")
        self.assertEqual(check_receipt(resign(edit(WRECEIPT, ("tx",), "2024-03-17T00:00:00.000000Z"))).code,
                         "E_TIME_ORDER")
        self.assertEqual(check_receipt(resign(edit(WRECEIPT, ("valid", "date", "value"), "2024-03-14"))).code,
                         "E_VALID_MISMATCH")


class NotCoveredWithdrawalTest(unittest.TestCase):
    def test_valid(self) -> None:
        res = nc(NCBODY)
        self.assertEqual((res.ok, res.code, res.outcome, res.trust, res.receipt_hash),
                         (True, "OK", "not_covered", "primary", NC["receipt_hash"]))
        self.assertEqual(res.reason, NCBODY["reason"])  # the withdrawal's `withdrawn` text

    def test_relayed_withdrawal(self) -> None:
        v = vector("envelope/not-covered-withdrawn-relayed")
        res = nc(json.loads(v["input"]), v["request"], env_keys(v["keys"]))
        self.assertEqual((res.ok, res.trust), (True, "relayed"))
        self.assertEqual(res.reason, json.loads(v["input"])["reason"])

    def test_receipt_trust_reason_together(self) -> None:
        for drop in ("trust", "reason"):
            with self.subTest("without " + drop):
                self.assertEqual(nc(edit(NCBODY, (drop,))).code, "E_ENVELOPE")
        self.assertEqual(nc(edit(NCBODY, ("reason",), "")).code, "E_ENVELOPE")
        self.assertEqual(nc(edit(NCBODY, ("reason",), NCBODY["reason"] + " ")).code, "E_ENVELOPE")
        self.assertEqual(nc(edit(NCBODY, ("reason",), 1)).code, "E_ENVELOPE")
        self.assertEqual(nc(edit(NCBODY, ("trust",), "computed")).code, "E_ENVELOPE")
        self.assertEqual(nc(edit(NCBODY, ("trust",), "relayed")).code, "E_ENVELOPE")
        self.assertEqual(nc(edit(NCBODY, ("trust",), "bogus")).code, "E_ENVELOPE")

    def test_withdrawal_is_not_a_fault_or_an_error(self) -> None:
        self.assertEqual(nc(dict(NCBODY, fault="E_FORMULA_ABSENT")).code, "E_ENVELOPE")
        self.assertEqual(nc(dict(NCBODY, error="E_NAME_UNBOUND")).code, "E_ENVELOPE")

    def test_only_a_withdrawal_is_a_not_covered_receipt(self) -> None:
        ok = vector("envelope/ok-primary")
        body = json.loads(ok["input"])
        self.assertEqual(nc(dict(body, outcome="not_covered", reason="x"), ok["request"], env_keys(ok["keys"])).code,
                         "E_ENVELOPE")
        # and a withdrawal is never ok or stale
        for outcome, extra in (("ok", {}), ("stale", {"age_seconds": 1})):
            with self.subTest(outcome):
                b = dict(edit(NCBODY, ("reason",)), outcome=outcome, **extra)
                self.assertEqual(datumesh.check_envelope(200, json.dumps(b), NCKEYS, NCREQ).code, "E_ENVELOPE")

    def test_status_is_404(self) -> None:
        for status in (200, 202, 400, 403, 500):
            with self.subTest(status):
                self.assertEqual(nc(NCBODY, status=status).code, "E_ENVELOPE")

    def test_signature_is_verified_at_step_4(self) -> None:
        bad = edit(NCBODY, ("receipt", "withdrawn"), "Altered after signing.")
        bad["reason"] = "Altered after signing."
        self.assertEqual(nc(bad).code, "E_SIGNATURE")

    def test_binding_cell_asof_pin(self) -> None:
        self.assertEqual(nc(NCBODY, dict(NCREQ, cell_id="0" * 64)).code, "E_ENVELOPE")
        # the withdrawal stands from its asof on: a later request asof is covered, an earlier one is not
        self.assertEqual(nc(NCBODY, dict(NCREQ, asof="2024-03-18T09:00:00.000000Z")).code, "OK")
        self.assertEqual(nc(NCBODY, dict(NCREQ, asof="2024-03-16T09:00:00.000000Z")).code, "OK")
        self.assertEqual(nc(NCBODY, dict(NCREQ, asof="2024-03-16T08:59:59.999999Z")).code, "E_ENVELOPE")
        self.assertEqual(nc(NCBODY, {"cell_id": NCREQ["cell_id"]}).code, "OK")  # no asof sent: nothing to compare
        fn_hash = NCBODY["receipt"]["cell"]["fn_hash"]
        pinned = dict(NCBODY, fn_hash=fn_hash)  # a pinned answer echoes fn_hash (5.5 step 3a)
        self.assertEqual(nc(pinned, dict(NCREQ, fn_hash=fn_hash)).code, "OK")
        self.assertEqual(nc(pinned, dict(NCREQ, fn_hash="1" * 64)).code, "E_ENVELOPE")
        self.assertEqual(nc(dict(NCBODY, fn_hash="1" * 64)).code, "E_ENVELOPE")  # step 6: fn_hash equals the receipt's
        self.assertEqual(nc(dict(NCBODY, fn_hash=fn_hash)).code, "OK")

    def test_computed_trust_needs_the_host_asked(self) -> None:
        # step 6: trust is checked for a withdrawal as for ok; a primary withdrawal is never `computed`
        self.assertEqual(nc(edit(NCBODY, ("trust",), "computed"), dict(NCREQ, mesh="rates.example.org")).code,
                         "E_ENVELOPE")

    def test_reason_without_receipt(self) -> None:
        # a label's answer (16.7): reason alone, no receipt, no trust, no fault, no error
        v = vector("envelope/not-covered-reason-label")
        body = json.loads(v["input"])
        self.assertEqual(set(body), {"outcome", "reason"})
        keys = env_keys(v["keys"])
        self.assertEqual(nc(body, v["request"], keys).code, "OK")
        self.assertEqual(nc(dict(body, reason=""), v["request"], keys).code, "E_ENVELOPE")
        self.assertEqual(nc(dict(body, reason=5), v["request"], keys).code, "E_ENVELOPE")
        self.assertEqual(nc(dict(body, reason="x" * 1025), v["request"], keys).code, "E_ENVELOPE")
        self.assertEqual(nc(dict(body, trust="primary"), v["request"], keys).code, "E_ENVELOPE")
        self.assertEqual(nc(dict(body, fault="E_FORMULA_ABSENT"), v["request"], keys).code, "E_ENVELOPE")
        self.assertEqual(nc(dict(body, error="E_NAME_UNBOUND"), v["request"], keys).code, "E_ENVELOPE")
        res = nc(body, v["request"], keys)
        self.assertEqual((res.trust, res.receipt_hash), (None, None))
        self.assertEqual(res.reason, body["reason"])

    def test_reason_with_other_outcomes_is_refused(self) -> None:
        ok = vector("envelope/ok-primary")
        body = dict(json.loads(ok["input"]), reason="x")
        self.assertEqual(datumesh.check_envelope(200, json.dumps(body), env_keys(ok["keys"]), ok["request"]).code,
                         "E_ENVELOPE")

    def test_slice_page_leaves_a_withdrawn_cell_out(self) -> None:
        for vid in ("invalid/envelope-slice-member-withdrawn", "invalid/envelope-slice-member-not-covered-withdrawn"):
            v = vector(vid)
            with self.subTest(vid):
                res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
                self.assertEqual(res.code, "E_ENVELOPE")


# R3: slice members in request descriptions and the scenario echo

MS = vector("envelope/scenario-slice-members")
MBODY = json.loads(MS["input"])
MREQ = MS["request"]
MKEYS = env_keys(MS["keys"])


def scen(body: Any, request: Dict[str, Any] = MREQ) -> Any:
    return datumesh.check_envelope(200, json.dumps(body), MKEYS, request)


class SliceMembersWhatifTest(unittest.TestCase):
    def test_members_scenario(self) -> None:
        res = scen(MBODY)
        self.assertEqual((res.ok, res.code, res.outcome), (True, "OK", "scenario"))
        assert res.scenario is not None
        self.assertEqual(list(res.scenario.overrides), MBODY["scenario"]["overrides"])
        ov = res.scenario.overrides[0]
        self.assertEqual(set(ov), {"slice", "members"})
        ids = [datumesh.cell_hash(m["cell"]) for m in ov["members"]]
        self.assertEqual(ids, sorted(ids))

    def test_request_overrides_are_the_echo(self) -> None:
        self.assertEqual(MREQ["overrides"], MBODY["scenario"]["overrides"])

    def test_empty_members_is_a_valid_override(self) -> None:
        v = vector("envelope/scenario-slice-members-empty")
        body = json.loads(v["input"])
        self.assertEqual(body["scenario"]["overrides"][0]["members"], [])
        self.assertEqual(scen(body, v["request"]).code, "OK")
        # `members` is present even when empty
        with self.assertRaises((TypeError, ValueError)):
            scen(body, edit(v["request"], ("overrides", 0, "members")))

    def test_echo_must_equal_request(self) -> None:
        self.assertEqual(scen(edit(MBODY, ("scenario", "overrides", 0, "members", 0, "value", "value"), "9.9")).code,
                         "E_ENVELOPE")
        self.assertEqual(scen(edit(MBODY, ("scenario", "overrides", 0, "members", 1))).code, "E_ENVELOPE")  # (dropped)
        reordered = edit(MBODY, ("scenario", "overrides", 0, "members"),
                         list(reversed(MBODY["scenario"]["overrides"][0]["members"])))
        self.assertEqual(scen(reordered).code, "E_ENVELOPE")
        extra = copy.deepcopy(MBODY)
        extra["scenario"]["overrides"][0]["members"].append(copy.deepcopy(MBODY["scenario"]["overrides"][0]["members"][0]))
        self.assertEqual(scen(extra).code, "E_ENVELOPE")
        self.assertEqual(scen(edit(MBODY, ("scenario", "overrides", 0, "members"), [])).code, "E_ENVELOPE")

    def test_echo_in_the_add_remove_form_for_a_members_request(self) -> None:
        o = MBODY["scenario"]["overrides"][0]
        echo = edit(MBODY, ("scenario", "overrides", 0), {"slice": o["slice"], "add": [], "remove": []})
        self.assertEqual(scen(echo).code, "E_ENVELOPE")
        both = edit(MBODY, ("scenario", "overrides", 0, "add"), [])
        self.assertEqual(scen(both).code, "E_ENVELOPE")
        both = edit(MBODY, ("scenario", "overrides", 0, "remove"), [])
        self.assertEqual(scen(both).code, "E_ENVELOPE")

    def test_echo_members_forms(self) -> None:
        for bad in (None, {}, "x", 1, [None], [{}], [{"cell": 1, "value": 1}]):
            with self.subTest(bad=bad):
                self.assertEqual(scen(edit(MBODY, ("scenario", "overrides", 0, "members"), bad)).code, "E_ENVELOPE")
        m0 = MBODY["scenario"]["overrides"][0]["members"][0]
        self.assertEqual(scen(edit(MBODY, ("scenario", "overrides", 0, "members", 0, "extra"), 1)).code, "E_ENVELOPE")
        self.assertEqual(scen(edit(MBODY, ("scenario", "overrides", 0, "members", 0, "value", "type"), "string")).code,
                         "E_ENVELOPE")
        self.assertEqual(m0["cell"]["fn"], "fx_rate")

    def test_two_slices_sorted_by_slice_id(self) -> None:
        v = vector("envelope/scenario-slice-members-two-slices")
        body = json.loads(v["input"])
        ovs = body["scenario"]["overrides"]
        self.assertEqual(len(ovs), 2)
        self.assertEqual(scen(body, v["request"]).code, "OK")
        swapped = edit(body, ("scenario", "overrides"), list(reversed(ovs)))
        self.assertEqual(scen(swapped, v["request"]).code, "E_ENVELOPE")
        with self.assertRaises((TypeError, ValueError)):  # the request's own overrides are not sorted by id
            scen(swapped, edit(v["request"], ("overrides",), list(reversed(v["request"]["overrides"]))))

    def test_malformed_request_descriptions(self) -> None:
        self.assertEqual(scen(MBODY).code, "OK")  # the well-formed description is accepted
        o = MREQ["overrides"][0]
        bad_overrides = [
            [dict(o, add=[])],                       # members excludes add
            [dict(o, remove=[])],                    # and remove
            [dict(o, add=[], remove=[])],
            [dict(o, members={})],                   # members is an array
            [dict(o, members=None)],
            [dict(o, members=[o["members"][0], o["members"][0]])],  # a cell twice
            [dict(o, members=list(reversed(o["members"])))],        # not sorted by cell id
            [dict(o, members=[{"cell": o["members"][0]["cell"]}])],  # no value
            [dict(o, members=[{"cell": o["members"][0]["cell"], "value": {"type": "number", "value": "01"}}])],
            [dict(o, members=[dict(o["members"][0], extra=1)])],
            [{"members": o["members"]}],             # no slice
            [{k: v for k, v in o.items() if k != "slice"}],
            [dict(o, slice=o["members"][0]["cell"])],  # a cell is not a slice (no `*`)
        ]
        for ovs in bad_overrides:
            with self.subTest(ovs=json.dumps(ovs)[:80]):
                with self.assertRaises((TypeError, ValueError)):
                    scen(MBODY, dict(MREQ, overrides=ovs))

    def test_slice_overrides_may_not_repeat_a_slice(self) -> None:
        self.assertEqual(scen(MBODY).code, "OK")
        o = MREQ["overrides"][0]
        with self.assertRaises((TypeError, ValueError)):
            scen(MBODY, dict(MREQ, overrides=[o, o]))
        with self.assertRaises((TypeError, ValueError)):  # the same slice by a members and an add/remove override
            scen(MBODY, dict(MREQ, overrides=[o, {"slice": o["slice"], "add": [], "remove": []}]))

    def test_one_member_and_with_value_vectors_through_the_api(self) -> None:
        for vid in ("scenario-slice-members-one", "scenario-slice-members-with-value"):
            v = vector("envelope/" + vid)
            with self.subTest(vid):
                res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
                self.assertEqual((res.ok, res.outcome), (True, "scenario"))
                self.assertEqual(list(res.scenario.overrides), json.loads(v["input"])["scenario"]["overrides"])

    def test_bad_request_answers(self) -> None:
        for vid in ("whatif-bad-request-members-with-add", "whatif-bad-request-members-with-remove",
                    "whatif-bad-request-members-not-member"):
            v = vector("envelope/" + vid)
            with self.subTest(vid):
                res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
                self.assertEqual((res.ok, res.outcome), (True, "bad_request"))
                self.assertEqual(json.loads(v["input"])["error"], "E_SLICE_MEMBER")

    def test_a_scenario_with_members_is_never_a_receipt(self) -> None:
        res = scen(MBODY)
        self.assertEqual((res.trust, res.receipt_hash, res.fault, res.members), (None, None, None, ()))
        self.assertEqual(scen(MBODY, {k: v for k, v in MREQ.items() if k != "overrides"}).code, "E_ENVELOPE")


class TestCaseIdTest(unittest.TestCase):
    """7.3: ``case`` is the first 16 hex digits of the SHA-256 of the test's JCS; members and withdrawn inputs enter as given."""

    @staticmethod
    def case(test: Any) -> str:
        return hashlib.sha256(datumesh.jcs(test)).hexdigest()[:16]

    def test_vectors_case_ids(self) -> None:
        for name in ("members", "members-empty", "members-one", "withdrawn", "withdrawn-in-members"):
            v = vector("jcs/test-case-id-inputs-" + name)
            with self.subTest(name):
                test = json.loads(v["input"])
                self.assertEqual(self.case(test), v["sha256"][:16])
                self.assertIn(self.case(test), v["description"])

    def test_different_members_are_different_cases(self) -> None:
        a = json.loads(vector("jcs/test-case-id-inputs-members")["input"])
        b = copy.deepcopy(a)
        k = next(iter(b["inputs"]))
        # same members in another key order: the same case
        b["inputs"][k]["members"] = dict(reversed(list(b["inputs"][k]["members"].items())))
        self.assertEqual(self.case(a), self.case(b))
        first = next(iter(b["inputs"][k]["members"]))
        b["inputs"][k]["members"][first]["value"] = "1.15"
        self.assertNotEqual(self.case(a), self.case(b))
        c = copy.deepcopy(a)
        c["inputs"][k]["members"] = {}
        self.assertNotEqual(self.case(a), self.case(c))


class LabelFoldTest(unittest.TestCase):
    """K8, 16.4: ``label_fold`` is the last rule; a canonical label is its own folding."""

    def test_rule_listed_last(self) -> None:
        self.assertEqual(datumesh.KEY_NORMALISATIONS[-1], "label_fold")
        self.assertEqual(len(datumesh.KEY_NORMALISATIONS), 7)

    def test_canonical_and_not(self) -> None:
        for good in ("apple", "green apple", "strasse", "a1", "σσ"):
            with self.subTest(good=good):
                datumesh.check_key_normalisation("label_fold", good)
        for bad in ("Apple", "green  apple", "straße", " apple", "apple ", "a b", "é", "İ", "APPLE"):
            with self.subTest(bad=bad):
                with self.assertRaises(datumesh.DatumeshError) as cm:
                    datumesh.check_key_normalisation("label_fold", bad)
                self.assertIn(cm.exception.code, ("E_KEY_NORMALISATION", "E_CANON_STRING"))
        for bad in ("Apple", "green  apple", " apple", "straße"):
            with self.assertRaises(datumesh.DatumeshError) as cm:
                datumesh.check_key_normalisation("label_fold", bad)
            self.assertEqual(cm.exception.code, "E_KEY_NORMALISATION")
        with self.assertRaises(datumesh.DatumeshError) as cm:
            datumesh.check_key_normalisation("label_fold", "")
        self.assertEqual(cm.exception.code, "E_KEY_NORMALISATION")


class FindResultTest(unittest.TestCase):
    """C2 (16.8): a result of ``find`` (9.6): ``publisher``, ``source`` and ``facets`` are checked, E_DESCRIBE.

    The API name is not fixed by the spec; ``check_find_result`` (as in datumesh-core) is assumed and returns what
    :func:`check_describe` returns (``ok``, ``code``).
    """

    def test_every_vector(self) -> None:
        from util import vectors_of
        vs = vectors_of("find-result")
        self.assertEqual(len(vs), 22)  # spec-0.7.1 (0edfd28): 6 more (listed results, unknown members)
        for v in vs:
            with self.subTest(v["id"]):
                res = datumesh.check_find_result(v["input"])  # type: ignore[attr-defined]
                self.assertEqual((res.ok, res.code), (v["valid"], "OK" if v["valid"] else v["error"]))

    def test_facets_rules(self) -> None:
        base = json.loads(vector("describe/find-result-facets")["input"])
        check = datumesh.check_find_result  # type: ignore[attr-defined]
        self.assertTrue(check(json.dumps(base)).ok)
        bad_facets = [{}, {"thing": []}, {"thing": "currency"}, {"thing": ["b", "a"]}, {"thing": ["a", "a"]},
                      {"thing": [1]}, {"thing": ["Currency"]}, {"thing": ["a" * 33]}, {"unit": ["x"]},
                      {"thing": [f"f{i}" for i in range(9)]}, [], "x", None]
        for bad in bad_facets:
            with self.subTest(bad=bad):
                r = check(json.dumps(dict(base, facets=bad)))
                self.assertEqual((r.ok, r.code), (False, "E_DESCRIBE"))
        ok_facets = [{"thing": ["a" * 32]}, {"domain": [f"f{i}" for i in range(8)]}, {"region": ["none"]}]
        for good in ok_facets:
            with self.subTest(good=good):
                self.assertTrue(check(json.dumps(dict(base, facets=good))).ok)


if __name__ == "__main__":
    unittest.main()
