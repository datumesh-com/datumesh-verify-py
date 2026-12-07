"""spec-0.6.1 (spec commit 42979b5; CONTRACT-build2-spec-0.6.1 S1-S3): DNS names as namespace segments after the host
(2.3, 5.1, 2.5, 4.5), and ``publisher`` in describe (16.8). The vectors are final; the expected codes come from them.

* S1: a segment after the host is a ``name`` (2.2, 64 characters) or a DNS name (2.1, 253 characters) when it has a
  dot; the last segment, a class name's last segment and a method name stay ``name``; the host alone is the publisher
  and decides rooted or unrooted; a verifier fetches nothing for a later segment.
* S2: the ``test_case`` convention needs no verifier code: a test cell is an ordinary stored cell (7.3).
* S3: describe's ``publisher``, optional and additive, exactly the host of the class or function (E_DESCRIBE).

Formula-dialect vectors (``formula``, ``formula-eval``) are for implementations of the dialect and are skipped, as the
library evaluates no function.
"""

from __future__ import annotations

import collections
import copy
import json
import unittest
from typing import Any, Dict

import datumesh
from datumesh import _lexical as lx

from util import ROOT, expected_output, load_vectors, runner

FORMULA_KINDS = ("formula", "formula-eval", "excel", "decimal", "call")


def new_vectors(kind: str = "") -> list:
    """The vectors of spec-0.6.1 (their description says so), of a kind when given."""
    return [v for v in load_vectors()
            if v.get("description", "").startswith("spec-0.6.1") and (not kind or v["kind"] == kind)]


def vector(vid: str) -> Dict[str, Any]:
    v: Dict[str, Any] = json.loads((ROOT / "spec" / "vectors" / f"{vid}.json").read_text(encoding="utf-8"))
    return v


class NewVectorsTest(unittest.TestCase):
    def test_counts(self) -> None:
        counts = collections.Counter(v["kind"] for v in new_vectors())
        self.assertEqual(sum(counts.values()), 142)
        self.assertEqual(
            dict(counts),
            {"cell": 24, "class": 5, "define": 28, "describe": 19, "envelope": 9, "formula": 17, "formula-eval": 3,
             "function": 4, "jcs": 1, "receipt": 7, "uri": 25})
        valid = collections.Counter(v["kind"] for v in new_vectors() if v["valid"])
        self.assertEqual(dict(valid), {"cell": 8, "class": 2, "define": 10, "describe": 9, "envelope": 5,
                                       "formula": 8, "formula-eval": 3, "function": 2, "jcs": 1, "receipt": 5,
                                       "uri": 9})

    def test_every_new_vector_in_process(self) -> None:
        run = runner().run_vector
        n = collections.Counter()
        for v in new_vectors():
            if v["kind"] in FORMULA_KINDS:
                self.assertEqual(run(v), {"id": v["id"], "error": None, "skipped": v["kind"]})
                continue
            with self.subTest(v["id"]):
                self.assertEqual(run(v), expected_output(v))
                n[v["kind"]] += 1
        self.assertEqual(dict(n), {"cell": 24, "class": 5, "define": 28, "describe": 19, "envelope": 9,
                                   "function": 4, "jcs": 1, "receipt": 7, "uri": 25})


class DnsSegmentRulesTest(unittest.TestCase):
    """The table of 2.3, one row at a time, on the namespace and function-name checks."""

    VALID_NAMESPACES = (
        "datumesh.com/relay/ecb.europa.eu",
        "datumesh.com/relay/bank-x.example",
        "datumesh.com/relay/xn--bcher-kva.example",
        "datumesh.com/relay/bankofengland.co.uk",
        "local.invalid/x/foo.example",
    )
    INVALID_NAMESPACES = (
        "datumesh.com/relay/ECB.europa.eu",
        "datumesh.com/relay/ecb.europa.eu.",
        "datumesh.com/relay/ecb_x.europa.eu",
        "datumesh.com/relay/ecb..eu",
        "datumesh.com/relay/-ecb.europa.eu",
        "datumesh.com/relay/ecb.europa.eu-",
        "datumesh.com/relay/10.0.0.1",
        "datumesh.com/relay/bank-x",  # a hyphen and no dot: neither a name nor a DNS name
    )

    def test_valid_namespaces(self) -> None:
        for ns in self.VALID_NAMESPACES:
            with self.subTest(ns):
                lx.check_namespace(ns, None)
                lx.check_function_name(ns + "/rate", None)

    def test_invalid_namespaces_are_e_canon_name(self) -> None:
        for ns in self.INVALID_NAMESPACES:
            with self.subTest(ns):
                with self.assertRaises(datumesh.DatumeshError) as cm:
                    lx.check_namespace(ns, None)
                self.assertEqual(cm.exception.code, "E_CANON_NAME")

    def test_last_segment_stays_a_name(self) -> None:
        for fn in ("datumesh.com/relay/ecb.europa.eu", "datumesh.com/register/dataset/ecb.europa.eu"):
            with self.subTest(fn):
                with self.assertRaises(datumesh.DatumeshError) as cm:
                    lx.check_function_name(fn, None)
                self.assertEqual(cm.exception.code, "E_CANON_NAME")
        lx.check_function_name("datumesh.com/relay/ecb.europa.eu/fx_reference", None)

    def test_limits_name_64_dns_253_whole_512(self) -> None:
        label63 = "a" * 63
        dns253 = ".".join([label63, label63, label63, "a" * 61])  # 63 * 3 + 61 + 3 dots = 253
        self.assertEqual(len(dns253), 253)
        lx.check_namespace("datumesh.com/" + dns253, None)  # a DNS segment takes 253
        with self.assertRaises(datumesh.DatumeshError) as cm:
            lx.check_namespace("datumesh.com/" + dns253 + "a", None)  # 254: a DNS name longer than 253
        self.assertEqual(cm.exception.code, "E_CANON_NAME")
        with self.assertRaises(datumesh.DatumeshError) as cm:
            lx.check_namespace("datumesh.com/" + "a" * 65, None)  # a name segment of 65
        self.assertEqual(cm.exception.code, "E_CANON_LIMIT")
        lx.check_namespace("datumesh.com/" + "a" * 64, None)


class UnrootedByHostTest(unittest.TestCase):
    def test_only_the_host_decides(self) -> None:
        self.assertFalse(datumesh.is_unrooted("example.org/x/foo.invalid/f"))
        self.assertTrue(datumesh.is_unrooted("local.invalid/x/foo.example/f"))
        self.assertFalse(datumesh.is_unrooted("rates.example.org/x/foo.invalid/f"))


class DescribePublisherTest(unittest.TestCase):
    """``publisher`` (16.8, spec-0.6.1): optional, a DNS name, exactly the host of the class or function's name."""

    def test_function_publisher_is_the_host(self) -> None:
        v = vector("describe/function-publisher")
        res = datumesh.check_describe(v["input"], v["classes"], v.get("functions"))
        self.assertEqual((res.ok, res.code, res.kind), (True, "OK", "function"))

    def test_publisher_is_optional(self) -> None:
        v = vector("describe/function-without-publisher")
        res = datumesh.check_describe(v["input"], v["classes"], v.get("functions"))
        self.assertEqual((res.ok, res.code, res.kind), (True, "OK", "function"))

    def test_mismatched_publisher_is_e_describe(self) -> None:
        v = vector("describe/function-publisher")
        base = json.loads(v["input"])
        for bad in ("other.example", "ecb.europa.eu"):  # the second is a domain inside the name, not the publisher
            with self.subTest(bad):
                a = copy.deepcopy(base)
                a["publisher"] = bad
                res = datumesh.check_describe(a, v["classes"], v.get("functions"))
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_publisher_must_be_a_dns_name(self) -> None:
        v = vector("describe/function-publisher")
        base = json.loads(v["input"])
        for bad in ("Rates.example.org", "rates.example.org.", 7):
            with self.subTest(bad):
                a = copy.deepcopy(base)
                a["publisher"] = bad
                res = datumesh.check_describe(a, v["classes"], v.get("functions"))
                self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_object_and_method_entries_have_no_publisher(self) -> None:
        v = vector("describe/class-publisher")
        base = json.loads(v["input"])
        a = copy.deepcopy(base)
        first = next(iter(a["methods"]))
        a["methods"][first]["publisher"] = a["publisher"]
        res = datumesh.check_describe(a, v["classes"], v.get("functions"))
        self.assertEqual((res.ok, res.code), (False, "E_DESCRIBE"))

    def test_new_describe_vectors(self) -> None:
        for v in new_vectors("describe"):
            with self.subTest(v["id"]):
                res = datumesh.check_describe(v["input"], v["classes"], v.get("functions"))
                self.assertEqual((res.ok, res.code), (v["valid"], "OK" if v["valid"] else v["error"]))


class ApiTest(unittest.TestCase):
    def test_version(self) -> None:
        self.assertEqual(datumesh.__version__, "0.7.3")
        self.assertEqual(datumesh.SPEC_VERSION, "spec-0.7.3")

    def test_no_new_codes(self) -> None:
        # spec-0.6.1 adds no error code: a dotted segment is E_CANON_NAME, a publisher mismatch E_DESCRIBE
        self.assertEqual(len(datumesh.ERROR_CODES), 71)  # 65 at spec-0.6.1; spec-0.7.1 appends three; spec-0.7.3 adds three after E_CANON_DATE


if __name__ == "__main__":
    unittest.main()
