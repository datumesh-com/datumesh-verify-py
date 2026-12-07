"""Test 1: conformance over every vector in spec/vectors (through the API and the runner)."""

from __future__ import annotations

import collections
import json
import subprocess
import sys
import unittest

from util import (CONVENIENCE_KINDS, FILES_KINDS, FORMULA_KINDS, ROOT, SKIPPED_KINDS, blob_of, env_keys,
                  expected_output, load_vectors, recompute_of, runner, runner_output, vectors_of, verifier_vectors)

import datumesh


class ConformanceTest(unittest.TestCase):
    def test_vector_count(self) -> None:
        counts = collections.Counter(v["kind"] for v in load_vectors())
        # spec-0.5.0 (SPEC 14, c8896ad): 1474 vectors; 818 for verifier libraries, the rest (call included) for
        # implementations of the formula dialect. spec-0.4.3 had 1236 and 651; 7bed002 had 1426 and 778; 6d5633e 1466 and 818 (c8896ad adds 8 dialect vectors).
        self.assertEqual(sum(counts.values()), 2660, counts)  # spec-0.7.3 (b3d2a22, the units round): 360 more; spec-0.7.1 (0edfd28, not yet released): 161 more (0.7.0 had 2139); spec 6d0a5c5: 4 more than 8ca67ea (2 receipt, 2 formula-eval); spec-0.7.0 draft (8ca67ea): 264 more than spec-0.6.2 (classes round 190, 0.7 round 74); spec-0.6.0 (640898c) adds 90, 941d9b5 five more, 0.6.1 142, 0.6.2 159
        self.assertEqual(len(verifier_vectors()), 1554, counts)  # spec-0.7.3 (b3d2a22): 166 more; spec-0.7.1 (0edfd28): 43 more (envelope 23, describe 13, find-result 6, mesh 1); its 118 files-host and key-not-held vectors are skipped; 8ca67ea (spec-0.7.0 draft): 194 more for verifier libraries, 16 of them find-result; earlier: 84 new for verifier libraries (79 + 5), 11 call; 0.6.1: 122; 0.6.2: 124 (159, 35 for the formula dialect)
        self.assertEqual(counts["licence"], 92, counts)  # 3 invalid new in spec-0.5.0; spec-0.6.2: 39 (27 valid, 12 invalid)
        self.assertEqual(counts["entitlement"], 32, counts)  # 6 new in spec-0.5.0; spec-0.6.2: 15 (13 valid, 2 invalid)
        self.assertEqual(counts["keys"], 31, counts)  # 17 for declarations (spec-0.4.3)
        self.assertEqual(counts["mesh"], 48, counts)  # 8 for loopback URLs, 1 for the describe endpoint; spec-0.7.1: 1 (a files host only, E_MESH_DOC)
        self.assertEqual(counts["batch"], 11, counts)
        self.assertEqual(counts["call"], 121, counts)  # spec-0.7.3: 17; 11 new in spec-0.6.0 (digit-led words)
        self.assertEqual(sum(counts[k] for k in FORMULA_KINDS), 988, counts)  # spec-0.7.3: 194; 331 + 175 + 79 + 20 + 62; 0.6.1: 17 + 3 more; 0.6.2: 35 (21 formula, 14 formula-eval)
        self.assertEqual(counts["unit"], 51, counts)  # spec-0.6.2: 31 new; spec-0.7.3: 7
        self.assertEqual(counts["envelope"], 287, counts)  # spec-0.7.1: 23 (7 valid); spec-0.6.2: 5; 25 new in spec-0.5.0, 36 in spec-0.6.0, 5 more in 941d9b5, 9 in 0.6.1
        self.assertEqual(counts["slice"], 23, counts)  # spec-0.7.3: 5
        self.assertEqual(counts["function"], 206, counts)  # spec-0.7.3: 98; spec-0.5.0: key_normalisation, 4 for the library findings; 0.6.1: 4; 0.6.2: 19
        # spec-0.5.0: the new kinds, all run by verifier libraries
        self.assertEqual(counts["class"], 52, counts)  # 12 valid, 33 invalid; spec-0.6.1 adds 5 (2 valid, 3 invalid)
        self.assertEqual(counts["normalisation"], 41, counts)  # 9 valid, 15 invalid
        self.assertEqual(counts["key"], 17, counts)  # 7 valid, 10 invalid
        self.assertEqual(counts["describe"], 156, counts)  # spec-0.7.1: 13 (4 valid); 6 valid, 18 invalid; spec-0.6.0 adds 22; spec-0.6.1 adds 19
        self.assertEqual(counts["find-result"], 22, counts)  # the classes round (C2), checked like describe: E_DESCRIBE; spec-0.7.1: 6 (2 valid)
        # spec-0.7.1: the files-host kinds (S7, 9.10) and key-not-held (S8, 5.6), skipped with a reason (util.SKIPPED_KINDS)
        self.assertEqual({k: counts[k] for k in FILES_KINDS + CONVENIENCE_KINDS},
                         {"files": 26, "files-bindings": 16, "files-versions": 16, "files-members": 10, "catalog": 16,
                          "asof-pick": 20, "key-not-held": 14}, counts)
        self.assertEqual(sum(counts[k] for k in SKIPPED_KINDS), 1106, counts)  # 988 formula-evaluator + 118 of spec-0.7.1
        self.assertEqual(counts["define"], 35, counts)  # 3 valid, 4 invalid; spec-0.6.1 adds 28 (10 valid)
        # 30 slice-lineage receipt vectors (13 valid, 17 invalid); invalid/receipt-slice is from spec-0.1
        lineage = [v for v in vectors_of("receipt") if v["id"].startswith(("receipt/slice-", "invalid/receipt-slice-"))]
        self.assertEqual((len(lineage), sum(v["valid"] for v in lineage)), (31, 14), counts)
        # every kind is one the runner knows (or skips)
        for v in load_vectors():
            self.assertIn(v["kind"], ("jcs", "scalar", "cell", "ref", "function", "uri", "keyid", "keys",
                                      "receipt", "unit", "envelope", "slice", "mesh", "batch", "licence",
                                      "entitlement", "define", "class", "normalisation", "key", "describe", "find-result")
                          + SKIPPED_KINDS,
                          v["id"])

    def test_every_vector_in_process(self) -> None:
        run = runner().run_vector
        tally = collections.Counter()
        for v in verifier_vectors():
            with self.subTest(v["id"]):
                got = run(v)
                self.assertEqual(got, expected_output(v))
                tally[(v["kind"], "valid" if v["valid"] else "invalid")] += 1
        print("\nconformance (in-process): " + ", ".join(f"{k[0]}/{k[1]} {n}" for k, n in sorted(tally.items())),
              file=sys.stderr)

    def test_runner_script(self) -> None:
        vectors = load_vectors()
        feed = "\n".join(json.dumps(v) for v in vectors) + "\n"
        proc = subprocess.run([sys.executable, str(ROOT / "tools" / "run_vectors.py")], input=feed.encode(),
                              capture_output=True, check=True)
        lines = proc.stdout.decode("ascii").split("\n")
        self.assertEqual(lines[-1], "")
        self.assertEqual(len(lines) - 1, len(vectors))
        passed = collections.Counter()
        failed = collections.Counter()
        for v, line in zip(vectors, lines):
            got = json.loads(line)
            key = (v["kind"], "valid" if v["valid"] else "invalid")
            if v["kind"] in SKIPPED_KINDS:
                key = ("skipped " + v["kind"], key[1])
            if got == runner_output(v):
                passed[key] += 1
            else:
                failed[key] += 1
                self.fail(f"{v['id']}: expected {runner_output(v)}, got {got}")
        print("\nconformance (runner): " + ", ".join(f"{k[0]}/{k[1]} {n} pass" for k, n in sorted(passed.items()))
              + f"; failures {sum(failed.values())}", file=sys.stderr)

    def test_runner_keeps_alignment_on_garbage(self) -> None:
        feed = b'{"id": "x/garbage", "kind": "receipt", "valid": false, "input": 5}\nnot json\n'
        proc = subprocess.run([sys.executable, str(ROOT / "tools" / "run_vectors.py")], input=feed,
                              capture_output=True, check=True)
        lines = proc.stdout.decode().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[0])["id"], "x/garbage")

    def test_receipts_through_verify(self) -> None:
        for v in vectors_of("receipt"):
            with self.subTest(v["id"]):
                rc = recompute_of(v)
                res = datumesh.verify(v["input"], env_keys(v["keys"]), rc, blob_of(v))
                if v["valid"]:
                    self.assertTrue(res.ok, res)
                    # SPEC 10.1 step 7.6: E_EVAL_UNAVAILABLE (spec-0.3.0) at $.value and E_INPUT_SUPERSEDED
                    # (spec-0.4.0) at $.inputs are reported with success
                    self.assertEqual(res.code, v.get("code", "OK"))
                    self.assertEqual(res.level, v["level"])
                    self.assertEqual(res.hash, v["sha256"])
                    self.assertEqual(res.blob_checked, "blob_hex" in v)
                    self.assertEqual(res.key, json.loads(v["input"])["computed_by"])
                    self.assertEqual(res.path, {None: None, "E_EVAL_UNAVAILABLE": "$.value",
                                                "E_INPUT_SUPERSEDED": "$.inputs"}[v.get("code")])
                    # bytes input and parsed input give the same result
                    self.assertEqual(datumesh.verify(v["input"].encode(), env_keys(v["keys"]), rc, blob_of(v)), res)
                    self.assertEqual(datumesh.verify(json.loads(v["input"]), env_keys(v["keys"]), rc, blob_of(v)), res)
                    self.assertEqual(datumesh.receipt_hash(v["input"]), v["sha256"])
                    self.assertEqual(datumesh.receipt_payload(v["input"]).decode(), v["canonical"])
                else:
                    self.assertFalse(res.ok)
                    self.assertEqual(res.code, v["error"])
                    self.assertIsNone(res.level)
                    self.assertIsNone(res.key)
                    self.assertFalse(res.blob_checked)

    def test_hash_helpers(self) -> None:
        for v in vectors_of("cell", True):
            self.assertEqual(datumesh.cell_hash(v["input"]), v["sha256"])
        for v in vectors_of("function", True):
            self.assertEqual(datumesh.function_hash(v["input"]), v["sha256"])
        for v in vectors_of("cell", False):
            with self.subTest(v["id"]), self.assertRaises(datumesh.DatumeshError) as cm:
                datumesh.cell_hash(v.get("input") if "input" in v else bytes.fromhex(v["input_hex"]))
            self.assertEqual(cm.exception.code, v["error"])

    def test_unit_vectors_through_resolved_unit(self) -> None:
        for v in vectors_of("unit"):
            obj = json.loads(v["input"])
            with self.subTest(v["id"]):
                if v["valid"]:
                    self.assertEqual(datumesh.resolved_unit(obj["descriptor"], obj["cell"]), v["unit"])
                    # JSON text works too
                    self.assertEqual(datumesh.resolved_unit(json.dumps(obj["descriptor"]), json.dumps(obj["cell"])),
                                     v["unit"])
                else:
                    with self.assertRaises(datumesh.DatumeshError) as cm:
                        datumesh.resolved_unit(obj["descriptor"], obj["cell"])
                    self.assertEqual(cm.exception.code, v["error"])

    def test_envelope_vectors_through_check_envelope(self) -> None:
        for v in vectors_of("envelope"):
            with self.subTest(v["id"]):
                res = datumesh.check_envelope(v["status"], v["input"], env_keys(v["keys"]), v["request"])
                self.assertIsInstance(res, datumesh.EnvelopeResult)
                self.assertEqual(datumesh.check_envelope(v["status"], v["input"].encode(), env_keys(v["keys"]),
                                                         v["request"]), res)
                if v["valid"]:
                    self.assertTrue(res.ok, res)
                    self.assertEqual((res.code, res.outcome, res.trust, res.receipt_hash, res.path),
                                     ("OK", v["outcome"], v.get("trust"), v.get("receipt_hash"), None))
                    if "results" in v:  # a slice page (spec-0.4.2)
                        self.assertEqual([{"outcome": m.outcome, "receipt_hash": m.receipt_hash, "trust": m.trust}
                                          for m in res.members], v["results"])
                else:
                    self.assertFalse(res.ok)
                    self.assertEqual(res.code, v["error"])
                    self.assertEqual((res.outcome, res.trust, res.receipt_hash), (None, None, None))

    def test_batch_vectors_through_check_batch(self) -> None:
        for v in vectors_of("batch"):
            with self.subTest(v["id"]):
                res = datumesh.check_batch(v["status"], v["input"], env_keys(v["keys"]), v["requests"])
                self.assertIsInstance(res, datumesh.BatchResult)
                if not v["valid"]:
                    self.assertEqual((res.ok, res.code, res.items), (False, v["error"], ()))
                    continue
                self.assertTrue(res.ok, res)
                if "outcome" in v:
                    self.assertEqual((res.outcome, res.items), (v["outcome"], ()))
                else:
                    self.assertIsNone(res.outcome)
                    got = []
                    for item in res.items:
                        if not item.ok:
                            got.append({"error": item.code})
                        else:
                            d = {"outcome": item.outcome}
                            if item.receipt_hash is not None:
                                d.update(receipt_hash=item.receipt_hash, trust=item.trust)
                            got.append(d)
                    self.assertEqual(got, v["results"])

    def test_slice_vectors_through_the_api(self) -> None:
        for v in vectors_of("slice"):
            with self.subTest(v["id"]):
                obj = json.loads(v["input"])
                kind = "manifest" if isinstance(obj, dict) and "members" in obj else "slice"
                if v["valid"]:
                    self.assertEqual(datumesh.canonicalize(v["input"], kind).decode(), v["canonical"])
                    if kind == "manifest":
                        self.assertEqual(datumesh.slice_id(obj["slice"]), v["slice_id"])
                        self.assertEqual(datumesh.members_hash(obj["members"]), v["members_hash"])
                        self.assertEqual(datumesh.slice_entry(v["input"]), v["entry"])
                    else:
                        self.assertEqual(datumesh.slice_id(v["input"]), v["slice_id"])
                        self.assertEqual(v["slice_id"], v["sha256"])
                else:
                    with self.assertRaises(datumesh.DatumeshError) as cm:
                        datumesh.canonicalize(v["input"], kind)
                    self.assertEqual(cm.exception.code, v["error"])

    def test_invalid_vectors_raise_exact_code(self) -> None:
        for v in load_vectors():
            if v["valid"] or v["kind"] not in ("scalar", "cell", "ref", "function"):
                continue
            with self.subTest(v["id"]):
                data = v["input"] if "input" in v else bytes.fromhex(v["input_hex"])
                with self.assertRaises(datumesh.DatumeshError) as cm:
                    datumesh.canonicalize(data, v["kind"])
                self.assertEqual(cm.exception.code, v["error"])


if __name__ == "__main__":
    unittest.main()
