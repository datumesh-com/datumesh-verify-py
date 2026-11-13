# Implementation notes for datumesh 0.5.0 (spec-0.5.0, spec commit 7bed002)

For the implementer of the second half of the test-first pair. The tests are in `tests/test_spec_0_5_0.py`
(113 tests, new) and in the changed expectations of older tests (listed at the end). Make them pass without
changing them. If a test looks wrong, stop and say so; do not edit it to fit.

Independence rule (CONTRACT-0.4.3-libs.md, still in force): implement from the spec text. `spec/tools/canon.py` is
a black box you may run to see an answer; do not read or port it. The spec sections to read are 2.5, 5.5, 5.6, 5.8
(for the request side only), 7, 9.6, 9.9, 10.2, 11, 14 (the spec-0.5.0 entry), 16.1 to 16.9, and the vectors under
`spec/vectors/{class,normalisation,key,describe,define}` plus the new files of `envelope`, `mesh`, `function`,
`licence`, `entitlement` and `invalid`.

## Scope

- Run (all 778 verifier vectors of 1426): the old kinds, plus `envelope`, `mesh`, `function`, `licence`,
  `entitlement` (new vectors), and the new kinds `class`, `normalisation`, `key`, `describe`, `define`.
- Skipped, as before (a `skipped` line): `formula`, `formula-eval`, `excel`, `decimal`, `call` (648 vectors).
  A library evaluates no function and reads no call. Nothing in this package parses a call.
- No pre-0.5.0 hash changes: no `spec-0.4.3` vector's result changes (SPEC 14).

## Public API (all new names exported in `__all__`)

```python
# constants
datumesh.__version__ == "0.5.0";  datumesh.SPEC_VERSION == "spec-0.5.0"
datumesh.ERROR_CODES      # 63 codes: the 49 of 0.4.3, then the 14 of 10.2 in table order (below)
datumesh.FAULT_CODES      # the 6 of 0.4.0 + "E_FORMULA_KEY", "E_FORMULA_DISPATCH_KEY" (not error codes)
datumesh.KEY_NORMALISATIONS == ("none", "upper_ascii", "nfc_strict", "arabic_skeleton", "hebrew_consonantal",
                                "greek_unaccented")                       # 16.4, the closed list, this order
datumesh.RESOLUTION_KINDS == ("alias", "default", "lookup", "method")     # 5.5, `resolved`
datumesh.MESH_ENDPOINTS["describe"] == (("id",), False)                   # 9.6 table, optional, {id}
datumesh.KINDS += ("class",)                                              # canonicalize(obj, "class")

# item 4/5: class descriptors (16.1)
datumesh.canonicalize(descriptor, "class") -> bytes     # 16.1 structure then members, in 16.1's check order; JCS
datumesh.class_hash(descriptor) -> str                  # sha256 hex of the canonical bytes of a flattened descriptor

# item 5: define with flattening (16.2)
datumesh.define_class(name, descriptor, *, functions=(), classes=(), definer) -> ClassDefinition
#   name        class name as a str (2.3)
#   descriptor  the descriptor as the author writes it: parsed dict, or JSON text/bytes (parsed strictly)
#   functions   iterable of function descriptors (dict or JSON text), found by their function hash
#   classes     iterable of flattened class descriptors (dict or JSON text), found by their class hash
#   definer     the namespace of the definer, a str (keyword only, required)
#   raises DatumeshError (the codes of 10.2/16.2, in 16.2's order)
ClassDefinition(frozen dataclass): flattened: dict, canonical: bytes, class_hash: str
#   canonical == JCS(flattened); class_hash == sha256(canonical).hexdigest()

# item 9: define-time check of a function (2.5)
datumesh.check_define(name, descriptor) -> FunctionDefinition   # raises DatumeshError
FunctionDefinition(frozen dataclass): canonical: bytes, fn_hash: str
#   order: name (2.3, E_CANON_NAME), descriptor (section 7: exactly canonicalize(d, "function")), then
#   E_UNROOTED_INPUT: rooted name whose `inputs` hold a function under an unrooted host (first in inputs order)

# item 6: key normalisation (16.4)
datumesh.check_key_normalisation(rule, text) -> None
#   raises DatumeshError("E_KEY_NORMALISATION"); unknown rule -> ValueError; rule or text not a str -> TypeError

# item 7: object keys (16.5)
datumesh.parse_key(text) -> dict        # {"class": name, "keys": {name: {"type", "value"} | nested decoded dict}}
                                        # the `decoded` of the key vectors; E_KEY_ENCODING; text not str -> TypeError
datumesh.format_key(decoded) -> str     # inverse; names written in ascending order whatever the dict order
datumesh.object_json(key, class_hash) -> bytes   # JCS of {"class","class_hash","keys"} (typed scalars)
datumesh.object_id(key, class_hash) -> str       # sha256 hex of object_json
datumesh.short_id(identifier) -> str             # first 12 hex digits of a 64-hex id; else E_CANON_HEX
#   `key` is the key encoding (str, parsed with parse_key: E_KEY_ENCODING) or its decoded dict;
#   `class_hash` must be 64 lowercase hex digits (E_CANON_HEX).

# item 8: describe (16.8)
datumesh.check_describe(answer, classes) -> DescribeResult
#   answer   JSON text/bytes (strict, 6.1) or a parsed dict;  classes  mapping class name -> class descriptor
#            (dict or JSON text) that the caller holds (may be empty)
DescribeResult(frozen dataclass): ok: bool, code: str ("OK" | "E_DESCRIBE" | "E_PARSE_JSON" | "E_PARSE_DUPLICATE_KEY"),
                                  detail: str, path: Optional[str], kind: Optional[str]  # "class" | "object" when ok

# item 3: envelopes (5.5): two new attributes on EnvelopeResult, both None unless the envelope passes and has them
EnvelopeResult.resolved: Optional[dict]    # the `resolved` member as parsed
EnvelopeResult.shadows: Optional[dict]
```

The 14 new codes in `ERROR_CODES`, in order after `E_FOREIGN_UNAVAILABLE`: `E_UNROOTED_INPUT`,
`E_NAMESPACE_SUSPENDED`, `E_CLASS_MEMBER`, `E_CLASS_PARENT`, `E_CLASS_INHERIT`, `E_CLASS_OVERRIDE`, `E_CLASS_FINAL`,
`E_CLASS_METHOD`, `E_CLASS_INTERFACE`, `E_CLASS_OWNER`, `E_KEY_NORMALISATION`, `E_KEY_ENCODING`,
`E_SHORT_ID_AMBIGUOUS`, `E_DESCRIBE`. `tests/test_api.py` compares `ERROR_CODES` with the table of SPEC 10.2.
(The contract lists E_DESCRIBE before E_SHORT_ID_AMBIGUOUS; the tests follow the table of 10.2, as the contract says.)
None of them is a verification result: `verify` never returns one.

## Modules

Existing style: private `_name.py` modules, a flat public namespace in `__init__.py`, frozen dataclass results for
checks of untrusted statements (`EnvelopeResult`, `MeshResult`), `DatumeshError` for pure functions.

| Module | Change |
|---|---|
| `_errors.py` | the 14 codes; `FAULT_CODES` + 2 |
| `_model.py` | function descriptors: `classes`, `default`, `key_normalisation`, `returns` with `classes` (item 4); `validate_class` (16.1) and kind `"class"` |
| `_classes.py` (new) | class descriptor check, `class_hash`, `define_class`, flattening, method/lookup/extent/interface checks (16.1, 16.2) |
| `_normalisation.py` (new) | `check_key_normalisation` (16.4); needs Unicode data: the package already carries `_ucd15.py` and `_unicode.py` (Cf, Zs, Zl, Zp, NFC/NFD, assigned) |
| `_objectkey.py` (new) | `parse_key`, `format_key`, `object_json`, `object_id`, `short_id` (16.5) |
| `_describe.py` (new) | `check_describe`, `DescribeResult` (16.8) |
| `_define.py` (new) | `check_define`, `FunctionDefinition` (2.5); reuse `is_unrooted` from `_licence.py` |
| `_mesh.py` | loopback URLs (9.6): one origin per document, unrooted hosts only; `describe` endpoint |
| `_envelope.py` | loopback `poll`/`next`, `resolved`, `shadows`, `not_covered` + `E_NAMESPACE_SUSPENDED`, faults, `E_SHORT_ID_AMBIGUOUS`, codes never in a read envelope |
| `__init__.py` | exports, versions, docstring |
| `tools/run_vectors.py` | the runner: new kinds (below) |
| `_unitlist.py` | regenerate with `tools/gen_units.py` (the `units.md` status line changed: `test_units` fails until you do) |
| `pyproject.toml`, `scripts/package-test.sh`, `README.md`, `CHANGELOG.md`, `DEFECTS.md` | 0.5.0, spec-0.5.0 (the commit 7bed002 until the tag exists), wheel name, the compatibility paragraph of SPEC 14 that applies to verifier libraries, spec findings |

## Behaviour the tests pin (by contract item)

1. **Loopback URLs** (`LoopbackMeshTest`, `LoopbackEnvelopeTest`; SPEC 9.6, 5.5, 5.6, 2.5)
   - Mesh document of an *unrooted* host (last label `invalid`): each URL (`bindings` included) is on `https://<host>/...`
     as before, or a loopback URL: `http://` + exactly `127.0.0.1`, `[::1]` or `localhost` (lowercase) + optional `:port`
     (1-65535, no leading zero) + `/` + printable ASCII, at most 512 characters. Origin = text before that `/`.
   - Every URL of one document has the same origin (all on the host, or all on one loopback origin); the check covers
     `bindings` and the known endpoints. Rooted host with a loopback URL, or `http://` on any other address: `E_MESH_DOC`.
     Template and 512-character rules apply on loopback as on the host. Unknown members are still ignored.
   - `poll` (pending) and `next` (slice page): a loopback URL passes only when the request description's `mesh` is an
     unrooted host; no `mesh`, or a rooted one, is `E_ENVELOPE`. `poll` must still end `/jobs/<job>` (path, no query,
     no trailing slash). `next` needs a `/` and a path. https forms on the host asked are unchanged.
   - Keys are never fetched over loopback; `resolve_mesh(host, keys_resp, mesh_resp)` already takes both documents as given.
2. **Codes** (`CodesTest`): see above.
3. **Envelopes** (`EnvelopeMembersTest`; SPEC 5.5)
   - `resolved`: object with exactly `call` (non-empty str), `resolutions` (array, may be empty), optional `aliases_tx`
     (instant). Each resolution: exactly `from`, `kind`, `to` (strings), `kind` in `RESOLUTION_KINDS`; a `lookup` also
     has `asof` (instant) and no other kind has it. `shadows`: exactly `class` (full name) and `reference` (64 lowercase hex).
   - Both allowed on `ok`, `stale`, `not_covered`, `unlicensed`, `payment_required`, `error`, and on the member envelopes
     of a slice page; not on `rate_limited`, `bad_request`, `pending`. Checked at step 2, before the receipt.
   - `not_covered` may carry `error: "E_NAMESPACE_SUSPENDED"` (as `E_NAME_UNBOUND`), never with `fault`, status 404 only.
     `E_UNROOTED_INPUT` and `E_NAMESPACE_SUSPENDED` appear in no other position of any envelope.
   - `fault` may also be `E_FORMULA_KEY` / `E_FORMULA_DISPATCH_KEY`; the list stays closed.
   - `bad_request` may carry `E_SHORT_ID_AMBIGUOUS` (400); it is `E_ENVELOPE` in any other outcome.
4. **Function descriptors** (`FunctionDescriptorTest`; SPEC 7): the tables in the test are the spec of the codes. The
   check order inside a declaration is type, unit, valid, classes, default, key_normalisation, extent; structure
   (`E_SCHEMA`: wrong JSON type, `"none"`, an unknown rule, a `default` other than `"asof"`) is checked over the whole
   descriptor first. `classes`: names first (`E_CANON_NAME`), then set (`E_CANON_SET`). No existing hash changes.
5. **Classes** (`ClassDescriptorTest`, `DefineClassTest`; SPEC 16.1, 16.2): the tables give every code and the order
   of 16.1 (structure, then `keys` (count, then each key in JCS order of names), `order`, `methods` in JCS order,
   `steward`, `parent`, `open`, `maps`, `inverse`, `lookup`, `extent`, `implements`) and of 16.2 (name, owner, descriptor,
   parent, inherit, overrides (final before signature), flattened descriptor, methods in JCS order, extent, interfaces).
   - Flatten: keys = parent's then own; `order` = parent's then own; `methods` = parent's overlaid by own; `implements` =
     union, ascending; `parent` stays; `final`, `open`, `maps`, `inverse`, `lookup`, `extent` are the class's own; an
     optional member is absent, never empty. The class name is not in the hash.
   - Ownership: `name` must be under `definer` (the host and any path prefix): `calc.example.net/sub/x` is under
     `calc.example.net`; `calc.example.net/x` is not under `calc.example.net/sub`.
   - A method function hash must be in `functions` (else `E_CLASS_METHOD`; for the `extent` functions `E_CLASS_MEMBER`),
     and for `implements`, the interface class must be in `classes` and the interface's own method functions must be in
     `functions` (the vectors supply them; the spec does not say so).
6. **Key normalisation** (`KeyNormalisationTest`): the sample table in the test is the rule list of 16.4. `none` accepts
   the empty string and non-NFC text; every other rule rejects both.
7. **Object keys** (`ObjectKeyTest`): the case table is the grammar of 16.5. A string value over 1024 bytes is
   `E_KEY_ENCODING`; the encoding as a whole is not length-checked. Object JSON is built for scalar keys; a class-typed
   key inside object JSON is not specified (see below) and not tested.
8. **describe** (`DescribeTest`): internal consistency: exactly the members of the kind; `class_hash` is the hash of the
   answer's `descriptor`; method table keys = descriptor methods, each entry exactly `fn` (`<class>/<method>`),
   `fn_hash` (= the descriptor's), `args`, `returns`, optional `description` (str, at most 1024 bytes); object:
   `object_id` = sha256 of the canonical `object`, `short_id` = its first 12 digits, `call` = class name and every key
   labelled in ascending order (`name: <literal>`, strings quoted, numbers lexical), `methods` ascending and the class's,
   `same_as` (optional, non-empty, object key strings). Against `classes`: the held class is found by its **hash**; when
   found, an object's key names and method list must be its class's. When it is not held, nothing more is checked.
   Strict-JSON failures keep their own codes (`E_PARSE_JSON`, `E_PARSE_DUPLICATE_KEY`); everything else is `E_DESCRIBE`.
9. **define** (`DefineFunctionTest`): see `check_define` above. `is_unrooted` already exists and keeps its behaviour.

## Runner (`tools/run_vectors.py`)

Add, in `run_vector`, the kinds below. The output fields are in `tests/util.py` (`OUTPUTS`) and SPEC 11; the test
compares every vector's line with `expected_output`. `FORMULA_KINDS` stays `("formula", "formula-eval", "excel",
"decimal", "call")`.

- `class`: `define_class(v["name"], v["input"], functions=v["env"]["functions"], classes=v["env"]["classes"],
  definer=v["env"]["definer"])`; output `flattened` (`canonical.decode()`) and `class_hash`.
- `normalisation`: `check_key_normalisation(v["rule"], v["text"])`; no output field.
- `key`: output `decoded` = `parse_key(v["input"])`.
- `describe`: `check_describe(v["input"], v["classes"])`; if not ok, `error` = its code; no output field.
- `define`: `check_define(v["name"], v["input"])`; output `canonical` (decoded) and `sha256` = `fn_hash`.
- `mesh`, `envelope`, `function`, `licence`, `entitlement`: no change, but `mesh` needs loopback and `describe`.

## What the spec leaves open (the tests pin one reading; each is also reported to the spec owner)

- 5.8 says `E_KEY_NORMALISATION` is "answered `bad_request`", but 5.5's list for `bad_request` does not include it
  (nor `E_KEY_ENCODING`), and the reference rejects both there. Tests do not pin it.
- 5.5's `error` rule says any code of 10.2 except five; the reference also rejects the eight class codes, `E_DESCRIBE`
  and (vector `invalid/envelope-short-id-in-error`) `E_SHORT_ID_AMBIGUOUS` there. Tests pin only that
  `E_UNROOTED_INPUT`, `E_NAMESPACE_SUSPENDED`, `E_SHORT_ID_AMBIGUOUS` are refused and `E_INPUT_UNAVAILABLE`,
  `E_EVAL_UNAVAILABLE` allowed in an `error` envelope.
- 16.5: how a class-typed key appears inside the object JSON ("typed scalar" per the text; the reference nests it).
- 16.5: the 1024-byte limit applies to each string value in the reference, not to the whole encoding.
- 16.4: `none` "is any string (3.5)", but 3.5 requires NFC and no controls; the reference accepts everything under `none`.
  The test pins the empty string and non-NFC text only.
- 16.8: what "against what the caller holds" covers (see item 8); an empty `description`; whether strict-JSON failures
  are `E_DESCRIBE`; an empty `resolved.resolutions`.
- 16.2 step 8 needs the interface methods' functions; `short_id` of a malformed id is not specified (the tests pin
  `E_CANON_HEX`, the code for a hash that is not lowercase hex).

## Older tests changed in the tests commit (the numbers follow the new vectors)

`tests/util.py` (`OUTPUTS` for the new kinds, `MESH_ENDPOINTS` + `describe`), `tests/test_conformance.py` (1426 / 778
and per-kind counts, the five new kinds in the known-kind list), `tests/test_envelope.py` (162 envelope vectors),
`tests/test_spec_0_4_1.py` (42 mesh vectors), `tests/test_spec_0_4_0.py` (`FAULT_CODES` has 8), `tests/test_api.py`
(version `0.5.0`, `spec-0.5.0`, 63 codes). Older tests that fail now only because the new spec files are in the
submodule or because a feature is missing: `test_api` (kind inference, code table), `test_conformance`
(`test_every_vector_in_process`, `test_runner_script`, `test_hash_helpers`, `test_invalid_vectors_raise_exact_code`,
`test_envelope_vectors_through_check_envelope`), `test_envelope` (`test_every_vector`,
`test_valid_bodies_with_wrong_status`), `test_jcs` (`test_canonicalize_examples`: a spec example is a descriptor with the new members), `test_spec_0_4_1`
(mesh vectors), `test_units` (the embedded copy of `units.md`: run `tools/gen_units.py`).

## Running the tests

CI: `pip install .` then `python -m unittest discover -s tests -v` on Python 3.10 and 3.13. Locally (docker):

```
docker run --rm -v "$PWD":/w:ro -w /w python:3.10-slim sh -c \
  'pip install -q pynacl && PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests'
```

The packaging test (`scripts/package-test.sh`) checks the spec submodule commit and the wheel name; update both.
