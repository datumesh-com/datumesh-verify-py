## 0.7.3 (spec-0.7.3), 2026-12-12

Conforms to the Datumesh specification revision `spec-0.7.3` (the units round), released 2026-12-12. The spec is vendored at b3d2a22. The tag `spec-0.7.3` (9706bc8) adds only the release text and test pins on top of it, so no vector, schema or tool differs. 2660 vectors in all: the 1554 run by verifier libraries pass, and the runner's output for them is identical to that of datumesh-core 0.4.0 (the Rust implementation of the same round); the formula-evaluator vectors and the kinds of a host of plain files are skipped as before. Additions only for verifier libraries: no existing receipt, descriptor or hash changes, and every receipt verifies as before. Formula changes of the round (bare numbers next to years and months, `E_FORMULA_AMBIGUOUS`, `last_before` and `first_after` along year and month keys, the 8.3 correction) concern formula evaluation, which this library does not perform.

Compatibility (spec-0.7.3, section 14): a client before its `spec-0.7.3` release refuses a value, declaration or range of `integer`, `year` or `month` with `E_CANON_TYPE`, and a descriptor that uses a new unit with `E_CANON_UNIT`; both fail safe.

Added:

- Types `integer`, `year` and `month` (SPEC 3.8, 3.9; D137 to D139): `integer` is `-?(0|[1-9][0-9]*)` without `-0`, at most 128 characters (`E_CANON_INTEGER`, then `E_CANON_LIMIT`); `year` is four digits `0001` to `9999` (`E_CANON_YEAR`); `month` is `YYYY-MM` with a month `01` to `12` (`E_CANON_MONTH`). `TYPES` lists nine; checked in scalars, receipt values and valid-time members, cell and slice arguments, URI values, range objects, extents and literal defaults.
- `ERROR_CODES` has 71 codes: `E_CANON_INTEGER`, `E_CANON_YEAR` and `E_CANON_MONTH`, inserted after `E_CANON_DATE`, where the table of SPEC 10.2 has them (`ERROR_CODES` is that table's order). A `bad_request` envelope may carry them.
- Units (units.md 2.3, 2.5 to 2.6; D136): 510 new literals, 727 in all: the 24 SI atoms with UCUM's 20 prefixes (`units-si`), the tonnes `t`, `kt`, `Mt`, `Gt`, the durations `wk`, `mo`, `a`, the fixed symbols `m2`, `km2`, `m3`, `ha`, `Wh`, `MWh`, `GWh`, `TWh`, `PWh`, and `ppm`, `ppb`. `tools/gen_units.py` reads the new `units-si`, `units-tonne`, `units-time` and `units-fixed` blocks; `_unitlist` has `SI`, `TONNE`, `TIME` and `FIXED`.

Changed:

- Valid time (SPEC 7, 10.1 step 4): a valid-time argument may also be a `year` or a `month` (`VALID_TIME_TYPES`; never an `integer`), and `"default": "asof"` is allowed on them. An `integer`, `year` or `month` argument takes no `unit` (`E_CANON_UNIT`).
- Extent ranges (SPEC 7) and slice range objects (SPEC 4.4) also take `integer`, `year` and `month`; integers order numerically, years and months chronologically.
- `__version__` (`0.7.3`), `SPEC_VERSION` (`spec-0.7.3`); `scripts/package-test.sh` expects the spec submodule at b3d2a22.

## 0.7.1 (spec-0.7.1)

Conforms to the Datumesh specification revision `spec-0.7.1` (released 2026-12-05 as tag `spec-0.7.1` on cb8fd73; vendored at the `spec-0.7.2` release commit 72593ea, which marks 9.10, hosts of plain files, provisional (D134) and changes nothing else; vectors unchanged from 0edfd28). Additions only for verifier libraries: no receipt, descriptor, unit or hash changes, and every receipt verifies as before. The revision's vectors that run by verifier libraries are checked by `tools/run_vectors.py`; the kinds of a host of plain files and `key-not-held` are skipped there with a reason (the reference checker `tools/files.py` checks them).

Compatibility (spec-0.7.1, section 14): clients on libraries before their `spec-0.7.1` releases refuse a `not_covered` envelope with `E_LISTED_ELSEWHERE` with `E_ENVELOPE`, and a find or describe answer with a listed result, or with a member they do not know, with `E_DESCRIBE`. Meshes should wait for their consumers to upgrade before listing names of other meshes.

Added:

- `E_LISTED_ELSEWHERE` (SPEC 5.5, 16.8, D126): a `not_covered` envelope (404) may carry it, with `mesh` and `name`, both required and allowed with that code only. `mesh` is exactly `https://<host>`, the origin of the name's host, or, for an unrooted host, a loopback origin (9.6); `name` is a full function name. A verifier treats it as `E_NAME_UNBOUND`. It is never an `error` envelope's code, and it applies at `/cell`, the slice endpoint and a batch's items alike. `EnvelopeResult` gains `mesh` and `name` (set with that code, else None).
- `E_FILES_DOC` (SPEC 10.2, 9.10, D129): a code an `error` envelope may carry, and a resolution code of a host of plain files.
- `E_KEY_NOT_HELD` (SPEC 5.6, D132): the body of a reference mesh's convenience route; carried by no protocol envelope, so refused in every envelope.
- Listed names (SPEC 16.8, 9.6, D127): a function answer or a `find` result of a listed name carries `listed` (true), `mesh`, `publisher` and `last_seen` (a date), together; `mesh` and `last_seen` are refused otherwise, and a class answer is never listed. `check_describe` and `check_find_result` expose them: `DescribeResult` gains `listed`, `mesh`, `publisher` and `last_seen` (None when absent).
- `ERROR_CODES` has 68 codes: the three above appended, in the order of 10.2.
- `tools/run_vectors.py`: `FILES_KINDS`, `CONVENIENCE_KINDS` and `SKIP_REASONS`, a reason for every skipped kind (formula evaluators, the files kinds and `key-not-held`).

Changed:

- Unknown members (SPEC 16.8, D127): a class answer, a function answer and a `find` result ignore a member that no describe answer or find result defines (the members of `DESCRIBE_DEFINED`), and check the rest as before. A member defined for another kind is still refused, and object and catalogue answers keep their exact members.
- `__version__` (`0.7.1`), `SPEC_VERSION` (`spec-0.7.1`).

## 0.7.0.post1 (spec-0.7.0)

The package page only: a new summary and README introduction (what you get, one example, the docs link). The code is 0.7.0's, unchanged (`datumesh.__version__` stays `"0.7.0"`).

## 0.7.0 (spec-0.7.0)

Conforms to the Datumesh specification revision `spec-0.7.0` (tag `spec-0.7.0`, commit `8be69cc`): the vectors of the revision (2139 in all; 1345 run by verifier libraries, the 794 formula-evaluator vectors skipped, `call` included). Step 7.5 (SPEC 10.1) bounds a computed receipt's `tx` from below by its latest input's `tx` (at or after it, as before at or before `asof`), where 0.7.0 drafts required equality. A withdrawal verifies at level `signed` even when recomputation data is given: step 7 is for computed receipts. Additions only for verifier libraries: no existing receipt, descriptor, unit or hash changes. The breaking change of the revision (an inherited method reads the cell of the class that defines it, 16.3, D115) concerns formula evaluation, which this library does not perform.

Added:

- Withdrawal, the null version (SPEC 3.6, 8.1, 5.5, D123): a receipt may carry `withdrawn` (a non-empty reason under the string rules, at most 1024 bytes) in place of `type` and `value`, with `inputs` empty. It is signed, hashed and verified like any stored receipt.
- A `not_covered` envelope may carry the withdrawal as `receipt`, with `trust` and `reason` (new `EnvelopeResult.reason`). A label whose lookup cell is withdrawn is `not_covered` with `reason` alone (16.7). A withdrawn cell is not a member of a slice page.
- Slice members in whatif requests (SPEC 5.9, R3): `{"slice", "members"}` replaces a slice's whole member set; `members` excludes `add` and `remove`, may be empty, and the scenario echoes it in that form.
- `check_find_result(result) -> DescribeResult` (SPEC 9.6, 16.8, C2): one result of `find`, with `publisher`, `source` and `facets` checked as a describe answer checks them.
- describe (SPEC 16.8): an object answer may carry `extensions` (K9) and `resolved` (K8, for `N[label]`); a class or function answer may carry `facets` (C2, D121); the kind `catalog` (C7, D122).
- The key normalisation `label_fold` (SPEC 16.4, K8), the rule of a label: allowed on a function's string argument, refused on a class key. Folding uses Unicode 15.1 full case folding, committed as `datumesh/_casefold15.py`, so the result does not depend on the Python runtime's Unicode version.
- A literal default of a function argument (SPEC 7, K13): `"default"` may be a lexical value of the argument's type, written as a JSON string, as well as `"asof"`. It is part of the descriptor and so of its hash.
- The `chain` resolution kind (SPEC 5.5, 16.7, K10), valid in `resolved` with `asof`; `RESOLUTION_KINDS` now lists it.

Changed:

- `__version__` (`0.7.0`), `SPEC_VERSION` (`spec-0.7.0`).
- A `bad_request` may carry `E_SLICE_MEMBER` (SPEC 5.9), whether or not its request had overrides.

## 0.6.2 (unreleased)

Conforms to the Datumesh specification revision `spec-0.6.2` (spec commit `39d6849`, tag `spec-0.6.2` to be put on it): the vectors of the revision (1870 in all; 1148 run by verifier libraries, the 722 formula-dialect vectors skipped, `call` included). Additions only: no existing receipt, vector or hash changes, every receipt signed before this revision verifies unchanged, and every `spec-0.6.1` vector passes as before.

Compatibility (spec-0.6.2, section 14): clients on libraries before their spec-0.6.2 releases refuse a unit `shares` or `pure`, a rate per `shares`, or a whole-unit argument that takes a rate's form, with `E_CANON_UNIT`, and a licence `public:<https URL>` with `E_CANON_LICENCE`. A named `test_case` cell is an ordinary stored cell and verifies as any other. Publishers should wait for their consumers to upgrade before serving such units or licences.

Added:

- Units `shares` (a number of shares) and `pure` (dimensionless, XBRL's spelling, a different string from `1`) (SPEC 7.1, units.md 2.3). A rate's `per` may be `shares` (`{"of": "USD", "per": "shares"}`, resolving to `USD/shares`); `of` is still a currency code.
- On resolution, a whole-unit argument reference may take a rate's resolved form `<of>/<per>`: exactly one `/`, a currency code before it, a currency code or `shares` after it. It is split only there; a listed literal with a `/` such as `m/s` is still a literal (units.md 3).
- The licence `public:<https URL>` (SPEC 8.1): public information, at most 512 characters in all, prefix included. It is tier 2 of the inheritance rule (8.5): open, needing no declaration, below attribution; of several different ones the byte-greatest is kept (step 5). Entitlement gives it no new reason (10.3, `entitlement/public-open`).

Changed:

- The licence tiers are renumbered: 1 public domain, 2 public information, 3 attribution, 4 share-alike, 5 restricted. `licence_tier` returns the new numbers; outcomes are unchanged. Tiers 1 to 4 are open.
- `__version__` (`0.6.2`), `SPEC_VERSION` (`spec-0.6.2`).

# Changelog

## 0.6.1 (spec-0.6.1)

Conforms to the Datumesh specification revision `spec-0.6.1` (spec commit `42979b5`, tag `spec-0.6.1`): the vectors of the revision (1711 in all; 1024 run by verifier libraries, the 687 formula-dialect vectors skipped, `call` included). Additions only: no existing receipt, vector or hash changes, every receipt signed before this revision verifies unchanged, and every `spec-0.6.0` vector passes as before.

Compatibility (spec-0.6.1, section 14): clients on libraries before their spec-0.6.1 releases refuse a name with a DNS name in a later segment, such as `datumesh.com/relay/ecb.europa.eu/fx_reference`, with `E_CANON_NAME` (`E_FORMULA_NAME` in a formula body), in a cell URI, a cell, a receipt, a descriptor and a describe answer, and refuse a describe answer with `publisher` with `E_DESCRIBE`. Publishers should wait for their consumers to upgrade before serving such names.

Added:

- Namespaces and cell URIs with DNS names as segments after the host (SPEC 2.3, 5.1, 4.5): a segment with a dot is checked as a DNS name (2.1, at most 253 characters), a segment without one as a name (64 characters). The last segment of a function name, a class name's last segment and a method name stay names. The host alone publishes the keys, decides rooted or unrooted (`is_unrooted`, 2.5) and is the publisher; a later segment is a label only, and nothing is fetched for it.
- `check_describe` accepts the optional `publisher` of a class answer and a function answer (16.8): a DNS name that must equal the host of the answer's `class` or `fn`, else `E_DESCRIBE`. An object answer or a method entry with `publisher` is `E_DESCRIBE`.

Changed:

- `__version__` (`0.6.1`), `SPEC_VERSION` (`spec-0.6.1`).

## 0.6.0 (spec-0.6.0)

Conforms to the Datumesh specification revision `spec-0.6.0` (spec commit `941d9b5`, to be tagged): the vectors of the revision (1569 in all; 902 run by verifier libraries, the 667 formula-dialect vectors skipped, `call` included). Additions only: no existing receipt, vector or hash changes, and every receipt signed before this revision verifies unchanged with its trust `primary`.

A mesh that serves receipts with `source` is unverifiable by clients on core < 0.3.9 or datumesh < 0.6.0 (@datumesh/verify < 0.6.0); such receipts are new, and every receipt signed before them verifies unchanged.

Compatibility (spec-0.6.0, section 14): clients on libraries before their spec-0.6.0 releases reject a receipt with `source` (`E_SCHEMA`), the trust value `relayed` (`E_ENVELOPE`), a `scenario` envelope and a `cycle` (`E_ENVELOPE`), a digit-led word in a request (`E_PARSE_URI`), and the describe additions (`E_DESCRIBE`). Publishers should wait for their consumers to upgrade before serving `source`, whatif or cycles.

Added:

- Receipt `source` (SPEC 8.1, 8.2, 10.1): an optional member of a stored receipt, only when `inputs` is empty, with `name`, `url` and `retrieved` (and optionally `sha256` and `takeover`). Its shape and rules are checked in 10.1's member order; `retrieved <= issued` is `E_TIME_ORDER`. `VerifyResult.source` exposes it.
- Trust `relayed` (SPEC 5.5, step 6): the signer is the host of `cell.ns`, there are no inputs and the receipt has a `source`. `primary` now requires that there is no `source`; `TRUST` has `relayed` as its fifth value.
- The whatif answer (SPEC 5.9): the request description takes `overrides` and `solve` (an empty `overrides` is malformed without `solve`, and so are more than 64, repeated or unsorted ones: the caller's error); the `scenario` outcome is returned as `EnvelopeResult.scenario`, a `Scenario` (frozen; not a `VerifyResult` nor an `EnvelopeResult`, with no trust, receipt or hash). `ok`, `stale` and `pending` are refused for a whatif request, and `scenario` for any other. `MESH_ENDPOINTS` has `whatif`.
- Cycles (SPEC 5.5, 15.12): `cycle` on an `error` envelope with `E_EVAL_UNAVAILABLE`, exposed as `EnvelopeResult.cycle`.
- describe (SPEC 16.8): `tests` and `source` in a method entry; the function answer (`kind` `"function"`), checked against a held descriptor.
- Codes (SPEC 10.2, in the table's order): `E_WHATIF_UNSUPPORTED` (a `bad_request`, when the request had `solve`) and `E_WHATIF_NO_SOLUTION` (the fault of a `not_covered` envelope to a request with `solve`). `ERROR_CODES` has 65, `FAULT_CODES` is unchanged.

Changed:

- `__version__` (`0.6.0`), `SPEC_VERSION` (`spec-0.6.0`).

Earlier versions: see the git history and `DEFECTS.md`.

## 0.5.0 (spec-0.5.0)

Conforms to the Datumesh specification revision `spec-0.5.0` (spec commit `c8896ad`, to be tagged): all 1474 vectors, 818 run and 656 skipped (the formula kinds `formula`, `formula-eval`, `excel`, `decimal` and `call`, which belong to implementations of the dialect). Additions only: no hash of a `spec-0.4.3` object changes (no descriptor, receipt, cell or key document), and every input that 0.4.3 accepted keeps its result.

Compatibility (spec-0.5.0, section 14, the parts that apply to verifier libraries): clients on libraries before their spec-0.5.0 releases reject a loopback mesh document of an unrooted host (`E_MESH_DOC`), and a loopback `poll` or `next` (`E_ENVELOPE`); they do not know the codes `E_UNROOTED_INPUT` and `E_NAMESPACE_SUSPENDED`. They also reject function descriptors with `classes`, `default` or `key_normalisation` (`E_SCHEMA`), envelopes with `resolved` or `shadows`, with `E_SHORT_ID_AMBIGUOUS`, or with the faults `E_FORMULA_KEY` and `E_FORMULA_DISPATCH_KEY` (`E_ENVELOPE`), and the vector kinds `class`, `normalisation`, `key`, `describe` and `define`. Publishers should wait for their consumers to upgrade before serving loopback URLs, class descriptors or resolved calls.

Added:

- Loopback URLs for unrooted hosts (SPEC 9.6, 5.5, 5.6, 2.5): on an unrooted host (a name under `.invalid`) the mesh document's URLs, `bindings` included, may be `http://` on `127.0.0.1`, `[::1]` or `localhost`, with an optional port, all on one origin; a `pending` `poll` and a slice page's `next` may be loopback URLs only when the request names that unrooted mesh. Rooted hosts stay https-only. The `describe` endpoint (`MESH_ENDPOINTS["describe"]`).
- Envelopes (SPEC 5.5, 16.7, 16.9): `resolved` (what a short call resolved, with the `lookup` resolution kind) and `shadows`, exposed as `EnvelopeResult.resolved` and `.shadows`; `not_covered` with `error` `E_NAMESPACE_SUSPENDED`; the faults `E_FORMULA_KEY` and `E_FORMULA_DISPATCH_KEY` (`FAULT_CODES`); `E_SHORT_ID_AMBIGUOUS` in a `bad_request`.
- Codes (SPEC 10.2): the fourteen codes of the table after `E_FOREIGN_UNAVAILABLE`, in its order (`ERROR_CODES` has 63). None is a verification result.
- Function descriptors (SPEC 7): `classes` on a `string` argument and on a `string` return, `default: "asof"` on a valid-time date or instant, and `key_normalisation` on a `string` argument (absent means `none`). No existing function hash changes.
- Classes (SPEC 16.1, 16.2): `define_class(name, descriptor, *, functions, classes, definer) -> ClassDefinition` (flattening onto a parent, overrides, `final` and `open`, `lookup`, extents, interfaces, the owner check), `class_hash`, and the `class` kind of `canonicalize`.
- Key normalisation (SPEC 16.4): `check_key_normalisation(rule, text)` and `KEY_NORMALISATIONS`, the closed list. Every rule first checks the value as a string (3.5: `E_CANON_STRING`, `E_CANON_LIMIT`); `none` accepts the empty string; `nfc_strict` refuses every White_Space character other than U+0020.
- Object keys (SPEC 16.5, 16.8): `parse_key`, `format_key`, `object_json`, `object_id` and `short_id`. A key encoding is at most 1024 bytes as a whole (`E_KEY_ENCODING`); a class-typed key is the typed string scalar of its encoding in the object JSON; a short id of a malformed id is `E_CANON_HEX`.
- Describe answers (SPEC 16.8): `check_describe(answer, classes, functions=None) -> DescribeResult`, checked against the classes the caller holds (found by their hash) and, with `functions`, the method function descriptors the caller holds (step 6: `args` and `returns`).
- Define's check of a function (SPEC 2.5): `check_define(name, descriptor) -> FunctionDefinition`, with `E_UNROOTED_INPUT`.
- Unicode (16.4): the package's tables give the format characters, line and paragraph separators and space separators of `nfc_strict` (`tools/gen_unicode.py` writes them; `_ucd15.py` is regenerated).
- Conformance runner: the kinds `class`, `normalisation`, `key`, `describe` and `define`; `describe` passes the vector's `functions`, and a `key` vector with a `class_hash` outputs `object` and `object_id`.
- Error codes (SPEC 5.5, 10.2, 6d5633e): `E_KEY_NORMALISATION` and `E_KEY_ENCODING` are `bad_request` codes (400) and never an `error` envelope's; an `error` envelope refuses exactly the codes the spec lists, the eight class codes included.

Changed:

- `ERROR_CODES` (63), `FAULT_CODES` (8), `SPEC_VERSION` (`spec-0.5.0`), `__version__` (`0.5.0`).

Earlier versions: see the git history and `DEFECTS.md`.

## 0.4.3 (spec-0.4.3)

Conforms to the Datumesh specification revision `spec-0.4.3` (spec commit `99123b2`): all 1236 vectors, 651 run and 585 skipped (the formula evaluator kinds `formula`, `formula-eval`, `excel`, `decimal` and `call`). Additions only: every 0.4.2 call behaves as before on every input 0.4.2 accepted.

Compatibility (spec-0.4.3 release notes):

- A mesh that serves `declarations` is unverifiable by clients on core < 0.3.7 or datumesh < 0.4.3; publishers should wait for their consumers to upgrade before declaring. The same holds for @datumesh/verify < 0.4.3.
- Envelopes carrying `E_FOREIGN_UNAVAILABLE` (or its `detail` member) are rejected (`E_ENVELOPE`) by libraries that check the closed code and member lists of `spec-0.4.2`: core < 0.3.7, datumesh < 0.4.3 and @datumesh/verify < 0.4.3.

Added:

- Key documents (SPEC 9.2, 4.5): the optional `declarations` member, checked whole (a name that is not a full function name under the document's own host, a subdomain included; a bad licence or instant; `valid_to` not after `valid_from`; a missing or extra entry member; `{}` or `[]`; more than 64 names or 16 entries: `E_KEY_DOC`). Exposed as `KeysResult.declarations` (function name to `Declaration` entries) and `KeysResult.declarations_json()`. Receipts verify exactly as with a document without them.
- `E_FOREIGN_UNAVAILABLE` (SPEC 5.5, 10.2): the last of `ERROR_CODES`; outcome `error` with HTTP 502 exactly and the envelope member `detail`, one of `FOREIGN_DETAILS` (`offline`, `network`, `dns`, `tls`, `timeout`, `refused`), required with this code and rejected in every other envelope. Exposed as `EnvelopeResult.error_detail`. Never a verification result.
- Licence inheritance (SPEC 8.5): `inherit_licence(licences, declarations, fn, issued, mesh_licence) -> LicenceResult` (`licence`, None for a refusal; `reason`), and `licence_tier`, `PUBLIC_DOMAIN`, `ATTRIBUTION`, `SHARE_ALIKE`.
- The entitlement check (SPEC 10.3): `check_entitlement(receipt, licences, keys) -> EntitlementResult` (`entitled`, `reason`, `licence`), `REASONS`, `ENTITLED_REASONS`; a key document of another host than `cell.ns`'s is a `ValueError`. `input_licences(receipt, receipts, manifests=None, keys=None)` follows a receipt's `inputs` through the receipts and manifests supplied, slice members included.
- Unrooted namespaces (SPEC 2.5): `is_unrooted(namespace_or_host)`.
- Conformance runner: the kinds `licence` and `entitlement`, and the `keys` output `declarations`.

Earlier versions: see the git history and `DEFECTS.md`.
