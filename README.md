# astdiff

Compare JavaScript structure across versions, including minified code whose
identifiers change on every build. Assign readable names once, carry supported
names into the next version, and review the remaining changes.

`astdiff` offers two main workflows:

- **Compare code:** find matching declarations and inspect structural changes.
- **Restore readable views:** maintain hypothetical names chosen by a person or
  model, export source maps, and compare successive readable versions.

Restored names describe inferred purpose. They are not a recovery of the
original names, and structural matches can be uncertain.

## Install

From a checkout of this repository, with Rust and Cargo installed:

```sh
cargo install --path . --locked
astdiff --help
```

The core CLI is standalone. Optional model helpers use Python 3 on POSIX;
no model weights, AI SDK, or model service are required for manual review.

## Compare two versions

```sh
astdiff old.js new.js                         # detailed structural diff
astdiff old.js new.js --summary               # omit declaration bodies
astdiff old.js new.js --format json           # machine-readable output
astdiff old.js new.js --export-mappings renames.yaml
```

For example, a change from `function a(b) { return b.trim(); }` to
`function c(d) { return d.trim().toLowerCase(); }` may preserve the function's
role while changing its body. Identifier spelling alone does not determine
whether declarations correspond.

## Keep readable names across versions

Start with a published JavaScript file and create a review directory:

```sh
astdiff restore init library-1.min.js --out restored/v1
```

The command reports paths to `restored.js`, `input.js.map`, and `tasks.jsonl`.
Give the tasks to a person or model and save its structured naming decisions.
Then apply the decisions and move to the next version:

```sh
astdiff restore apply restored/v1 --decisions decisions-v1.jsonl --disambiguate
astdiff restore update restored/v1 library-2.min.js --out restored/v2
astdiff restore apply restored/v2 --decisions decisions-v2.jsonl --disambiguate
astdiff restore diff restored/v1 restored/v2
```

The second decision file answers only the new version's pending tasks; skip
that `apply` when there are none. Supported matches retain earlier names.
New bindings, ambiguous transfers, and changed roles get review tasks.

After accepting `normalizeText` and `text` for the example above, the readable
comparison can show:

```diff
 function normalizeText(text) {
-  return text.trim();
+  return text.trim().toLowerCase();
 }
```

This is an illustrative naming choice, not a claim that these were the original
identifiers. Naming revisions are reported separately from program changes.
The input distribution remains unchanged.

See the [restore guide](docs/restore-workflow.org) for a complete manual example,
decision format, source-map reuse, corrections, and limitations. The
[model runner guide](docs/model-runner.org) covers bounded, resumable model
requests and the provider protocol.

## Inspect lineage and manage explicit approvals

For lower-level control, keep match evidence and name approvals in separate
documents:

```sh
astdiff lineage old.js new.js --output lineage.json
astdiff names export old.js --output old.names.json

# Replace SYMBOL_ID with an ID from old.names.json.
astdiff names set old.names.json SYMBOL_ID normalizeText \
  --expected-revision 0 --origin agent
astdiff names approve old.names.json SYMBOL_ID \
  --expected-revision 1 --origin human
astdiff names propagate old.names.json lineage.json old.js new.js \
  --output new.names.json --render-output new-readable.js
```

This `names` workflow requires explicit approval before propagation. The
`restore` workflow instead applies validated naming decisions to immutable
generations. Their decision files are different formats. See the
[lineage and naming contract](docs/lineage.org).

## Other useful commands

```sh
# Save and inspect a comparison; dumps are not inputs to a new comparison.
astdiff old.js new.js --dump comparison.astdump
astdiff load comparison.astdump
astdiff query comparison.astdump match functionName

# Normalize local identifiers or inspect a declaration.
astdiff canon input.js
astdiff inspect input.js functionName

# Validate and query a map (zero-based lines and UTF-16 columns).
astdiff map validate bundle.js.map --allow-sources-content
astdiff map lookup bundle.js.map --line 0 --column 8 --allow-sources-content
```

Map queries omit source paths and names unless explicitly requested. Restore
maps point from minified input positions to the hypothetical readable source;
their `x_astdiff` extension stores naming history. See the
[source-map contract](docs/source-map.org).

## How matching works

The JavaScript parser resolves lexical bindings and uses. The matcher compares
identifier-normalized syntax, enclosing scopes, use patterns, and neighboring
declarations. Exact regions anchor the search; bounded candidate indexes and
checks in both directions limit ambiguous transfers. A low-confidence match
can remain unresolved instead of acquiring a potentially misleading name.

Rendering checks parsing and binding preservation, including collisions and
variable capture. These checks do not prove general runtime equivalence:
reflection, dynamic code, unsupported syntax, and mistaken inferred names
remain limits. Use readable output for inspection and qualify executable
output with the program's own tests.

## Development

```sh
cargo build --locked
tools/check.sh
tools/benchmark-lineage.sh old.js new.js 3
```

The full checks require Rustfmt, Clippy, Python 3, and ShellCheck. Node.js enables
additional runtime checks. Tests use synthetic inputs and fake model providers;
they do not require a model account.

Further documentation: [analysis IR](docs/analysis-ir.org),
[evaluation plan](docs/corpus-plan.org), and [next steps](docs/future-work.org).

## License

MIT. See [LICENSE](LICENSE).
