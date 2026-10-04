# Comparison dump format

An `.astdump` file saves a structural declaration comparison for later inspection.
It is an archival/query artifact, not an input to a new comparison or a portable
naming history. Use [restore maps](../docs/restore-workflow.org) to preserve names
across releases.

## Usage

```sh
astdiff old.js new.js --dump comparison.astdump
astdiff load comparison.astdump --format summary
astdiff query comparison.astdump find functionName
astdiff query comparison.astdump match functionName
astdiff query comparison.astdump unmatched-from1
astdiff query comparison.astdump unmatched-from2
astdiff query comparison.astdump validate old.js new.js
```

`inspect` takes a JavaScript source file, not a dump. Dumps contain declaration
names and source paths; they are not redacted evidence reports.

## Current v2 envelope

| Field | Bytes | Meaning |
|-------|-------|---------|
| Magic | 4 | `ASTD` |
| Version | 4 | Little-endian integer, currently 2 |
| Flags | 8 | Bit 0 denotes zstd compression |
| Uncompressed size | 8 | Expected decoded payload length |
| Compressed size | 8 | Exact stored payload length |
| Digest | 32 | SHA-256 of the compressed payload |

The fixed header is 64 bytes, followed by the zstd-compressed bincode payload.
The reader checks magic, version, flags, lengths, and digest before decoding.
Both payload lengths are bounded at 4 GiB; decompression and deserialization are
bounded, and inconsistent data is rejected. Headerless v1 files are rejected.
Hashes detect corruption; they do not authenticate the producer.

## Payload

The serialized `AstDiffDump` in `src/dump.rs` stores:

- Header metadata, tool version, timestamp, and comparison configuration.
- Both source paths and SHA-256 content hashes.
- Extracted declarations, accepted match pairs, scores, and diff results.
- Optional fields reserved for richer match context.

The current producer leaves candidate-rejection lists empty and match-decision,
source-preview, similarity-matrix, and evidence-breakdown fields unpopulated.
Their presence in the schema does not mean the CLI records that evidence.
Source validation checks hashes against the supplied files.

## Extensions under consideration

Rejected-candidate explanations, rematching stored inputs, and partial reads
would require additional implementation and explicit format compatibility rules.
They are not available commands. For current bounded candidate diagnostics, use
`lineage --diagnostics-output`; see the [lineage guide](../docs/lineage.org).
