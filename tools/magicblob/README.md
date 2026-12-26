# Magic blob JSON export and reconstruction

Build with `xmake build magicblob`. For a tools-only Linux build:

```sh
xmake f -p linux -m release --tools_only=y -y
xmake build magicblob
```

The `tools_only` option skips unrelated PreLoader Windows dependencies.
The tool uses the existing
`nlohmann_json` package and the original blob crypto implementation.

```text
magicblob export <gameexe> <blob> <json> [--names <list>]...
magicblob rebuild <gameexe> <json> <blob>
```

The JSON and the matching game executable are sufficient to reconstruct the
original encrypted blob. Reconstruction neither reads the original blob nor
needs the names list. No plaintext blob format or alternative encrypted magic
is introduced. Both commands validate their inputs before opening the output.

## JSON

```json
{
    "encrypt_parms": {
        "tag": "0x...",
        "salt": "0x...",
        "text_sha3": "...",
        "magic_version": "0b0e0b6f6642445302000000",
        "bitmap_a_n": 123,
        "value_n": 123,
        "record_n": 123
    },
    "symbols": [
        {
            "name": "?example@@...",
            "type": "9",
            "rva": "0x008dd0c0",
            "record": "0x0123456789abcdef",
            "regionA_id": 1234,
            "regionC_id": 42
        },
        {
            "key": "0xc0abaa21f49d9c9d",
            "type": "11",
            "rva": "0x04840080",
            "record": "0x0123456789abcdef",
            "regionA_id": 5678
        },
        {
            "key": "0x2f006d6299fed654",
            "regionA_id": 1
        },
        {
            "name": "?anotherExample@@...",
            "regionA_id": 2
        }
    ],
    "layout": {
        "regionB_tail": "..."
    }
}
```

Values above illustrate the schema, not a valid reconstruction fixture.

- `encrypt_parms` keeps the requested spelling. `text_sha3` is
  SHA3-256 of the PE `.text` section's `VirtualSize` bytes, zero-filled past
  raw data as the PE loader does. It is not the prefixed host-binding hash.
  The section length comes from the executable, so `text_size` is omitted.
- The first `record_n` entries retain **B record i at symbols[i]**. There is
  no extra record-number field. All B records are included, even without C
  mappings. Remaining entries describe occupied A slots without B records,
  appended in global A-slot order; they contain only `name` or `key` plus
  `regionA_id`, with no `type`, `rva`, `record` or `regionC_id`.
- `record` is the original 64-bit encoded value **after block decryption,
  before RVA fixup**. It is required for known and unknown names alike;
  the 32-bit RVA does not uniquely recover it. A-only entries have no `record`.
- Exactly one of `name` and `key` identifies an indexed record. The tool
  recalculates keys from supplied names using this blob's salt. A record
  without any A mapping retains its place and record data but has neither
  identity field nor `regionA_id`; neither tested client/server file has such
  records. Name lists also resolve A-only entries.
- `regionA_id` is a **zero-based global A slot**: `block * 480 + slot_in_block`.
  It preserves the original collision placement. Rebuild generates the keys,
  occupied/mapped bitmaps, prefix counts and B-record mapping table from the
  symbols, their A slots and the first `record_n` array indices.
- `regionC_id` is a **zero-based global C slot**, not a block number or byte
  offset: `block * 672 + slot_in_block`. It is omitted when absent, including
  for earlier records sharing an RVA with the C-indexed record.
  Rebuild places `{rva, i}` at that slot. Empty slots become `{0, 65535}`.
- `layout` contains no A-region payload. Unused A bytes are regenerated as zero.
  Export checks that the generated A payloads exactly match the originals;
  unrepresentable contents or multiple A slots for one B record are rejected
  before writing JSON. JSON from the older `layout.regionA` format must be
  re-exported to use this schema.
- `regionB_tail` retains unused bytes of the final B payload. File length and
  trailing zeros are generated from the full-key capacity rule below, so
  neither `file_size` nor `layout.padding` is stored.
- Frame and container HMACs are recomputed with the original algorithms.
  Neither the original container MAC nor a whole-file hash is stored or
  compared with the output. Unmodified exports reproduce the original bytes.

Rebuild validates the executable's `.text` hash and input structure, including
record/RVA consistency and duplicate slots. Structurally valid changes produce
a new blob with freshly computed MACs. No original executable code or
encryption key material is embedded in the JSON.

## File capacity and trailing zeros

The two tested files retain the capacity calculated for the **complete key
set**, even though the actual B/C regions contain fewer records. This is not
4 KiB or 64 KiB page alignment. The rule uses the original layout routine
(PreLoader 1.16.8 RVA `0x447d00`) with all three input counts set to
`n = bitmap_a_n`:

```text
w = smallest byte width holding n (1..4)
A = ceil(n / 360)
inline_values = min(n, A * floor(68 / w))
overflow = ceil((n - inline_values) / floor(4032 / w))
B = ceil(n / 448)
C = ceil(ceil(4*n / 3) / floor(4032 / (4 + w)))
file_bytes = 40 + 4064 * (A + overflow + B + C) + 32
```

These capacity counts do not change the actual A/B/C offsets, which still use
the metadata's distinct counts. Bytes between the actual C end and the final
32-byte container MAC are zero before outer encryption.

| Fixture | n | w | A | Overflow | B | C | File bytes |
|---|---:|---:|---:|---:|---:|---:|---:|
| Server | 1,112,662 | 3 | 3,091 | 778 | 2,484 | 2,576 | 36,287,528 |
| Client | 1,506,673 | 3 | 4,186 | 1,053 | 3,364 | 3,488 | 49,137,896 |

Both original sizes match this rule exactly. Export validates the input file's
length and unused zero capacity; other allocation layouts are not silently
treated as this format. The original producer's allocation sequence has not
been traced, so the retained-capacity explanation is an inference from the
layout routine and these samples.

## Optional name lists

Each `--names` accepts one of:

- A text file containing one exact mangled name per line.
- A JSON array of names.
- A JSON array of objects with string `name` fields (null names are skipped).
- A JSON object containing such a `symbols` array.

Multiple lists can be combined. Only names are read: supplied keys, types and
RVAs are ignored, so lists from other builds can be used. Unmatched symbols
keep their numeric key. The names list is not needed for rebuilding.

## Tests

```sh
python3 tests/magicblob_roundtrip.py --tool build/inspection/magicblob \
    --exe /path/to/game.exe --blob /path/to/bedrock_runtime_data \
    --names /path/to/known-symbols.json --output /tmp/magicblob-test
```

The test verifies exact binary reconstruction with and without a names list,
the JSON record count, A-only keys and names, field conventions, independent PE
`.text` hashing, and rejection of mismatched executable hashes, records,
duplicate A/C slots. It also verifies that a valid type edit produces a new
blob whose MACs pass input authentication on export.
