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
        "text_size": 123,
        "magic_version": "0b0e0b6f6642445302000000",
        "file_size": 123,
        "bitmap_a_n": 123,
        "value_n": 123,
        "record_n": 123,
        "blob_sha3": "...",
        "container_mac": "..."
    },
    "symbols": [
        {
            "name": "?example@@...",
            "type": "9",
            "rva": "0x008dd0c0",
            "record": "0x0123456789abcdef",
            "regionC_id": 42
        },
        {
            "key": "0xc0abaa21f49d9c9d",
            "type": "11",
            "rva": "0x04840080",
            "record": "0x0123456789abcdef"
        }
    ],
    "layout": {
        "regionA": ["..."],
        "regionB_tail": "...",
        "padding": []
    }
}
```

Values above illustrate the schema, not a valid reconstruction fixture.

- `encrypt_parms` keeps the requested spelling. `text_sha3` is
  SHA3-256 of the PE `.text` section's `VirtualSize` bytes, zero-filled past
  raw data as the PE loader does. It is not the prefixed host-binding hash.
- `symbols[i]` is **B record i**. There is no extra record-number field.
  All records are included, even if they have no C mapping.
- `record` is the original 64-bit encoded value **after block decryption,
  before RVA fixup**. It is required for known and unknown names alike;
  the 32-bit RVA does not uniquely recover it.
- Exactly one of `name` and `key` identifies an indexed record. The tool
  recalculates keys from supplied names using this blob's salt. A record
  without any A mapping retains its place and record data but has neither
  field; neither of the tested client/server files has such records.
- `regionC_id` is a **zero-based global C slot**, not a block number or byte
  offset: `block * 672 + slot_in_block`. It is omitted when absent, including
  for earlier records sharing an RVA with the C-indexed record.
  Rebuild places `{rva, i}` at that slot. Empty slots become `{0, 65535}`.
- `layout.regionA` preserves each A block's 4032-byte payload as hex, in block
  order. This retains original collision placement, bitmaps, mapping tables,
  and the many occupied keys without a B record. Such keys cannot be inferred
  from the symbol record list. Names/keys are checked against those mappings.
- `regionB_tail` retains unused bytes of the final B payload.
  `padding` stores only nonzero runs as `{"offset": 0, "hex": "..."}`,
  relative to the end of the C region. Other padding bytes are zero;
  `file_size` preserves the total length. All region offsets are derived from
  the counts using the existing format.
- Frame and container HMACs are recomputed with the original algorithms.
  Rebuild checks the retained container MAC and whole-file SHA3-256 before
  writing the destination. Unmodified exports reproduce the original bytes.

This is a lossless export/reconstruction tool, not an editor that reorders
records or changes RVAs. Altered names, records, C slots or layout that would
change the original file are rejected. A wrong executable fails the `.text`
hash check. No original executable code or encryption key material is embedded
in the JSON.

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
the JSON record count, field conventions, independent PE `.text` hashing,
and rejection of mismatched executable hashes, records and C slot duplicates.
