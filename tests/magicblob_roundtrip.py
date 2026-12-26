#!/usr/bin/env python3
"""Integration test using a supplied original blob and its game executable."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess


def text_bytes(exe):
    pe = struct.unpack_from("<I", exe, 60)[0]
    count = struct.unpack_from("<H", exe, pe + 6)[0]
    section = pe + 24 + struct.unpack_from("<H", exe, pe + 20)[0]
    for i in range(count):
        s = section + 40 * i
        if exe[s:s + 8] == b".text\0\0\0":
            virtual_size, _, raw_size, raw_offset = struct.unpack_from("<IIII", exe, s + 8)
            data = exe[raw_offset:raw_offset + min(raw_size, virtual_size)]
            return data + bytes(virtual_size - len(data))
    raise AssertionError("missing .text")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--blob", type=Path, required=True)
    parser.add_argument("--names", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    tool, exe = str(args.tool.resolve()), str(args.exe.resolve())
    original = args.blob.read_bytes()

    def run(*argv, error=None):
        result = subprocess.run([tool, *map(str, argv)], capture_output=True, text=True)
        if error:
            assert result.returncode != 0, "bad input unexpectedly accepted"
            assert error in result.stderr, result.stderr
        else:
            assert result.returncode == 0, result.stderr
            print(result.stderr.strip(), flush=True)

    names_args = []
    for names in args.names:
        names_args.extend(["--names", str(names.resolve())])
    exported, rebuilt = out / "symbols.json", out / "rebuilt.blob"
    run("export", exe, args.blob.resolve(), exported, *names_args)
    doc = json.loads(exported.read_text())
    params, symbols = doc["encrypt_parms"], doc["symbols"]
    assert not {"text_size", "file_size", "blob_sha3", "container_mac"} & params.keys()
    assert params["magic_version"] == original[:12].hex()
    assert int(params["tag"], 0) == struct.unpack_from("<Q", original, 12)[0]
    text = text_bytes(args.exe.read_bytes())
    assert params["text_sha3"] == hashlib.sha3_256(text).hexdigest()
    record_n = params["record_n"]
    assert len(symbols) > record_n, "fixture should include A-only symbols"
    assert "regionA" not in doc["layout"]
    assert "padding" not in doc["layout"]
    a_ids, c_ids = set(), []
    for i, symbol in enumerate(symbols):
        assert "record_index" not in symbol
        assert ("name" in symbol) != ("key" in symbol)
        a_id = symbol["regionA_id"]
        assert isinstance(a_id, int)
        assert 0 <= a_id < ((params["bitmap_a_n"] + 359) // 360) * 480
        assert a_id not in a_ids
        a_ids.add(a_id)
        if i >= record_n:
            assert set(symbol) in ({"key", "regionA_id"}, {"name", "regionA_id"})
            continue
        assert isinstance(symbol["record"], str) and len(symbol["record"]) == 18
        assert 0 <= int(symbol["type"]) <= 255
        assert 0 <= int(symbol["rva"], 0) <= 0xffffffff
        if "regionC_id" in symbol:
            assert isinstance(symbol["regionC_id"], int)
            c_ids.append(symbol["regionC_id"])
    assert c_ids and len(c_ids) == len(set(c_ids))
    assert max(c_ids) < ((params["value_n"] + 503) // 504) * 672
    assert len(c_ids) < record_n, "fixture should include records without C entries"
    del a_ids
    run("rebuild", exe, exported, rebuilt)
    assert rebuilt.read_bytes() == original, "binary round-trip differs"

    # No names input: all identities remain keys, all other data is identical.
    anonymous = out / "keys.json"
    run("export", exe, args.blob.resolve(), anonymous)
    anonymous_doc = json.loads(anonymous.read_text())
    assert anonymous_doc["encrypt_parms"] == params
    assert anonymous_doc["layout"] == doc["layout"]
    assert len(anonymous_doc["symbols"]) == len(symbols)
    for named, unknown in zip(symbols, anonymous_doc["symbols"]):
        assert "key" in unknown and "name" not in unknown
        for field in ("type", "rva", "record", "regionA_id", "regionC_id"):
            assert named.get(field) == unknown.get(field)
    del anonymous_doc
    run("rebuild", exe, anonymous, out / "keys.blob")
    assert (out / "keys.blob").read_bytes() == original

    # Test a names-only text list: no external keys/RVAs can influence output.
    sample_names = []
    for start, end in ((0, record_n), (record_n, len(symbols))):
        for i in range(start, end):
            if "name" in symbols[i]:
                sample_names.append(symbols[i]["name"])
                break
    if sample_names:
        name_file = out / "names.txt"
        name_file.write_text("\n".join(sample_names) + "\n")
        run("export", exe, args.blob.resolve(), out / "text-names.json", "--names", name_file)
        subset = json.loads((out / "text-names.json").read_text())
        assert {s["name"] for s in subset["symbols"] if "name" in s} == set(sample_names)
        del subset
        run("rebuild", exe, out / "text-names.json", out / "text-names.blob")
        assert (out / "text-names.blob").read_bytes() == original

    # A failed rebuild must leave an existing destination untouched.
    bad_json, destination = out / "bad.json", out / "unchanged-output"
    destination.write_bytes(b"do not replace")

    def rejected(message):
        bad_json.write_text(json.dumps(doc))
        run("rebuild", exe, bad_json, destination, error=message)
        assert destination.read_bytes() == b"do not replace"

    saved_hash = params["text_sha3"]
    params["text_sha3"] = "00" * 32
    rejected(".text SHA3-256 mismatch")
    params["text_sha3"] = saved_hash

    # The complete A index comes only from symbols, including A-only entries.
    a_only = symbols[record_n]
    saved_a_id = a_only["regionA_id"]
    a_only["regionA_id"] = symbols[0]["regionA_id"]
    rejected("duplicate regionA_id")
    a_only["regionA_id"] = saved_a_id

    record = symbols[0]["record"]
    symbols[0]["record"] = "0x0"
    rejected("record/RVA mismatch")
    symbols[0]["record"] = record

    with_c = [s for s in symbols if "regionC_id" in s]
    saved_id = with_c[1]["regionC_id"]
    with_c[1]["regionC_id"] = with_c[0]["regionC_id"]
    rejected("duplicate regionC_id")
    with_c[1]["regionC_id"] = saved_id

    # Structurally valid edits are generated with fresh MACs, without requiring
    # the result to equal the old blob. Export verifies those MACs as input.
    saved_type = symbols[0]["type"]
    symbols[0]["type"] = str((int(saved_type) + 1) % 256)
    edited_json, edited_blob = out / "edited.json", out / "edited.blob"
    edited_json.write_text(json.dumps(doc))
    run("rebuild", exe, edited_json, edited_blob)
    assert edited_blob.read_bytes() != original
    run("export", exe, edited_blob, out / "edited-export.json")
    edited = json.loads((out / "edited-export.json").read_text())
    assert edited["symbols"][0]["type"] == symbols[0]["type"]
    assert len(edited["symbols"]) == len(symbols)
    del edited
    symbols[0]["type"] = saved_type

    assert args.blob.read_bytes() == original, "input blob modified"
    print(f"PASS: {len(symbols)} symbols, {record_n} B records, {len(c_ids)} C slots, "
          f"{len(original)} identical bytes; A-only symbols, names/key paths, PE hash "
          "input rejection and edited-output authentication verified")


if __name__ == "__main__":
    main()
