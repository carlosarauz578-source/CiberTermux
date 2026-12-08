import hashlib
import json
import tempfile
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from artifact_chunks import (
    ArtifactTransferError,
    prepare_chunks,
    verify_and_reassemble,
)


class ArtifactChunkTests(unittest.TestCase):
    def test_round_trip_binary_and_empty_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, payload in (("binary", bytes(range(256)) * 19), ("empty", b"")):
                source = root / f"{name}.bin"
                source.write_bytes(payload)
                manifest = prepare_chunks(source, root / "chunks", "task-1", name, 333)
                base = root / "chunks" / "task-1" / name
                result = verify_and_reassemble(
                    base / "manifest.json", base, root / f"{name}.out"
                )
                self.assertTrue(result["verified"])
                self.assertEqual((root / f"{name}.out").read_bytes(), payload)
                self.assertEqual(result["sha256"], hashlib.sha256(payload).hexdigest())
                self.assertEqual(manifest["size_bytes"], len(payload))

    def test_rejects_missing_chunk(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "in.bin"
            source.write_bytes(b"x" * 1000)
            prepare_chunks(source, root / "chunks", "task-2", "evidence", 100)
            base = root / "chunks" / "task-2" / "evidence"
            (base / "evidence.000003.chunk.b64").unlink()
            with self.assertRaises((ArtifactTransferError, FileNotFoundError)):
                verify_and_reassemble(base / "manifest.json", base, root / "out.bin")

    def test_rejects_corrupted_chunk(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "in.bin"
            source.write_bytes(b"evidence" * 100)
            prepare_chunks(source, root / "chunks", "task-3", "capture", 80)
            base = root / "chunks" / "task-3" / "capture"
            (base / "capture.000000.chunk.b64").write_text("AAAA", encoding="ascii")
            with self.assertRaises(ArtifactTransferError):
                verify_and_reassemble(base / "manifest.json", base, root / "out.bin")

    def test_rejects_path_traversal_and_invalid_chunk_size(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "in.bin"
            source.write_bytes(b"safe")
            with self.assertRaises(ArtifactTransferError):
                prepare_chunks(source, root / "chunks", "../escape", "x")
            with self.assertRaises(ArtifactTransferError):
                prepare_chunks(source, root / "chunks", "task-4", "x", 0)


if __name__ == "__main__":
    unittest.main()
