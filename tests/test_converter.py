import hashlib
import struct
import unittest

import ps5_to_larp as conv


class TestAsavConverter(unittest.TestCase):
    def test_fnv1a64_known_slots(self):
        self.assertEqual(conv.slot_folder("Player"), "Player~333dc56ddffd8ea0")
        self.assertEqual(conv.slot_folder("SARC0000"), "SARC0000~f3a9b4e1a0576c96")
        self.assertEqual(conv.slot_folder("SARC0015"), "SARC0015~f3ad35e1a05a7da0")
        self.assertEqual(
            conv.slot_folder("SettingsProfileSettings"),
            "SettingsProfileSettings~0b4e25fca06268d0",
        )

    def test_build_manifest_lengths(self):
        self.assertEqual(len(conv.build_manifest("Player")), 58)
        self.assertEqual(len(conv.build_manifest("SARC0000")), 62)
        self.assertEqual(len(conv.build_manifest("SettingsProfileSettings")), 92)

    def test_sha256_resume_matches_hashlib(self):
        iv = (
            0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
            0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
        )
        msg = b"asav container integrity verification test payload" * 5
        self.assertEqual(
            conv.sha256_resume(iv, msg, prior_bytes=0),
            hashlib.sha256(msg).digest(),
        )

    def test_unwrap_slayer(self):
        payload = b"ASAV" + b"\x00" * 64
        wrapped = (
            b"SLAYER1\x00"
            + struct.pack("<II", 1, 8)
            + b"SARC0000"
            + struct.pack("<Q", len(payload))
            + payload
        )
        self.assertEqual(conv.unwrap_slayer(wrapped), payload)
        self.assertEqual(conv.unwrap_slayer(payload), payload)

    def test_build_header_file_size_and_fields(self):
        fake_asav = bytearray(conv.HDR_SIZE + 32)
        fake_asav[0:4] = b"ASAV"
        struct.pack_into("<I", fake_asav, 0x14, conv.HDR_SIZE)
        struct.pack_into("<Q", fake_asav, 0x20, 1797014226)
        f1 = conv.build_header_file(bytes(fake_asav))
        self.assertEqual(len(f1), 0x128)
        self.assertEqual(struct.unpack_from("<I", f1, 0x00)[0], 6)
        self.assertEqual(struct.unpack_from("<I", f1, 0x04)[0], len(fake_asav))
        self.assertEqual(struct.unpack_from("<Q", f1, 0x10)[0], 1797014226)


if __name__ == "__main__":
    unittest.main()
