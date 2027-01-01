import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fqdecrypt import Cenc, check_audio, derive_spade_key  # noqa: E402

VECTOR_SPADE_A = "l7wZ+1azG8pUsS7NVIcYzWKCGvlWhCrVV5sa1lWsK+NnqC+2tg=="
TEST_KID = "0102030405060708090a0b0c0d0e0f10"


def _pcm(path):
    return subprocess.run(
        ["ffmpeg", "-v", "error", "-i", path, "-f", "s16le", "-ac", "1", "-ar", "44100", "-"],
        check=True, capture_output=True).stdout


@unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "ffmpeg/ffprobe not on PATH")
class CencRoundTripTest(unittest.TestCase):
    """Encrypt a synthetic file with ffmpeg's CENC muxer and decrypt it back."""

    def test_decrypt_recovers_audio(self):
        key = derive_spade_key(VECTOR_SPADE_A)
        with tempfile.TemporaryDirectory() as tmp:
            plain = os.path.join(tmp, "plain.m4a")
            enc = os.path.join(tmp, "enc.mp4")
            out = os.path.join(tmp, "out.m4a")
            subprocess.run(
                ["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "sine=frequency=440:duration=2",
                 "-c:a", "aac", "-b:a", "96k", plain], check=True)
            subprocess.run(
                ["ffmpeg", "-v", "error", "-i", plain, "-c", "copy",
                 "-encryption_scheme", "cenc-aes-ctr",
                 "-encryption_key", key.hex(), "-encryption_kid", TEST_KID,
                 enc], check=True)

            c = Cenc(enc)
            self.assertEqual(c.scheme, "cenc")
            self.assertEqual(c.kid, TEST_KID)
            samples = c.decrypt(out, key)

            packets, duration, errors, volume = check_audio(out)
            self.assertEqual(packets, samples)
            self.assertEqual(errors, 0)
            self.assertGreater(duration, 0)
            self.assertEqual(_pcm(out), _pcm(plain))

            # decrypting the same input again is byte-identical
            out2 = os.path.join(tmp, "out2.m4a")
            Cenc(enc).decrypt(out2, key)
            with open(out, "rb") as a, open(out2, "rb") as b:
                self.assertEqual(a.read(), b.read())


if __name__ == "__main__":
    unittest.main()
