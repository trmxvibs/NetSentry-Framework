import unittest

import cli_tool


class TestCliHelpers(unittest.TestCase):
    def test_hash_password_is_deterministic_sha256(self):
        h1 = cli_tool.hash_password("secret")
        h2 = cli_tool.hash_password("secret")
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)
        self.assertNotEqual(h1, "secret")


if __name__ == "__main__":
    unittest.main()
