import unittest

from version import resolve


class VersionTests(unittest.TestCase):
    def test_increment(self):
        self.assertEqual(resolve([], "", "patch"), "0.0.1")
        tags = {"v1.9.8", "v1.10.3", "v2.0.0-beta", "unrelated"}
        for bump, expected in zip(("major", "minor", "patch"), ("2.0.0", "1.11.0", "1.10.4")):
            self.assertEqual(resolve(tags, "", bump), expected)

    def test_manual(self):
        self.assertEqual(resolve([], "v1.0.0-rc.1", "patch"), "1.0.0-rc.1")
        for invalid in ("1.0.0", "01.2.3", "v1.2", "1.2.3-01", "1.2.3+x", "1.2.3\nx", "1.2.3-" + "a"*123):
            with self.assertRaises(ValueError):
                resolve({"v1.0.0"}, invalid, "minor")
