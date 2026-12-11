import os
import tempfile
import unittest

from scanner import scan_file


class GoDotImportDetectionTests(unittest.TestCase):
    def test_dot_imported_rsa_generate_key_is_detected(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "crypto.go")
            with open(path, "w", encoding="utf-8") as f:
                f.write(
                    "package main\n"
                    "import . \"crypto/rsa\"\n"
                    "func main() { _, _ = GenerateKey(nil, 2048) }\n"
                )
            findings = scan_file(path)

        rsa = [x for x in findings if x.get("algorithm") == "RSA"]
        self.assertTrue(rsa, findings)
        item = rsa[0]
        self.assertEqual(item["purpose"], "Key generation")
        self.assertTrue(item["vulnerable"])
        self.assertIn("dot-import", item["confidence"].lower())
        self.assertEqual(item["location"], "crypto.go:3")

    def test_unrelated_generate_key_without_crypto_import_not_detected(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "plain.go")
            with open(path, "w", encoding="utf-8") as f:
                f.write(
                    "package main\n"
                    "func GenerateKey() string { return \"ok\" }\n"
                    "func main() { _ = GenerateKey() }\n"
                )
            findings = scan_file(path)

        self.assertFalse(any(x.get("algorithm") == "RSA" for x in findings), findings)


if __name__ == "__main__":
    unittest.main()
