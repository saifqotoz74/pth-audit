import os, tempfile, unittest
import pth_audit as p


class T(unittest.TestCase):
    def mk(self, files):
        d = tempfile.mkdtemp()
        for n, c in files.items():
            open(os.path.join(d, n), "w").write(c)
        return d

    def test_plain_path_lines_ignored(self):
        d = self.mk({"a.pth": "/some/path\n# c\n"})
        self.assertEqual(p.scan([d]), [])

    def test_known_editable(self):
        d = self.mk({"e.pth": "import __editable___x_finder; __editable___x_finder.install()\n"})
        self.assertEqual(p.scan([d])[0]["level"], "known")

    def test_suspicious(self):
        d = self.mk({"x.pth": "import os, base64; exec(base64.b64decode('aGk='))\n"})
        r = p.scan([d])[0]
        self.assertEqual(r["level"], "suspicious")
        self.assertIn("base64", r["reasons"])
        self.assertEqual(p.main([d]), 1)

    def test_unknown_import_is_review(self):
        d = self.mk({"y.pth": "import mypkg_setup\n"})
        self.assertEqual(p.scan([d])[0]["level"], "review")
        self.assertEqual(p.main([d]), 0)

    def test_known_prefix_with_risky_payload_flagged(self):
        d = self.mk({"z.pth": "import _distutils_hack; import subprocess\n"})
        self.assertEqual(p.scan([d])[0]["level"], "suspicious")


if __name__ == "__main__":
    unittest.main()
