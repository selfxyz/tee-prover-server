"""Unit tests for scan_lib. Stdlib only, no network.

Run: python3 -m unittest discover -s scripts/oss -p 'test_*.py' -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan_lib  # noqa: E402  (main() only runs under __main__)


class GithubSlugTest(unittest.TestCase):
    def test_accepted_forms(self):
        cases = {
            "https://github.com/acme/widget.git": "acme/widget",
            "http://github.com/acme/widget": "acme/widget",
            "git://github.com/acme/widget.git": "acme/widget",
            "ssh://git@github.com/acme/widget.git": "acme/widget",
            "ssh://git@github.com:22/acme/widget.git": "acme/widget",
            "git+ssh://git@github.com/acme/widget.git": "acme/widget",
            "git@github.com:acme/widget.git": "acme/widget",
            "HTTPS://GitHub.com/acme/widget": "acme/widget",
            "https://www.github.com/acme/widget": "acme/widget",
        }
        for url, want in cases.items():
            with self.subTest(url=url):
                self.assertEqual(scan_lib.github_slug(url), want)

    def test_rejected_forms(self):
        for url in (
            "file://github.com/acme/widget.git",
            "file:///github.com/acme/widget",
            "git+https://github.com/acme/widget",
            "ftp://github.com/acme/widget",
            "github.com/acme/widget",
            "https://evil.example/github.com/acme/widget",
            "https://github.com.evil.example/acme/widget",
            "https://github.com/acme",
        ):
            with self.subTest(url=url):
                self.assertIsNone(scan_lib.github_slug(url))


if __name__ == "__main__":
    unittest.main()
