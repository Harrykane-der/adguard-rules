#!/usr/bin/env python3
"""download-sources.py 单元测试（URL 校验与目标冲突）。"""

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "download_sources",
    Path(__file__).resolve().parent.parent / "scripts" / "download-sources.py",
)
assert SPEC and SPEC.loader
ds = importlib.util.module_from_spec(SPEC)
sys.modules["download_sources"] = ds
SPEC.loader.exec_module(ds)


class TestUrlCheck(unittest.TestCase):
    """HTTPS 与 URL 合法性校验（个人自用已移除主机白名单与污染检测）。"""

    def test_valid_https_urls(self):
        urls = [
            "https://raw.githubusercontent.com/a/b/c.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/doh.txt",
            "https://easylist-downloads.adblockplus.org/easylist.txt",
            "https://github.com/user/repo/raw/main/a.txt",
        ]
        for url in urls:
            self.assertEqual(ds._check_url(url), url)

    def test_invalid_urls_rejected(self):
        invalid = [
            "file:///etc/passwd",
            "http://example.com/x.txt",
            "https:///no-host.txt",
            "https://example.com:8443/x.txt",
            "https://user:pass@example.com/x.txt",
        ]
        for url in invalid:
            with self.assertRaises(ValueError, msg=f"应拒绝: {url}"):
                ds._check_url(url)


class TestDestConflict(unittest.TestCase):
    """同 basename 源名 → 解析到同一目标应报错。"""

    def test_same_basename_conflict(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = [
                {
                    "name": "a/adblock",
                    "url": "https://raw.githubusercontent.com/x/y/a.txt",
                    "type": "adguard",
                },
                {
                    "name": "c/adblock",
                    "url": "https://raw.githubusercontent.com/x/y/b.txt",
                    "type": "adguard",
                },
            ]
            mf = Path(td) / "sources.json"
            mf.write_text(json.dumps(manifest), encoding="utf-8")
            err = io.StringIO()
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(err):
                ds.main(["--sources", str(mf), "--out", str(Path(td) / "out")])
            self.assertIn("同一目标", err.getvalue())


if __name__ == "__main__":
    unittest.main()
