#!/usr/bin/env python3
"""按 sources.json 源清单下载上游广告规则。

用法: python3 scripts/download-sources.py [--sources sources.json] [--out work/sources]
"""

from __future__ import annotations

import argparse
import http.client
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024  # 64MB 响应大小上限


def _check_url(url: str) -> str:
    """校验下载 URL：强制 https（个人自用已移除主机白名单），返回规范化 URL。"""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"非 https 或缺少主机的 URL 拒绝下载: {url}")
    if parsed.port is not None:
        raise ValueError(f"不允许非标准端口: {url}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"不允许 URL 内嵌用户信息: {url}")
    return url


def download(url: str, dest: Path, timeout: int = 60, retries: int = 3) -> None:
    """下载源文件，带重试与大小上限检查。"""
    last_err: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(
                _check_url(url),
                headers={"User-Agent": "singbox-adguard-rules/1.0"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                final = resp.geturl()
                _check_url(final)  # 重定向后仍校验协议与主机合法性
                body = resp.read(MAX_DOWNLOAD_BYTES + 1)
            if len(body) > MAX_DOWNLOAD_BYTES:
                raise RuntimeError(f"响应超过大小上限 {MAX_DOWNLOAD_BYTES / 1024 / 1024:.0f}MB")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(body)
            print(f"[OK]  {dest.name:32s} ({len(body) / 1024:.0f} KB)")
            return
        except (urllib.error.URLError, OSError, http.client.IncompleteRead) as e:
            last_err = e
            if attempt < retries - 1:
                delay = 2 * (attempt + 1)
                print(f"[WARN] 第 {attempt + 1} 次失败（{e}），{delay}s 后重试...", file=sys.stderr)
                time.sleep(delay)
        except RuntimeError:
            raise
    raise last_err if last_err else RuntimeError("unknown download error")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sources", type=Path, default=Path("sources.json"))
    ap.add_argument("--out", type=Path, default=Path("work/sources"))
    args = ap.parse_args(argv)

    sources = json.loads(args.sources.read_text(encoding="utf-8"))
    if not isinstance(sources, list) or not sources:
        ap.error(f"{args.sources} 应为非空 JSON 数组")
    seen = set()
    for s in sources:
        name = s.get("name")
        url = s.get("url")
        kind = s.get("type", "adguard")
        if not name or not url or kind not in ("adguard", "hosts"):
            ap.error(f"无效的源条目: {s!r}（需要 name/url/type∈adguard|hosts）")
        if name in seen:
            ap.error(f"重复的源名: {name}")
        seen.add(name)

    failed = 0
    dests: dict[Path, str] = {}
    for s in sources:
        dest = (
            args.out
            / s["type"]
            / f"{Path(str(s['name'])).name}.{'hosts' if s['type'] == 'hosts' else 'txt'}"
        )
        prev = dests.setdefault(dest, s["name"])
        if prev != s["name"]:
            ap.error(
                f"源名 {prev!r} 与 {s['name']!r} 解析到同一目标 {dest}，"
                f"会互相覆盖，请改用不同的 name"
            )
        try:
            download(s["url"], dest)
        except (
            urllib.error.URLError,
            RuntimeError,
            OSError,
            http.client.HTTPException,
            ValueError,
        ) as e:
            print(f"[ERR]  {s['name']}: {e}", file=sys.stderr)
            failed += 1
    if failed:
        print(f"::error::{failed} 个源下载失败", file=sys.stderr)
        sys.exit(1)
    print(f"All done: 全部 {len(sources)} 个源下载完成")


if __name__ == "__main__":
    main()
