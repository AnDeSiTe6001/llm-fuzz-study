#!/usr/bin/env python3
"""把種子放進 Docker volume。在容器裡執行，由 campaign.py 呼叫。

  seeds.py install    複製 repo 裡的 C0 種子和 LLM 種子
  seeds.py fetch      下載 C3 的公開語料庫，核對 SHA-256 後解壓縮（需要網路）
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
import tomllib
import urllib.request
import zipfile
from pathlib import Path


def swap_in(staging: Path, final: Path) -> None:
    """整個資料夾一次換上，執行中的程式不會看到只複製一半的種子。"""
    final.parent.mkdir(parents=True, exist_ok=True)
    staging.rename(final)
    print(f"{final}：{sum(1 for _ in final.rglob('*'))} 個檔案")


def contents(folder: Path) -> dict[str, bytes]:
    return {path.relative_to(folder).as_posix(): hashlib.sha256(path.read_bytes()).digest()
            for path in folder.rglob("*") if path.is_file()}


def install(repo: Path, volume: Path) -> None:
    for target in sorted(path for path in repo.iterdir() if path.is_dir()):
        # manifest.csv 最後才寫入，有它才代表這一組已經完整
        groups = [target / "C0", *(path.parent for path in sorted(target.glob("llm/g[0-9][0-9]/manifest.csv")))]
        for group in (path for path in groups if path.is_dir()):
            final = volume / group.relative_to(repo)
            if final.exists():
                # 已經裝過的種子不覆蓋，避免執行途中被換掉；內容不同就要先弄清楚原因
                if contents(final) != contents(group):
                    sys.exit(f"{final} 的內容和 repo 不同，沒有覆蓋")
                continue
            staging = volume / ".staging"
            shutil.rmtree(staging, ignore_errors=True)
            shutil.copytree(group, staging)
            swap_in(staging, final)


def fetch(config: Path, volume: Path, cache: Path) -> None:
    for name, target in tomllib.loads(config.read_text(encoding="utf-8"))["targets"].items():
        final = volume / name / "C3"
        if "corpus_url" not in target or final.exists():
            continue
        archive = cache / f"{name}.zip"
        if not archive.exists():
            archive = volume / f".{name}.zip"
            urllib.request.urlretrieve(target["corpus_url"], archive)
        with archive.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != target["corpus_sha256"]:
            sys.exit(f"{name}：語料庫的 SHA-256 不符，得到 {digest}")
        staging = volume / ".staging"
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True)
        with zipfile.ZipFile(archive) as bundle:
            for entry in bundle.infolist():
                if not entry.is_dir():
                    # 語料庫的檔名是內容的 hash。只取檔名，不採用壓縮檔裡的路徑
                    (staging / Path(entry.filename).name).write_bytes(bundle.read(entry))
        swap_in(staging, final)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("action", choices=("install", "fetch"))
    parser.add_argument("--volume", type=Path, default=Path("/seeds"))
    parser.add_argument("--repo", type=Path, default=Path("/repo-seeds"))
    parser.add_argument("--config", type=Path, default=Path("/targets.toml"))
    parser.add_argument("--cache", type=Path, default=Path("/cache"), help="已經下載好的 zip 所在的資料夾")
    args = parser.parse_args()
    if args.action == "install":
        install(args.repo, args.volume)
    else:
        fetch(args.config, args.volume, args.cache)


if __name__ == "__main__":
    main()
