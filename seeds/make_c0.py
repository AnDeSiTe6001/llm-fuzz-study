#!/usr/bin/env python3
"""產生 C0 的種子：每個目標一個最小的合法輸入。"""
import io
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def smallest_tar() -> bytes:
    """一個 1 byte 的檔案：標頭、內容、兩個結尾區塊，各 512 bytes。"""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        entry = tarfile.TarInfo("a")
        entry.size = 1
        archive.addfile(entry, io.BytesIO(b"a"))
    return buffer.getvalue()[:2048]


# cjson_read_fuzzer 的格式：4 個旗標位元組、JSON 文字、結尾 NUL
SEEDS = {"cjson": b"0000{}\0", "libarchive": smallest_tar(), "fuzzgoat": b"{}"}

if __name__ == "__main__":
    for target, data in SEEDS.items():
        folder = HERE / target / "C0"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "minimal").write_bytes(data)
