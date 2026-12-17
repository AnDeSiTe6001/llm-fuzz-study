"""在沒有網路、唯讀的容器裡執行模型寫的程式，取回它產生的檔案。"""
from __future__ import annotations

import io
import subprocess
import tarfile

IMAGE = "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
SECONDS = 60
LIMITS = (
    "--network", "none", "--read-only", "--tmpfs", "/tmp:size=64m,mode=1777", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges", "--user", "65534:65534", "--pids-limit", "64",
    "--memory", "512m", "--memory-swap", "512m", "--cpus", "1", "--ulimit", "fsize=1048576",
)
# 程式從標準輸入送進去，結果打包成 tar 從標準輸出送回來，不需要掛載任何本機資料夾
RUN = (f"mkdir /tmp/out && cat > /tmp/generate.py && cd /tmp/out && "
       f"timeout {SECONDS} python3 -I /tmp/generate.py /tmp/out >&2 </dev/null; code=$?; "
       "tar c -C /tmp/out . && exit $code")


class ProgramFailed(Exception):
    """產生器執行失敗。"""


def run(program: str) -> dict[str, bytes]:
    """回傳 {檔名: 內容}。程式的結束碼不是 0 就視為失敗。"""
    result = subprocess.run(["docker", "run", "-i", "--rm", *LIMITS, IMAGE, "sh", "-c", RUN],
                            input=program.encode("utf-8"), capture_output=True, timeout=SECONDS + 60)
    if result.returncode:
        raise ProgramFailed(f"結束碼 {result.returncode}：{result.stderr.decode('utf-8', 'replace')[-500:]}")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(result.stdout)) as archive:
        for member in archive:
            # 只取第一層的一般檔案，不處理連結和子資料夾
            name = member.name.removeprefix("./")
            if member.isfile() and "/" not in name:
                files[name] = archive.extractfile(member).read()
    return files
