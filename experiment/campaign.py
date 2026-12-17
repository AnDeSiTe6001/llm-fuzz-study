#!/usr/bin/env python3
"""在本機啟動、查看和停止一組實驗。

  campaign.py seeds                     把種子裝進 Docker volume
  campaign.py start <名稱> <排程.json>   啟動容器，每個 slot 一個
  campaign.py show <名稱>                每個 block 的狀態
  campaign.py wait <名稱>                等到全部做完
  campaign.py check <名稱>               確認每種配置只用了自己該有的種子和字典
  campaign.py stop <名稱>                移除容器；資料留在 volume，再次 start 會接著跑
  campaign.py measure <名稱> <資料夾>     重播所有輸入，算出覆蓋率；要等執行全部結束
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA, SEEDS = "llm-fuzz-data", "llm-fuzz-seeds"
LABEL = "llm-fuzz-study.campaign"
# 每次執行的資源上限。記憶體比 libFuzzer 的 -rss_limit_mb=1536 多留一些給父程序
LIMITS = ("--cpus", "1", "--memory", "1800m", "--memory-swap", "1800m", "--pids-limit", "256", "--network", "none")
PYTHON = ("python3", "-I")


def docker(*args: str, **options) -> subprocess.CompletedProcess:
    result = subprocess.run(["docker", *args], text=True, encoding="utf-8", **options)
    if result.returncode:
        sys.exit(f"docker {args[0]} 失敗，結束碼 {result.returncode}")
    return result


def install_seeds(image: str, cache: Path | None) -> None:
    mounts = ["-v", f"{SEEDS}:/seeds", "-v", f"{ROOT / 'seeds'}:/repo-seeds:ro",
              "-v", f"{ROOT / 'targets.toml'}:/targets.toml:ro"]
    docker("run", "--rm", "--network", "none", *mounts, image, *PYTHON, "/opt/experiment/seeds.py", "install")
    if cache:
        mounts += ["-v", f"{cache.resolve()}:/cache:ro"]
    docker("run", "--rm", *mounts, image, *PYTHON, "/opt/experiment/seeds.py", "fetch")


def start(name: str, schedule: Path, image: str) -> None:
    text = schedule.read_text(encoding="utf-8")
    slots = {len(block["slots"]) for block in json.loads(text)["blocks"]}
    if len(slots) != 1:
        sys.exit("每個 block 的 slot 數必須相同")
    # 容器執行的是映像檔裡的程式。改了程式卻忘記重建映像檔，就會跑到舊的版本
    compare = "cd /repo && for file in *.py; do cmp $file /opt/experiment/$file || exit 1; done"
    docker("run", "--rm", "--network", "none", "-v", f"{ROOT / 'experiment'}:/repo:ro", image, "sh", "-c", compare)
    image_id = docker("image", "inspect", "--format", "{{.Id}}", image, capture_output=True).stdout.strip()
    # 同名的實驗已經有排程時，內容必須相同，不能中途換掉
    save = (f"mkdir -p /data/{name} && cat > /tmp/new.json && cd /data/{name} && "
            "if [ -e schedule.json ]; then cmp schedule.json /tmp/new.json; else cp /tmp/new.json schedule.json; fi")
    docker("run", "-i", "--rm", "-v", f"{DATA}:/data", image, "sh", "-c", save, input=text)
    inspect(name, image, "ready")  # 少一組種子的 block 永遠不會開始，所以先確認
    for slot in range(slots.pop()):
        docker("run", "-d", "--init", "--restart", "unless-stopped", "--name", f"{name}-{slot}",
               "--label", f"{LABEL}={name}", "-e", f"IMAGE_ID={image_id}", *LIMITS,
               "-v", f"{DATA}:/data", "-v", f"{SEEDS}:/seeds:ro",
               image, "python3", "/opt/experiment/run_slot.py", "--slot", str(slot), "--campaign", f"/data/{name}",
               stdout=subprocess.DEVNULL)
    print(f"{name} 已啟動")


def inspect(name: str, image: str, action: str) -> None:
    docker("run", "--rm", "--network", "none", "-v", f"{DATA}:/data:ro", "-v", f"{SEEDS}:/seeds:ro", image,
           "python3", "/opt/experiment/status.py", action, f"/data/{name}")


def stop(name: str) -> None:
    found = docker("ps", "-aq", "--filter", f"label={LABEL}={name}", capture_output=True).stdout.split()
    if found:
        docker("rm", "-f", *found, stdout=subprocess.DEVNULL)
    print(f"{name}：移除 {len(found)} 個容器")


def measure(name: str, out: Path, image: str, jobs: int) -> None:
    out.mkdir(parents=True, exist_ok=True)
    docker("run", "--rm", "--network", "none", "--cpus", str(jobs), "-v", f"{DATA}:/data", "-v", f"{SEEDS}:/seeds:ro",
           "-v", f"{out.resolve()}:/out", image,
           "python3", "/opt/experiment/measure.py", f"/data/{name}", "--out", "/out", "--jobs", str(jobs))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", default="llm-fuzz:dev")
    actions = parser.add_subparsers(dest="action", required=True)
    seeds = actions.add_parser("seeds")
    seeds.add_argument("--cache", type=Path, help="已經下載好的語料庫 zip 所在的資料夾")
    begin = actions.add_parser("start")
    begin.add_argument("name")
    begin.add_argument("schedule", type=Path)
    for action in ("show", "wait", "check", "stop"):
        actions.add_parser(action).add_argument("name")
    replay = actions.add_parser("measure")
    replay.add_argument("name")
    replay.add_argument("out", type=Path)
    replay.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    if args.action == "seeds":
        install_seeds(args.image, args.cache)
    elif args.action == "start":
        start(args.name, args.schedule, args.image)
    elif args.action == "measure":
        measure(args.name, args.out, args.image, args.jobs)
    elif args.action == "stop":
        stop(args.name)
    else:
        inspect(args.name, args.image, args.action)


if __name__ == "__main__":
    main()
