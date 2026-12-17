"""用 claude -p 呼叫模型。每次都是全新的對話，不帶工具、專案設定或記憶。"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

MODEL = "claude-opus-5-5"
EFFORT = "medium"
MAX_OUTPUT = 128_000  # 模型允許的上限。設 64,000 時，最長的那種呼叫約有一半會被切成兩次回應
# 每百萬 token 的公開定價（美元），用來換算成本；實際使用的是訂閱額度
PRICE = {"input": 4.00, "cache_write_5m": 5.00, "cache_write_1h": 8.00, "cache_read": 0.20, "output": 20.00}
FLAGS = (
    "--model", MODEL, "--effort", EFFORT, "--output-format", "json",
    # 不載入使用者設定，否則語言偏好會影響輸出
    "--setting-sources", "project", "--tools", "", "--safe-mode", "--strict-mcp-config",
    "--disable-slash-commands", "--no-session-persistence",
    "--settings", '{"switchModelsOnFlag": false}',
)


class CallFailed(Exception):
    """這次呼叫沒有得到可用的回應。"""


def clean_environment() -> dict[str, str]:
    """拿掉外層 Claude Code 的設定，讓結果和在一般終端機執行時相同。"""
    kept = {key: value for key, value in os.environ.items() if not key.startswith(("CLAUDE", "ANTHROPIC"))}
    return {**kept, "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(MAX_OUTPUT)}


def ask(system: str, prompt: str, timeout: int = 1800) -> dict:
    """回傳回應的文字、用量和設定。回應的模型不是指定的那個就視為失敗。"""
    program = shutil.which("claude")
    if not program:
        raise CallFailed("找不到 claude 指令")
    # 從空資料夾執行，模型看不到這個 repo
    with tempfile.TemporaryDirectory(prefix="claude-") as folder, tempfile.TemporaryDirectory() as hidden:
        system_file = Path(hidden) / "system.txt"
        system_file.write_text(system, encoding="utf-8")
        try:
            result = subprocess.run([program, "-p", *FLAGS, "--system-prompt-file", str(system_file)], input=prompt,
                                    cwd=folder, env=clean_environment(), capture_output=True, text=True,
                                    encoding="utf-8", timeout=timeout)
        except subprocess.TimeoutExpired:
            raise CallFailed(f"超過 {timeout} 秒沒有回應") from None
    try:
        reply = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise CallFailed(f"輸出不是 JSON：{(result.stderr or result.stdout)[:300]}") from None
    if reply.get("is_error") or reply.get("subtype") != "success":
        raise CallFailed(f"{reply.get('subtype')}：{str(reply.get('result'))[:300]}")
    if set(reply["modelUsage"]) != {MODEL}:
        raise CallFailed(f"回應的模型不是 {MODEL}：{', '.join(reply['modelUsage'])}")
    used = reply["modelUsage"][MODEL]
    usage = {"input": used["inputTokens"], "cache_write_5m": used["cacheCreationEphemeral5mInputTokens"],
             "cache_write_1h": used["cacheCreationEphemeral1hInputTokens"], "cache_read": used["cacheReadInputTokens"],
             "output": used["outputTokens"], "thinking": used["thinkingTokens"]}
    return {"text": reply["result"], "model": MODEL, "effort": EFFORT, "turns": reply["num_turns"],
            "stop_reason": reply.get("stop_reason"), "seconds": round(reply["duration_ms"] / 1000),
            "max_output": MAX_OUTPUT, "usage": usage}


def cost(usage: dict[str, int]) -> float:
    """依公開定價換算的美元。thinking 已經算在 output 裡，不重複計價。"""
    return sum(usage[kind] * price for kind, price in PRICE.items()) / 1_000_000
