import hashlib
import io
import json
import tarfile

import claude_cli
import generate
import pytest
import sandbox
from generate import Rejected, build_prompt, code_block, frame, load_plan, parse_dictionary, usable, wanted_classes

# ---------- 規格與提示詞 ----------

def test_every_format_has_a_known_risk_level_and_every_class_a_meaning():
    plan = load_plan()
    for target in plan["targets"].values():
        for counts in plan["counts"].values():
            assert counts.keys() == target["partitions"].keys()
        for families in target["calls"].values():
            assert all(family["risk"] in plan["counts"] for family in families.values())


@pytest.mark.parametrize("target", ["cjson", "libarchive", "libconfuse"])
def test_prompts_have_no_unfilled_fields(target):
    plan = load_plan()
    for call in [*plan["targets"][target]["calls"], "dictionary"]:
        prompt = build_prompt(plan, target, call)
        assert "LLVMFuzzerTestOneInput" in prompt and "Copyright" not in prompt
        for field in ("project", "harness", "framing", "partitions", "families", "formats", "example", "variety"):
            assert f"{{{field}}}" not in prompt


@pytest.mark.parametrize("target", ["cjson", "libarchive"])
def test_prompts_of_the_main_experiment_did_not_change(target):
    """種子用的提示詞可以從 repo 重建；新增目標或改範本時，這裡會發現。"""
    plan, system = load_plan(), (generate.PROMPTS / "system.md").read_text(encoding="utf-8")
    for call in [*plan["targets"][target]["calls"], "dictionary"]:
        record = json.loads((generate.RUNS / target / "g01" / f"{call}-1.json").read_text(encoding="utf-8"))
        text = system + build_prompt(plan, target, call)
        assert hashlib.sha256(text.encode()).hexdigest() == record["prompt_sha256"]


def test_libconfuse_prompt_makes_no_claim_about_its_maintainers():
    """它不在 OSS-Fuzz，所以不能說維護者自己也在 fuzz；其餘內容和主實驗相同。"""
    name = load_plan()["targets"]["libconfuse"]["system"]
    main, own = ((generate.PROMPTS / file).read_text(encoding="utf-8") for file in ("system.md", name))
    assert own != main and own == main.replace(" The maintainers run the same kind of fuzzing themselves.", "")


def test_prompts_do_not_mention_the_reference_corpus():
    plan = load_plan()
    for target in plan["targets"]:
        for call in [*plan["targets"][target]["calls"], "dictionary"]:
            text = build_prompt(plan, target, call).lower()
            assert "oss-fuzz" not in text and "corpus" not in text


# ---------- 檢查回應 ----------

def test_exactly_one_code_block():
    assert code_block("```python\nprint(1)\n```\n") == "print(1)\n"
    for text in ("print(1)", "```\na\n```\n```\nb\n```\n"):
        with pytest.raises(Rejected):
            code_block(text)


def test_seed_names_and_sizes():
    made = {"tar.valid__two-files": b"x", "tar.valid": b"x", "zip.valid__a": b"x", "tar.valid__Upper": b"x",
            "tar.valid__empty": b"", "tar.valid__huge": b"x" * (generate.MAX_BYTES + 1)}
    kept, dropped = usable(made, {"tar.valid": 2})
    assert list(kept) == ["tar.valid__two-files"]
    assert dropped == {"檔名不符": 3, "空檔案或太大": 2}


def test_cjson_seeds_use_every_option_combination():
    framed = frame("cjson", {f"number.valid__{n:02d}": b"1" for n in range(16)})
    assert len({data[:4] for data in framed.values()}) == 16
    assert all(data[4:] == b"1\0" for data in framed.values())
    assert frame("libarchive", {"tar.valid__a": b"1"}) == {"tar.valid__a": b"1"}


def test_dictionary_keeps_only_what_libfuzzer_can_read():
    tokens, dropped = parse_dictionary('# comment\n\nzip="PK\\x03\\x04"\nquote="\\""\nagain="PK\\x03\\x04"\n'
                                       'octal="\\012"\nopen="abc\n"bare"\nempty=""\nlong="' + "a" * 65 + '"\n'
                                       'full="' + "\\x00" * 64 + '"\n')
    assert tokens == ["PK\\x03\\x04", '\\"', "bare", "\\x00" * 64]
    assert dropped == {"格式錯誤": 3, "重複": 1, "超過 64 bytes": 1}


def test_wanted_classes_follow_the_risk_level():
    plan = {"counts": {"high": {"valid": 3}, "low": {"valid": 1}}}
    assert wanted_classes(plan, {"tar": {"risk": "high"}, "ar": {"risk": "low"}}) == {"tar.valid": 3, "ar.valid": 1}


# ---------- 呼叫與續跑 ----------

def fake_check(*_, data):
    """代替容器裡的 check_seeds.py：內容含有 crash 的種子就當作會 crash。"""
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        return json.dumps({entry.name: {"status": "crash" if b"crash" in archive.extractfile(entry).read() else "ok",
                                        "ms": 1, "accepted": True} for entry in archive}).encode()


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    """一個小規格，加上假的模型和假的容器。"""
    plan = {"counts": {"high": {"valid": 1}},
            "targets": {"cjson": {"calls": {"seeds": {"number": {"risk": "high", "about": "x"}}}}}}
    monkeypatch.setattr(generate, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(generate, "SEEDS", tmp_path / "seeds")
    monkeypatch.setattr(generate, "PRIVATE", tmp_path / "private")
    monkeypatch.setattr(generate, "build_prompt", lambda *_: "prompt")
    monkeypatch.setattr(generate, "private_strings", lambda: ["secret-name"])
    monkeypatch.setattr(sandbox, "run", lambda program: {"number.valid__one": program.encode()})
    monkeypatch.setattr(generate, "in_container", fake_check)
    replies = []

    def ask(*_):
        reply = replies.pop(0)
        text, turns = reply if isinstance(reply, tuple) else (reply, 1)
        return {"text": text, "usage": {"output": 1}, "turns": turns}

    monkeypatch.setattr(claude_cli, "ask", ask)
    return plan, replies


def test_rejected_replies_are_kept_and_not_paid_for_twice(workspace):
    plan, replies = workspace
    cut_off = ("```\n2\n```\n", 2)  # 超過輸出上限，只剩第二次回應的內容
    replies += ["no code", cut_off, "```\n1\n```\n"]
    record, seeds, _ = generate.produce(plan, "cjson", 1, "seeds")
    assert record.name == "seeds-3.json" and seeds == {"number.valid__one": b"00001\n\0"}
    assert "rejected" in json.loads(record.with_name("seeds-1.json").read_text(encoding="utf-8"))
    # 被退回的回應沒有檢查完，只留在 repo 以外
    assert [path.name for path in generate.RUNS.rglob("*.md")] == ["seeds-3.md"]
    assert sorted(path.name for path in generate.PRIVATE.rglob("*") if path.is_file()) == ["seeds-1.md", "seeds-2.md"]
    # 已經沒有回應可用；重跑會沿用存檔，不會再呼叫模型
    assert generate.produce(plan, "cjson", 1, "seeds")[1] == seeds


def test_private_data_is_never_saved(workspace):
    plan, replies = workspace
    replies.append("```\n# Secret-Name\n```\n")
    with pytest.raises(RuntimeError, match="個人資料"):
        generate.produce(plan, "cjson", 1, "seeds")
    assert not list(generate.RUNS.rglob("*.md"))


@pytest.mark.parametrize("name", ["number.valid__one", "Bad Name"])
def test_seeds_that_crash_the_target_leave_the_repo(workspace, monkeypatch, name):
    plan, replies = workspace
    replies += ["```\n1\n```\n", "```\n2\n```\n"]
    # 檔名不合規定的檔案不會當成種子，但產生它的程式一樣不能公開
    monkeypatch.setattr(sandbox, "run", lambda program: {"number.valid__one": b"1", name: b"crash"}
                        if program == "1\n" else {"number.valid__one": b"1"})
    with pytest.raises(RuntimeError, match="crash"):
        generate.produce(plan, "cjson", 1, "seeds")
    assert not list(generate.RUNS.rglob("*.md"))
    assert (generate.PRIVATE / "cjson/g01/seeds-1.md").exists()
    # 紀錄只有用量，不含細節；下一次使用新的編號，不會蓋掉前一份
    record = (generate.RUNS / "cjson/g01/seeds-1.json").read_text(encoding="utf-8")
    assert "usage" in record and name not in record
    assert generate.produce(plan, "cjson", 1, "seeds")[0].name == "seeds-2.json"


def test_a_target_can_have_its_own_system_prompt_and_sanitizers(workspace, monkeypatch):
    plan, replies = workspace
    plan["targets"]["cjson"] |= {"system": "system-libconfuse.md", "sanitizers": ["asan", "ubsan"]}
    replies.append("```\n1\n```\n")
    ask, systems, commands = claude_cli.ask, [], []
    monkeypatch.setattr(claude_cli, "ask", lambda system, prompt: systems.append(system) or ask(system, prompt))
    monkeypatch.setattr(generate, "in_container",
                        lambda *command, data: commands.append(command) or fake_check(data=data))
    generate.produce(plan, "cjson", 1, "seeds")
    assert "maintainers" not in systems[0] and commands[0][-3:] == ("cjson", "asan", "ubsan")


def test_interrupted_check_continues_with_the_saved_reply(workspace, monkeypatch):
    plan, replies = workspace
    replies.append("```\n1\n```\n")

    def broken(*_, data):
        raise RuntimeError("Docker 沒有回應")

    monkeypatch.setattr(generate, "in_container", broken)
    with pytest.raises(RuntimeError, match="Docker"):
        generate.produce(plan, "cjson", 1, "seeds")
    monkeypatch.setattr(generate, "in_container", fake_check)
    assert generate.produce(plan, "cjson", 1, "seeds")[0].name == "seeds-1.json"


def test_cost_counts_thinking_once():
    usage = {"input": 1_000_000, "cache_write_5m": 0, "cache_write_1h": 0, "cache_read": 1_000_000,
             "output": 1_000_000, "thinking": 400_000}
    assert claude_cli.cost(usage) == pytest.approx(4 + 0.20 + 20)
