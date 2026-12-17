"""種子統計：新增沒有 OSS-Fuzz 語料庫的目標時，原有的資料要保留。"""
import json
import sys

import build_doc
import summarize


def test_similarity_survives_a_target_without_reference_corpus(tmp_path, monkeypatch):
    for target in ("cjson", "libconfuse"):
        folder = tmp_path / "seeds" / target / "llm/g01"
        folder.mkdir(parents=True)
        (folder / "manifest.csv").write_text("", encoding="utf-8")
    output = tmp_path / "results/seeds/summary.json"
    output.parent.mkdir(parents=True)
    found = {"seeds": 10, "short": 1, "identical": [], "similar": [], "median": 0.1, "p95": 0.2}
    output.write_text(json.dumps({"cjson": {"similarity": found}}), encoding="utf-8")
    monkeypatch.setattr(summarize, "SEEDS", tmp_path / "seeds")
    monkeypatch.setattr(summarize, "OUTPUT", output)
    monkeypatch.setattr(summarize, "summarize", lambda plan, target: {"groups": 1})
    monkeypatch.setattr(sys, "argv", ["summarize.py"])
    summarize.main()
    # libarchive 在這個資料夾裡沒有種子，所以不列入
    assert json.loads(output.read_text(encoding="utf-8")) == {"cjson": {"groups": 1, "similarity": found},
                                                              "libconfuse": {"groups": 1}}
    table = build_doc.render_similarity(tmp_path)
    assert "cjson" in table and "libconfuse" not in table
