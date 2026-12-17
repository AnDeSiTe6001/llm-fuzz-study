from similarity import Index, content, summarize


def test_recited_and_original_seeds_are_told_apart(tmp_path):
    original = bytes(range(200))
    seeds = {"copied": original, "edited": original[:190] + b"XXXXXXXXXX", "new": bytes(range(255, 100, -1))}
    scores, same = Index(seeds).compare(original)
    assert same == ["copied"] and scores["copied"] == 1
    assert 0.8 < scores["edited"] < 1 and "new" not in scores
    best = {name: (score, "file") for name, score in scores.items()}
    report = summarize(seeds, best, {"copied": "file"})
    assert report["identical"] == ["copied"] and set(report["similar"]) == {"copied", "edited"}


def test_cjson_wrapper_is_ignored(tmp_path):
    (tmp_path / "seed").write_bytes(b"0101[1]\0")
    assert content(tmp_path / "seed", "cjson") == b"[1]"
    assert content(tmp_path / "seed", "libarchive") == b"0101[1]\0"
