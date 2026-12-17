import hashlib
import zipfile

import pytest

import seeds


def test_installed_seeds_are_never_replaced(tmp_path):
    repo, volume = tmp_path / "repo", tmp_path / "volume"
    (repo / "cjson/C0").mkdir(parents=True)
    (repo / "cjson/llm/g01/seeds").mkdir(parents=True)
    (repo / "cjson/C0/a").write_bytes(b"1")
    (repo / "cjson/llm/g01/seeds/b").write_bytes(b"2")
    seeds.install(repo, volume)
    assert not (volume / "cjson/llm").exists()  # 還沒寫完的一組不安裝
    (repo / "cjson/llm/g01/manifest.csv").write_bytes(b"")
    seeds.install(repo, volume)
    assert (volume / "cjson/llm/g01/seeds/b").read_bytes() == b"2"
    seeds.install(repo, volume)  # 內容相同，可以重複執行
    (repo / "cjson/C0/a").write_bytes(b"changed")
    with pytest.raises(SystemExit, match="不同"):
        seeds.install(repo, volume)
    assert (volume / "cjson/C0/a").read_bytes() == b"1"


def make_corpus(tmp_path, digest=None):
    cache = tmp_path / "cache"
    cache.mkdir()
    with zipfile.ZipFile(cache / "cjson.zip", "w") as bundle:
        bundle.writestr("folder/../../escape", b"data")
    digest = digest or hashlib.sha256((cache / "cjson.zip").read_bytes()).hexdigest()
    config = tmp_path / "targets.toml"
    config.write_text(f'[targets.cjson]\ncorpus_url = "unused"\ncorpus_sha256 = "{digest}"\n')
    return config, cache


def test_corpus_paths_are_flattened(tmp_path):
    config, cache = make_corpus(tmp_path)
    seeds.fetch(config, tmp_path / "volume", cache)
    assert [path.name for path in (tmp_path / "volume/cjson/C3").iterdir()] == ["escape"]


def test_corpus_with_wrong_hash_is_rejected(tmp_path):
    config, cache = make_corpus(tmp_path, digest="0" * 64)
    with pytest.raises(SystemExit, match="SHA-256"):
        seeds.fetch(config, tmp_path / "volume", cache)
    assert not (tmp_path / "volume/cjson/C3").exists()
