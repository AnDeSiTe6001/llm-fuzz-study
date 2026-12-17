"""同一個版本號寫在 targets.toml 和兩個 Dockerfile，確認它們一致。"""
import re
import tomllib

from build_doc import ROOT

CONFIG = tomllib.loads((ROOT / "targets.toml").read_text(encoding="utf-8"))
COMMITS = {"CJSON_COMMIT": CONFIG["targets"]["cjson"]["commit"],
           "LIBARCHIVE_COMMIT": CONFIG["targets"]["libarchive"]["commit"],
           "FUZZGOAT_COMMIT": CONFIG["targets"]["fuzzgoat"]["commit"],
           "LIBCONFUSE_COMMIT": CONFIG["targets"]["libconfuse"]["commit"],
           "LIBXML2_COMMIT": CONFIG["dependencies"]["libxml2"]}


def pins(path):
    return dict(re.findall(r"^ARG (\w+)=(\S+)$", (ROOT / path).read_text(encoding="utf-8"), re.M))


def test_experiment_image_matches_targets():
    found = pins("docker/Dockerfile")
    del found["UBSAN"]  # 編譯旗標，不是版本
    assert found == {**COMMITS, "BUILDER": CONFIG["images"]["builder"], "RUNNER": CONFIG["images"]["runner"]}


def test_ci_fuzzers_use_the_same_sources():
    found = pins(".clusterfuzzlite/Dockerfile")
    assert len(found) == 3 and found.items() <= COMMITS.items()
