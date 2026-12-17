"""同一個版本號寫在 targets.toml 和 Dockerfile 兩處，確認它們一致。"""
import re
import tomllib

from build_doc import ROOT


def test_dockerfile_pins_match_targets():
    config = tomllib.loads((ROOT / "targets.toml").read_text(encoding="utf-8"))
    args = dict(re.findall(r"^ARG (\w+)=(\S+)$", (ROOT / "docker/Dockerfile").read_text(encoding="utf-8"), re.M))
    assert args["BUILDER"] == config["images"]["builder"]
    assert args["RUNNER"] == config["images"]["runner"]
    assert args["CJSON_COMMIT"] == config["targets"]["cjson"]["commit"]
    assert args["LIBARCHIVE_COMMIT"] == config["targets"]["libarchive"]["commit"]
    assert args["LIBXML2_COMMIT"] == config["dependencies"]["libxml2"]
    assert args["FUZZGOAT_COMMIT"] == config["targets"]["fuzzgoat"]["commit"]
