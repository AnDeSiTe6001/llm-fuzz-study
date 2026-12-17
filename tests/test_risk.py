import json
import tomllib

from risk import ROOT, TABLE, level


def test_seed_plan_uses_the_levels_from_the_rules():
    table = json.loads(TABLE.read_text(encoding="utf-8"))
    plan = tomllib.loads((ROOT / "seeds/plan.toml").read_text(encoding="utf-8"))
    for target in table:  # Stage C 的目標沒有做風險評估
        spec = plan["targets"][target]
        families = {name: family["risk"] for group in spec["calls"].values() for name, family in group.items()}
        assert families == {name: level(target, row) for name, row in table[target].items()}


def test_each_factor_counts_up_to_three():
    row = {"decisions": 500, "cves": 10, "fixes": 0, "branches": 900, "covered": 100}
    assert level("libarchive", row) == "high"
    assert level("libarchive", {**row, "decisions": 99}) == "medium"
    assert level("libarchive", {"decisions": 1, "cves": 0, "fixes": 2, "branches": 5, "covered": 5}) == "low"
