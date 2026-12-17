"""AFL++ 交叉確認：起始種子，以及從 crash 檔名讀出找到的時間。"""
from pathlib import Path

import afl_check
import demo
from afl_check import found_after


def test_fuzzgoat_runs_start_from_the_committed_seed():
    seed = (Path(__file__).parent.parent / "seeds/fuzzgoat/C0/minimal").read_bytes()
    assert afl_check.SEED == demo.SEED == seed


def test_time_comes_from_the_file_name():
    name = "id:000003,sig:06,src:000012+000004,time:4211,execs:90210,op:splice,rep:2"
    assert found_after(Path("0/default/crashes", name)) == 4.211
