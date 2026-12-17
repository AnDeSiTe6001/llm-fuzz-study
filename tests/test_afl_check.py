"""AFL++ 交叉確認：從 crash 檔名讀出找到的時間。"""
from pathlib import Path

from afl_check import found_after


def test_time_comes_from_the_file_name():
    name = "id:000003,sig:06,src:000012+000004,time:4211,execs:90210,op:splice,rep:2"
    assert found_after(Path("0/default/crashes", name)) == 4.211
