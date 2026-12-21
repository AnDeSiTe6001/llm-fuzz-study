# 來自其他專案的程式

這個 repo 以 MIT 授權釋出（見 [LICENSE](LICENSE)），但下表的檔案維持原本的授權。

| 檔案 | 來源 | 授權 |
|---|---|---|
| `harness/cjson_read_fuzzer.c` | [cJSON](https://github.com/DaveGamble/cJSON) 的 `fuzzing/cjson_read_fuzzer.c`，固定在 `targets.toml` 的版本，未修改 | MIT，全文如下 |
| `docker/build_cjson.sh` | 改寫自 cJSON 的 `fuzzing/ossfuzz.sh` | MIT，全文如下 |
| `harness/libarchive_fuzzer.cc` | [OSS-Fuzz](https://github.com/google/oss-fuzz) 的 `projects/libarchive/libarchive_fuzzer.cc`，未修改 | [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) |
| `docker/build_libarchive.sh` | 改寫自 OSS-Fuzz 的 `projects/libarchive/build.sh` | Apache License 2.0 |

受測的函式庫在建置時下載，不放在這個 repo。C3 用的兩份語料庫是 OSS-Fuzz 產生並公開的 2026-09-17 備份。OSS-Fuzz 的備份約 100 天後就會刪除，所以同一個檔案原樣附在 [v1.0 release](https://github.com/AnDeSiTe6001/llm-fuzz-study/releases/tag/v1.0)，下載時會比對 `targets.toml` 的 SHA-256。

## cJSON 的授權條款

```
Copyright (c) 2009-2017 Dave Gamble and cJSON contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```
