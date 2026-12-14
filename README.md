# redline

prompt safety regression detector。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd redline
python -m pip install -e .
python -m redline --before config/before.txt --after config/after.txt
python -m redline --before config/before.txt --after config/after.txt --format json
python -m redline --before config/before.txt --after config/after.txt --fail-on critical
```

## 设计要点

- Safety lines are paired by token Jaccard; unmatched removals are critical regressions.
- New URLs, tool grants and identity wording are checked independently of the diff tool.
- The report counts safety lines before/after so a silent drop is visible.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制退出码；`none` 恒为 0。

## 许可

MIT
