# 深度核查、人工裁决重跑与增量清洗规范（二轮按需加载）

仅在用户第 2 轮及之后明确追问**提交人工确认意见重跑**、**核对中文三线表或纯矢量图原图**、**展开完整算术复核与变更日志**或**追加新文献/新表增量清洗**时加载本文件。二轮总工具调用控制在 **≤ 12 次**，单轮看图 **≤ 4–6 张**，严禁自写解析、换算或裁图脚本。

---

## 模式 1｜按人工裁决更新配置并重跑（改源头重算，严禁手改结果表）

当用户确认了部分待审项（例如确认某列单位、指定质量分数基准、裁决某组科学冲突的采信依据、或确认排除某条异常行）：

1. **先做原文逐字回查**：若裁决依赖原论文依据，用内置检索核实精确页码与逐字原句（`query.py "<work_dir>/papers/<sid>" --verify-quote "原文短引"`）；若属于用户明示的业务规则覆盖（如“按我的课题要求全部统一为 K”），则写入 `rule_override.json` 而非假冒原文引文。
2. **写入 `review_decisions.json`**（存放于 `<work_dir>/review_decisions.json`）：
   - 每条非放行决策必须带 `basis: {source_id, locator, quote}`，且 `quote` 须能在原始快照或论文文本中逐字命中；引擎验证失败会自动驳回。
   - 支持决策类型：`set_unit`、`set_field_map`、`set_synonym`、`exclude_row`、`resolve_conflict_keep`。
3. **重跑清洗与独立审计**：
   ```bash
   python3 "<SKILL_DIR>/scripts/clean_engine.py" --work "<work_dir>" --out "<out_dir>" --review "<work_dir>/review_decisions.json" [--override "<work_dir>/rule_override.json"]
   python3 "<SKILL_DIR>/scripts/clean_audit.py" --work "<work_dir>" --out "<out_dir>"
   ```
4. **差量汇报**：不要把整篇首轮报告重贴一遍，只精炼汇报：① 本轮生效的确认项与已驳回项（若有）；② 可直接统计记录数的增减变化；③ 剩余待人工确认项；④ 更新后的可下载产物路径。

---

## 模式 2｜中文三线表与纯矢量图原图补核

当核心数值来自中文无竖线三线表（极易在文本层丢小数点或错行）或纯矢量柱状图/曲线图：

1. **优先查看已有 220 DPI 原图**：路径列于 `intake_profile.md`；需补看指定页时，单次合并页码调用内置渲染（每次 ≤ 3–4 页）：
   ```bash
   python3 "<SKILL_DIR>/scripts/visual_tools.py" render "<pdf_path>" --pages 5,6 --out "<work_dir>/extra_pages" --dpi 220
   ```
   遇到包含 4 个以上密集小面板的复合图，最多调 1 次 `visual_tools.py split <png> --grid 2x2`，严禁连续裁切 3 次以上。
2. **三级数值精度标示**：
   - **原文精确**：表格打印数字、图内标柱数字或正文明确数字（入表记 `primary_obs`）；
   - **【目测估读】**：仅凭坐标轴读出的合理区间（如 `约 0.74–0.77`），入表必须标为 `figure_est` 并附误差区间，严禁编造小数点后三位；
   - **不可读 / 遮挡**：如实保持空缺，严禁填 `0`。
3. 若补核出精确表内数值，更新 `<work_dir>/raw_candidates.json` 并重跑 `clean_engine.py` + `clean_audit.py`，确保所有改动留痕可追溯。

---

## 模式 3｜展开完整算术复核与变更日志明细

当用户要求核查具体换算公式、表内算术自洽复算或逐条变更详情时：
- 按类别分块呈现（每表严格 ≤ 5 列适配窄栏）：
  1. **换算登记总表**：展示本轮实际生效的精确换算公式、系数、有效数字处理与未采用强转的理由；
  2. **科研算术自洽复核明细**：成分占比求和核验、响应面中心点均值 vs 拟合方程常数项、ANOVA 平方和/自由度闭合、变异系数 `CV` 反证、同源跨表单位冲突与 500 倍离群预警（明确注明：所有算术复核均为只读旁证，不改动原始列）；
  3. **重复与冲突判定明细**：分别列出重复录入归档组、保留原行的平行重复试验组、条件不同禁止合并组及双边保留的科学冲突组。

---

## 模式 4｜追加新文献或新表格增量清洗

当用户在已有结果上新增 1 份或多份表格/论文时：
```bash
python3 "<SKILL_DIR>/scripts/clean_intake.py" "<new_file_1>" --out "<prev_work_dir>" --add
python3 "<SKILL_DIR>/scripts/clean_engine.py" --work "<prev_work_dir>" --out "<out_dir>" [--extra-records "<prev_work_dir>/raw_candidates.json"]
python3 "<SKILL_DIR>/scripts/clean_audit.py" --work "<prev_work_dir>" --out "<out_dir>"
```
汇报时突出**差量变化**：新增入账记录数、是否触发跨源同名指标口径冲突、新增的待人工确认项，以及更新后的汇总导出文件。
