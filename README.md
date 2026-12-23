# paper-data-standardizer（v1.1）｜文献数据清洗与标准化助手

面向玻尔·科学空间（网页端 / macOS & Windows 桌面客户端 / DSH）与 `DeepSeek V4.1 Flash 1214` 的文献数据清洗与标准化 Skill，与 `paper-glance-deep-read`（单篇速览精读）和 `paper-compare-matrix`（多篇横向对比）组成玻尔科学空间文献阅读三件套。

## 核心特性

- **四类科研真实入口全覆盖**：
  - **成表与题录批洗**：原生免依赖读取 `.csv` / `.tsv` / `.xlsx` / `.json` / `.jsonl` / `.bib` / `.ris` / Markdown 表；
  - **原始论文直接抽表清洗**：支持直接上传 1–5 篇中英文 `.pdf` / `.docx` 论文，复用双栏还原、220 DPI 中文三线表原图核验与全页白字注入剥离能力；
  - **表文联合核验**：同时上传脏表格与原论文 PDF，自动回原文核查缺失单位、印错表头与跨源冲突；
  - **纯文本零报错降级**：聊天框直接粘贴文本或无命令行环境下平滑切换至轻量规则分支，诚实声明边界。
- **算归脚本、判归模型（零手算错误）**：
  - 12 级固定优先级确定性清洗引擎（100% Python 3.8+ 纯标准库，零第三方硬依赖）；
  - 全程 `Decimal` 精确十进制算术保尾零；7 维 SI 量纲代数引擎 + 学科常用单位优先白名单 + 大小写严格隔离 + 温差线性缩放防呆 + 缺物性常数显式拒换；
  - 五元组上下文隔离去重（严格区分重复录入、平行重复实验、不同实验条件与科学冲突），二手转引物理隔离。
- **双表隔离 + 多 Sheet Excel + 独立零信任审计**：
  - 同步产出 `stats_ready.csv`（可直接导入 Excel / Origin / Python / R 的干净表）、`cleaned_all.csv`（全量留痕表）、`change_log.csv`（行级规则变更日志）、`review_queue.csv`（阻断项 / 口径提示双档待审清单）、`duplicates.csv` 及纯标准库生成的 `standardized_workbook.xlsx`；
  - 独立审计脚本执行 8 项确定性门禁（含几何量纲倍率验证、幂等复检、原始列只读校验与逐字引文门槛）+ 5 项科研算术自洽探针 + B1–B6 字面直读净增益对照。

## 安装方式

### 方式一：玻尔科学空间网页端（零配置）

1. 进入 **智能体广场 → 我的 Skill → + 添加 Skill**；
2. 上传 `paper-data-standardizer-v1.0.0.zip` 并启用（推荐搭配 `DeepSeek V4.1 Flash 1214` 使用）。

### 方式二：玻尔科学空间桌面客户端（macOS / Windows）

将 `paper-data-standardizer-v1.0.0.zip` 或解压后的 `paper-data-standardizer/` 目录放入本地技能目录（如 `~/.dsh/skills/` 或客户端当前生效技能目录），在输入框键入 `/paper` 即可唤起。

## 常用提问示例

- 清洗已抽取表格：`帮我把这份实验汇总表清洗标准化，统一单位并标出重复和异常，输出可直接统计的表格`
- 清洗原始论文数据：`把这两篇 PDF 里的材料配比、实验性能与模型验证数据抽出来清洗成规范表，并排查原文里的单位或口径矛盾`
- 表文联合核验：`这份 CSV 是之前抽出的实验数据，对照附带的原论文 PDF 核查缺失单位和冲突行`
- 题录去重清洗：`帮我合并去重这几份 BibTeX / RIS / CSV 题录，规范 DOI 与日期并保留网络首发日期`
- 二轮确认重跑：`我核对过原论文了，确认表 6 终凝时间单位应为 min，表 1 氧化物为质量分数 wt%，请按此重跑清洗`

## 目录结构

```text
paper-data-standardizer/
├── SKILL.md                             # 主规范：红线纪律、四入口路由、步数预算与窄栏 6 模块骨架
├── README.md                            # 功能说明与使用方式
├── references/                          # 二轮按需懒加载参考卡
│   ├── deep-audit-modes.md              # 人工裁决重跑、原图核数、完整复算展开与增量追加
│   ├── discipline-cleaning-rules.md     # 理工材料 / 临床医学 / 社科经管专项清洗口径陷阱
│   └── pure-text-fallback.md            # 无脚本纯对话降级规则与 5 步写后自查
├── resources/                           # 可维护 JSON 规则字典（扩充单位/别名无需改代码）
│   ├── rules_catalog.json               # R01–R12 与子规则编号元数据
│   ├── units.json                       # 7 维 SI 量纲表、大小写单位表、学科白名单与拒换清单
│   ├── field_aliases.json               # 中英文列名/指标别名、K 表默认标度优向与物理范围
│   └── missing_and_synonyms.json        # 五类缺失标记、同义词种子与不可合并化学形态模式
├── scripts/                             # Python 3.8+ 纯标准库核心引擎 + 复用解析四件套
│   ├── clean_intake.py                  # 多格式接入（含免依赖 .xlsx/.bib/.ris）、只读快照与体检画像
│   ├── clean_engine.py                  # 12 级确定性清洗引擎、双表分离与多 Sheet Excel 导出
│   ├── clean_audit.py                   # 独立零信任审计（G1–G8）、5 项科研算术探针与 B1–B6 对照
│   ├── paper_triage.py                  # 【复用】论文体检、体裁路由与表格清单
│   ├── sciparse.py                      # 【复用】多栏还原、异常字体检测与白字注入全页剥离
│   ├── visual_tools.py                  # 【复用】220 DPI 三线表原图裁剪与整页渲染
│   └── query.py                         # 【复用】原文定向检索、查表、引文快查与逐字回查
└── tests/
    └── selftest.py                      # L0 自动化单测与 6 类篡改负例验证
```
