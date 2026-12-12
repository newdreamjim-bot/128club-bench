# 128 Club · Apple M5 Max 128 GiB Local LLM Benchmark Leaderboard

- **Updated (UTC)**: `2026-12-11T01:40:00Z`
- **Hardware Baseline**: `Apple M5 Max` · `128 GiB` Unified Memory · `macOS 26.5.2 (25F84)`
- **Progress**: `12` completed / `0` skipped / `0` failed / `0` pending (Total: `12`)
- **Historical Baseline Protocol**: `BENCHMARK_PROTOCOL v1.0.0`（T1 Coding / T2 5,931-char Chinese Long-Context [6,081 chars w/ questions] / T3 Multi-Turn Strict JSON，`temp=0.0, top_p=1.0, seed=42, max_tokens=512`）。新版 `bench128.py` 跑批写入 `protocol_version="1.1.0"`，未来新提交按 `protocol_version` 分组展示，**不与历史 `v1.0.0` 基线混榜**。
- **Independent Verification**: Run `shasum -a 256 -c results/SHA256SUMS.txt` and `python3 -B verify_results.py` in `repo_128club_bench/` to recompute and cell-check all 12 rows from `results/evidence/*.evidence.json`.

## Completed Benchmark Results

| # | Tier | Model | Quant | Runtime | Avg Gen (tok/s) | T1 Gen | T2 Prefill | T2 Hits | T3 JSON | Model Peak (GB) | System Peak (GiB) | Status | Public Evidence SHA-256 (12) | Internal Raw SHA-256 (12) |
|---:|---|---|---|---|---:|---:|---:|---:|---|---:|---:|---|---|---|
| 10 | T4-100B+MoE | `Qwen3.8-Flash-Next-GSQ-RCO-abliterated` | `IQ3_S` | `splash 1.7.3` | **141.3** | 114.85 | 2564.5 | 3/3 | PASS | N/A (out-of-process) | 92.919 | `PARTIAL` | `436ca2e11046` | `55a5ce957094` |
| 1 | T1-Lightweight | `Qwen3-8B` | `MLX-4bit` | `mlx-lm 0.31.3` | **105.75** | 110.51 | 2972.71 | 3/3 | PARTIAL | 5.963 | 42.911 | `PARTIAL` | `390032721ab4` | `d35a8272a610` |
| 2 | T1-Lightweight | `Gemma-3-12B-it` | `MLX-4bit` | `mlx-lm 0.31.3` | **66.63** | 66.95 | 1715.33 | 3/3 | PASS | 9.111 | 47.445 | `PASS` | `51e6ce7423be` | `9113de5bc9f6` |
| 3 | T2-Mainstream | `Qwen3-14B` | `MLX-4bit` | `mlx-lm 0.31.3` | **60.42** | 62.43 | 1873.74 | 3/3 | PARTIAL | 9.7 | 48.051 | `PARTIAL` | `ea3e55b20b2a` | `f986831d09c8` |
| 7 | T2.5-MidMoE | `Qwen3-30B-A3B-Instruct-2507` | `MLX-4bit` | `mlx-lm 0.31.3` | **144.03** | 149.97 | 4379.89 | 3/3 | PASS | 18.325 | 55.787 | `PASS` | `70d38f884606` | `a11a11771645` |
| 4 | T2-Mainstream | `Qwen3-32B` | `MLX-4bit` | `mlx-lm 0.31.3` | **27.22** | 27.89 | 734.04 | 3/3 | PARTIAL | 20.342 | 58.227 | `PARTIAL` | `38c7d9a1cd99` | `1c9613226906` |
| 5 | T2-Mainstream | `Qwen2.5-Coder-32B-Instruct` | `MLX-4bit` | `mlx-lm 0.31.3` | **27.97** | 28.33 | 648.3 | 3/3 | PASS | 20.436 | 59.314 | `PASS` | `9ff16cefca40` | `f8b53115634a` |
| 6 | T2-Mainstream | `DeepSeek-R1-Distill-Qwen-32B` | `MLX-4bit` | `mlx-lm 0.31.3` | **27.65** | 28.33 | 712.93 | 3/3 | PARTIAL | 20.436 | 58.903 | `PARTIAL` | `3dfbdf03e85f` | `26f31c71347f` |
| 9 | T3-70B-SweetSpot | `Llama-3.3-70B-Instruct` | `MLX-4bit` | `mlx-lm 0.31.3` | **13.38** | 13.44 | 314.13 | 3/3 | PASS | 41.972 | 86.84 | `PASS` | `7d34b90bd728` | `47c2a523113c` |
| 12 | T4-128G-Specialized | `DeepSeek-R1-Distill-Llama-70B` | `MLX-4bit` | `mlx-lm 0.31.3` | **13.42** | 13.56 | 293.3 | 0/3 | PARTIAL | 40.229 | 70.713 | `PARTIAL` | `f9a6ce92cb33` | `2369d0b3943e` |
| 8 | T3-70B-SweetSpot | `Qwen2.5-72B-Instruct` | `MLX-4bit` | `mlx-lm 0.31.3` | **12.5** | 12.61 | 285.91 | 3/3 | PASS | 43.117 | 78.001 | `PASS` | `92a2abcdc28d` | `2decf1c73cf3` |
| 11 | T4-100B+MoE | `Qwen3-235B-A22B-Instruct-2507` | `MLX-3bit` | `mlx-lm 0.31.3` | **35.96** | 36.48 | 668.66 | 3/3 | PASS | 104.718 | 114.315 | `PASS` | `2921bd32dd97` | `3ffd986ebefc` |

> **两套哈希身份说明**：`Public Evidence SHA-256` 对应公开仓 `results/evidence/*.evidence.json`（经白名单脱敏，不含原始模型输出与未过滤服务端字典，可直接由 `results/SHA256SUMS.txt` 校验并逐格复算整表）；`Internal Raw SHA-256` 为本机私有归档 `raw_logs/*.json` 的冻结溯源锚点，两者严格区分、绝不混用。

### 内存口径与单位说明（Memory Accounting & Units）

- **`Model Peak (GB)`（十进制 GB，`1e9` 字节）**：仅对 `mlx_lm` 子进程展示 **MLX 子进程自报峰值**（`peak_mem_scope=mlx_metal_peak`）。经核实 `mlx-lm 0.31.3` 源码（`generate.py`）将峰值字节除以 `1e9` 输出十进制 GB，故本列明确保留十进制 **GB** 单位，不误标为 GiB（例如 `104.718 GB ≈ 97.526 GiB`）。
- **`System Peak (GiB)`（二进制 GiB，`1024^3` 字节）**：所有后端均由 macOS `vm_stat`（`active + wired + compressor` 估算系统内存峰值，采样间隔约 `0.5s`）按 `1024^3` 换算实采，含 OS + 后台常驻 + 模型权重/KV Cache。
- **Row #10 外部 HTTP 服务端字段重映射说明（`splash 1.7.3`）**：Row #10 模型权重约为 `79 GB` 权重估算（`IQ3_S` GGUF）。历史 v1.0 原始日志中 `summary.peak_mem_gb = 3.086 GiB` 仅代表 `splash` 服务进程树 CPU RSS（不含 Metal 统一内存权重分配），同一日志实测 `vm_stat` 估算系统内存峰值为 **`92.919 GiB`**。公开表按 `resolve_memory_footprint` 规则显式将 `Model Peak (GB)` 重映射为 `N/A (out-of-process)`（CSV 留空），统一以 `System Peak (GiB) = 92.919` 为准。

### Row #10 两次运行观测与历史 v1.0 日志口径说明

- **Row #10 两次本地运行诚实披露**：同服务别名（`qwen3.8-flash-next-iq3s`）与 `max_tokens=512` 下，本地存在两次原始日志记录——初试批次 `124714Z`（三任务观测到 `reasoning_tokens=0`，`154.33 tok/s`，`PASS`，System Peak `93.719 GiB`）与 12 模型统一批跑正式入榜批次 `125832Z`（T1 观测到 `reasoning_tokens=512`，`141.30 tok/s`，`PARTIAL`，System Peak `92.919 GiB`）。两份原始日志的 `run_config` 均未记录服务端 thinking 开关配置，故此处仅如实陈述观测到的 `reasoning_tokens` 差异，不做未经留证的配置归因；正式榜单严格采用完整 12 模型统一批跑批次（`125832Z`），绝不挑高分替换。
- **历史 v1.0 日志计时字段披露**：本批 12 份历史原始日志由 v1.0 脚本采集并保持原样冻结——其中 11 份 `mlx_lm` 旧日志将 `backend_prefill_ms` 记入了 `ttft_ms` 且 `finish_reason` 固定为 `"stop"`；Row #10 Flash T1 正文为空时将总耗时 `4631.85 ms` 记为了 `ttft_ms`。公开证据已显式标为 `v1_legacy_ttft_ms` 与 `historical_v1_raw_log: true`，新版 `bench128.py`（`protocol_version="1.1.0"`）已全面拆清并修复。

### 思考型模型（Qwen3 / DeepSeek-R1 / Qwen3.8-Flash-Next）实测现象说明

> **诚实口径声明**：上表所有 `PASS` / `PARTIAL`、`T2 Hits` 与 `T3 JSON` 状态均 **100% 忠实保留原始实测结果**，绝不事后改卷提分。

- **T1 代码生成（6 款模型 `PARTIAL`）**：在统一 `max_tokens=512` 下，6 款模型全部在思考链中耗尽 512 token 预算，未输出最终 `def merge_rate_windows`（`Qwen3-8B/14B/32B` 的 `<think>` 未闭合；`DeepSeek-R1-Distill-Qwen-32B` 与 `DeepSeek-R1-Distill-Llama-70B` 思考文本截断；`Qwen3.8-Flash-Next` 在 `splash` 下 `reasoning_tokens=512/512` 耗尽，正式正文为空）。
- **T3 严格 JSON（5 款 `mlx_lm` 模型 `PARTIAL`，`Qwen3.8-Flash-Next` `PASS`）**：
  - `Qwen3.8-Flash-Next`（`splash 1.7.3`）：服务端将思考（`reasoning_tokens=284`）与正式输出分离，总耗 `345/512` token，最终输出干净裸 JSON，故 `T3 PASS`；
  - `DeepSeek-R1-Distill-Qwen-32B`（`383 tok`）：`</think>` 后输出了字段合规的 JSON（`t3_schema_ok=True`），仅因前置思考链与 Markdown 围栏未过严格裸 JSON 检查；
  - `Qwen3-8B`（`428 tok`）与 `Qwen3-32B`（`370 tok`）：`</think>` 后输出了可解析 JSON，但除前置 `<think>`（及 `Qwen3-32B` 的围栏）外，英文 `risk_note` 分别长 37 / 55 字符超过 `≤30` 字符上限；
  - `Qwen3-14B`（`512 tok`）：`</think>` 后在 `"risk_note": "` 处被 512 token 上限截断；`DeepSeek-R1-Distill-Llama-70B`（`512 tok`）全程英文思考耗尽预算未输出 JSON。
- **`DeepSeek-R1-Distill-Llama-70B` T2 中文长文 `0/3` 实证**：在 `5,931` 字符中文巡检纪要（含问题 `6,081` 字符）后仅生成 139 tokens，立即闭合 `</think>` 并以英文通用助手腔回复，未回答末尾 3 个中文问题（`0/3`）；同为 70B 级别的 `Llama-3.3-70B-Instruct` 与 `Qwen2.5-72B-Instruct` 在相同输入下均为 `3/3 PASS`。
- **可测试的缓解选项（Testable Mitigation Options）**：针对上述实测现象，在严格 JSON / 工具调用 / 固定预算代码场景中可进行对照测试的缓解选项包括：① 采用支持 `reasoning_content` 通道分离的服务端；② 在支持关闭思考模式的模型上测试关闭思考（如 `enable_thinking=False` / `/no_think`）；③ 调高 `max_tokens` 预算做对照实测。

## Full 12-Model Queue Status

| Order | Slot | Model | Repo ID | Est. Weights (GB) | Status | Note |
|---:|---:|---|---|---:|---|---|
| 1 | 10 | Qwen3.8-Flash-Next-GSQ-RCO-abliterated | `SC117/Qwen3.8-Flash-Next-GSQ-RCO-abliterated-GGUF:IQ3_S` | ~79.0 | `completed` | ready |
| 2 | 1 | Qwen3-8B | `mlx-community/Qwen3-8B-4bit` | ~4.31 | `completed` | ready |
| 3 | 2 | Gemma-3-12B-it | `mlx-community/gemma-3-12b-it-4bit` | ~7.51 | `completed` | ready |
| 4 | 3 | Qwen3-14B | `mlx-community/Qwen3-14B-4bit` | ~7.75 | `completed` | ready |
| 5 | 7 | Qwen3-30B-A3B-Instruct-2507 | `mlx-community/Qwen3-30B-A3B-Instruct-2507-4bit` | ~16.02 | `completed` | ready |
| 6 | 4 | Qwen3-32B | `mlx-community/Qwen3-32B-4bit` | ~17.18 | `completed` | ready |
| 7 | 5 | Qwen2.5-Coder-32B-Instruct | `mlx-community/Qwen2.5-Coder-32B-Instruct-4bit` | ~17.18 | `completed` | ready |
| 8 | 6 | DeepSeek-R1-Distill-Qwen-32B | `mlx-community/DeepSeek-R1-Distill-Qwen-32B-4bit` | ~17.18 | `completed` | ready |
| 9 | 9 | Llama-3.3-70B-Instruct | `mlx-community/Llama-3.3-70B-Instruct-4bit` | ~36.98 | `completed` | ready |
| 10 | 12 | DeepSeek-R1-Distill-Llama-70B | `mlx-community/DeepSeek-R1-Distill-Llama-70B-4bit` | ~36.98 | `completed` | ready |
| 11 | 8 | Qwen2.5-72B-Instruct | `mlx-community/Qwen2.5-72B-Instruct-4bit` | ~38.1 | `completed` | ready |
| 12 | 11 | Qwen3-235B-A22B-Instruct-2507 | `mlx-community/Qwen3-235B-A22B-Instruct-2507-3bit` | ~95.81 | `completed` | ready |
