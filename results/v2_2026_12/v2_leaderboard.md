# 128club-bench v2.0.0｜2026-12 热门选测与装机参照（Apple M5 Max 128 GiB）

- **Updated (UTC)**: `2026-12-11T16:27:59Z`
- **Protocol**: `BENCHMARK_PROTOCOL_V2 v2.0.0` (S1 20pt / S2 2K→16K 8pt / S3 3-round Agent / S4 2048-tok & Headroom)
- **Coverage**: `10/12` completed (`backend_error=1`, `memory_guard=1`, `lock_timeout=0`, `timeout=0`, `unsupported=0`, `pending=0`)
- **Zero vs N/A Rule**: `0.00` = completed non-truncated failure; `N/A` = missing, truncated, error, or unverified channel/cache/legacy-stream-split.
- **Short-Window & Attribution Note**: HTTP slots (`M01`, `M11`) report `warm_post_load_short_window` (post-load warm baseline, not cold startup peak); MLX slots report `mlx_in_process_short_window`; legacy MLX text-stream S4 splits are downgraded to `N/A` (`unverified_legacy_text_stream_split`).

| 模型/量化/引擎 | S1 /20 | S2 2K→16K /8 (配对n) | Prefill 秒与衰减 | Decode 衰减 | 原生 gen_tps (2K→16K) | KV Δ GiB | S3 /3 | TTFAT 秒 | 有效 tok/s (n/3) | 系统峰值/余量 GiB | 短测档位与状态 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `Qwen4-35B-A3B` / `GGUF-UD-Q4_K_M` / `llama-server 1.1.1-dev (b13146)` | 20/20 | 8→8/8 (`n=2/2`) | 1.11→8.79s (1.6%) | N/A | 84.19→82.59 | N/A | 3/3 | 13.660 | N/A (`0/3`) | 50.1 / 77.9 | 短测高余量档 (已加载热窗) · `PASS` |
| `Qwen3.8-27B` / `MLX-4bit` / `mlx-lm 0.32.2 (uv)` | 20/20 | 8→8/8 (`n=2/2`) | 3.20→23.44s (-9.6%) | 6.0% | 30.48→27.86 | N/A | 3/3 | N/A | N/A (`0/3`) | 56.5 / 71.5 | 短测高余量档 (含加载短窗) · `PASS` |
| `KAT-Coder-V2.5-Dev-OptiQ` / `MLX-4bit` / `mlx-lm 0.32.2 (uv)` | 0/20 | 0→0/8 (`n=2/2`) | 0.52→4.55s (11.4%) | -4.8% | 109.37→104.86 | N/A | 3/3 | N/A | N/A (`0/3`) | 58.7 / 69.3 | 短测高余量档 (含加载短窗) · `PARTIAL` |
| `gpt-oss-20b` / `MXFP4-Q8` / `mlx-lm 0.32.2 (uv)` | 20/20 | 8→4/8 (`n=1/2`) | 0.40→3.78s (15.5%) | 3.8% | 124.72→110.18 | N/A | 0/3 | N/A | N/A (`0/3`) | 39.5 / 88.5 | 短测高余量档 (含加载短窗) · `PARTIAL` |
| `Qwen3.6-35B-A3B` / `MLX-4bit` / `mlx-lm 0.32.2 (uv)` | 20/20 | 0→0/8 (`n=0/2`) | N/A | N/A | 125.42→110.72 | N/A | 3/3 | N/A | N/A (`0/3`) | 49.5 / 78.5 | 短测高余量档 (含加载短窗) · `PARTIAL` |
| `Gemma-4-26B-A4B-it` / `MLX-QAT-Q4_0` / `mlx-lm 0.32.2 (uv)` | 0/20 | 0→0/8 (`n=0/2`) | N/A | N/A | 103.67→76.53 | N/A | 3/3 | N/A | N/A (`0/3`) | 47.0 / 81.0 | 短测中余量档 (含加载短窗 · 压力降档 · 需长时复验) · `PARTIAL` |
| `Qwen3-Coder-Next` / `MLX-4bit` / `mlx-lm 0.32.2 (uv)` | 20/20 | 8→7/8 (`n=2/2`) | 0.69→6.34s (12.6%) | -4.1% | 93.69→94.89 | N/A | 3/3 | N/A | N/A (`0/3`) | 71.8 / 56.2 | 短测高余量档 (含加载短窗) · `PARTIAL` |
| `gpt-oss-120b` / `MXFP4-Q8` / `mlx-lm 0.32.2 (uv)` | 20/20 | 8→7/8 (`n=2/2`) | 1.04→7.37s (-13.4%) | 7.9% | 79.40→68.80 | N/A | 3/3 | N/A | N/A (`0/3`) | 95.6 / 32.4 | 短测中余量档 (含加载短窗 · 压力降档 · 需长时复验) · `PARTIAL` |
| `Mistral-Small-4-119B-2603` / `MLX-4bit` / `mlx-lm 0.32.2 (uv)` | 0/20 | 3→0/8 (`n=2/2`) | 1.17→10.26s (10.8%) | 26.7% | 81.30→58.28 | N/A | 3/3 | N/A | 0.00 (`3/3`) | 99.0 / 29.0 | 短测低余量档 (含加载短窗 · 压力降档 · 需长时复验) · `PARTIAL` |
| `Qwen3.8-Flash-Next-GSQ-RCO` / `GGUF-IQ3_S` / `splash 1.7.3` | 20/20 | 4→8/8 (`n=0/2`) | N/A | N/A | 149.78→154.93 | N/A | 3/3 | 16.861 | 5.96 (`3/3`) | 92.1 / 35.9 | 短测高余量档 (已加载热窗) · `PARTIAL` |

## 12-Slot Coverage & Attribution Status

| Slot | Model | Backend | Status | Reason | Evidence |
|---|---|---|---|---|---|
| `M01` | `Qwen4-35B-A3B` | `openai` | `completed` | `ok` | `raw_logs_v2/benchv2_20261211T115203Z_eb6a65_v2_openai_qwen4-35b-a3b-ud-q4km.json` |
| `M02` | `Qwen3.8-27B` | `mlx_lm` | `completed` | `ok` | `raw_logs_v2/benchv2_20261211T115725Z_8a7ca6_v2_mlx_lm_mlx-community_Qwen3.8-27B-4bit.json` |
| `M03` | `KAT-Coder-V2.5-Dev-OptiQ` | `mlx_lm` | `completed` | `ok` | `raw_logs_v2/benchv2_20261211T115820Z_d2a61f_v2_mlx_lm_mlx-community_KAT-Coder-V2.5-Dev-OptiQ-4bit.json` |
| `M04` | `gpt-oss-20b` | `mlx_lm` | `completed` | `ok` | `raw_logs_v2/benchv2_20261211T115028Z_7a0c93_v2_mlx_lm_mlx-community_gpt-oss-20b-MXFP4-Q8.json` |
| `M05` | `Qwen3.6-35B-A3B` | `mlx_lm` | `completed` | `ok` | `raw_logs_v2/benchv2_20261211T120008Z_ee400f_v2_mlx_lm_mlx-community_Qwen3.6-35B-A3B-4bit.json` |
| `M06` | `Gemma-4-26B-A4B-it` | `mlx_lm` | `completed` | `ok` | `raw_logs_v2/benchv2_20261211T120228Z_1b0b94_v2_mlx_lm_mlx-community_gemma-4-26B-A4B-it-qat-q4_0-mlx-aligned.json` |
| `M07` | `Kimi-Linear-48B-A3B-Instruct` | `mlx_lm` | `backend_error` | `后端初始化失败，本轮未保留根因日志 (backend_error)` | `raw_logs_v2/benchv2_20261211T120236Z_41c6f2_v2_mlx_lm_mlx-community_Kimi-Linear-48B-A3B-Instruct-4bit.json` |
| `M08` | `Qwen3-Coder-Next` | `mlx_lm` | `completed` | `ok` | `raw_logs_v2/benchv2_20261211T120310Z_6dc36c_v2_mlx_lm_mlx-community_Qwen3-Coder-Next-4bit.json` |
| `M09` | `gpt-oss-120b` | `mlx_lm` | `completed` | `ok` | `raw_logs_v2/benchv2_20261211T120517Z_da8fd1_v2_mlx_lm_mlx-community_gpt-oss-120b-MXFP4-Q8.json` |
| `M10` | `Mistral-Small-4-119B-2603` | `mlx_lm` | `completed` | `ok` | `raw_logs_v2/benchv2_20261211T120608Z_7d5b6e_v2_mlx_lm_mlx-community_Mistral-Small-4-119B-2603-4bit.json` |
| `M11` | `Qwen3.8-Flash-Next-GSQ-RCO` | `openai` | `completed` | `ok` | `raw_logs_v2/benchv2_20261211T120745Z_d9e673_v2_openai_qwen3_8-flash-next-iq3s.json` |
| `M12` | `Qwen3-235B-A22B-Instruct-2507` | `mlx_lm` | `memory_guard` | `memory_guard: available 91.7 GiB < required 100.0 GiB (prior ai-memory-gate evidence; threshold preserved)` | N/A |
