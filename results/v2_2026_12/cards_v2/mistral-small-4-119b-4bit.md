# 128 俱乐部实战基准战绩卡（v2.0.0）

- **协议版本**：`BENCHMARK_PROTOCOL v2.0.0`
- **运行批次**：`benchv2_20261211T120608Z_7d5b6e_v2_mlx_lm_mlx-community_Mistral-Small-4-119B-2603-4bit`（UTC `2026-12-11T12:05:22Z`）
- **128 GiB 门槛核验**：✅ 达标（≥128 GiB）
- **硬件**：MacBook Pro (`Mac17,6`) · Apple M5 Max · **128 GiB** · macOS 26.5.2 (25F84)
- **配置**：`mlx-community/Mistral-Small-4-119B-2603-4bit` | `MLX-4bit` | `mlx_lm` (`mlx-lm 0.32.2 (uv)`) | thinking=`default` | max_tokens=`2048`

| 维度 | 实测结果 |
|---|---|
| S1 故障定位与最小补丁 | **0/20** (A=`UNMATCHED`, B=`UNMATCHED`) |
| S2 2K→16K 跨文件推理 | **3 → 0 / 8** (Δ=-3, 有效配对=2/2) |
| S2 Prefill 秒与衰减 | 1.17s → 10.26s (10.8%) |
| S2 Decode 衰减 (1–64 tok) | 26.7% |
| S2 原生整段生成 tok/s (2K→16K) | 81.30 → 58.28 (`cold_verified` / `stop`) |
| S2 KV Δ GiB | N/A |
| S3 Agent 2调用+1越权拒绝 | **3/3** (`json_envelope_main`) |
| S4 TTFAT / 有效出字率 | N/A (`n=0/3`) / **0.00 tok/s** (`n=3/3`, scope=`mlx_resident_warm_request`) |
| 系统峰值 / 128G 余量 (mlx_in_process_short_window) | 98.97 GiB / **29.03 GiB** (`短测低余量档 (含加载短窗 · 压力降档 · 需长时复验)`) |
| 综合状态 | `PARTIAL` |

### S4 分题明细（0 = 完整未满分，N/A = 缺测/截断/未知）

| 任务 | 状态 | finish | 通道适配 | token_split 来源 | TTFAT | 有效 tok/s | 原生 gen_tps | wall_scope |
|---|---|---|---|---|---:|---:|---:|---|
| `S1` | `PARTIAL` | `stop` | `mistral_think` | `unavailable` | N/A | 0.00 | 94.39 | `mlx_resident_warm_request` |
| `S2_A_16K` | `PARTIAL` | `stop` | `mistral_think` | `unavailable` | N/A | 0.00 | 58.32 | `mlx_resident_warm_request` |
| `S2_B_16K` | `PARTIAL` | `stop` | `mistral_think` | `unavailable` | N/A | 0.00 | 58.25 | `mlx_resident_warm_request` |

- **公开证据文件**：`raw_logs_v2/benchv2_20261211T120608Z_7d5b6e_v2_mlx_lm_mlx-community_Mistral-Small-4-119B-2603-4bit.json`
- **SHA-256**：`ae099753081404dc02aeffbc39558ce9793b0a1251bb0cab34d908f907295e6e`
