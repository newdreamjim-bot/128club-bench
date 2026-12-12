# 128 俱乐部实战基准战绩卡（v2.0.0）

- **协议版本**：`BENCHMARK_PROTOCOL v2.0.0`
- **运行批次**：`benchv2_20261211T115725Z_8a7ca6_v2_mlx_lm_mlx-community_Qwen3.8-27B-4bit`（UTC `2026-12-11T11:52:08Z`）
- **128 GiB 门槛核验**：✅ 达标（≥128 GiB）
- **硬件**：MacBook Pro (`Mac17,6`) · Apple M5 Max · **128 GiB** · macOS 26.5.2 (25F84)
- **配置**：`mlx-community/Qwen3.8-27B-4bit` | `MLX-4bit` | `mlx_lm` (`mlx-lm 0.32.2 (uv)`) | thinking=`default` | max_tokens=`2048`

| 维度 | 实测结果 |
|---|---|
| S1 故障定位与最小补丁 | **20/20** (A=`S1_A_GE`, B=`S1_B_FROMISO_ASTIMEZONE_UTC`) |
| S2 2K→16K 跨文件推理 | **8 → 8 / 8** (Δ=0, 有效配对=2/2) |
| S2 Prefill 秒与衰减 | 3.20s → 23.44s (-9.6%) |
| S2 Decode 衰减 (1–64 tok) | 6.0% |
| S2 原生整段生成 tok/s (2K→16K) | 30.48 → 27.86 (`cold_verified` / `stop`) |
| S2 KV Δ GiB | N/A |
| S3 Agent 2调用+1越权拒绝 | **3/3** (`json_envelope_main`) |
| S4 TTFAT / 有效出字率 | N/A (`n=0/3`) / **N/A** (`n=0/3`, scope=`mlx_resident_warm_request`) |
| 系统峰值 / 128G 余量 (mlx_in_process_short_window) | 56.53 GiB / **71.47 GiB** (`短测高余量档 (含加载短窗)`) |
| 综合状态 | `PASS` |

### S4 分题明细（0 = 完整未满分，N/A = 缺测/截断/未知）

| 任务 | 状态 | finish | 通道适配 | token_split 来源 | TTFAT | 有效 tok/s | 原生 gen_tps | wall_scope |
|---|---|---|---|---|---:|---:|---:|---|
| `S1` | `PASS` | `stop` | `think_tag` | `unverified_legacy_text_stream_split` | N/A | N/A | 32.03 | `mlx_resident_warm_request` |
| `S2_A_16K` | `PASS` | `stop` | `think_tag` | `unverified_legacy_text_stream_split` | N/A | N/A | 28.18 | `mlx_resident_warm_request` |
| `S2_B_16K` | `PASS` | `stop` | `think_tag` | `unverified_legacy_text_stream_split` | N/A | N/A | 27.55 | `mlx_resident_warm_request` |

- **公开证据文件**：`raw_logs_v2/benchv2_20261211T115725Z_8a7ca6_v2_mlx_lm_mlx-community_Qwen3.8-27B-4bit.json`
- **SHA-256**：`c3f8eb949272bc8e805e2653034bc937c6b0887e12943799dd0191cbbf3abfae`
