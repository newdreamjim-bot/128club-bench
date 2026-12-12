# 128 俱乐部实战基准战绩卡（v2.0.0）

- **协议版本**：`BENCHMARK_PROTOCOL v2.0.0`
- **运行批次**：`benchv2_20261211T120236Z_41c6f2_v2_mlx_lm_mlx-community_Kimi-Linear-48B-A3B-Instruct-4bit`（UTC `2026-12-11T12:02:33Z`）
- **128 GiB 门槛核验**：✅ 达标（≥128 GiB）
- **硬件**：MacBook Pro (`Mac17,6`) · Apple M5 Max · **128 GiB** · macOS 26.5.2 (25F84)
- **配置**：`mlx-community/Kimi-Linear-48B-A3B-Instruct-4bit` | `MLX-4bit` | `mlx_lm` (`mlx-lm 0.32.2 (uv)`) | thinking=`default` | max_tokens=`2048`

| 维度 | 实测结果 |
|---|---|
| S1 故障定位与最小补丁 | **0/20** (A=`UNMATCHED`, B=`UNMATCHED`) |
| S2 2K→16K 跨文件推理 | **0 → 0 / 8** (Δ=0, 有效配对=0/2) |
| S2 Prefill 秒与衰减 | N/A |
| S2 Decode 衰减 (1–64 tok) | N/A |
| S2 原生整段生成 tok/s (2K→16K) | N/A → N/A (`unknown` / `error`) |
| S2 KV Δ GiB | N/A |
| S3 Agent 2调用+1越权拒绝 | **0/3** (`json_envelope_main`) |
| S4 TTFAT / 有效出字率 | N/A (`n=0/3`) / **N/A** (`n=0/3`, scope=`unavailable`) |
| 系统峰值 / 128G 余量 (mlx_in_process_short_window) | 44.96 GiB / **83.04 GiB** (`N/A (未完成，不作常驻推荐)`) |
| 综合状态 | `FAIL` |

### S4 分题明细（0 = 完整未满分，N/A = 缺测/截断/未知）

| 任务 | 状态 | finish | 通道适配 | token_split 来源 | TTFAT | 有效 tok/s | 原生 gen_tps | wall_scope |
|---|---|---|---|---|---:|---:|---:|---|
| `S1` | `ERROR` | `None` | `None` | `unavailable` | N/A | N/A | N/A | `None` |
| `S2_A_16K` | `ERROR` | `None` | `None` | `unavailable` | N/A | N/A | N/A | `None` |
| `S2_B_16K` | `ERROR` | `None` | `None` | `unavailable` | N/A | N/A | N/A | `None` |

- **公开证据文件**：`raw_logs_v2/benchv2_20261211T120236Z_41c6f2_v2_mlx_lm_mlx-community_Kimi-Linear-48B-A3B-Instruct-4bit.json`
- **SHA-256**：`1945fe6ba00150536a78811db999f9d39dbabed8f8e9dfbb1b32b51b0f697885`
