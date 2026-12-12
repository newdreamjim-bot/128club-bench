# 128 俱乐部实战基准战绩卡（v2.0.0）

- **协议版本**：`BENCHMARK_PROTOCOL v2.0.0`
- **运行批次**：`benchv2_20261211T115203Z_eb6a65_v2_openai_qwen4-35b-a3b-ud-q4km`（UTC `2026-12-11T11:51:10Z`）
- **128 GiB 门槛核验**：✅ 达标（≥128 GiB）
- **硬件**：MacBook Pro (`Mac17,6`) · Apple M5 Max · **128 GiB** · macOS 26.5.2 (25F84)
- **配置**：`qwen4-35b-a3b-ud-q4km` | `GGUF-UD-Q4_K_M` | `openai` (`llama-server 1.1.1-dev (b13146)`) | thinking=`default` | max_tokens=`2048`

| 维度 | 实测结果 |
|---|---|
| S1 故障定位与最小补丁 | **20/20** (A=`S1_A_GE`, B=`S1_B_FROMISO`) |
| S2 2K→16K 跨文件推理 | **8 → 8 / 8** (Δ=0, 有效配对=2/2) |
| S2 Prefill 秒与衰减 | 1.11s → 8.79s (1.6%) |
| S2 Decode 衰减 (1–64 tok) | N/A |
| S2 原生整段生成 tok/s (2K→16K) | 84.19 → 82.59 (`cold_verified` / `stop`) |
| S2 KV Δ GiB | N/A |
| S3 Agent 2调用+1越权拒绝 | **3/3** (`json_envelope_main`) |
| S4 TTFAT / 有效出字率 | 13.660s (`n=3/3`) / **N/A** (`n=0/3`, scope=`http_warm_request_wall`) |
| 系统峰值 / 128G 余量 (warm_post_load_short_window) | 50.09 GiB / **77.91 GiB** (`短测高余量档 (已加载热窗)`) |
| 综合状态 | `PASS` |

### S4 分题明细（0 = 完整未满分，N/A = 缺测/截断/未知）

| 任务 | 状态 | finish | 通道适配 | token_split 来源 | TTFAT | 有效 tok/s | 原生 gen_tps | wall_scope |
|---|---|---|---|---|---:|---:|---:|---|
| `S1` | `PASS` | `stop` | `separate_channel` | `unavailable` | 1.753s | N/A | 83.77 | `http_warm_request_wall` |
| `S2_A_16K` | `PASS` | `stop` | `separate_channel` | `unavailable` | 13.755s | N/A | 83.12 | `http_warm_request_wall` |
| `S2_B_16K` | `PASS` | `stop` | `separate_channel` | `unavailable` | 13.660s | N/A | 82.06 | `http_warm_request_wall` |

- **公开证据文件**：`raw_logs_v2/benchv2_20261211T115203Z_eb6a65_v2_openai_qwen4-35b-a3b-ud-q4km.json`
- **SHA-256**：`704f95c6fd96e52f24266879765cfcb619ce770cdaea3e2ce4ade3e8645640cc`
