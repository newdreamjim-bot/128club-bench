# 128 俱乐部实战基准战绩卡（v2.0.0）

- **协议版本**：`BENCHMARK_PROTOCOL v2.0.0`
- **运行批次**：`benchv2_20261211T120745Z_d9e673_v2_openai_qwen3_8-flash-next-iq3s`（UTC `2026-12-11T12:06:22Z`）
- **128 GiB 门槛核验**：✅ 达标（≥128 GiB）
- **硬件**：MacBook Pro (`Mac17,6`) · Apple M5 Max · **128 GiB** · macOS 26.5.2 (25F84)
- **配置**：`qwen3_8-flash-next-iq3s` | `GGUF-IQ3_S` | `openai` (`splash 1.7.3`) | thinking=`default` | max_tokens=`2048`

| 维度 | 实测结果 |
|---|---|
| S1 故障定位与最小补丁 | **20/20** (A=`S1_A_GE`, B=`S1_B_FROMISO_ASTIMEZONE_UTC`) |
| S2 2K→16K 跨文件推理 | **4 → 8 / 8** (Δ=4, 有效配对=0/2) |
| S2 Prefill 秒与衰减 | N/A |
| S2 Decode 衰减 (1–64 tok) | N/A |
| S2 原生整段生成 tok/s (2K→16K) | 149.78 → 154.93 (`cache_hit` / `length,stop`) |
| S2 KV Δ GiB | N/A |
| S3 Agent 2调用+1越权拒绝 | **3/3** (`json_envelope_main`) |
| S4 TTFAT / 有效出字率 | 16.861s (`n=3/3`) / **5.96 tok/s** (`n=3/3`, scope=`http_warm_request_wall`) |
| 系统峰值 / 128G 余量 (warm_post_load_short_window) | 92.09 GiB / **35.91 GiB** (`短测高余量档 (已加载热窗)`) |
| 综合状态 | `PARTIAL` |

### S4 分题明细（0 = 完整未满分，N/A = 缺测/截断/未知）

| 任务 | 状态 | finish | 通道适配 | token_split 来源 | TTFAT | 有效 tok/s | 原生 gen_tps | wall_scope |
|---|---|---|---|---|---:|---:|---:|---|
| `S1` | `PASS` | `stop` | `separate_channel` | `backend_usage_split` | 11.737s | 4.04 | 126.29 | `http_warm_request_wall` |
| `S2_A_16K` | `PASS` | `stop` | `separate_channel` | `backend_usage_split` | 16.861s | 6.72 | 151.10 | `http_warm_request_wall` |
| `S2_B_16K` | `PASS` | `stop` | `separate_channel` | `backend_usage_split` | 19.113s | 5.96 | 158.76 | `http_warm_request_wall` |

- **公开证据文件**：`raw_logs_v2/benchv2_20261211T120745Z_d9e673_v2_openai_qwen3_8-flash-next-iq3s.json`
- **SHA-256**：`d954a2a5785b54aec12fff26a7922067d503cfd86587bdd101ade65f0fa72717`
