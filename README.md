<p align="left">
  <a href="https://newdreamjim-bot.github.io/128club-brand-kit/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://newdreamjim-bot.github.io/128club-brand-kit/assets/128club-lockup-horizontal-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="https://newdreamjim-bot.github.io/128club-brand-kit/assets/128club-lockup-horizontal-light.svg" />
      <img alt="128 Club" src="https://newdreamjim-bot.github.io/128club-brand-kit/assets/128club-lockup-horizontal-light.svg" width="320" />
    </picture>
  </a>
</p>

# 128club-bench

**128 俱乐部真机验牌 × 本地大模型公开基准工具（Apple Silicon 128 GiB+ Unified Memory Benchmark）**

Single-file, zero-dependency (PEP 723, Python 3.11+ stdlib only) benchmark & sanitized hardware verification script for Apple Silicon Macs (and comparison machines).

## Key Guarantees

- **Zero-PII Hardware Collection (`--verify-only`)**: Queries **only** non-identifying read-only macOS `sysctl` and `sw_vers` fields (never `system_profiler` or `ioreg`), strictly excluding serial numbers, hardware UUIDs, UDIDs, usernames, hostnames, and IPs. Target runtime `≤3s` (each hardware command capped at `15s` timeout). Produces **only 3 visible files** (zero `.lock` leftovers).
- **Strict Shareable Whitelist, Free-Text Scrubbing & Symlink-Safe Atomic I/O**:
  - Scrubs emails, phone numbers, credentialed URLs, local paths, Bearer/API keys, UUIDs, and IPs from all free-text fields (`--model`, `--model-alias`, `--runtime-label`, `--quant`, cards, CSV, JSON, and derived filenames). When `--model` is a local path without `--model-alias`, shareable outputs redact it to `local-model-redacted` (never leaking raw filenames or directory segments).
  - Enforces loopback-only HTTP endpoints by default (`--allow-remote-endpoint` required for remote hosts; API keys via `--api-key-env`).
  - Uses `dir_fd` + `O_NOFOLLOW` + `O_EXCL` exclusive log reservation + single-file `fsync`/`os.replace` atomic replacement (multi-file commits are sequential; use a dedicated `--out-dir` per concurrent run).
- **Protocol Version Separation**: `bench128.py` defaults to **`--suite v2` (`protocol_version = "2.0.0"`, S1–S4)**. Pass **`--suite v1`** to run the legacy **`protocol_version = "1.1.0"`** suite (AST T1 check, unclosed `<think>` exclusion on T2, unique-key & recursion-safe T3, strict HTTP abort `FAIL` + non-zero exit). The frozen 12-model Apple M5 Max v1 baseline retains **`protocol_version = "1.0.0"`**; results are grouped by `protocol_version` and never mixed on one leaderboard.
- **Independently Verifiable Public Evidence**:
  - **v2.0.0 (2026-12 12-Slot Snapshot)**: Published in `results/v2_2026_12/` (`10/12` completed, `1` backend_error, `1` memory_guard) with `v2_manifest.sha256` and closed-schema verification via `verify_results.py --v2-dir results/v2_2026_12`.
  - **v1.0.0 (Historical 12-Model Baseline)**: Preserved byte-for-byte in `results/evidence/*.evidence.json`, `results/SHA256SUMS.txt`, and verified via `verify_results.py` (all 31 CSV columns and 15 Markdown columns × 12 rows cell-by-cell).

## Quick Start & Reproducible Backend Setup

> **Serial Execution Advisory**: Always run one local model at a time (no concurrent heavy model loads) so unified memory measurements and throughput are not distorted or OOM-killed.
>
> **Reproducibility Scope & Multi-Turn Prompt Note**: Same-hardware, same-backend-version, same-quantization runs are reproducible with `temp=0.0, top_p=1.0, seed=42`. Under default `--suite v2`, MLX uses a persistent native `mlx_lm` Python API session (`apply_chat_template` once, per-token ID streaming); under legacy `--suite v1`, the `mlx_lm` CLI flattens turns into `[SYSTEM]/[USER]/[ASSISTANT]` text. `seed=42` alone does **not** guarantee cross-backend bit-exact determinism.

### 1. Hardware Verification Only (No Model Required)

```bash
uv run bench128.py --verify-only --out-dir ./bench128_out
# Outputs ONLY 3 files: raw_logs/verify_<utc>_<hex6>.json, verify_card.md, pilot_results.sha256
```

### 2. Default Suite (`--suite v2`, Protocol `2.0.0`) — MLX Native or OpenAI-Compatible

```bash
# MLX native Python API (pinned mlx-lm 0.32.2)
uv run --no-project --python 3.12 --with "mlx-lm==0.32.2" python3 bench128.py \
  --suite v2 --warmup \
  --backend mlx_lm --mlx-python self \
  --model mlx-community/Qwen3.8-27B-4bit \
  --runtime-label "mlx-lm 0.32.2 (uv)" \
  --quant "MLX-4bit" \
  --out-dir ./bench128_v2_out

# OpenAI-compatible server (e.g., llama-server with --cache-ram 0)
python3 bench128.py \
  --suite v2 --warmup \
  --backend openai --base-url http://127.0.0.1:8089/v1 \
  --openai-disable-cache-prompt --calibrate-s2 \
  --model qwen4-35b-a3b-ud-q4km \
  --runtime-label "llama-server" \
  --quant "GGUF-UD-Q4_K_M" \
  --out-dir ./bench128_v2_out
```

### 3. Legacy v1.1.0 Compatibility (`--suite v1`) — `mlx_lm`, `openai`, `ollama`

```bash
# Backend A — mlx_lm (Pinned v1 Baseline Version 0.31.3)
uv venv .venv-mlx --python 3.12
uv pip install --python .venv-mlx/bin/python "mlx-lm==0.31.3"
uv run bench128.py \
  --suite v1 \
  --backend mlx_lm \
  --mlx-python ./.venv-mlx/bin/python \
  --model mlx-community/Qwen3-8B-4bit \
  --runtime-label "mlx-lm 0.31.3" \
  --quant "MLX-4bit" \
  --out-dir ./bench128_out

# Backend B — OpenAI-Compatible Server (splash / llama-server)
# Reference offline command used for v1 Row #10 on Splash 1.7.3 (~79 GB estimated IQ3_S GGUF weights).
splash serve \
  --model SC117/Qwen3.8-Flash-Next-GSQ-RCO-abliterated-GGUF:IQ3_S \
  --offline --port 8089 --no-webui \
  --served-model-name qwen3.8-flash-next-iq3s

uv run bench128.py \
  --suite v1 \
  --backend openai \
  --base-url http://127.0.0.1:8089/v1 \
  --model qwen3.8-flash-next-iq3s \
  --model-alias "Qwen3.8-Flash-Next-IQ3_S" \
  --runtime-label "splash 1.7.3" \
  --quant "IQ3_S" \
  --out-dir ./bench128_out

# Backend C — ollama
ollama pull qwen3:8b
ollama serve  # listens on http://127.0.0.1:11434

uv run bench128.py \
  --suite v1 \
  --backend ollama \
  --model qwen3:8b \
  --runtime-label "ollama" \
  --quant "Q4_K_M" \
  --out-dir ./bench128_out
```

### 4. Self-Test & Independent Verification (Zero Model Downloads Required)

```bash
# Run built-in unit & adversarial tests (v1 + v2)
python3 -B bench128.py --self-test
python3 -B verify_results.py --self-test

# Verify historical v1.0.0 baseline checksums and recompute all 12 rows
shasum -a 256 -c results/SHA256SUMS.txt
python3 -B verify_results.py

# Verify published v2.0.0 12-slot snapshot (results/v2_2026_12)
(cd results/v2_2026_12 && shasum -a 256 -c v2_manifest.sha256)
python3 -B verify_results.py --v2-dir results/v2_2026_12

# Validate a contribution JSON or CSV
python3 -B verify_results.py --check-submission examples/sample_contribution.json
```

## Memory Accounting & Units

- **`Model Peak (GB)` (Decimal GB, `1e9` bytes)**: For `mlx_lm` runs, reports the **MLX subprocess self-reported peak** (`peak_mem_scope=mlx_metal_peak`). `mlx-lm 0.31.3` (`generate.py`) divides peak bytes by `1e9`, so this column is explicitly labeled **GB** (never GiB; e.g., `104.718 GB ≈ 97.526 GiB`).
- **`System Peak (GiB)` (Binary GiB, `1024^3` bytes)**: For all backends, estimated via macOS `vm_stat` (`active + wired + compressor`, sampled at ~0.5s intervals, recording aggregate peak & `samples_count`).
- **Out-of-process HTTP servers (`openai` / `ollama` / `splash` / `llama-server`)**: On macOS Apple Silicon, `ps -o rss=` excludes Metal unified-memory weights. For Row #10 (~79 GB estimated GGUF weights), the internal v1.0 raw log recorded `summary.peak_mem_gb = 3.086 GiB` (server CPU RSS only), while `vm_stat` reached **`92.919 GiB`**. Public tables explicitly remap `Model Peak (GB)` to `N/A (out-of-process)` (blank in CSV) and report `System Peak (GiB) = 92.919`.

## Row #10 Observations & Reasoning Models (`<think>`) Note

- **Row #10 Two Local Runs (`124714Z` vs. `125832Z`)**: Under the same served model alias (`qwen3.8-flash-next-iq3s`) and `max_tokens=512`, two local raw logs exist: pilot `124714Z` (observed `reasoning_tokens=0`, `154.33 tok/s`, `PASS`) and unified 12-model batch `125832Z` (observed T1 `reasoning_tokens=512`, `141.30 tok/s`, `PARTIAL`). Neither raw log records a server-side thinking toggle in `run_config`, so no unverified config attribution is claimed; the official leaderboard strictly uses the unified 12-model batch run (`125832Z`).
- **Two Distinct SHA-256 Identities**: `results/SHA256SUMS.txt` and CSV column `evidence_sha256` lock the **public sanitized evidence JSONs** in `results/evidence/`; CSV column `raw_log_sha256` (`internal_raw_log_sha256` inside each evidence JSON) is the frozen provenance anchor for the non-public internal archive.
- **Reasoning (`<think>`) Testable Mitigation Options**: Under fixed `max_tokens=512`, 6 reasoning models exhausted the budget inside `<think>` on T1 or wrapped T3 JSON with `<think>` / Markdown fences. **Testable mitigation options** include separating `reasoning_content` at the server layer, testing with thinking disabled (`enable_thinking=False` / `/no_think`), or comparing at higher `max_tokens` budgets.

## Published Results & Evidence

- **v2.0.0 (2026-12 12-Slot Snapshot — Apple M5 Max 128 GiB)**:
  - Leaderboard (`10/12` completed, `1` backend_error, `1` memory_guard): [`results/v2_2026_12/v2_leaderboard.md`](results/v2_2026_12/v2_leaderboard.md)
  - Full CSV / JSONL & Authoritative SHA-256 Manifest: [`results/v2_2026_12/v2_leaderboard.csv`](results/v2_2026_12/v2_leaderboard.csv) · [`results/v2_2026_12/v2_manifest.sha256`](results/v2_2026_12/v2_manifest.sha256)
  - Protocol Specification (`v2.0.0`): [`BENCHMARK_PROTOCOL_V2.md`](BENCHMARK_PROTOCOL_V2.md)
- **v1.0.0 (Historical Baseline — Preserved Unchanged)**:
  - M5 Max 128 GiB Leaderboard (`v1.0.0` baseline): [`results/m5_max_128g_leaderboard.md`](results/m5_max_128g_leaderboard.md)
  - Baseline CSV (31 columns with public evidence anchors): [`results/m5_max_128g_baseline.csv`](results/m5_max_128g_baseline.csv)
  - Public Sanitized Evidence (12 JSONs): `results/evidence/` + [`results/SHA256SUMS.txt`](results/SHA256SUMS.txt)
  - Protocol Specification (`v1.1.0` & `v1.0.0` compatibility): [`BENCHMARK_PROTOCOL.md`](BENCHMARK_PROTOCOL.md)
  - Sample Contribution (`v1.1.0`): [`examples/sample_contribution.json`](examples/sample_contribution.json)

## Contributing Your Run

1. Run `bench128.py` on your Apple Silicon Mac (default `--suite v2` writes `raw_logs_v2/<run_id>.json`, `v2_raw_runs.csv`, `verify_card.md`, `v2_manifest.sha256`; or `--suite v1` writes `raw_logs/<run_id>.json`, `pilot_results.csv`, `verify_card.md`, `pilot_results.sha256`).
2. Validate your shareable evidence JSON or CSV row before opening a PR:
   ```bash
   python3 -B verify_results.py --check-submission ./bench128_v2_out/raw_logs_v2/<run_id>.json
   python3 -B verify_results.py --check-submission ./bench128_out/pilot_results.csv
   ```
3. **CSV Column Mapping**: `bench128.py` outputs 28 per-run columns (`run_id`, `timestamp_utc`, `protocol_version`, hardware, `backend`, `runtime_label`, `model`, `quant`, task metrics, memory, `stability_status`, `raw_log_rel`, `raw_log_sha256`). Community leaderboard aggregation maps `model` -> `repo_id`, attaches `slot`/`run_order`/`tier`/`display_name`/`params_label`, groups by `protocol_version`, and records `evidence_rel` & `evidence_sha256` for the submitted evidence file in `results/evidence/`.

## Brand Kit

- Official 128 Club Brand Kit (SVG / PNG / Media Assets): <https://newdreamjim-bot.github.io/128club-brand-kit/>
