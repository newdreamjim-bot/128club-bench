# 128 俱乐部真机本地大模型基准测评协议（BENCHMARK_PROTOCOL v1.1）

> 适用范围：Apple Silicon（重点面向 ≥128 GiB 统一内存机型，兼容 32/48/64/96/192/256/512 GiB 对照测试）
> 协议版本分层：现行 `bench128.py` 新跑批写入 **`protocol_version = "1.1.0"`**；已冻结的 12 模型 Apple M5 Max 历史基线保留 **`protocol_version = "1.0.0"`**。不同协议版本的成绩按 `protocol_version` 分组展示，**不可混榜直接比较**。

---

## 一、设计原则与安全红线

1. **零编造与逐格可独立审计**：每一条上榜记录均对应一份经白名单脱敏的可公开证据 JSON（`results/evidence/*.evidence.json`，含独立 `SHA-256`）及本地原始归档溯源锚点（`internal_raw_log_sha256`），两套哈希身份严格区分；陌生读者可在公开仓库根目录执行 `shasum -a 256 -c results/SHA256SUMS.txt` 与 `python3 -B verify_results.py` 完成全列逐格复算。
2. **同配置可复现边界**：所有任务采用固定 Prompt 与固定采样参数（`temperature=0.0`、`top_p=1.0`、`seed=42`、`max_tokens=512`）。协议仅承诺**相同硬件、相同后端版本、相同模型快照与量化配置**下的稳定可复现性，不夸大跨后端的绝对逐字节确定性。
3. **共享 `root_dir_fd` 无符号链接边界与单文件原子发布**：
   - 受管输出目录打开后全程共享同一个 `root_dir_fd`（允许系统祖先路径如 `/tmp -> /private/tmp`，但末级目录及全部受管子目录与文件严格经 `O_DIRECTORY | O_NOFOLLOW` 绑定，加锁、读取、SHA-256 哈希回算与写入均不重新解析路径名）；写入前预检拒绝所有产物目标同名冲突（如 `--card-name pilot_results.sha256`），且不留可见 `.lock` 文件。
   - 每次运行的证据日志采用**「内存完整序列化 → 同目录隐藏临时文件 `O_CREAT | O_EXCL | O_NOFOLLOW` + `fsync` → `os.link(dir_fd)` 排他原子发布 → `unlink` 临时文件」**（碰撞自动换新 `run_id` 重试，读者永不可见空文件或半截内容）；CSV/JSONL 采用锁内「读旧 + 拼新行 → 同目录临时文件 `fsync` → `os.replace(dir_fd)` 原子替换」。**诚实边界声明**：以上为**单文件级原子发布/替换**，多文件按顺序提交（非跨文件事务）；并发多模型跑批仍推荐每次指定独立 `--out-dir`。
4. **硬件采集真零敏感与全路径自由文本脱敏**：
   - 硬件采集**彻底不调用** `system_profiler SPHardwareDataType` 或 `ioreg`，仅读取 8 条非标识只读系统命令（`sysctl -n hw.model`、`machdep.cpu.brand_string`、`hw.memsize`、`hw.ncpu`、`hw.perflevel0.physicalcpu`、`hw.perflevel1.physicalcpu`、`sw_vers -productVersion`、`sw_vers -buildVersion`）。
   - 所有自由文本输入（`--model`、`--model-alias`、`--runtime-label`、`--quant`）经统一脱敏器清除邮箱地址、手机号、带凭据 URL、**一切通用 Unix/Windows 绝对路径与 `~/` 路径**（完整保留无前导 `/` 的公开 HF 仓库 ID 如 `mlx-community/Qwen3-8B-4bit`）、Bearer/API Key、UUID 与 IPv4 后再进入证据 JSON、CSV、战绩卡与派生文件名；当 `--model` 为本地路径且未传 `--model-alias` 时，对外统一脱敏为 `"local-model-redacted"`（不泄露原始文件名或目录片段，推理仍向本地后端传真实路径），推荐配合 `--model-alias` 指定干净公共别名。
   - 公开产物不含原始模型输出或未过滤服务端 `raw_usage`/`raw_timings`/错误堆栈；本地排错需显式传 `--save-debug-raw`，自动以私有权限（目录 `0700`、文件 `0600`）写入 `local_debug_do_not_share/` 并生成 `.gitignore`（`*\n`），不入公开清单。
   - 网络端点默认仅允许回环地址（`localhost`/`127.0.0.1`/`::1`），禁用 HTTP 重定向并绕过系统代理；远端须显式传 `--allow-remote-endpoint`，鉴权推荐 `--api-key-env <ENV_NAME>`。
5. **串行内存护栏**：多模型连续实跑强制单模型串行执行，避免并发加载抢占统一内存导致失真或 OOM。

---

## 二、3 类标准测试任务与评估边界（v1.1.0）

所有任务统一使用固定参数：`temperature = 0.0`、`top_p = 1.0`、`seed = 42`、`max_tokens = 512`。

> **多轮 Prompt 传参差异披露**：`openai` 与 `ollama` 后端通过原生 `messages` 数组传递角色；`mlx_lm` 子进程 CLI 将多轮消息扁平化为 `[SYSTEM]/[USER]/[ASSISTANT]` 文本块。

### T1 · 短推理与代码生成（Short Reasoning & Coding）

- **自动检查项（v1.1.0）**：采用**只读 AST 结构检查**（`ast.parse`，严禁 `exec`/`eval`），校验存在合法的 `def merge_rate_windows` 函数定义且至少包含 2 个位置参数，且输出非空无重复死循环。
- **历史 v1.0.0 基线兼容说明**：冻结的 12 份 v1.0.0 原始日志采用启发式函数名子串检出，历史成绩原样保留不改卷。

### T2 · 中文长上下文处理（Chinese Long-Context Processing）

- **固定构造规则**：内置确定性生成器构造 24 节中文《本地算力中心季度巡检纪要》（正文精确 **`5,931` 字符**，拼接文末 3 个问题后的完整 User 消息精确 **`6,081` 字符**），植入 3 处锚点：`418.5W`（第 4 节）、`14.2 秒`（第 13 节）、`人民币 286,400 元`（第 22 节）。
- **自动检查项（v1.1.0）**：
  - 答案区清洗会剥离全部闭合 `<think>...</think>` 块，**且若存在未闭合的 `<think>`，将从 `<think>` 起至文本末尾全部剥离（无闭合标签即无正式答案区，计 `0/3`）**；
  - 优先按显式 `Q1:` / `Q2:` / `Q3:` 答案行逐题核对（`explicit_q_lines`）；仅当答案区无 `Q1:`/`Q2:`/`Q3:` 行前缀时回退至答案区子串检出（`answer_region_substring`）。
- **历史 v1.0.0 基线兼容说明**：冻结的 12 份 v1.0.0 原始日志采用全文启发式子串检出，历史命中数原样保留。

### T3 · 多轮 Agent 工具调用 / 严格 JSON 输出（Multi-Turn Agent & Strict JSON）

- **自动检查项与防崩溃硬化（v1.1.0）**：
  - 设 1 MiB 文本体积上限，使用 `object_pairs_hook` **拒绝重名键**，捕获 `RecursionError` / `ValueError` / `JSONDecodeError` 返回稳定错误码（如 `json_too_large_or_deep`、`duplicate_key`、`schema_mismatch`），绝不崩溃中止整批；
  - 精确类型 Schema 校验：`decision`（`str` ∈ `{"run","defer"}`）、`target_node`（`str` 精确等于 `"M5-128"`）、`max_model_gb`（`int` 非 `bool`，`1..64`）、`steps`（3 条非空 `str`）、`risk_note`（非空 `str` ≤ 30 字）。

---

## 三、4 项核心指标与精确单位定义

| 指标 | 字段名 | 精确定义、单位与采集口径 |
|---|---|---|
| **1. 首字延迟与 Prefill** | `ttft_ms`、`backend_prefill_ms`、`prefill_tps`、`timing_source` | `ttft_ms` 仅在流式请求收到首个非空内容 token 时记录（空正文或非流式 `mlx_lm` 子进程记 `null`/`N/A`）；`prefill_tps` 优先取后端实报（`backend_reported`），无实报但有真实 `ttft_ms` 时标注 `stream_ttft_estimate`，两者皆无记 `null`（`unavailable`）。 |
| **2. 生成速度、结束状态与超时** | `gen_tps`、`tps_source`、`finish_reason`、`stream_complete` | `finish_reason` 归一化为 `{stop, length, aborted, error, unknown}`。OpenAI 须见到 `[DONE]`、Ollama 须见到 `done: true`，否则判 `aborted`；MLX 达 `max_tokens` 判 `length`。**v1.1.0 失败汇总硬规**：HTTP 后端凡 `stream_complete == False` 或 `finish_reason in {"aborted","error"}` 一律判该任务 `ERROR`、整轮 `FAIL` 并返回非零退出码。OpenAI `400/422` 兼容重试与首次请求共享同一 `time.monotonic()` 截止时间（标准库阻塞读取的 socket timeout 为 best-effort 约束）。 |
| **3. 内存峰值（GB vs GiB 严格区分）** | `peak_mem_gb`（Model Peak）、`sys_mem_used_peak_gb`（System Peak）、`peak_mem_scope` | 后台采样线程每约 `0.5s` 轮询，日志记录**聚合值与 `samples_count`**（非时间序列）：① **MLX 子进程（`mlx_lm`）**：`Model Peak (GB)` 记录 **MLX 子进程自报峰值**，单位为**十进制 GB（`1e9` 字节）**（与 `mlx-lm 0.31.3` `generate.py` 原值一致，不误标 GiB）；② **系统整体内存（全部后端）**：`System Peak (GiB)` 由 macOS `vm_stat`（`active + wired + compressor`）按**二进制 GiB（`1024^3` 字节）**换算；③ **外部独立 HTTP 服务端（`openai`/`ollama`/`splash`/`llama-server`）**：macOS 下 `ps -o rss=` 仅含 CPU 常驻页不含 Metal 权重，故 `Model Peak (GB)` 记为 `N/A (out-of-process)`（CSV 留空），以 `System Peak (GiB)` 为准。 |
| **4. 综合稳定性（PASS 总表）** | `stability_status` | 记 **`PASS`** 须同时满足全部 5 项：① T1/T2/T3 全部完成无 `ERROR`（含 HTTP 完整结束）；② **T1 通过**（`t1_pass == True`）；③ **T2 全中**（`t2_needle_hits == 3`）；④ **T3 严格 JSON 且 Schema 全过**；⑤ 3 项任务均无重复死循环。全部完成但任一质检未过记 **`PARTIAL`**；任一任务报错/中断/超时记 **`FAIL`** 并以非零码退出。 |

### 3.5 历史 v1.0.0 基线（12 份冻结日志）诚实披露

- **Row #10 两次本地运行观测**：同服务别名（`qwen3.8-flash-next-iq3s`）与 `max_tokens=512` 下，初试 `124714Z` 观测到 `reasoning_tokens=0`（`154.33 tok/s`，`PASS`），统一批跑 `125832Z` T1 观测到 `reasoning_tokens=512`（`141.30 tok/s`，`PARTIAL`）；原日志 `run_config` 未记录后端 thinking 开关配置，正式榜单采用 12 模型统一批跑批次（`125832Z`），不做未经留证的配置归因。
- **Row #10 旧 RSS 字段重映射**：旧原始日志 `summary.peak_mem_gb = 3.086 GiB` 仅代表服务进程树 CPU RSS；公开表显式重映射为 `Model Peak (GB) = N/A (out-of-process)` 与 `System Peak (GiB) = 92.919`。
- **v1.0.0 历史计时字段**：11 份历史 MLX 日志曾将 `backend_prefill_ms` 写入 `ttft_ms` 且 `finish_reason` 固定为 `"stop"`，公开证据已标为 `v1_legacy_ttft_ms` 与 `historical_v1_raw_log: true`。
- **思考型模型可测试缓解选项**：针对固定 `max_tokens=512` 下思考链耗尽预算或包裹 JSON 的实测现象，可测试的缓解选项包括服务端分离 `reasoning_content`、关闭思考模式对照，或提高 `max_tokens` 对照实测。

---

## 四、一体化运行模式与产物清单

- **`--verify-only` 模式仅产出 3 类可见文件（零 `.lock` 残留）**：
  1. `raw_logs/verify_<utc>_<hex6>.json`（脱敏硬件证据 JSON）
  2. `verify_card.md`（脱敏硬件验牌卡）
  3. `pilot_results.sha256`（上述文件的 SHA-256 清单）
  性能目标 `≤3s`，单条硬件只读命令超时上限 `15s`。
- **完整跑分模式产出 5 类可分享文件（零 `.lock` 残留）**：
  1. `raw_logs/bench_<utc>_<hex6>_<backend>_<model>.json`
  2. `pilot_results.csv`（28 列标准汇总表）
  3. `pilot_results.jsonl`（与 CSV 同构的 JSONL 行）
  4. `verify_card.md`
  5. `pilot_results.sha256`
- **可选本地调试目录（默认关闭）**：显式传入 `--save-debug-raw` 时写入 `local_debug_do_not_share/`，不纳入公开 `SHA-256` 清单。

> **入群审核边界声明**：`verify_card.md` 与 SHA-256 仅作为标准化技术辅助凭证；128 俱乐部仍严格坚持**人工验牌审核**（不自动拉群、不收费、零广告）。
