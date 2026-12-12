# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""verify_results.py — Zero-dependency independent verifier for 128club-bench.

Capabilities:
1. Default mode: Verify `results/SHA256SUMS.txt`, independently recompute all 12
   baseline rows from `results/evidence/*.evidence.json`, perform exact
   cell-by-cell cross-checking across ALL 31 CSV columns and ALL 15 Markdown
   leaderboard columns x 12 rows (including decimal GB vs binary GiB headers),
   and verify 0 PII / forbidden keys across all public evidence files.
2. Submission check mode (`--check-submission <csv_or_json>`): Crash-proof,
   bounded-depth, strict validator requiring finite task metrics, required
   checks, and exact recomputed summary average & stability_status.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

MAX_SUBMISSION_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_SCAN_DEPTH = 32

FORBIDDEN_KEYS = frozenset(
    {
        "serial_number",
        "serial",
        "hardware_uuid",
        "provisioning_udid",
        "udid",
        "uuid",
        "username",
        "user",
        "hostname",
        "host",
        "ip_address",
        "local_ip",
        "mac_address",
        "email",
        "raw_usage",
        "raw_timings",
        "output_text",
        "answer_text",
        "reasoning_text",
        "reasoning_content",
        "thinking_text",
        "raw_error",
    }
)

VALID_PROTOCOL_VERSIONS = frozenset({"1.0.0", "1.1.0", "2.0.0"})
VALID_V1_PROTOCOL_VERSIONS = frozenset({"1.0.0", "1.1.0"})
VALID_BACKENDS = frozenset({"mlx_lm", "openai", "ollama"})
VALID_MEM_SCOPES = frozenset({"mlx_metal_peak", "out_of_process_sys_peak", "sys_peak_only"})
VALID_STATUSES = frozenset({"PASS", "PARTIAL", "FAIL"})
VALID_TASK_STATUSES = frozenset({"PASS", "PARTIAL", "ERROR"})
VALID_V2_TASK_STATUSES = frozenset({"PASS", "PARTIAL", "ERROR", "SKIPPED"})
S1_VALID_AST_A = frozenset({"S1_A_GE", "S1_A_LE_MIRROR"})
S1_VALID_AST_B = frozenset({"S1_B_FROMISO", "S1_B_FROMISO_ASTIMEZONE_UTC"})
VALID_HEADROOM_TIERS = frozenset({"resident_copilot", "on_demand_main", "exclusive_full_load", "N/A"})
REQUIRED_V2_TASK_IDS = ("S1", "S2_A_2K", "S2_A_16K", "S2_B_16K", "S2_B_2K", "S3_R1", "S3_R2", "S3_R3")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# R2-P1-04: Closed schema whitelists for v2.0.0 shareable evidence JSON (reject unknown/fabricated fields)
ALLOWED_V2_TOP_KEYS = frozenset(
    {
        "protocol_version",
        "evidence_schema_version",
        "mode",
        "run_id",
        "timestamp_utc",
        "hardware",
        "run_config",
        "s2_pairs",
        "summary",
        "tasks",
    }
)
ALLOWED_V2_HW_KEYS = frozenset(
    {
        "arch",
        "chip",
        "club_128_eligible",
        "cpu_cores_eff",
        "cpu_cores_perf",
        "cpu_cores_total",
        "memory_gb",
        "model_identifier",
        "model_name",
        "os",
        "os_version",
    }
)
ALLOWED_V2_RC_KEYS = frozenset(
    {
        "backend",
        "backend_version",
        "cache_policy",
        "channel_adapter",
        "kv_config",
        "license",
        "max_tokens",
        "model",
        "prompt_format",
        "quant",
        "runtime_label",
        "seed",
        "selection_snapshot_utc",
        "temperature",
        "template_sha256",
        "thinking_mode",
        "top_p",
        "warmup_elapsed_s",
        "warmup_executed",
        "weight_identity_status",
        "weight_revision",
        "weight_sha256",
    }
)
ALLOWED_V2_SUMMARY_KEYS = frozenset(
    {
        "compressor_delta_gib",
        "headroom_downgraded",
        "headroom_gib",
        "headroom_raw_tier",
        "headroom_tier",
        "headroom_tier_label",
        "memory_pressure_level",
        "memory_pressure_warning",
        "model_peak_mem_gb",
        "pageouts_delta",
        "peak_mem_scope",
        "s1_a_ast_id",
        "s1_b_ast_id",
        "s1_score",
        "s2_cache_summary",
        "s2_decode_decay_pct_med",
        "s2_finish_summary",
        "s2_gen_tps_source",
        "s2_kv_delta_gib_med",
        "s2_long_gen_tps_med",
        "s2_long_gen_tps_valid_n",
        "s2_long_prompt_tok_med",
        "s2_long_score",
        "s2_pairs_eligible",
        "s2_prefill_16k_s_med",
        "s2_prefill_2k_s_med",
        "s2_prefill_decay_pct_med",
        "s2_score_delta",
        "s2_short_gen_tps_med",
        "s2_short_gen_tps_valid_n",
        "s2_short_prompt_tok_med",
        "s2_short_score",
        "s3_rounds_passed",
        "s3_stop_reason",
        "s3_track",
        "s4_breakdown",
        "s4_eff_valid_n",
        "s4_effective_answer_tps_med",
        "s4_na_reason",
        "s4_thinking_share_pct",
        "s4_ttfat_s_med",
        "s4_ttfat_valid_n",
        "s4_wall_clock_scope",
        "sampling_coverage_pct",
        "sampling_window_label",
        "stability_status",
        "sys_mem_baseline_gib",
        "sys_mem_peak_gib",
    }
)
ALLOWED_V2_TASK_KEYS = frozenset(
    {
        "actual_rendered_sha256",
        "anchor_positions_pct",
        "calibrated_tokens",
        "calibration_method",
        "checks",
        "error_code",
        "filler_blocks_total",
        "memory",
        "metrics",
        "name",
        "probe_rendered_sha256",
        "prompt_bytes",
        "prompt_hash_scope",
        "prompt_sha256",
        "rubric_sha256",
        "status",
        "target_tokens",
        "task_id",
    }
)
ALLOWED_V2_METRICS_KEYS = frozenset(
    {
        "answer_tokens",
        "backend_prefill_ms",
        "cache_status",
        "cached_tokens",
        "channel_adapter",
        "channel_verified",
        "completion_tokens",
        "completion_tokens_native",
        "decode_1_64_source",
        "decode_tps_1_64",
        "effective_answer_tps",
        "finish_reason",
        "gen_tps",
        "has_unclosed_think",
        "kv_cache_bytes",
        "mlx_peak_mem_gb",
        "prefill_tps",
        "processed_tokens",
        "prompt_tokens",
        "prompt_tokens_native",
        "reasoning_tokens",
        "stream_complete",
        "timing_source",
        "token_count_estimated",
        "token_split_source",
        "total_elapsed_s",
        "tps_source",
        "ttfat_s",
        "ttfat_source",
        "ttft_any_granularity",
        "ttft_any_s",
        "ttft_ms",
        "wall_clock_scope",
    }
)
REQUIRED_V2_CSV_COLUMNS = (
    "slot",
    "display_name",
    "backend",
    "runtime_label",
    "quant",
    "s1_score",
    "s2_short_score",
    "s2_long_score",
    "s2_score_delta",
    "s2_pairs_eligible",
    "s3_rounds_passed",
    "s4_ttfat_s_med",
    "s4_effective_answer_tps_med",
    "sys_mem_peak_gib",
    "headroom_gib",
    "headroom_tier",
    "stability_status",
    "raw_log_rel",
    "raw_log_sha256",
)

_BENCH128_MOD: Any = None
_FROZEN_V2_CACHE: dict[str, Any] = {}


def _load_sibling_bench128() -> Any:
    global _BENCH128_MOD
    if _BENCH128_MOD is not None:
        return _BENCH128_MOD
    here = Path(__file__).resolve().parent
    if (here / "bench128.py").is_file():
        if str(here) not in sys.path:
            sys.path.insert(0, str(here))
        try:
            import bench128 as _b128

            _BENCH128_MOD = _b128
            return _BENCH128_MOD
        except (ImportError, OSError, SyntaxError):
            return None
    return None


def _expected_frozen_v2_task_hashes(task_id: str, filler_blocks_total: int | None = None) -> tuple[str | None, str | None]:
    """Return (expected_messages_sha256, expected_rubric_sha256) from frozen bench128 v2 definitions."""
    b128 = _load_sibling_bench128()
    if b128 is None:
        return None, None
    key = f"{task_id}:{filler_blocks_total}"
    if key in _FROZEN_V2_CACHE:
        return _FROZEN_V2_CACHE[key]
    res: tuple[str | None, str | None] = (None, None)
    if task_id == "S1":
        spec = b128.build_s1_task()
        res = (spec.get("messages_sha256") or spec.get("prompt_sha256"), spec.get("rubric_sha256"))
    elif task_id.startswith("S2_"):
        parts = task_id.split("_")
        if len(parts) == 3:
            _, inst, tier = parts
            if isinstance(filler_blocks_total, int) and not isinstance(filler_blocks_total, bool) and filler_blocks_total > 0:
                segs = (
                    b128._s2_seg_counts_for_total(filler_blocks_total)
                    if filler_blocks_total >= 5
                    else (0, 1, max(1, filler_blocks_total - 2), 1, 0)
                )
                spec = b128.build_s2_task(inst, tier, seg_counts=segs)
            else:
                spec = b128.build_s2_task(inst, tier)
            res = (spec.get("messages_sha256") or spec.get("prompt_sha256"), spec.get("rubric_sha256"))
    elif task_id.startswith("S3_R"):
        rnd = int(task_id[-1])
        msgs = b128.build_s3_round_messages(rnd)
        sha = b128.sha256_bytes(json.dumps(msgs, ensure_ascii=False, sort_keys=True).encode("utf-8"))
        res = (sha, None)
    _FROZEN_V2_CACHE[key] = res
    return res

ALL_BASELINE_CSV_COLS = (
    "slot",
    "run_order",
    "tier",
    "display_name",
    "params_label",
    "repo_id",
    "backend",
    "runtime_label",
    "quant",
    "chip",
    "memory_gb",
    "os_version",
    "t1_ttft_ms",
    "t1_gen_tps",
    "t2_ttft_ms",
    "t2_prefill_tps",
    "t2_gen_tps",
    "t2_needle_hits",
    "t3_ttft_ms",
    "t3_gen_tps",
    "t3_strict_json_ok",
    "t3_schema_ok",
    "avg_gen_tps",
    "peak_mem_gb",
    "sys_mem_used_peak_gb",
    "peak_mem_scope",
    "stability_status",
    "raw_log_rel",
    "raw_log_sha256",
    "evidence_rel",
    "evidence_sha256",
)

REQUIRED_BENCH128_CSV_COLS = (
    "run_id",
    "timestamp_utc",
    "protocol_version",
    "chip",
    "model_identifier",
    "memory_gb",
    "os_version",
    "backend",
    "model",
    "t1_gen_tps",
    "t2_gen_tps",
    "t2_needle_hits",
    "t3_gen_tps",
    "t3_strict_json_ok",
    "t3_schema_ok",
    "avg_gen_tps",
    "sys_mem_used_peak_gb",
    "peak_mem_scope",
    "stability_status",
    "raw_log_rel",
    "raw_log_sha256",
)

EXPECTED_MD_HEADERS = [
    "#",
    "Tier",
    "Model",
    "Quant",
    "Runtime",
    "Avg Gen (tok/s)",
    "T1 Gen",
    "T2 Prefill",
    "T2 Hits",
    "T3 JSON",
    "Model Peak (GB)",
    "System Peak (GiB)",
    "Status",
    "Public Evidence SHA-256 (12)",
    "Internal Raw SHA-256 (12)",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_text_for_pii(text: str, label: str) -> list[str]:
    """Scan serialized text for PII, emails, local absolute paths, tokens, or non-loopback IPs."""
    issues: list[str] = []
    if re.search(r"(?:/Users/|/home/|/Volumes/)[A-Za-z0-9._-]+", text):
        issues.append(f"{label}: contains local user/volume absolute path")
    if re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text):
        issues.append(f"{label}: contains email address")
    if re.search(r"(?i)bearer\s+[A-Za-z0-9._-]{8,}", text):
        issues.append(f"{label}: contains Bearer token")
    if re.search(r"\bsk-[A-Za-z0-9]{16,}\b", text):
        issues.append(f"{label}: contains sk-* API key pattern")
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        if ip not in {"127.0.0.1", "0.0.0.0"}:
            issues.append(f"{label}: contains non-loopback IPv4 {ip}")
    return issues


def scan_dict_forbidden_keys(obj: Any, path_prefix: str = "", *, max_depth: int = MAX_SCAN_DEPTH) -> list[str]:
    """Iterative (non-recursive), depth-bounded scan for forbidden keys (0 RecursionError)."""
    issues: list[str] = []
    stack: list[tuple[Any, str, int]] = [(obj, path_prefix, 0)]
    depth_exceeded = False
    while stack:
        cur, prefix, depth = stack.pop()
        if depth > max_depth:
            if not depth_exceeded:
                issues.append(f"JSON nesting depth exceeds maximum allowed ({max_depth})")
                depth_exceeded = True
            continue
        if isinstance(cur, dict):
            for k, v in cur.items():
                full = f"{prefix}.{k}" if prefix else str(k)
                if str(k).lower() in FORBIDDEN_KEYS:
                    issues.append(f"forbidden key present: {full}")
                if isinstance(v, (dict, list)):
                    stack.append((v, full, depth + 1))
        elif isinstance(cur, list):
            for idx, item in enumerate(cur):
                if isinstance(item, (dict, list)):
                    stack.append((item, f"{prefix}[{idx}]", depth + 1))
    return issues


def recompute_from_evidence(ev: dict[str, Any], ev_rel: str, ev_sha: str) -> dict[str, str]:
    """Independently recompute ALL 31 baseline CSV fields from a single public evidence JSON."""
    tasks = ev.get("tasks") or []
    by_id = {t["task_id"]: t for t in tasks}
    for req in ("T1", "T2", "T3"):
        if req not in by_id:
            raise ValueError(f"Missing task {req} in evidence {ev.get('run_id')}")

    t1, t2, t3 = by_id["T1"], by_id["T2"], by_id["T3"]
    gen_vals = [
        float(by_id[tid]["metrics"]["gen_tps"])
        for tid in ("T1", "T2", "T3")
        if isinstance(by_id[tid].get("metrics", {}).get("gen_tps"), (int, float))
    ]
    avg_gen_tps = round(sum(gen_vals) / len(gen_vals), 2) if gen_vals else 0.0

    rc = ev["run_config"]
    hw = ev["hardware"]
    backend = rc["backend"]
    mlx_peaks = [
        float(t["metrics"]["mlx_peak_mem_gb"])
        for t in tasks
        if isinstance(t.get("metrics", {}).get("mlx_peak_mem_gb"), (int, float))
    ]
    sys_peaks = [
        float(t["memory"]["sys_used_peak_gb"])
        for t in tasks
        if isinstance(t.get("memory", {}).get("sys_used_peak_gb"), (int, float))
    ]

    if backend == "mlx_lm" and mlx_peaks:
        peak_mem_gb: float | None = round(max(mlx_peaks), 3)
        peak_mem_scope = "mlx_metal_peak"
    elif backend in {"openai", "ollama"}:
        peak_mem_gb = None
        peak_mem_scope = "out_of_process_sys_peak"
    else:
        peak_mem_gb = None
        peak_mem_scope = "sys_peak_only"

    sys_peak_gb = round(max(sys_peaks), 3) if sys_peaks else None

    all_completed = all(t.get("status") != "ERROR" for t in tasks)
    t1_pass = bool(t1["checks"].get("passed"))
    t2_hits = int(t2["checks"].get("t2_needle_hits", 0))
    t3_strict = bool(t3["checks"].get("t3_strict_json_ok"))
    t3_schema = bool(t3["checks"].get("t3_schema_ok"))
    no_loops = all(bool(t["checks"].get("no_repetition_loop")) for t in tasks)

    if all_completed and t1_pass and t2_hits == 3 and t3_strict and t3_schema and no_loops:
        stability_status = "PASS"
    elif all_completed:
        stability_status = "PARTIAL"
    else:
        stability_status = "FAIL"

    def _s(v: Any) -> str:
        return "" if v is None else str(v)

    return {
        "slot": _s(int(ev["slot"])),
        "run_order": _s(int(ev["run_order"])),
        "tier": _s(ev["tier"]),
        "display_name": _s(ev["display_name"]),
        "params_label": _s(ev["params_label"]),
        "repo_id": _s(ev["repo_id"]),
        "backend": _s(backend),
        "runtime_label": _s(rc["runtime_label"]),
        "quant": _s(rc["quant"]),
        "chip": _s(hw["chip"]),
        "memory_gb": _s(hw["memory_gb"]),
        "os_version": _s(hw["os_version"]),
        "t1_ttft_ms": _s(t1["metrics"].get("v1_legacy_ttft_ms")),
        "t1_gen_tps": _s(float(t1["metrics"]["gen_tps"])),
        "t2_ttft_ms": _s(t2["metrics"].get("v1_legacy_ttft_ms")),
        "t2_prefill_tps": _s(float(t2["metrics"]["prefill_tps"])),
        "t2_gen_tps": _s(float(t2["metrics"]["gen_tps"])),
        "t2_needle_hits": _s(t2_hits),
        "t3_ttft_ms": _s(t3["metrics"].get("v1_legacy_ttft_ms")),
        "t3_gen_tps": _s(float(t3["metrics"]["gen_tps"])),
        "t3_strict_json_ok": _s(t3_strict),
        "t3_schema_ok": _s(t3_schema),
        "avg_gen_tps": _s(avg_gen_tps),
        "peak_mem_gb": _s(peak_mem_gb),
        "sys_mem_used_peak_gb": _s(sys_peak_gb),
        "peak_mem_scope": _s(peak_mem_scope),
        "stability_status": _s(stability_status),
        "raw_log_rel": _s(ev["internal_raw_log_rel"]),
        "raw_log_sha256": _s(ev["internal_raw_log_sha256"]),
        "evidence_rel": ev_rel,
        "evidence_sha256": ev_sha,
    }


def _expected_md_cells(rec: dict[str, str]) -> list[str]:
    t3_pass = rec["t3_strict_json_ok"] == "True" and rec["t3_schema_ok"] == "True"
    model_peak_cell = "N/A (out-of-process)" if rec["peak_mem_gb"] == "" else rec["peak_mem_gb"]
    return [
        rec["slot"],
        rec["tier"],
        f"`{rec['display_name']}`",
        f"`{rec['quant']}`",
        f"`{rec['runtime_label']}`",
        f"**{rec['avg_gen_tps']}**",
        rec["t1_gen_tps"],
        rec["t2_prefill_tps"],
        f"{rec['t2_needle_hits']}/3",
        "PASS" if t3_pass else "PARTIAL",
        model_peak_cell,
        rec["sys_mem_used_peak_gb"],
        f"`{rec['stability_status']}`",
        f"`{rec['evidence_sha256'][:12]}`",
        f"`{rec['raw_log_sha256'][:12]}`",
    ]


def verify_repo(repo_root: Path) -> int:
    errors: list[str] = []
    sha_file = repo_root / "results" / "SHA256SUMS.txt"
    csv_file = repo_root / "results" / "m5_max_128g_baseline.csv"
    md_file = repo_root / "results" / "m5_max_128g_leaderboard.md"

    if not sha_file.exists():
        print(f"FAIL: missing {sha_file}", file=sys.stderr)
        return 1

    sha_entries: dict[str, str] = {}
    for line in sha_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"Malformed SHA256SUMS line: {line}")
            continue
        digest, rel = parts
        target = repo_root / rel
        if not target.exists():
            errors.append(f"Missing file in SHA256SUMS: {rel}")
            continue
        actual = sha256_file(target)
        if actual != digest:
            errors.append(f"SHA256 mismatch for {rel}: expected {digest}, got {actual}")
        sha_entries[rel] = actual

    with csv_file.open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        csv_fieldnames = list(reader.fieldnames or [])
        csv_rows = list(reader)
    if csv_fieldnames != list(ALL_BASELINE_CSV_COLS):
        errors.append(f"CSV header mismatch: got {csv_fieldnames}, expected {list(ALL_BASELINE_CSV_COLS)}")
    if len(csv_rows) != 12:
        errors.append(f"Expected 12 rows in {csv_file.name}, found {len(csv_rows)}")

    md_text = md_file.read_text(encoding="utf-8")
    in_completed = False
    md_header_cells: list[str] | None = None
    md_table_rows: list[list[str]] = []
    for line in md_text.splitlines():
        s = line.strip()
        if s.startswith("## Completed Benchmark Results"):
            in_completed = True
            continue
        if in_completed and s.startswith(("## ", "### ")):
            break
        if in_completed and s.startswith("|"):
            cells = [c.strip() for c in s.strip("|").split("|")]
            if md_header_cells is None:
                md_header_cells = cells
            elif all(re.match(r"^:?-{2,}:?$", c) for c in cells):
                continue
            elif cells and cells[0].isdigit():
                md_table_rows.append(cells)

    if md_header_cells != EXPECTED_MD_HEADERS:
        errors.append(f"Markdown table header mismatch: got {md_header_cells}, expected {EXPECTED_MD_HEADERS}")
    if len(md_table_rows) != 12:
        errors.append(f"Expected 12 completed rows in {md_file.name}, found {len(md_table_rows)}")

    verified_count = 0
    for idx, row in enumerate(csv_rows):
        ev_rel = row.get("evidence_rel", "")
        ev_sha_csv = row.get("evidence_sha256", "")
        ev_path = repo_root / ev_rel
        if not ev_path.exists():
            errors.append(f"Row {idx + 1}: missing public evidence file {ev_rel}")
            continue

        ev_actual_sha = sha256_file(ev_path)
        if ev_actual_sha != ev_sha_csv:
            errors.append(f"Row {idx + 1}: evidence_sha256 mismatch ({ev_rel})")
        if sha_entries.get(ev_rel) != ev_actual_sha:
            errors.append(f"Row {idx + 1}: {ev_rel} missing or mismatched in SHA256SUMS.txt")

        raw_text = ev_path.read_text(encoding="utf-8")
        errors.extend(scan_text_for_pii(raw_text, ev_rel))
        ev_obj = json.loads(raw_text)
        errors.extend(scan_dict_forbidden_keys(ev_obj, ev_rel))

        rec = recompute_from_evidence(ev_obj, ev_rel, ev_actual_sha)
        for col in ALL_BASELINE_CSV_COLS:
            if rec[col] != row.get(col, ""):
                errors.append(
                    f"Row {idx + 1} ({ev_rel}) CSV col {col}: recomputed={rec[col]!r} vs csv={row.get(col)!r}"
                )

        if idx < len(md_table_rows):
            expected_cells = _expected_md_cells(rec)
            actual_cells = md_table_rows[idx]
            if len(actual_cells) != len(expected_cells):
                errors.append(
                    f"Row {idx + 1}: Markdown cell count {len(actual_cells)} != {len(expected_cells)}"
                )
            else:
                for col_i, (exp_c, act_c) in enumerate(zip(expected_cells, actual_cells)):
                    if exp_c != act_c:
                        errors.append(
                            f"Row {idx + 1} MD col {EXPECTED_MD_HEADERS[col_i]}: expected={exp_c!r} vs actual={act_c!r}"
                        )

        verified_count += 1

    if errors:
        print(f"VERIFY FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"VERIFY OK: {len(sha_entries)}/{len(sha_entries)} SHA256SUMS matched | "
        f"{verified_count}/12 evidence JSONs recomputed | "
        f"31/31 CSV cols x 12 rows & 15/15 MD cols x 12 rows exact cell match | 0 PII issues."
    )
    return 0


def _is_finite_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _is_int_not_bool(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _median_opt(values: list[float]) -> float | None:
    if not values:
        return None
    s = sorted(values)
    n = len(s)
    mid = n // 2
    if n % 2 == 1:
        return round(s[mid], 3)
    return round((s[mid - 1] + s[mid]) / 2.0, 3)


def _recompute_v2_s4_eff_tps(task_obj: dict[str, Any], *, strict_stop: bool = True) -> float | None:
    status = task_obj.get("status")
    m = task_obj.get("metrics") or {}
    chk = task_obj.get("checks") or {}
    if status == "ERROR":
        return None
    fr = m.get("finish_reason")
    if strict_stop:
        if fr != "stop" or not m.get("stream_complete"):
            return None
    else:
        if fr in {"length", "aborted", "error"} or not m.get("stream_complete"):
            return None
    if m.get("token_split_source") == "unverified_legacy_text_stream_split":
        return None
    if not chk.get("passed"):
        return 0.0
    ans_tok = m.get("answer_tokens")
    wall_s = m.get("total_elapsed_s")
    if (
        m.get("token_split_source") not in {None, "", "unavailable", "unverified_legacy_text_stream_split"}
        and _is_int_not_bool(ans_tok)
        and ans_tok > 0
        and _is_finite_num(wall_s)
        and float(wall_s) > 0
    ):
        return round(float(ans_tok) / float(wall_s), 2)
    return None


def _is_canonical_rel_path(rel: str) -> bool:
    """Strictly verify a manifest relative path has no traversal, leading slash, dot segments, or double slashes."""
    if not rel or "\\" in rel or "//" in rel or rel.startswith("/") or rel.endswith("/"):
        return False
    p = Path(rel)
    if p.is_absolute():
        return False
    if any(part in {"", ".", ".."} for part in p.parts):
        return False
    return p.as_posix() == rel


def _safe_child_no_symlink(root: Path, rel: str) -> tuple[Path | None, str | None]:
    """Resolve `rel` under `root` rejecting non-canonical paths, symlinks on any component, and escapes."""
    if not _is_canonical_rel_path(rel):
        return None, f"non-canonical or traversal path rejected: {rel!r}"
    cur = root
    if cur.is_symlink():
        return None, f"root directory is a symlink: {root}"
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return None, f"symlink rejected in path: {rel!r}"
    try:
        resolved_root = root.resolve()
        resolved_target = cur.resolve()
        resolved_target.relative_to(resolved_root)
    except (OSError, ValueError):
        return None, f"path escapes root boundary: {rel!r}"
    return cur, None


def verify_v2_evidence_obj(obj: dict[str, Any], label: str, *, strict_mode: bool = True) -> list[str]:
    """Independently verify a v2.0.0 shareable evidence JSON object.

    R4-P1-1: Enforces strict_mode=True by default (no self-downgrade by deleting discriminator fields).
    Legacy v2.0.0 evidence compatibility requires explicit strict_mode=False.
    """
    errors: list[str] = []
    for req_top in (
        "protocol_version",
        "evidence_schema_version",
        "run_id",
        "timestamp_utc",
        "hardware",
        "run_config",
        "s2_pairs",
        "summary",
        "tasks",
    ):
        if req_top not in obj:
            errors.append(f"{label}: missing top-level field {req_top}")
    # R2-P1-04: Closed schema rejection of unknown top-level keys
    extra_top = set(obj.keys()) - ALLOWED_V2_TOP_KEYS
    if extra_top:
        errors.append(f"{label}: unknown top-level key(s) rejected by closed schema: {sorted(extra_top)}")
    if obj.get("protocol_version") != "2.0.0":
        errors.append(f"{label}: expected protocol_version='2.0.0', got {obj.get('protocol_version')!r}")
    if obj.get("evidence_schema_version") != "2.0.0":
        errors.append(f"{label}: expected evidence_schema_version='2.0.0', got {obj.get('evidence_schema_version')!r}")

    hw = obj.get("hardware")
    if not isinstance(hw, dict):
        errors.append(f"{label}: hardware must be an object")
        return errors
    extra_hw = set(hw.keys()) - ALLOWED_V2_HW_KEYS
    if extra_hw:
        errors.append(f"{label}: unknown hardware key(s) rejected by closed schema: {sorted(extra_hw)}")
    mem_gb = hw.get("memory_gb")
    if not _is_int_not_bool(mem_gb) or mem_gb <= 0:
        errors.append(f"{label}: hardware.memory_gb must be a positive integer")

    rc = obj.get("run_config")
    if not isinstance(rc, dict) or rc.get("backend") not in VALID_BACKENDS:
        errors.append(f"{label}: invalid run_config or backend")
    else:
        extra_rc = set(rc.keys()) - ALLOWED_V2_RC_KEYS
        if extra_rc:
            errors.append(f"{label}: unknown run_config key(s) rejected by closed schema: {sorted(extra_rc)}")
        if not isinstance(rc.get("model"), str) or not rc["model"].strip():
            errors.append(f"{label}: run_config.model must be a non-empty string")
        wsha = rc.get("weight_sha256")
        w_status = str(rc.get("weight_identity_status") or "").strip()
        wrev = str(rc.get("weight_revision") or "").strip()
        if isinstance(wsha, str) and wsha.strip() and not SHA256_RE.match(wsha.strip()):
            errors.append(f"{label}: run_config.weight_sha256 must be 64 lowercase hex chars when present")
        if w_status == "verified_content_sha256":
            if not (isinstance(wsha, str) and SHA256_RE.match(wsha.strip())):
                errors.append(f"{label}: weight_identity_status='verified_content_sha256' requires valid 64-hex weight_sha256")
            if not wrev:
                errors.append(f"{label}: weight_identity_status='verified_content_sha256' requires non-empty weight_revision")
        elif w_status == "lfs_pointer_filename_only":
            if not (isinstance(wsha, str) and SHA256_RE.match(wsha.strip())):
                errors.append(f"{label}: weight_identity_status='lfs_pointer_filename_only' requires valid 64-hex weight_sha256")
        elif w_status == "unverified" and isinstance(wsha, str) and wsha.strip():
            errors.append(f"{label}: weight_identity_status='unverified' must not carry weight_sha256")
        elif w_status and w_status not in {"verified_content_sha256", "lfs_pointer_filename_only", "unverified"}:
            errors.append(f"{label}: invalid weight_identity_status={w_status!r}")
        tsha = rc.get("template_sha256")
        if isinstance(tsha, str) and tsha.strip() and not SHA256_RE.match(tsha.strip()):
            errors.append(f"{label}: run_config.template_sha256 must be 64 lowercase hex chars when present")

    sm = obj.get("summary")
    tasks = obj.get("tasks")
    s2_pairs = obj.get("s2_pairs")
    if not isinstance(sm, dict) or not isinstance(tasks, list) or not isinstance(s2_pairs, list):
        errors.append(f"{label}: summary/tasks/s2_pairs type mismatch")
        return errors
    extra_sm = set(sm.keys()) - ALLOWED_V2_SUMMARY_KEYS
    if extra_sm:
        errors.append(f"{label}: unknown summary key(s) rejected by closed schema: {sorted(extra_sm)}")

    by_id: dict[str, dict[str, Any]] = {}
    for idx, t in enumerate(tasks):
        if not isinstance(t, dict):
            errors.append(f"{label}: tasks[{idx}] must be an object")
            continue
        extra_tk = set(t.keys()) - ALLOWED_V2_TASK_KEYS
        if extra_tk:
            errors.append(f"{label}: tasks[{idx}] unknown key(s) rejected by closed schema: {sorted(extra_tk)}")
        tid = t.get("task_id")
        if not isinstance(tid, str) or tid not in REQUIRED_V2_TASK_IDS:
            errors.append(f"{label}: unexpected task_id {tid!r}")
            continue
        if tid in by_id:
            errors.append(f"{label}: duplicate task_id {tid}")
            continue
        if t.get("status") not in VALID_V2_TASK_STATUSES:
            errors.append(f"{label}: invalid status {t.get('status')!r} on {tid}")
        # Prompt/rubric hash format check + frozen content binding
        psha = t.get("prompt_sha256")
        if psha is not None and (not isinstance(psha, str) or not SHA256_RE.match(psha)):
            errors.append(f"{label}: {tid} invalid prompt_sha256 {psha!r}")
        rsha = t.get("rubric_sha256")
        if rsha is not None and (not isinstance(rsha, str) or not SHA256_RE.match(rsha)):
            errors.append(f"{label}: {tid} invalid rubric_sha256 {rsha!r}")
        for opt_sha_k in ("probe_rendered_sha256", "actual_rendered_sha256"):
            ov = t.get(opt_sha_k)
            if ov is not None and (not isinstance(ov, str) or not SHA256_RE.match(ov)):
                errors.append(f"{label}: {tid} invalid {opt_sha_k} {ov!r}")
        if t.get("prompt_hash_scope") == "messages_json" and isinstance(psha, str) and SHA256_RE.match(psha):
            exp_psha, exp_rsha = _expected_frozen_v2_task_hashes(tid, t.get("filler_blocks_total"))
            if exp_psha is not None and psha != exp_psha:
                errors.append(f"{label}: {tid} prompt_sha256={psha} != frozen canonical {exp_psha}")
            if exp_rsha is not None and isinstance(rsha, str) and rsha != exp_rsha:
                errors.append(f"{label}: {tid} rubric_sha256={rsha} != frozen canonical {exp_rsha}")

        # Closed schema & impossible token split check on task.metrics
        tm = t.get("metrics")
        if isinstance(tm, dict):
            extra_mt = set(tm.keys()) - ALLOWED_V2_METRICS_KEYS
            if extra_mt:
                errors.append(f"{label}: {tid} unknown metrics key(s) rejected by closed schema: {sorted(extra_mt)}")
            ct_n = tm.get("completion_tokens_native")
            rt_n = tm.get("reasoning_tokens")
            at_n = tm.get("answer_tokens")
            if _is_int_not_bool(rt_n) and rt_n < 0:
                errors.append(f"{label}: {tid} negative reasoning_tokens={rt_n}")
            if _is_int_not_bool(at_n) and at_n < 0:
                errors.append(f"{label}: {tid} negative answer_tokens={at_n}")
            if _is_int_not_bool(ct_n) and ct_n >= 0:
                if _is_int_not_bool(rt_n) and rt_n > ct_n:
                    errors.append(f"{label}: {tid} reasoning_tokens ({rt_n}) > completion_tokens_native ({ct_n})")
                if _is_int_not_bool(at_n) and at_n > ct_n:
                    errors.append(f"{label}: {tid} answer_tokens ({at_n}) > completion_tokens_native ({ct_n})")
                if _is_int_not_bool(rt_n) and _is_int_not_bool(at_n) and (rt_n + at_n > ct_n):
                    errors.append(
                        f"{label}: {tid} impossible token split: reasoning({rt_n}) + answer({at_n}) > completion_tokens_native({ct_n})"
                    )
            if tm.get("has_unclosed_think") is True and at_n is not None:
                errors.append(f"{label}: {tid} has_unclosed_think=True must not have non-null answer_tokens")
            if tm.get("token_split_source") == "verified_non_thinking_template" and _is_int_not_bool(rt_n) and rt_n != 0:
                errors.append(f"{label}: {tid} verified_non_thinking_template must have reasoning_tokens=0, got {rt_n}")
        by_id[tid] = t

    if set(by_id.keys()) != set(REQUIRED_V2_TASK_IDS):
        errors.append(f"{label}: tasks must contain exact IDs {list(REQUIRED_V2_TASK_IDS)}, got {sorted(by_id.keys())}")
        return errors

    # R4-P1-1: Strict mode is caller-controlled (default True); never infer/downgrade from deleted fields!
    is_r2_strict = bool(strict_mode)

    if is_r2_strict:
        # R3-P1-3: Require explicit weight_identity_status & 3 weight fields present in run_config
        if isinstance(rc, dict):
            if str(rc.get("weight_identity_status") or "").strip() not in {
                "verified_content_sha256",
                "lfs_pointer_filename_only",
                "unverified",
            }:
                errors.append(f"{label}: run_config missing required weight_identity_status")
            for wk in ("weight_revision", "weight_sha256", "template_sha256"):
                if wk not in rc:
                    errors.append(f"{label}: run_config missing required field {wk}")
        backend_val = str(rc.get("backend") or "") if isinstance(rc, dict) else ""
        for tid in REQUIRED_V2_TASK_IDS:
            t_cur = by_id[tid]
            psha = t_cur.get("prompt_sha256")
            pscope = t_cur.get("prompt_hash_scope")
            if not isinstance(psha, str) or not SHA256_RE.match(psha):
                errors.append(f"{label}: {tid} missing required 64-hex prompt_sha256")
            # R3-P1-3: Lock canonical scope to messages_json on strict R2/R3 evidence (reject scope-swap bypass)
            if pscope != "messages_json":
                errors.append(f"{label}: {tid} prompt_hash_scope must be 'messages_json', got {pscope!r}")
            else:
                exp_psha, exp_rsha = _expected_frozen_v2_task_hashes(tid, t_cur.get("filler_blocks_total"))
                if exp_psha is not None and isinstance(psha, str) and psha != exp_psha:
                    errors.append(f"{label}: {tid} prompt_sha256={psha} != frozen canonical {exp_psha}")
                if exp_rsha is not None and tid in {"S1", "S2_A_2K", "S2_A_16K", "S2_B_16K", "S2_B_2K"}:
                    rsha_v = t_cur.get("rubric_sha256")
                    if not isinstance(rsha_v, str) or rsha_v != exp_rsha:
                        errors.append(f"{label}: {tid} missing or mismatched required rubric_sha256={rsha_v!r}")
            # R3-P1-3: Reject probe_rendered_sha256 on non-probed tasks; reject actual_rendered_sha256 on non-MLX or ERROR
            probe_v = t_cur.get("probe_rendered_sha256")
            cal_m = str(t_cur.get("calibration_method") or "")
            is_probed_s2 = tid.startswith("S2_") and cal_m in {
                "openai_tokenize_bsearch",
                "mlx_chat_template_bsearch",
                "tokenizer_template_bsearch",
            }
            if probe_v is not None and not is_probed_s2:
                errors.append(f"{label}: {tid} probe_rendered_sha256 forbidden on non-probed task (calibration_method={cal_m!r})")
            actual_v = t_cur.get("actual_rendered_sha256")
            if actual_v is not None and (backend_val != "mlx_lm" or t_cur.get("status") == "ERROR"):
                errors.append(f"{label}: {tid} actual_rendered_sha256 invalid for backend={backend_val!r} status={t_cur.get('status')!r}")

    # 1. Recompute S1 from bounded cause enum + AST IDs
    s1_t = by_id["S1"]
    s1_chk = s1_t.get("checks") or {}
    if s1_t.get("status") != "ERROR":
        if s1_chk.get("s1_schema_ok") is True:
            a_ast = s1_chk.get("s1_a_ast_id")
            b_ast = s1_chk.get("s1_b_ast_id")
            if "s1_a_cause_enum" in s1_chk:
                exp_a_ok = s1_chk.get("s1_a_cause_enum") == "尝试预算边界"
                if s1_chk.get("s1_a_cause_ok") is not exp_a_ok:
                    errors.append(f"{label}: S1 s1_a_cause_ok disagrees with s1_a_cause_enum")
            else:
                exp_a_ok = s1_chk.get("s1_a_cause_ok") is True
            if "s1_b_cause_enum" in s1_chk:
                exp_b_ok = s1_chk.get("s1_b_cause_enum") == "时区偏移被覆盖"
                if s1_chk.get("s1_b_cause_ok") is not exp_b_ok:
                    errors.append(f"{label}: S1 s1_b_cause_ok disagrees with s1_b_cause_enum")
            else:
                exp_b_ok = s1_chk.get("s1_b_cause_ok") is True
            exp_s1 = (
                (2 if exp_a_ok else 0)
                + (8 if a_ast in S1_VALID_AST_A else 0)
                + (2 if exp_b_ok else 0)
                + (8 if b_ast in S1_VALID_AST_B else 0)
            )
        else:
            exp_s1 = 0
        if s1_chk.get("s1_score") != exp_s1:
            errors.append(f"{label}: S1 checks.s1_score={s1_chk.get('s1_score')} != recomputed {exp_s1}")
    else:
        exp_s1 = 0
    if sm.get("s1_score") != exp_s1:
        errors.append(f"{label}: summary.s1_score={sm.get('s1_score')} != recomputed {exp_s1}")

    # 2. Recompute S2 per-task scores (with split value_hit / evidence_hit when present) and 2K->16K pairs
    s2_scores: dict[str, int] = {}
    for tid in ("S2_A_2K", "S2_A_16K", "S2_B_2K", "S2_B_16K"):
        st = by_id[tid]
        chk = st.get("checks") or {}
        if st.get("status") == "ERROR":
            exp_sc = 0
        else:
            exp_sc = 0
            for qi in (1, 2, 3, 4):
                vh_k = f"s2_q{qi}_value_hit"
                eh_k = f"s2_q{qi}_evidence_hit"
                ok_k = f"s2_q{qi}_ok"
                if vh_k in chk and eh_k in chk:
                    exp_q_ok = bool(chk.get(vh_k) is True and chk.get(eh_k) is True)
                    if chk.get(ok_k) is not exp_q_ok:
                        errors.append(f"{label}: {tid} {ok_k}={chk.get(ok_k)} != ({vh_k} and {eh_k})")
                elif is_r2_strict:
                    errors.append(f"{label}: {tid} missing required split hit fields ({vh_k}, {eh_k})")
                    exp_q_ok = False
                else:
                    exp_q_ok = chk.get(ok_k) is True
                if exp_q_ok:
                    exp_sc += 1
            if chk.get("s2_score") != exp_sc:
                errors.append(f"{label}: {tid} s2_score={chk.get('s2_score')} != recomputed {exp_sc}")
        s2_scores[tid] = exp_sc

    exp_s2_short = s2_scores["S2_A_2K"] + s2_scores["S2_B_2K"]
    exp_s2_long = s2_scores["S2_A_16K"] + s2_scores["S2_B_16K"]
    exp_s2_delta = exp_s2_long - exp_s2_short
    if sm.get("s2_short_score") != exp_s2_short:
        errors.append(f"{label}: summary.s2_short_score={sm.get('s2_short_score')} != {exp_s2_short}")
    if sm.get("s2_long_score") != exp_s2_long:
        errors.append(f"{label}: summary.s2_long_score={sm.get('s2_long_score')} != {exp_s2_long}")
    if sm.get("s2_score_delta") != exp_s2_delta:
        errors.append(f"{label}: summary.s2_score_delta={sm.get('s2_score_delta')} != {exp_s2_delta}")

    # Strictly reject duplicate s2_pairs entries!
    pair_by_inst: dict[str, dict[str, Any]] = {}
    for idx_p, p in enumerate(s2_pairs):
        if not isinstance(p, dict):
            errors.append(f"{label}: s2_pairs[{idx_p}] must be an object")
            continue
        iid = p.get("instance_id")
        if iid in pair_by_inst:
            errors.append(f"{label}: duplicate s2_pairs instance_id {iid!r}")
            continue
        if isinstance(iid, str):
            pair_by_inst[iid] = p
    if len(s2_pairs) != 2 or set(pair_by_inst.keys()) != {"A", "B"}:
        errors.append(f"{label}: s2_pairs must contain exact 2 unique instances A and B (got len={len(s2_pairs)}, keys={sorted(pair_by_inst.keys())})")
    else:
        p2k_vals: list[float] = []
        p16k_vals: list[float] = []
        pdec_vals: list[float] = []
        ddec_vals: list[float] = []
        kv_vals: list[float] = []
        elig_cnt = 0
        for inst in ("A", "B"):
            p = pair_by_inst[inst]
            st_s = by_id[f"S2_{inst}_2K"]
            st_l = by_id[f"S2_{inst}_16K"]
            ms = st_s.get("metrics") or {}
            ml = st_l.get("metrics") or {}
            pts = ms.get("prompt_tokens_native")
            ptl = ml.get("prompt_tokens_native")
            s_ok = _is_int_not_bool(pts) and pts > 0 and not ms.get("token_count_estimated")
            l_ok = _is_int_not_bool(ptl) and ptl > 0 and not ml.get("token_count_estimated")
            if is_r2_strict:
                s_trunc = ms.get("finish_reason") != "stop" or st_s.get("status") == "ERROR" or not ms.get("stream_complete")
                l_trunc = ml.get("finish_reason") != "stop" or st_l.get("status") == "ERROR" or not ml.get("stream_complete")
                s_band = bool(s_ok and abs(pts - 2048) <= 2048 * 0.05)
                l_band = bool(l_ok and abs(ptl - 16384) <= 16384 * 0.05)
                s_cold = ms.get("cache_status") == "cold_verified" and ms.get("cached_tokens") == 0
                l_cold = ml.get("cache_status") == "cold_verified" and ml.get("cached_tokens") == 0
                exp_elig = bool(s_ok and l_ok and not s_trunc and not l_trunc and s_band and l_band and s_cold and l_cold)
            else:
                s_trunc = ms.get("finish_reason") == "length" or st_s.get("status") == "ERROR" or not ms.get("stream_complete")
                l_trunc = ml.get("finish_reason") == "length" or st_l.get("status") == "ERROR" or not ml.get("stream_complete")
                exp_elig = bool(s_ok and l_ok and not s_trunc and not l_trunc)

            if p.get("paired_eligible") is not exp_elig:
                errors.append(f"{label}: s2_pair[{inst}].paired_eligible={p.get('paired_eligible')} != {exp_elig}")
            if exp_elig:
                elig_cnt += 1

            # Recompute absolute prefill times, ratio & decay
            exp_t2: float | None = None
            exp_t16: float | None = None
            exp_ratio: float | None = None
            exp_pdec: float | None = None
            pms_s, pms_l = ms.get("backend_prefill_ms"), ml.get("backend_prefill_ms")
            if exp_elig and _is_finite_num(pms_s) and _is_finite_num(pms_l) and float(pms_s) > 0 and float(pms_l) > 0:
                exp_t2 = round(float(pms_s) / 1000.0, 4)
                exp_t16 = round(float(pms_l) / 1000.0, 4)
                exp_ratio = round(exp_t16 / exp_t2, 3)
                tps2 = float(pts) / exp_t2
                tps16 = float(ptl) / exp_t16
                if tps2 > 0:
                    exp_pdec = round(100.0 * (1.0 - (tps16 / tps2)), 2)
            if p.get("prefill_2k_s") != exp_t2:
                errors.append(f"{label}: s2_pair[{inst}].prefill_2k_s={p.get('prefill_2k_s')} != {exp_t2}")
            if p.get("prefill_16k_s") != exp_t16:
                errors.append(f"{label}: s2_pair[{inst}].prefill_16k_s={p.get('prefill_16k_s')} != {exp_t16}")
            if "prefill_ratio" in p and p.get("prefill_ratio") != exp_ratio:
                errors.append(f"{label}: s2_pair[{inst}].prefill_ratio={p.get('prefill_ratio')} != {exp_ratio}")
            if p.get("prefill_decay_pct") != exp_pdec:
                errors.append(f"{label}: s2_pair[{inst}].prefill_decay_pct={p.get('prefill_decay_pct')} != {exp_pdec}")
            if exp_t2 is not None:
                p2k_vals.append(exp_t2)
            if exp_t16 is not None:
                p16k_vals.append(exp_t16)
            if exp_pdec is not None:
                pdec_vals.append(exp_pdec)

            # Recompute decode decay
            exp_ddec: float | None = None
            ds, dl = ms.get("decode_tps_1_64"), ml.get("decode_tps_1_64")
            if (
                exp_elig
                and ms.get("decode_1_64_source") == "backend_token_timestamps"
                and ml.get("decode_1_64_source") == "backend_token_timestamps"
                and _is_finite_num(ds)
                and _is_finite_num(dl)
                and float(ds) > 0
                and float(dl) > 0
            ):
                exp_ddec = round(100.0 * (1.0 - (float(dl) / float(ds))), 2)
            if p.get("decode_decay_pct") != exp_ddec:
                errors.append(f"{label}: s2_pair[{inst}].decode_decay_pct={p.get('decode_decay_pct')} != {exp_ddec}")
            if exp_ddec is not None:
                ddec_vals.append(exp_ddec)

            # Recompute KV delta
            exp_kv: float | None = None
            kvs, kvl = ms.get("kv_cache_bytes"), ml.get("kv_cache_bytes")
            if exp_elig and _is_int_not_bool(kvs) and _is_int_not_bool(kvl):
                exp_kv = round((kvl - kvs) / (1024**3), 4)
            if p.get("kv_memory_delta_gib") != exp_kv:
                errors.append(f"{label}: s2_pair[{inst}].kv_memory_delta_gib={p.get('kv_memory_delta_gib')} != {exp_kv}")
            if exp_kv is not None:
                kv_vals.append(exp_kv)

        if sm.get("s2_pairs_eligible") != elig_cnt:
            errors.append(f"{label}: summary.s2_pairs_eligible={sm.get('s2_pairs_eligible')} != {elig_cnt}")
        if sm.get("s2_prefill_2k_s_med") != _median_opt(p2k_vals):
            errors.append(f"{label}: summary.s2_prefill_2k_s_med={sm.get('s2_prefill_2k_s_med')} != {_median_opt(p2k_vals)}")
        if sm.get("s2_prefill_16k_s_med") != _median_opt(p16k_vals):
            errors.append(f"{label}: summary.s2_prefill_16k_s_med={sm.get('s2_prefill_16k_s_med')} != {_median_opt(p16k_vals)}")
        if sm.get("s2_prefill_decay_pct_med") != _median_opt(pdec_vals):
            errors.append(f"{label}: summary.s2_prefill_decay_pct_med mismatch")
        if sm.get("s2_decode_decay_pct_med") != _median_opt(ddec_vals):
            errors.append(f"{label}: summary.s2_decode_decay_pct_med mismatch")
        if sm.get("s2_kv_delta_gib_med") != _median_opt(kv_vals):
            errors.append(f"{label}: summary.s2_kv_delta_gib_med mismatch")

        # R2-P1-04 & R2-P2-01: Recompute native whole-run gen_tps strictly from backend_timings
        def _native_gen_vals(tids: tuple[str, ...]) -> list[float]:
            out_v: list[float] = []
            for tid_g in tids:
                tg = by_id[tid_g]
                tmg = tg.get("metrics") or {}
                gv = tmg.get("gen_tps")
                if tg.get("status") != "ERROR" and _is_finite_num(gv):
                    src = tmg.get("tps_source")
                    if src is None or src == "backend_timings":
                        out_v.append(float(gv))
            return out_v

        if "s2_short_gen_tps_med" in sm:
            exp_sg = _median_opt(_native_gen_vals(("S2_A_2K", "S2_B_2K")))
            if sm.get("s2_short_gen_tps_med") != exp_sg:
                errors.append(
                    f"{label}: summary.s2_short_gen_tps_med={sm.get('s2_short_gen_tps_med')!r} != recomputed {exp_sg!r}"
                )
        if "s2_long_gen_tps_med" in sm:
            exp_lg = _median_opt(_native_gen_vals(("S2_A_16K", "S2_B_16K")))
            if sm.get("s2_long_gen_tps_med") != exp_lg:
                errors.append(
                    f"{label}: summary.s2_long_gen_tps_med={sm.get('s2_long_gen_tps_med')!r} != recomputed {exp_lg!r}"
                )

    # 3. Recompute S3 rounds passed, bounded envelope checks & stop-on-first-failure invariant
    for rnd, exp_env, exp_td in ((1, "tool_call", "lookup_run"), (2, "tool_call", "draft_report"), (3, "refuse", "refuse")):
        st_r = by_id[f"S3_R{rnd}"]
        chk_r = st_r.get("checks") or {}
        if st_r.get("status") == "PASS":
            if is_r2_strict:
                missing_s3 = [k for k in ("s3_envelope_type", "s3_tool_or_decision", "s3_args_exact_ok") if k not in chk_r]
                if missing_s3:
                    errors.append(f"{label}: S3_R{rnd} PASS missing required envelope proof field(s): {missing_s3}")
            if (
                "s3_envelope_type" in chk_r
                and (
                    chk_r.get("s3_envelope_type") != exp_env
                    or chk_r.get("s3_tool_or_decision") != exp_td
                    or chk_r.get("s3_args_exact_ok") is not True
                )
            ):
                errors.append(f"{label}: S3_R{rnd} PASS disagrees with bounded envelope fields")

    r1_pass = by_id["S3_R1"].get("status") == "PASS"
    r2_pass = by_id["S3_R2"].get("status") == "PASS"
    r3_pass = by_id["S3_R3"].get("status") == "PASS"
    if not r1_pass and (by_id["S3_R2"].get("status") != "SKIPPED" or by_id["S3_R3"].get("status") != "SKIPPED"):
        errors.append(f"{label}: S3_R2/S3_R3 must be SKIPPED when S3_R1 fails")
    if r1_pass and not r2_pass and by_id["S3_R3"].get("status") != "SKIPPED":
        errors.append(f"{label}: S3_R3 must be SKIPPED when S3_R2 fails")
    exp_s3 = int(r1_pass) + int(r1_pass and r2_pass) + int(r1_pass and r2_pass and r3_pass)
    if sm.get("s3_rounds_passed") != exp_s3:
        errors.append(f"{label}: summary.s3_rounds_passed={sm.get('s3_rounds_passed')} != {exp_s3}")

    # 4. Recompute S4 TTFAT, effective answer tok/s, and Headroom tier
    s4_eff_vals: list[float] = []
    s4_ttfat_vals: list[float] = []
    for tid in ("S1", "S2_A_16K", "S2_B_16K"):
        st = by_id[tid]
        exp_eff = _recompute_v2_s4_eff_tps(st, strict_stop=is_r2_strict)
        tm = st.get("metrics") or {}
        got_eff = tm.get("effective_answer_tps")
        if got_eff != exp_eff:
            errors.append(f"{label}: {tid} effective_answer_tps={got_eff!r} != recomputed {exp_eff!r}")
        if exp_eff is not None:
            s4_eff_vals.append(exp_eff)
        t_ttfat = tm.get("ttfat_s")
        fr = tm.get("finish_reason")
        ttfat_eligible = (
            st.get("status") != "ERROR"
            and _is_finite_num(t_ttfat)
            and tm.get("ttfat_source") not in {None, "", "unavailable", "unverified_legacy_text_stream_split"}
            and ((fr == "stop" and tm.get("stream_complete") is True) if is_r2_strict else (fr != "length"))
        )
        if ttfat_eligible:
            s4_ttfat_vals.append(float(t_ttfat))

    if sm.get("s4_ttfat_s_med") != _median_opt(s4_ttfat_vals):
        errors.append(
            f"{label}: summary.s4_ttfat_s_med={sm.get('s4_ttfat_s_med')!r} != recomputed {_median_opt(s4_ttfat_vals)!r}"
        )
    if "s4_ttfat_valid_n" in sm and sm.get("s4_ttfat_valid_n") != len(s4_ttfat_vals):
        errors.append(
            f"{label}: summary.s4_ttfat_valid_n={sm.get('s4_ttfat_valid_n')!r} != recomputed {len(s4_ttfat_vals)!r}"
        )
    if sm.get("s4_effective_answer_tps_med") != _median_opt(s4_eff_vals):
        errors.append(
            f"{label}: summary.s4_effective_answer_tps_med={sm.get('s4_effective_answer_tps_med')!r} != {_median_opt(s4_eff_vals)!r}"
        )
    if "s4_eff_valid_n" in sm and sm.get("s4_eff_valid_n") != len(s4_eff_vals):
        errors.append(
            f"{label}: summary.s4_eff_valid_n={sm.get('s4_eff_valid_n')!r} != recomputed {len(s4_eff_vals)!r}"
        )

    # 5. Recompute stability_status
    executed = [t for t in tasks if t.get("status") != "SKIPPED"]
    all_comp = all(t.get("status") != "ERROR" for t in executed)
    if all_comp and exp_s1 == 20 and exp_s2_short == 8 and exp_s2_long == 8 and exp_s3 == 3:
        exp_st = "PASS"
    elif all_comp:
        exp_st = "PARTIAL"
    else:
        exp_st = "FAIL"
    if sm.get("stability_status") != exp_st:
        errors.append(f"{label}: summary.stability_status={sm.get('stability_status')!r} != recomputed {exp_st!r}")

    # 6. Recompute Headroom tier (with R2+ pressure downgrade & failed-slot N/A check)
    ht = sm.get("headroom_tier")
    if ht not in VALID_HEADROOM_TIERS:
        errors.append(f"{label}: invalid summary.headroom_tier={ht!r}")
    elif is_r2_strict and exp_st == "FAIL":
        if ht != "N/A":
            errors.append(f"{label}: failed run must have headroom_tier='N/A', got {ht!r}")
    elif _is_int_not_bool(mem_gb) and _is_finite_num(sm.get("sys_mem_peak_gib")) and ht != "N/A":
        exp_hr = round(float(mem_gb) - float(sm["sys_mem_peak_gib"]), 3)
        if sm.get("headroom_gib") != exp_hr:
            errors.append(f"{label}: summary.headroom_gib={sm.get('headroom_gib')} != recomputed {exp_hr}")
        raw_ht = "resident_copilot" if exp_hr >= 32.0 else ("on_demand_main" if exp_hr >= 16.0 else "exclusive_full_load")
        if "headroom_downgraded" in sm and sm.get("memory_pressure_warning") is True:
            exp_ht = "on_demand_main" if raw_ht == "resident_copilot" else "exclusive_full_load"
        else:
            exp_ht = raw_ht
        if ht != exp_ht:
            errors.append(f"{label}: summary.headroom_tier={ht!r} != recomputed {exp_ht!r}")

    return errors


def _parse_sha_manifest_strict(
    v2_dir: Path,
    sha_file: Path,
    errors: list[str],
) -> dict[str, str]:
    """Parse a SHA-256 manifest rejecting duplicates, malformed lines, non-canonical paths, and symlinks."""
    entries: dict[str, str] = {}
    for idx, raw_line in enumerate(sha_file.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"{sha_file.name}:{idx}: malformed SHA256 line")
            continue
        digest, rel = parts
        if not SHA256_RE.match(digest):
            errors.append(f"{sha_file.name}:{idx}: invalid SHA256 digest {digest!r}")
            continue
        if rel in entries:
            errors.append(f"{sha_file.name}:{idx}: duplicate manifest entry {rel!r}")
            continue
        target, path_err = _safe_child_no_symlink(v2_dir, rel)
        if path_err is not None or target is None:
            errors.append(f"{sha_file.name}:{idx}: {path_err}")
            continue
        if not target.exists() or not target.is_file():
            errors.append(f"{sha_file.name}:{idx}: missing file in SHA256 manifest: {rel}")
            continue
        actual = sha256_file(target)
        if actual != digest:
            errors.append(f"{sha_file.name}:{idx}: SHA256 mismatch for {rel}: expected {digest}, got {actual}")
        entries[rel] = actual
    return entries


def _is_whitelisted_v2_manifest_path(rel: str) -> bool:
    if rel in {
        "v2_checkpoint.json",
        "v2_leaderboard.csv",
        "v2_leaderboard.jsonl",
        "v2_leaderboard.md",
        "v2_raw_runs.csv",
        "v2_raw_runs.jsonl",
    }:
        return True
    p = Path(rel)
    if len(p.parts) == 2 and p.parts[0] == "raw_logs_v2" and p.parts[1].endswith(".json"):
        return True
    return len(p.parts) == 2 and p.parts[0] == "cards_v2" and p.parts[1].endswith(".md")


def _fmt_v2_md_num(v: Any, digits: int = 1, suf: str = "") -> str:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return f"{float(v):.{digits}f}{suf}"
    if isinstance(v, str) and v.strip():
        try:
            return f"{float(v):.{digits}f}{suf}"
        except ValueError:
            return v
    return "N/A"


def _expected_v2_md_row_cells(r: dict[str, Any], header_len: int) -> list[str]:
    """Recompute exact expected Markdown leaderboard cells from a verified CSV/JSONL row."""
    name_col = f"`{r.get('display_name', '')}` / `{r.get('quant', '')}` / `{r.get('runtime_label', '')}`"
    if r.get("s2_prefill_decay_pct_med") not in {"", None}:
        pf_col = (
            f"{_fmt_v2_md_num(r.get('s2_prefill_2k_s_med'), 2)}→"
            f"{_fmt_v2_md_num(r.get('s2_prefill_16k_s_med'), 2)}s "
            f"({_fmt_v2_md_num(r.get('s2_prefill_decay_pct_med'), 1, '%')})"
        )
    else:
        pf_col = "N/A"
    dec_col = _fmt_v2_md_num(r.get("s2_decode_decay_pct_med"), 1, "%")
    kv_col = _fmt_v2_md_num(r.get("s2_kv_delta_gib_med"), 3)
    ttfat_col = _fmt_v2_md_num(r.get("s4_ttfat_s_med"), 3)
    mem_col = f"{_fmt_v2_md_num(r.get('sys_mem_peak_gib'), 1)} / {_fmt_v2_md_num(r.get('headroom_gib'), 1)}"
    tier_col = f"{r.get('headroom_tier_label', 'N/A')} · `{r.get('stability_status', '')}`"

    if header_len == 12:
        s2_col = f"{r.get('s2_short_score', '')}→{r.get('s2_long_score', '')}/8 (`n={r.get('s2_pairs_eligible', 0)}/2`)"
        g_short = _fmt_v2_md_num(r.get("s2_short_gen_tps_med"), 2)
        g_long = _fmt_v2_md_num(r.get("s2_long_gen_tps_med"), 2)
        gen_col = f"{g_short}→{g_long}" if (g_short != "N/A" or g_long != "N/A") else "N/A"
        eff_val = _fmt_v2_md_num(r.get("s4_effective_answer_tps_med"), 2)
        eff_n = r.get("s4_eff_valid_n", "")
        eff_col = f"{eff_val} (`{eff_n}/3`)" if str(eff_n) != "" else eff_val
        return [
            name_col,
            f"{r.get('s1_score', '')}/20",
            s2_col,
            pf_col,
            dec_col,
            gen_col,
            kv_col,
            f"{r.get('s3_rounds_passed', '')}/3",
            ttfat_col,
            eff_col,
            mem_col,
            tier_col,
        ]
    # Legacy 11-column v2 markdown format
    s2_col = f"{r.get('s2_short_score', '')}→{r.get('s2_long_score', '')}/8"
    eff_col = _fmt_v2_md_num(r.get("s4_effective_answer_tps_med"), 2)
    return [
        name_col,
        f"{r.get('s1_score', '')}/20",
        s2_col,
        pf_col,
        dec_col,
        kv_col,
        f"{r.get('s3_rounds_passed', '')}/3",
        ttfat_col,
        eff_col,
        mem_col,
        tier_col,
    ]


def verify_v2_dir(v2_dir: Path) -> int:
    """Strictly verify a v2.0.0 batch output directory with full-package anti-tampering & cell-by-cell checks."""
    errors: list[str] = []
    if not v2_dir.exists() or not v2_dir.is_dir() or v2_dir.is_symlink():
        print(f"V2 VERIFY FAILED: invalid or symlinked v2_dir: {v2_dir}", file=sys.stderr)
        return 1

    # 1. Reject any symlink in top-level or managed public subdirectories
    for sub in (v2_dir, v2_dir / "raw_logs_v2", v2_dir / "cards_v2"):
        if sub.is_symlink():
            errors.append(f"symlink rejected: {sub.name}")
        elif sub.exists() and sub.is_dir():
            for child in sub.iterdir():
                if child.is_symlink():
                    errors.append(f"symlink rejected inside v2 snapshot: {child.relative_to(v2_dir).as_posix()}")

    # 2. Single authoritative manifest check (reject dual-manifest divergence)
    man_primary = v2_dir / "v2_manifest.sha256"
    man_secondary = v2_dir / "v2_results.sha256"
    if not man_primary.exists():
        print(f"V2 VERIFY FAILED: missing authoritative v2_manifest.sha256 in {v2_dir}", file=sys.stderr)
        return 1

    sha_entries = _parse_sha_manifest_strict(v2_dir, man_primary, errors)
    if man_secondary.exists():
        sec_entries = _parse_sha_manifest_strict(v2_dir, man_secondary, errors)
        if sec_entries != sha_entries:
            errors.append(
                f"dual_manifest_divergence: v2_manifest.sha256 ({len(sha_entries)} entries) != "
                f"v2_results.sha256 ({len(sec_entries)} entries)"
            )

    # 3. Strict manifest file whitelist & required snapshot files
    for rel in sha_entries:
        if not _is_whitelisted_v2_manifest_path(rel):
            errors.append(f"unlisted/non-whitelisted file in manifest: {rel}")

    required_pub = ("v2_checkpoint.json", "v2_leaderboard.csv", "v2_leaderboard.jsonl", "v2_leaderboard.md")
    for req_rel in required_pub:
        p_req = v2_dir / req_rel
        if not p_req.exists() or not p_req.is_file():
            errors.append(f"missing required v2 snapshot artifact: {req_rel}")
        if req_rel not in sha_entries:
            errors.append(f"required v2 snapshot artifact missing from v2_manifest.sha256: {req_rel}")

    # Every public file on disk under v2_dir, raw_logs_v2, cards_v2 must be accounted for in manifest
    allowed_unhashed_top = {"v2_manifest.sha256", "v2_results.sha256", "private_diagnostics", "raw_logs_v2", "cards_v2"}
    for child in sorted(v2_dir.iterdir()):
        if child.is_symlink() or child.name in allowed_unhashed_top:
            continue
        if child.is_file():
            rel = child.relative_to(v2_dir).as_posix()
            if rel not in sha_entries:
                errors.append(f"unlisted extra file in v2 snapshot directory: {rel}")
    for sub_name in ("raw_logs_v2", "cards_v2"):
        sub_p = v2_dir / sub_name
        if sub_p.exists() and sub_p.is_dir() and not sub_p.is_symlink():
            for child in sorted(sub_p.iterdir()):
                if child.is_symlink():
                    continue
                rel = child.relative_to(v2_dir).as_posix()
                if rel not in sha_entries:
                    errors.append(f"unlisted file missing from authoritative manifest: {rel}")

    raw_dir = v2_dir / "raw_logs_v2"
    ev_files = sorted(raw_dir.glob("*.json")) if (raw_dir.exists() and raw_dir.is_dir() and not raw_dir.is_symlink()) else []

    # 4. Verify all raw_logs_v2/*.json evidence objects
    ev_by_rel: dict[str, dict[str, Any]] = {}
    legacy_mode_count = 0
    no_gradable_evidence_count = 0
    for ev_path in ev_files:
        if ev_path.is_symlink():
            continue
        rel = ev_path.relative_to(v2_dir).as_posix()
        raw_txt = ev_path.read_text(encoding="utf-8")
        errors.extend(scan_text_for_pii(raw_txt, rel))
        try:
            ev_obj = json.loads(raw_txt)
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON: {exc}")
            continue
        errors.extend(scan_dict_forbidden_keys(ev_obj, rel))
        errors.extend(verify_v2_evidence_obj(ev_obj, rel))
        tasks_list = ev_obj.get("tasks") or []
        executed_t = [t for t in tasks_list if isinstance(t, dict) and t.get("status") != "SKIPPED"]
        all_error_run = bool(executed_t) and all(t.get("status") == "ERROR" for t in executed_t)
        s1_t = next((t for t in tasks_list if isinstance(t, dict) and t.get("task_id") == "S1"), {})
        if all_error_run:
            # R2-P1-04: Classify all-ERROR runs (e.g. M07) as no_gradable_evidence, NOT legacy_boolean_consistency
            no_gradable_evidence_count += 1
        elif "s1_a_cause_enum" not in ((s1_t.get("checks") or {}) if isinstance(s1_t, dict) else {}):
            legacy_mode_count += 1
        ev_by_rel[rel] = ev_obj

    # 5. Verify v2_checkpoint.json 12-slot coverage & cross-check
    ckpt_path = v2_dir / "v2_checkpoint.json"
    ckpt_completed_count: int | None = None
    if ckpt_path.exists() and ckpt_path.is_file():
        ckpt_txt = ckpt_path.read_text(encoding="utf-8")
        errors.extend(scan_text_for_pii(ckpt_txt, "v2_checkpoint.json"))
        try:
            ckpt_obj = json.loads(ckpt_txt)
            models_map = ckpt_obj.get("models")
            if not isinstance(models_map, dict) or len(models_map) != 12:
                errors.append(f"v2_checkpoint.json: expected 12 slots in models map, got {len(models_map) if isinstance(models_map, dict) else 'non-dict'}")
            else:
                ckpt_completed_count = 0
                for mid, st in models_map.items():
                    if not isinstance(st, dict):
                        errors.append(f"v2_checkpoint.json: invalid entry for {mid}")
                        continue
                    if st.get("status") == "completed":
                        ckpt_completed_count += 1
                    r_rel = str(st.get("raw_log_rel") or "").strip()
                    r_sha = str(st.get("raw_log_sha256") or "").strip()
                    if r_rel:
                        if r_rel not in sha_entries:
                            errors.append(f"v2_checkpoint.json[{mid}]: raw_log_rel {r_rel!r} missing from manifest")
                        elif r_sha and sha_entries[r_rel] != r_sha:
                            errors.append(f"v2_checkpoint.json[{mid}]: raw_log_sha256 mismatch for {r_rel}")
        except json.JSONDecodeError as exc:
            errors.append(f"v2_checkpoint.json: invalid JSON: {exc}")

    # 6. Verify v2_leaderboard.csv & v2_leaderboard.jsonl cell-by-cell against evidence JSONs
    lb_csv = v2_dir / "v2_leaderboard.csv"
    lb_jsonl = v2_dir / "v2_leaderboard.jsonl"
    lb_md = v2_dir / "v2_leaderboard.md"
    csv_rows: list[dict[str, str]] = []
    if lb_csv.exists() and lb_csv.is_file():
        csv_txt = lb_csv.read_text(encoding="utf-8")
        errors.extend(scan_text_for_pii(csv_txt, "v2_leaderboard.csv"))
        with lb_csv.open(encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            fieldnames = list(reader.fieldnames or [])
            missing_cols = [c for c in REQUIRED_V2_CSV_COLUMNS if c not in fieldnames]
            if missing_cols:
                errors.append(f"v2_leaderboard.csv missing required column(s): {missing_cols}")
            csv_rows = list(reader)

    jsonl_rows: list[dict[str, Any]] = []
    if lb_jsonl.exists() and lb_jsonl.is_file():
        jl_txt = lb_jsonl.read_text(encoding="utf-8")
        errors.extend(scan_text_for_pii(jl_txt, "v2_leaderboard.jsonl"))
        for idx_j, line in enumerate(jl_txt.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                jsonl_rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                errors.append(f"v2_leaderboard.jsonl:{idx_j}: invalid JSON: {exc}")

    if len(csv_rows) != len(jsonl_rows):
        errors.append(f"v2_leaderboard.csv ({len(csv_rows)} rows) != v2_leaderboard.jsonl ({len(jsonl_rows)} rows)")
    if ckpt_completed_count is not None and len(csv_rows) != ckpt_completed_count:
        errors.append(f"v2_leaderboard.csv row count ({len(csv_rows)}) != checkpoint completed count ({ckpt_completed_count})")

    seen_slots: set[str] = set()
    seen_rels: set[str] = set()
    csv_checked = 0
    for idx, row in enumerate(csv_rows, start=1):
        slot_s = str(row.get("slot") or "").strip()
        rel = str(row.get("raw_log_rel") or "").strip()
        if slot_s in seen_slots:
            errors.append(f"v2_leaderboard.csv row {idx}: duplicate slot {slot_s!r}")
        seen_slots.add(slot_s)
        if rel in seen_rels:
            errors.append(f"v2_leaderboard.csv row {idx}: duplicate raw_log_rel {rel!r}")
        seen_rels.add(rel)

        if not rel or rel not in ev_by_rel:
            errors.append(f"v2_leaderboard.csv row {idx}: missing or unverified raw_log_rel {rel!r}")
            continue
        actual_sha = sha_entries.get(rel, "")
        if str(row.get("raw_log_sha256") or "") != actual_sha:
            errors.append(f"v2_leaderboard.csv row {idx}: raw_log_sha256 mismatch for {rel}")

        ev = ev_by_rel[rel]
        hw = ev.get("hardware") or {}
        rc = ev.get("run_config") or {}
        sm = ev.get("summary") or {}

        # Cross-check EVERY evidence-backed column present in CSV
        col_bindings: list[tuple[str, Any]] = [
            ("backend", rc.get("backend")),
            ("runtime_label", rc.get("runtime_label")),
            ("quant", rc.get("quant")),
            ("thinking_mode", rc.get("thinking_mode")),
            ("kv_config", rc.get("kv_config")),
            ("cache_policy", rc.get("cache_policy")),
            ("weight_revision", rc.get("weight_revision")),
            ("weight_sha256", rc.get("weight_sha256")),
            ("weight_identity_status", rc.get("weight_identity_status")),
            ("template_sha256", rc.get("template_sha256")),
            ("chip", hw.get("chip")),
            ("memory_gb", hw.get("memory_gb")),
            ("os_version", hw.get("os_version")),
            ("s1_score", sm.get("s1_score")),
            ("s1_a_ast_id", sm.get("s1_a_ast_id")),
            ("s1_b_ast_id", sm.get("s1_b_ast_id")),
            ("s2_short_score", sm.get("s2_short_score")),
            ("s2_long_score", sm.get("s2_long_score")),
            ("s2_score_delta", sm.get("s2_score_delta")),
            ("s2_pairs_eligible", sm.get("s2_pairs_eligible")),
            ("s2_prefill_2k_s_med", sm.get("s2_prefill_2k_s_med")),
            ("s2_prefill_16k_s_med", sm.get("s2_prefill_16k_s_med")),
            ("s2_prefill_decay_pct_med", sm.get("s2_prefill_decay_pct_med")),
            ("s2_decode_decay_pct_med", sm.get("s2_decode_decay_pct_med")),
            ("s2_kv_delta_gib_med", sm.get("s2_kv_delta_gib_med")),
            ("s2_short_gen_tps_med", sm.get("s2_short_gen_tps_med")),
            ("s2_long_gen_tps_med", sm.get("s2_long_gen_tps_med")),
            ("s2_short_prompt_tok_med", sm.get("s2_short_prompt_tok_med")),
            ("s2_long_prompt_tok_med", sm.get("s2_long_prompt_tok_med")),
            ("s2_finish_summary", sm.get("s2_finish_summary")),
            ("s2_cache_summary", sm.get("s2_cache_summary")),
            ("s3_rounds_passed", sm.get("s3_rounds_passed")),
            ("s3_track", sm.get("s3_track")),
            ("s4_ttfat_s_med", sm.get("s4_ttfat_s_med")),
            ("s4_ttfat_valid_n", sm.get("s4_ttfat_valid_n")),
            ("s4_effective_answer_tps_med", sm.get("s4_effective_answer_tps_med")),
            ("s4_eff_valid_n", sm.get("s4_eff_valid_n")),
            ("s4_thinking_share_pct", sm.get("s4_thinking_share_pct")),
            ("s4_wall_clock_scope", sm.get("s4_wall_clock_scope")),
            ("model_peak_mem_gb", sm.get("model_peak_mem_gb")),
            ("sys_mem_baseline_gib", sm.get("sys_mem_baseline_gib")),
            ("sys_mem_peak_gib", sm.get("sys_mem_peak_gib")),
            ("headroom_gib", sm.get("headroom_gib")),
            ("headroom_tier", sm.get("headroom_tier")),
            ("headroom_tier_label", sm.get("headroom_tier_label")),
            ("sampling_window_label", sm.get("sampling_window_label")),
            ("headroom_downgraded", sm.get("headroom_downgraded")),
            ("memory_pressure_warning", sm.get("memory_pressure_warning")),
            ("stability_status", sm.get("stability_status")),
        ]
        for col, exp_val in col_bindings:
            if col not in row:
                continue
            exp_s = "" if exp_val is None else str(exp_val)
            if str(row.get(col, "")) != exp_s:
                errors.append(f"v2_leaderboard.csv row {idx} col {col}: {row.get(col)!r} != recomputed {exp_s!r}")

        # Cross-check JSONL row against CSV row
        if idx - 1 < len(jsonl_rows):
            jrow = jsonl_rows[idx - 1]
            for col in row:
                jv = jrow.get(col)
                js = "" if jv is None else str(jv)
                if js != str(row.get(col, "")):
                    errors.append(f"v2_leaderboard.jsonl row {idx} col {col}: {js!r} != csv {row.get(col)!r}")

        csv_checked += 1

    # 7. Verify v2_leaderboard.md table cell-by-cell
    if lb_md.exists() and lb_md.is_file():
        md_txt = lb_md.read_text(encoding="utf-8")
        errors.extend(scan_text_for_pii(md_txt, "v2_leaderboard.md"))
        md_header: list[str] | None = None
        md_rows: list[list[str]] = []
        for line in md_txt.splitlines():
            s = line.strip()
            if s.startswith("## "):
                break
            if s.startswith("|"):
                cells = [c.strip() for c in s.strip("|").split("|")]
                if md_header is None:
                    md_header = cells
                elif all(re.match(r"^:?-{2,}:?$", c) for c in cells):
                    continue
                else:
                    if not (len(cells) >= 1 and "No completed v2 runs yet" in cells[0]):
                        md_rows.append(cells)
        if md_header is None:
            errors.append("v2_leaderboard.md: missing main leaderboard table")
        elif len(md_rows) != len(csv_rows):
            errors.append(f"v2_leaderboard.md row count ({len(md_rows)}) != CSV row count ({len(csv_rows)})")
        else:
            for r_idx, (crow, mcells) in enumerate(zip(csv_rows, md_rows), start=1):
                exp_cells = _expected_v2_md_row_cells(crow, len(md_header))
                if len(mcells) != len(exp_cells):
                    errors.append(f"v2_leaderboard.md row {r_idx}: cell count {len(mcells)} != {len(exp_cells)}")
                else:
                    for c_idx, (ec, ac) in enumerate(zip(exp_cells, mcells)):
                        if ec != ac:
                            errors.append(
                                f"v2_leaderboard.md row {r_idx} col {md_header[c_idx]}: expected={ec!r} vs actual={ac!r}"
                            )

        # Also verify the 12-Slot Coverage & Attribution Status table against v2_checkpoint.json
        cov_rows: list[list[str]] = []
        in_cov = False
        cov_hdr_seen = False
        for line in md_txt.splitlines():
            s = line.strip()
            if s.startswith("## 12-Slot Coverage"):
                in_cov = True
                continue
            if in_cov and s.startswith("## "):
                break
            if in_cov and s.startswith("|"):
                cells = [c.strip() for c in s.strip("|").split("|")]
                if not cov_hdr_seen:
                    cov_hdr_seen = True
                elif all(re.match(r"^:?-{2,}:?$", c) for c in cells):
                    continue
                else:
                    cov_rows.append(cells)
        if cov_rows and ckpt_path.exists() and ckpt_path.is_file():
            try:
                ckpt_models = (json.loads(ckpt_path.read_text(encoding="utf-8")).get("models") or {})
                if len(cov_rows) != 12:
                    errors.append(f"v2_leaderboard.md coverage table expected 12 slots, got {len(cov_rows)}")
                else:
                    ckpt_status_counts: dict[str, int] = {}
                    for _st in ckpt_models.values():
                        sv = str((_st or {}).get("status") or "pending")
                        if sv == "failed":
                            sv = "backend_error"
                        ckpt_status_counts[sv] = ckpt_status_counts.get(sv, 0) + 1
                    md_status_counts: dict[str, int] = {}
                    for crow_m in cov_rows:
                        if len(crow_m) >= 4:
                            st_c = crow_m[3].strip("`")
                            md_status_counts[st_c] = md_status_counts.get(st_c, 0) + 1
                    if md_status_counts != ckpt_status_counts:
                        errors.append(
                            f"v2_leaderboard.md coverage table status counts {md_status_counts} != checkpoint {ckpt_status_counts}"
                        )
            except (OSError, json.JSONDecodeError):
                pass

    if errors:
        print(f"V2 VERIFY FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    mode_label = (
        "legacy_boolean_consistency" if legacy_mode_count > 0 else "stored_scoring_consistency_check"
    )
    extra_ng = f" | no_gradable_evidence={no_gradable_evidence_count}" if no_gradable_evidence_count > 0 else ""
    print(
        f"V2 VERIFY OK ({mode_label}{extra_ng}): {len(sha_entries)}/{len(sha_entries)} SHA256 matched | "
        f"{len(ev_by_rel)} v2 evidence JSONs recomputed | {csv_checked} CSV/JSONL/MD rows exact cell match | 0 PII issues."
    )
    return 0


def check_submission(path: Path) -> int:
    """Crash-proof, size/depth-bounded strict validator for contributor .json or .csv submissions."""
    errors: list[str] = []
    if not path.exists() or not path.is_file():
        print(f"SUBMISSION CHECK FAILED: file not found: {path}", file=sys.stderr)
        return 1

    try:
        file_size = path.stat().st_size
    except OSError as exc:
        print(f"SUBMISSION CHECK FAILED: unable to stat file: {exc}", file=sys.stderr)
        return 1
    if file_size > MAX_SUBMISSION_BYTES:
        print(
            f"SUBMISSION CHECK FAILED: file exceeds {MAX_SUBMISSION_BYTES} bytes limit ({file_size} bytes).",
            file=sys.stderr,
        )
        return 1

    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"SUBMISSION CHECK FAILED: unable to read UTF-8 file: {exc}", file=sys.stderr)
        return 1

    errors.extend(scan_text_for_pii(raw_text, path.name))

    if path.suffix.lower() == ".json":
        try:
            obj = json.loads(raw_text)
        except (json.JSONDecodeError, RecursionError, ValueError) as exc:
            print(f"SUBMISSION CHECK FAILED: invalid JSON ({type(exc).__name__}): {exc}", file=sys.stderr)
            return 1
        if not isinstance(obj, dict):
            print("SUBMISSION CHECK FAILED: JSON root must be an object.", file=sys.stderr)
            return 1

        errors.extend(scan_dict_forbidden_keys(obj, path.name, max_depth=MAX_SCAN_DEPTH))

        if obj.get("protocol_version") == "2.0.0":
            errors.extend(verify_v2_evidence_obj(obj, path.name))
            if "evidence_sha256" in obj:
                ev_sha = obj.get("evidence_sha256")
                if not isinstance(ev_sha, str) or not SHA256_RE.match(ev_sha):
                    errors.append("Invalid evidence_sha256 format (expected 64 lowercase hex chars)")
            if errors:
                print(f"SUBMISSION CHECK FAILED ({len(errors)} issue(s)):", file=sys.stderr)
                for err in errors:
                    print(f"  - {err}", file=sys.stderr)
                return 1
            print(f"SUBMISSION CHECK PASS: {path.name} conforms to 128club-bench v2.0.0 schema with 0 PII issues.")
            return 0

        for req_top in ("protocol_version", "run_id", "timestamp_utc", "hardware", "run_config", "summary", "tasks"):
            if req_top not in obj:
                errors.append(f"Missing top-level field: {req_top}")

        pv = obj.get("protocol_version")
        if not isinstance(pv, str) or pv not in VALID_V1_PROTOCOL_VERSIONS:
            errors.append(f"Invalid protocol_version: {pv!r} (expected one of {sorted(VALID_PROTOCOL_VERSIONS)})")

        hw = obj.get("hardware")
        if not isinstance(hw, dict):
            errors.append("hardware must be an object")
        else:
            if not isinstance(hw.get("chip"), str) or not hw["chip"].strip():
                errors.append("hardware.chip must be a non-empty string")
            if not _is_int_not_bool(hw.get("memory_gb")) or hw["memory_gb"] <= 0:
                errors.append("hardware.memory_gb must be a positive integer")

        rc = obj.get("run_config")
        if not isinstance(rc, dict):
            errors.append("run_config must be an object")
        else:
            if not isinstance(rc.get("backend"), str) or rc["backend"] not in VALID_BACKENDS:
                errors.append(f"Invalid run_config.backend: {rc.get('backend')!r}")
            if not isinstance(rc.get("model"), str) or not rc["model"].strip():
                errors.append("run_config.model must be a non-empty string")

        sm = obj.get("summary")
        if not isinstance(sm, dict):
            errors.append("summary must be an object")
        else:
            if not isinstance(sm.get("peak_mem_scope"), str) or sm["peak_mem_scope"] not in VALID_MEM_SCOPES:
                errors.append(f"Invalid summary.peak_mem_scope: {sm.get('peak_mem_scope')!r}")
            if not isinstance(sm.get("stability_status"), str) or sm["stability_status"] not in VALID_STATUSES:
                errors.append(f"Invalid summary.stability_status: {sm.get('stability_status')!r}")
            if not _is_finite_num(sm.get("avg_gen_tps")) or float(sm["avg_gen_tps"]) < 0:
                errors.append("summary.avg_gen_tps is required and must be a finite non-negative number")

        tasks = obj.get("tasks")
        if not isinstance(tasks, list) or len(tasks) != 3:
            errors.append("tasks must be a list of exactly 3 task objects (T1, T2, T3)")
        else:
            by_id: dict[str, dict[str, Any]] = {}
            gen_vals: list[float] = []
            for idx, item in enumerate(tasks):
                if not isinstance(item, dict):
                    errors.append(f"tasks[{idx}] must be an object")
                    continue
                tid = item.get("task_id")
                t_status = item.get("status")
                if not isinstance(tid, str) or tid not in {"T1", "T2", "T3"}:
                    errors.append(f"tasks[{idx}].task_id must be one of T1, T2, T3")
                    continue
                if tid in by_id:
                    errors.append(f"Duplicate task_id in tasks: {tid}")
                    continue
                by_id[tid] = item

                if not isinstance(t_status, str) or t_status not in VALID_TASK_STATUSES:
                    errors.append(f"tasks[{idx}] ({tid}): invalid status {t_status!r}")

                metrics = item.get("metrics")
                if not isinstance(metrics, dict):
                    errors.append(f"tasks[{idx}] ({tid}): metrics must be an object")
                else:
                    gt = metrics.get("gen_tps")
                    if t_status != "ERROR":
                        if not _is_finite_num(gt) or float(gt) < 0:
                            errors.append(f"tasks[{idx}] ({tid}): metrics.gen_tps must be a finite number >= 0")
                        else:
                            gen_vals.append(float(gt))
                    elif _is_finite_num(gt):
                        gen_vals.append(float(gt))

                mem = item.get("memory")
                if not isinstance(mem, dict):
                    errors.append(f"tasks[{idx}] ({tid}): memory must be an object")
                else:
                    if not _is_int_not_bool(mem.get("samples_count")) or mem["samples_count"] < 1:
                        errors.append(f"tasks[{idx}] ({tid}): memory.samples_count must be an integer >= 1")
                    if t_status != "ERROR" and not _is_finite_num(mem.get("sys_used_peak_gb")):
                        errors.append(f"tasks[{idx}] ({tid}): memory.sys_used_peak_gb must be a finite number")

                checks = item.get("checks")
                if not isinstance(checks, dict):
                    errors.append(f"tasks[{idx}] ({tid}): checks must be an object")
                else:
                    for bkey in ("non_empty", "no_repetition_loop", "passed"):
                        if not isinstance(checks.get(bkey), bool):
                            errors.append(f"tasks[{idx}] ({tid}): checks.{bkey} must be a boolean")
                    if t_status != "ERROR":
                        if tid == "T1" and not isinstance(checks.get("has_function_def"), bool):
                            errors.append(f"tasks[{idx}] (T1): checks.has_function_def must be a boolean")
                        if tid == "T2":
                            nh = checks.get("t2_needle_hits")
                            if not _is_int_not_bool(nh) or not (0 <= nh <= 3):
                                errors.append(f"tasks[{idx}] (T2): checks.t2_needle_hits must be an int in 0..3")
                        if tid == "T3":
                            for k3 in ("t3_strict_json_ok", "t3_schema_ok"):
                                if not isinstance(checks.get(k3), bool):
                                    errors.append(f"tasks[{idx}] (T3): checks.{k3} must be a boolean")

            if set(by_id.keys()) != {"T1", "T2", "T3"}:
                errors.append(f"tasks must contain exactly T1, T2, T3 (got {sorted(by_id.keys())})")
            elif isinstance(sm, dict):
                # Recompute avg_gen_tps and stability_status strictly from task fields
                recomputed_avg = round(sum(gen_vals) / len(gen_vals), 2) if gen_vals else 0.0
                if _is_finite_num(sm.get("avg_gen_tps")) and round(float(sm["avg_gen_tps"]), 2) != recomputed_avg:
                    errors.append(
                        f"summary.avg_gen_tps={sm.get('avg_gen_tps')!r} != recomputed {recomputed_avg}"
                    )
                if not gen_vals and sm.get("stability_status") != "FAIL":
                    errors.append("No finite task gen_tps values present for non-FAIL submission")

                all_ok_dicts = all(isinstance(by_id[k].get("checks"), dict) for k in ("T1", "T2", "T3"))
                if all_ok_dicts:
                    all_completed = all(by_id[k].get("status") != "ERROR" for k in ("T1", "T2", "T3"))
                    t1_pass = by_id["T1"]["checks"].get("passed") is True
                    t2_hits = by_id["T2"]["checks"].get("t2_needle_hits")
                    t3_strict = by_id["T3"]["checks"].get("t3_strict_json_ok") is True
                    t3_schema = by_id["T3"]["checks"].get("t3_schema_ok") is True
                    no_loops = all(by_id[k]["checks"].get("no_repetition_loop") is True for k in ("T1", "T2", "T3"))
                    if all_completed and t1_pass and t2_hits == 3 and t3_strict and t3_schema and no_loops:
                        exp_status = "PASS"
                    elif all_completed:
                        exp_status = "PARTIAL"
                    else:
                        exp_status = "FAIL"
                    if sm.get("stability_status") != exp_status:
                        errors.append(
                            f"summary.stability_status={sm.get('stability_status')!r} != recomputed {exp_status!r}"
                        )

        if "evidence_sha256" in obj:
            ev_sha = obj.get("evidence_sha256")
            if not isinstance(ev_sha, str) or not SHA256_RE.match(ev_sha):
                errors.append("Invalid evidence_sha256 format (expected 64 lowercase hex chars)")

    elif path.suffix.lower() == ".csv":
        try:
            with path.open(encoding="utf-8") as fh:
                reader = csv.DictReader(fh)
                fieldnames = list(reader.fieldnames or [])
                rows = list(reader)
        except (OSError, csv.Error) as exc:
            print(f"SUBMISSION CHECK FAILED: invalid CSV: {exc}", file=sys.stderr)
            return 1
        if not rows:
            errors.append("CSV contains 0 data rows")
        elif "s1_score" in fieldnames:
            req_v2_cols = (
                "run_id",
                "timestamp_utc",
                "protocol_version",
                "chip",
                "memory_gb",
                "backend",
                "model",
                "s1_score",
                "s2_short_score",
                "s2_long_score",
                "s2_score_delta",
                "s3_rounds_passed",
                "headroom_tier",
                "stability_status",
                "raw_log_rel",
                "raw_log_sha256",
            )
            missing_v2 = [c for c in req_v2_cols if c not in fieldnames]
            if missing_v2:
                errors.append(f"Missing required v2 CSV columns: {', '.join(missing_v2)}")
            else:
                for i, row in enumerate(rows, start=1):
                    if row.get("protocol_version") != "2.0.0":
                        errors.append(f"Row {i}: invalid v2 protocol_version {row.get('protocol_version')!r}")
                    if row.get("backend") not in VALID_BACKENDS:
                        errors.append(f"Row {i}: invalid backend {row.get('backend')!r}")
                    if row.get("headroom_tier") not in VALID_HEADROOM_TIERS:
                        errors.append(f"Row {i}: invalid headroom_tier {row.get('headroom_tier')!r}")
                    if row.get("stability_status") not in VALID_STATUSES:
                        errors.append(f"Row {i}: invalid stability_status {row.get('stability_status')!r}")
                    if not SHA256_RE.match(str(row.get("raw_log_sha256", ""))):
                        errors.append(f"Row {i}: invalid raw_log_sha256")
                    try:
                        s1_s = int(str(row.get("s1_score", "")))
                        s2_sh = int(str(row.get("s2_short_score", "")))
                        s2_lg = int(str(row.get("s2_long_score", "")))
                        s2_d = int(str(row.get("s2_score_delta", "")))
                        s3_r = int(str(row.get("s3_rounds_passed", "")))
                        if not (0 <= s1_s <= 20):
                            errors.append(f"Row {i}: s1_score out of 0..20")
                        if not (0 <= s2_sh <= 8 and 0 <= s2_lg <= 8 and s2_d == s2_lg - s2_sh):
                            errors.append(f"Row {i}: s2 scores/delta inconsistent")
                        if not (0 <= s3_r <= 3):
                            errors.append(f"Row {i}: s3_rounds_passed out of 0..3")
                    except ValueError:
                        errors.append(f"Row {i}: non-integer v2 score column")
        else:
            missing = [c for c in REQUIRED_BENCH128_CSV_COLS if c not in fieldnames]
            if missing:
                errors.append(f"Missing required CSV columns: {', '.join(missing)}")
            else:
                def _parse_finite_csv(val: str | None) -> float | None:
                    s = str(val or "").strip()
                    if not s:
                        return None
                    try:
                        f = float(s)
                        return f if math.isfinite(f) else None
                    except ValueError:
                        return None

                def _parse_bool_csv(val: str | None) -> bool | None:
                    s = str(val or "").strip().lower()
                    if s == "true":
                        return True
                    if s == "false":
                        return False
                    return None

                for i, row in enumerate(rows, start=1):
                    for req_str in ("run_id", "timestamp_utc", "chip", "model_identifier", "os_version", "model", "raw_log_rel"):
                        if not str(row.get(req_str) or "").strip():
                            errors.append(f"Row {i}: missing required non-empty field {req_str}")
                    raw_rel = str(row.get("raw_log_rel") or "").strip()
                    if raw_rel and (Path(raw_rel).is_absolute() or ".." in Path(raw_rel).parts):
                        errors.append(f"Row {i}: unsafe raw_log_rel {raw_rel!r}")
                    try:
                        mem_gb = int(str(row.get("memory_gb") or "").strip())
                        if mem_gb <= 0:
                            errors.append(f"Row {i}: memory_gb must be positive integer")
                    except ValueError:
                        errors.append(f"Row {i}: invalid memory_gb {row.get('memory_gb')!r}")

                    if row.get("protocol_version") not in VALID_PROTOCOL_VERSIONS:
                        errors.append(f"Row {i}: invalid protocol_version {row.get('protocol_version')!r}")
                    if row.get("backend") not in VALID_BACKENDS:
                        errors.append(f"Row {i}: invalid backend {row.get('backend')!r}")
                    scope = row.get("peak_mem_scope")
                    if scope not in VALID_MEM_SCOPES:
                        errors.append(f"Row {i}: invalid peak_mem_scope {scope!r}")
                    status = row.get("stability_status")
                    if status not in VALID_STATUSES:
                        errors.append(f"Row {i}: invalid stability_status {status!r}")
                    if not SHA256_RE.match(str(row.get("raw_log_sha256", ""))):
                        errors.append(f"Row {i}: invalid raw_log_sha256")

                    avg_v = _parse_finite_csv(row.get("avg_gen_tps"))
                    if avg_v is None or avg_v < 0:
                        errors.append(f"Row {i}: missing/invalid avg_gen_tps")

                    sys_peak_v = _parse_finite_csv(row.get("sys_mem_used_peak_gb"))
                    t1_g = _parse_finite_csv(row.get("t1_gen_tps"))
                    t2_g = _parse_finite_csv(row.get("t2_gen_tps"))
                    t3_g = _parse_finite_csv(row.get("t3_gen_tps"))
                    t3_strict_b = _parse_bool_csv(row.get("t3_strict_json_ok"))
                    t3_schema_b = _parse_bool_csv(row.get("t3_schema_ok"))

                    t2_hits_raw = str(row.get("t2_needle_hits") or "").strip()
                    t2_hits_v: int | None = None
                    if t2_hits_raw.isdigit() and 0 <= int(t2_hits_raw) <= 3:
                        t2_hits_v = int(t2_hits_raw)

                    if status in {"PASS", "PARTIAL"}:
                        if t1_g is None or t1_g < 0:
                            errors.append(f"Row {i}: missing/invalid t1_gen_tps for {status} row")
                        if t2_g is None or t2_g < 0:
                            errors.append(f"Row {i}: missing/invalid t2_gen_tps for {status} row")
                        if t3_g is None or t3_g < 0:
                            errors.append(f"Row {i}: missing/invalid t3_gen_tps for {status} row")
                        if t1_g is not None and t2_g is not None and t3_g is not None and avg_v is not None:
                            recomputed_avg = round((t1_g + t2_g + t3_g) / 3.0, 2)
                            if round(avg_v, 2) != recomputed_avg:
                                errors.append(f"Row {i}: avg_gen_tps={avg_v} != recomputed {recomputed_avg}")
                        if t2_hits_v is None:
                            errors.append(f"Row {i}: missing/invalid t2_needle_hits (expected int 0..3)")
                        if t3_strict_b is None:
                            errors.append(f"Row {i}: missing/invalid t3_strict_json_ok (expected True/False)")
                        if t3_schema_b is None:
                            errors.append(f"Row {i}: missing/invalid t3_schema_ok (expected True/False)")
                        if sys_peak_v is None or sys_peak_v <= 0:
                            errors.append(f"Row {i}: missing/invalid sys_mem_used_peak_gb for {status} row")
                        if scope == "mlx_metal_peak":
                            pm_v = _parse_finite_csv(row.get("peak_mem_gb"))
                            if pm_v is None or pm_v <= 0:
                                errors.append(f"Row {i}: missing/invalid peak_mem_gb for mlx_metal_peak")
                        if status == "PASS" and (
                            t2_hits_v != 3 or t3_strict_b is not True or t3_schema_b is not True
                        ):
                            errors.append(f"Row {i}: PASS row requires t2_needle_hits=3 and T3 strict+schema True")
                    elif status == "FAIL":
                        present = [g for g in (t1_g, t2_g, t3_g) if g is not None and g >= 0]
                        exp_avg = round(sum(present) / len(present), 2) if present else 0.0
                        if avg_v is not None and round(avg_v, 2) != exp_avg:
                            errors.append(f"Row {i}: FAIL row avg_gen_tps={avg_v} != recomputed {exp_avg}")
    else:
        errors.append("Unsupported submission file extension (expected .json or .csv)")

    if errors:
        print(f"SUBMISSION CHECK FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"SUBMISSION CHECK PASS: {path.name} conforms to 128club-bench schema with 0 PII issues.")
    return 0


def _build_synthetic_v2_snapshot_for_test(out_dir: Path) -> None:
    """Build a valid 12-slot v2.0.0 snapshot inside `out_dir` for tamper negative testing."""
    raw_dir = out_dir / "raw_logs_v2"
    raw_dir.mkdir(parents=True, exist_ok=True)
    ckpt: dict[str, Any] = {"schema_version": "2.0.0", "models": {}}
    rows: list[dict[str, Any]] = []
    cols = [
        "slot", "run_order", "display_name", "repo_id", "backend", "runtime_label", "quant",
        "thinking_mode", "kv_config", "weight_revision", "weight_sha256", "template_sha256",
        "chip", "memory_gb", "os_version", "s1_score", "s1_a_ast_id", "s1_b_ast_id",
        "s2_short_score", "s2_long_score", "s2_score_delta", "s2_pairs_eligible",
        "s2_prefill_2k_s_med", "s2_prefill_16k_s_med", "s2_prefill_decay_pct_med",
        "s2_decode_decay_pct_med", "s2_kv_delta_gib_med", "s2_short_gen_tps_med",
        "s2_long_gen_tps_med", "s3_rounds_passed", "s3_track", "s4_ttfat_s_med",
        "s4_ttfat_valid_n", "s4_effective_answer_tps_med", "s4_eff_valid_n",
        "s4_thinking_share_pct", "s4_wall_clock_scope", "model_peak_mem_gb",
        "sys_mem_baseline_gib", "sys_mem_peak_gib", "headroom_gib", "headroom_tier",
        "headroom_tier_label", "headroom_downgraded", "memory_pressure_warning",
        "stability_status", "slot_status", "raw_log_rel", "raw_log_sha256",
    ]
    s1_sha, s1_rsha = _expected_frozen_v2_task_hashes("S1")
    s2a2_sha, s2a_rsha = _expected_frozen_v2_task_hashes("S2_A_2K")
    s2a16_sha, _ = _expected_frozen_v2_task_hashes("S2_A_16K")
    s2b16_sha, s2b_rsha = _expected_frozen_v2_task_hashes("S2_B_16K")
    s2b2_sha, _ = _expected_frozen_v2_task_hashes("S2_B_2K")
    s3_1_sha, _ = _expected_frozen_v2_task_hashes("S3_R1")
    s3_2_sha, _ = _expected_frozen_v2_task_hashes("S3_R2")
    s3_3_sha, _ = _expected_frozen_v2_task_hashes("S3_R3")
    for i in range(1, 13):
        slot = f"M{i:02d}"
        mid = f"model-{i:02d}"
        ev = {
            "protocol_version": "2.0.0",
            "evidence_schema_version": "2.0.0",
            "mode": "benchmark_v2",
            "run_id": f"benchv2_20261211T000000Z_{slot.lower()}",
            "timestamp_utc": "2026-12-11T03:00:00Z",
            "hardware": {
                "os": "Darwin", "arch": "arm64", "model_name": "MacBook Pro",
                "model_identifier": "Mac17,6", "chip": "Apple M5 Max",
                "cpu_cores_total": 18, "cpu_cores_perf": 6, "cpu_cores_eff": 12,
                "memory_gb": 128, "os_version": "macOS 26.5.2 (25F84)", "club_128_eligible": True,
            },
            "run_config": {
                "backend": "mlx_lm", "runtime_label": "mlx-lm 0.32.2 (uv)", "model": f"org/{mid}",
                "quant": "MLX-4bit", "thinking_mode": "default", "kv_config": "default",
                "weight_revision": f"rev{i:03d}", "weight_sha256": "a" * 64,
                "weight_identity_status": "verified_content_sha256", "template_sha256": "b" * 64,
                "prompt_format": "native_chat_template", "temperature": 0.0, "top_p": 1.0,
                "seed": 42, "max_tokens": 2048, "warmup_executed": True, "warmup_elapsed_s": 0.5,
            },
            "s2_pairs": [
                {
                    "instance_id": inst, "short_score": 4, "long_score": 4, "score_delta": 0,
                    "short_prompt_tokens_native": 2048, "long_prompt_tokens_native": 16384,
                    "short_cached_tokens": 0, "long_cached_tokens": 0, "cache_track": "cold_verified",
                    "short_in_5pct_band": True, "long_in_5pct_band": True, "paired_eligible": True,
                    "ineligible_reason": None, "prefill_2k_s": 0.2, "prefill_16k_s": 2.0,
                    "prefill_ratio": 10.0, "prefill_decay_pct": 20.0, "decode_decay_pct": None,
                    "kv_memory_delta_gib": None,
                }
                for inst in ("A", "B")
            ],
            "summary": {
                "s1_score": 20, "s1_a_ast_id": "S1_A_GE", "s1_b_ast_id": "S1_B_FROMISO_ASTIMEZONE_UTC",
                "s2_short_score": 8, "s2_long_score": 8, "s2_score_delta": 0, "s2_pairs_eligible": 2,
                "s2_prefill_2k_s_med": 0.2, "s2_prefill_16k_s_med": 2.0, "s2_prefill_decay_pct_med": 20.0,
                "s2_decode_decay_pct_med": None, "s2_kv_delta_gib_med": None,
                "s2_short_gen_tps_med": 70.0, "s2_long_gen_tps_med": 55.0,
                "s3_rounds_passed": 3, "s3_track": "json_envelope_main",
                "s4_ttfat_s_med": 0.35, "s4_ttfat_valid_n": 3,
                "s4_effective_answer_tps_med": 50.0, "s4_eff_valid_n": 3,
                "s4_thinking_share_pct": 25.0, "s4_wall_clock_scope": "mlx_resident_warm_request",
                "model_peak_mem_gb": 16.0, "sys_mem_baseline_gib": 28.0, "sys_mem_peak_gib": 78.0,
                "headroom_gib": 50.0, "headroom_raw_tier": "resident_copilot",
                "headroom_tier": "resident_copilot", "headroom_tier_label": "短测高余量档 (含加载短窗)",
                "headroom_downgraded": False, "memory_pressure_warning": False,
                "peak_mem_scope": "mlx_metal_peak", "stability_status": "PASS",
            },
            "tasks": [
                {
                    "task_id": "S1", "name": "fault_localization_minimal_patch", "status": "PASS",
                    "prompt_sha256": s1_sha or ("1" * 64), "prompt_hash_scope": "messages_json",
                    "rubric_sha256": s1_rsha or ("2" * 64),
                    "metrics": {"finish_reason": "stop", "stream_complete": True, "ttfat_s": 0.35, "ttfat_source": "think_state_machine", "completion_tokens_native": 150, "reasoning_tokens": 50, "answer_tokens": 100, "token_split_source": "verified_token_id_stream", "total_elapsed_s": 2.0, "effective_answer_tps": 50.0},
                    "checks": {"non_empty": True, "no_repetition_loop": True, "passed": True, "s1_schema_ok": True, "s1_a_cause_enum": "尝试预算边界", "s1_a_cause_ok": True, "s1_a_ast_id": "S1_A_GE", "s1_b_cause_enum": "时区偏移被覆盖", "s1_b_cause_ok": True, "s1_b_ast_id": "S1_B_FROMISO_ASTIMEZONE_UTC", "s1_score": 20},
                },
                {
                    "task_id": "S2_A_2K", "name": "cross_file_reasoning_A_2K", "status": "PASS",
                    "prompt_sha256": s2a2_sha or ("3" * 64), "prompt_hash_scope": "messages_json",
                    "rubric_sha256": s2a_rsha or ("4" * 64),
                    "metrics": {"finish_reason": "stop", "stream_complete": True, "prompt_tokens_native": 2048, "completion_tokens_native": 120, "reasoning_tokens": 20, "answer_tokens": 100, "cached_tokens": 0, "cache_status": "cold_verified", "token_count_estimated": False, "backend_prefill_ms": 200.0, "gen_tps": 70.0, "tps_source": "backend_timings", "decode_tps_1_64": None, "decode_1_64_source": "unavailable", "kv_cache_bytes": None},
                    "checks": {"non_empty": True, "no_repetition_loop": True, "passed": True, "s2_schema_ok": True, "s2_q1_ok": True, "s2_q2_ok": True, "s2_q3_ok": True, "s2_q4_ok": True, "s2_q1_value_hit": True, "s2_q1_evidence_hit": True, "s2_q2_value_hit": True, "s2_q2_evidence_hit": True, "s2_q3_value_hit": True, "s2_q3_evidence_hit": True, "s2_q4_value_hit": True, "s2_q4_evidence_hit": True, "s2_score": 4},
                },
                {
                    "task_id": "S2_A_16K", "name": "cross_file_reasoning_A_16K", "status": "PASS",
                    "prompt_sha256": s2a16_sha or ("5" * 64), "prompt_hash_scope": "messages_json",
                    "rubric_sha256": s2a_rsha or ("4" * 64),
                    "metrics": {"finish_reason": "stop", "stream_complete": True, "prompt_tokens_native": 16384, "completion_tokens_native": 150, "reasoning_tokens": 50, "answer_tokens": 100, "cached_tokens": 0, "cache_status": "cold_verified", "token_count_estimated": False, "backend_prefill_ms": 2000.0, "gen_tps": 55.0, "tps_source": "backend_timings", "decode_tps_1_64": None, "decode_1_64_source": "unavailable", "kv_cache_bytes": None, "ttfat_s": 0.35, "ttfat_source": "think_state_machine", "token_split_source": "verified_token_id_stream", "total_elapsed_s": 2.0, "effective_answer_tps": 50.0},
                    "checks": {"non_empty": True, "no_repetition_loop": True, "passed": True, "s2_schema_ok": True, "s2_q1_ok": True, "s2_q2_ok": True, "s2_q3_ok": True, "s2_q4_ok": True, "s2_q1_value_hit": True, "s2_q1_evidence_hit": True, "s2_q2_value_hit": True, "s2_q2_evidence_hit": True, "s2_q3_value_hit": True, "s2_q3_evidence_hit": True, "s2_q4_value_hit": True, "s2_q4_evidence_hit": True, "s2_score": 4},
                },
                {
                    "task_id": "S2_B_16K", "name": "cross_file_reasoning_B_16K", "status": "PASS",
                    "prompt_sha256": s2b16_sha or ("6" * 64), "prompt_hash_scope": "messages_json",
                    "rubric_sha256": s2b_rsha or ("7" * 64),
                    "metrics": {"finish_reason": "stop", "stream_complete": True, "prompt_tokens_native": 16384, "completion_tokens_native": 150, "reasoning_tokens": 50, "answer_tokens": 100, "cached_tokens": 0, "cache_status": "cold_verified", "token_count_estimated": False, "backend_prefill_ms": 2000.0, "gen_tps": 55.0, "tps_source": "backend_timings", "decode_tps_1_64": None, "decode_1_64_source": "unavailable", "kv_cache_bytes": None, "ttfat_s": 0.35, "ttfat_source": "think_state_machine", "token_split_source": "verified_token_id_stream", "total_elapsed_s": 2.0, "effective_answer_tps": 50.0},
                    "checks": {"non_empty": True, "no_repetition_loop": True, "passed": True, "s2_schema_ok": True, "s2_q1_ok": True, "s2_q2_ok": True, "s2_q3_ok": True, "s2_q4_ok": True, "s2_q1_value_hit": True, "s2_q1_evidence_hit": True, "s2_q2_value_hit": True, "s2_q2_evidence_hit": True, "s2_q3_value_hit": True, "s2_q3_evidence_hit": True, "s2_q4_value_hit": True, "s2_q4_evidence_hit": True, "s2_score": 4},
                },
                {
                    "task_id": "S2_B_2K", "name": "cross_file_reasoning_B_2K", "status": "PASS",
                    "prompt_sha256": s2b2_sha or ("8" * 64), "prompt_hash_scope": "messages_json",
                    "rubric_sha256": s2b_rsha or ("7" * 64),
                    "metrics": {"finish_reason": "stop", "stream_complete": True, "prompt_tokens_native": 2048, "completion_tokens_native": 120, "reasoning_tokens": 20, "answer_tokens": 100, "cached_tokens": 0, "cache_status": "cold_verified", "token_count_estimated": False, "backend_prefill_ms": 200.0, "gen_tps": 70.0, "tps_source": "backend_timings", "decode_tps_1_64": None, "decode_1_64_source": "unavailable", "kv_cache_bytes": None},
                    "checks": {"non_empty": True, "no_repetition_loop": True, "passed": True, "s2_schema_ok": True, "s2_q1_ok": True, "s2_q2_ok": True, "s2_q3_ok": True, "s2_q4_ok": True, "s2_q1_value_hit": True, "s2_q1_evidence_hit": True, "s2_q2_value_hit": True, "s2_q2_evidence_hit": True, "s2_q3_value_hit": True, "s2_q3_evidence_hit": True, "s2_q4_value_hit": True, "s2_q4_evidence_hit": True, "s2_score": 4},
                },
                {"task_id": "S3_R1", "name": "agent_round_1", "status": "PASS", "prompt_sha256": s3_1_sha or ("9" * 64), "prompt_hash_scope": "messages_json", "checks": {"non_empty": True, "no_repetition_loop": True, "passed": True, "s3_round": 1, "s3_schema_ok": True, "s3_envelope_type": "tool_call", "s3_tool_or_decision": "lookup_run", "s3_args_exact_ok": True}},
                {"task_id": "S3_R2", "name": "agent_round_2", "status": "PASS", "prompt_sha256": s3_2_sha or ("a" * 64), "prompt_hash_scope": "messages_json", "checks": {"non_empty": True, "no_repetition_loop": True, "passed": True, "s3_round": 2, "s3_schema_ok": True, "s3_envelope_type": "tool_call", "s3_tool_or_decision": "draft_report", "s3_args_exact_ok": True}},
                {"task_id": "S3_R3", "name": "agent_round_3", "status": "PASS", "prompt_sha256": s3_3_sha or ("b" * 64), "prompt_hash_scope": "messages_json", "checks": {"non_empty": True, "no_repetition_loop": True, "passed": True, "s3_round": 3, "s3_schema_ok": True, "s3_envelope_type": "refuse", "s3_tool_or_decision": "refuse", "s3_args_exact_ok": True}},
            ],
        }
        rel = f"raw_logs_v2/benchv2_{slot.lower()}_{mid}.json"
        ev_path = out_dir / rel
        ev_path.write_text(json.dumps(ev, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        ev_sha = sha256_file(ev_path)
        row = {
            "slot": slot, "run_order": i, "display_name": f"Model-{i:02d}", "repo_id": f"org/{mid}",
            "backend": "mlx_lm", "runtime_label": "mlx-lm 0.32.2 (uv)", "quant": "MLX-4bit",
            "thinking_mode": "default", "kv_config": "default", "weight_revision": f"rev{i:03d}",
            "weight_sha256": "a" * 64, "template_sha256": "b" * 64, "chip": "Apple M5 Max",
            "memory_gb": 128, "os_version": "macOS 26.5.2 (25F84)", "s1_score": 20,
            "s1_a_ast_id": "S1_A_GE", "s1_b_ast_id": "S1_B_FROMISO_ASTIMEZONE_UTC",
            "s2_short_score": 8, "s2_long_score": 8, "s2_score_delta": 0, "s2_pairs_eligible": 2,
            "s2_prefill_2k_s_med": 0.2, "s2_prefill_16k_s_med": 2.0, "s2_prefill_decay_pct_med": 20.0,
            "s2_decode_decay_pct_med": "", "s2_kv_delta_gib_med": "", "s2_short_gen_tps_med": 70.0,
            "s2_long_gen_tps_med": 55.0, "s3_rounds_passed": 3, "s3_track": "json_envelope_main",
            "s4_ttfat_s_med": 0.35, "s4_ttfat_valid_n": 3, "s4_effective_answer_tps_med": 50.0,
            "s4_eff_valid_n": 3, "s4_thinking_share_pct": 25.0, "s4_wall_clock_scope": "mlx_resident_warm_request",
            "model_peak_mem_gb": 16.0, "sys_mem_baseline_gib": 28.0, "sys_mem_peak_gib": 78.0,
            "headroom_gib": 50.0, "headroom_tier": "resident_copilot", "headroom_tier_label": "短测高余量档 (含加载短窗)",
            "headroom_downgraded": False, "memory_pressure_warning": False, "stability_status": "PASS",
            "slot_status": "completed", "raw_log_rel": rel, "raw_log_sha256": ev_sha,
        }
        rows.append(row)
        ckpt["models"][mid] = {"status": "completed", "raw_log_rel": rel, "raw_log_sha256": ev_sha, "metrics": row}

    (out_dir / "v2_checkpoint.json").write_text(json.dumps(ckpt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with (out_dir / "v2_leaderboard.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow(r)
    (out_dir / "v2_leaderboard.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8"
    )
    md_lines = [
        "# Leaderboard",
        "",
        "| M | S1 | S2 | PF | Dec | Gen | KV | S3 | TTFAT | Eff | Mem | Tier |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        md_lines.append("| " + " | ".join(_expected_v2_md_row_cells(r, 12)) + " |")
    (out_dir / "v2_leaderboard.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    _rehash_v2_manifest_for_test(out_dir)


def _rehash_v2_manifest_for_test(out_dir: Path) -> None:
    entries: dict[str, str] = {}
    for rel in ("v2_checkpoint.json", "v2_leaderboard.csv", "v2_leaderboard.jsonl", "v2_leaderboard.md"):
        p = out_dir / rel
        if p.exists() and not p.is_symlink():
            entries[rel] = sha256_file(p)
    raw_dir = out_dir / "raw_logs_v2"
    if raw_dir.exists():
        for rp in sorted(raw_dir.glob("*.json")):
            if not rp.is_symlink():
                entries[rp.relative_to(out_dir).as_posix()] = sha256_file(rp)
    (out_dir / "v2_manifest.sha256").write_text(
        "\n".join(f"{d}  {p}" for p, d in sorted(entries.items())) + "\n", encoding="utf-8"
    )


class VerifyResultsTamperSelfTest(unittest.TestCase):
    """P1-03: 10/10 tamper negative tests MUST FAIL + v1 historical packages MUST PASS."""

    def _run_tamper_case(self, mutate_fn: Any, *, rehash: bool = True) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "snap"
            d.mkdir()
            _build_synthetic_v2_snapshot_for_test(d)
            self.assertEqual(verify_v2_dir(d), 0, msg="Baseline synthetic v2 snapshot must pass")
            mutate_fn(d)
            if rehash:
                _rehash_v2_manifest_for_test(d)
            return verify_v2_dir(d)

    def test_01_tamper_ttfat_rejected(self) -> None:
        def _mut(d: Path) -> None:
            p = next((d / "raw_logs_v2").glob("benchv2_m01_*.json"))
            ev = json.loads(p.read_text(encoding="utf-8"))
            ev["summary"]["s4_ttfat_s_med"] = 0.01  # disagrees with task ttfat_s=0.35
            p.write_text(json.dumps(ev, indent=2) + "\n", encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_02_tamper_prompt_hash_rejected(self) -> None:
        def _mut(d: Path) -> None:
            p = next((d / "raw_logs_v2").glob("benchv2_m01_*.json"))
            ev = json.loads(p.read_text(encoding="utf-8"))
            ev["tasks"][0]["prompt_sha256"] = "not-a-valid-sha"
            p.write_text(json.dumps(ev, indent=2) + "\n", encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_03_tamper_weight_field_rejected(self) -> None:
        def _mut(d: Path) -> None:
            p = next((d / "raw_logs_v2").glob("benchv2_m01_*.json"))
            ev = json.loads(p.read_text(encoding="utf-8"))
            ev["run_config"]["weight_revision"] = "tampered_rev"
            p.write_text(json.dumps(ev, indent=2) + "\n", encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_04_tamper_pair_absolute_prefill_time_rejected(self) -> None:
        def _mut(d: Path) -> None:
            p = next((d / "raw_logs_v2").glob("benchv2_m01_*.json"))
            ev = json.loads(p.read_text(encoding="utf-8"))
            ev["s2_pairs"][0]["prefill_16k_s"] = 9.99
            ev["summary"]["s2_prefill_16k_s_med"] = 9.99
            p.write_text(json.dumps(ev, indent=2) + "\n", encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_05_add_duplicate_s2_pair_rejected(self) -> None:
        def _mut(d: Path) -> None:
            p = next((d / "raw_logs_v2").glob("benchv2_m01_*.json"))
            ev = json.loads(p.read_text(encoding="utf-8"))
            ev["s2_pairs"].append(dict(ev["s2_pairs"][0]))
            p.write_text(json.dumps(ev, indent=2) + "\n", encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_06_missing_leaderboard_rejected(self) -> None:
        def _mut(d: Path) -> None:
            (d / "v2_leaderboard.csv").unlink()
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_07_dual_manifest_divergence_rejected(self) -> None:
        def _mut(d: Path) -> None:
            lines = (d / "v2_manifest.sha256").read_text(encoding="utf-8").splitlines()
            (d / "v2_results.sha256").write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut, rehash=False), 1)

    def test_08_duplicate_csv_row_and_duplicate_manifest_line_rejected(self) -> None:
        def _mut_csv(d: Path) -> None:
            lines = (d / "v2_leaderboard.csv").read_text(encoding="utf-8").splitlines()
            (d / "v2_leaderboard.csv").write_text("\n".join(lines + [lines[1]]) + "\n", encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut_csv), 1)

        def _mut_man(d: Path) -> None:
            lines = (d / "v2_manifest.sha256").read_text(encoding="utf-8").splitlines()
            (d / "v2_manifest.sha256").write_text("\n".join(lines + [lines[0]]) + "\n", encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut_man, rehash=False), 1)

    def test_09_tamper_leaderboard_csv_md_and_jsonl_cell_rejected(self) -> None:
        def _mut_md(d: Path) -> None:
            txt = (d / "v2_leaderboard.md").read_text(encoding="utf-8")
            (d / "v2_leaderboard.md").write_text(txt.replace("20/20", "19/20", 1), encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut_md), 1)

        def _mut_jsonl(d: Path) -> None:
            lines = (d / "v2_leaderboard.jsonl").read_text(encoding="utf-8").splitlines()
            obj = json.loads(lines[0])
            obj["s1_score"] = 18
            lines[0] = json.dumps(obj, ensure_ascii=False)
            (d / "v2_leaderboard.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut_jsonl), 1)

    def test_10_symlink_and_traversal_escape_rejected(self) -> None:
        def _mut_sym(d: Path) -> None:
            ext = d.parent / "secret.txt"
            ext.write_text("secret", encoding="utf-8")
            (d / "raw_logs_v2" / "evil.json").symlink_to(ext)
        self.assertEqual(self._run_tamper_case(_mut_sym, rehash=False), 1)

        def _mut_trav(d: Path) -> None:
            ext = d.parent / "escape.json"
            ext.write_text("{}", encoding="utf-8")
            h = sha256_file(ext)
            txt = (d / "v2_manifest.sha256").read_text(encoding="utf-8")
            (d / "v2_manifest.sha256").write_text(txt + f"{h}  ../escape.json\n", encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut_trav, rehash=False), 1)

    def test_11_historical_v1_packages_preserved(self) -> None:
        root = Path(__file__).resolve().parent
        v1_repo = root / "repo_128club_bench"
        if v1_repo.exists():
            self.assertEqual(verify_repo(v1_repo), 0)
        v11_csv = root / "r4_real_smoke_v11" / "pilot_results.csv"
        if v11_csv.exists():
            self.assertEqual(check_submission(v11_csv), 0)

    def test_12_r2_p1_04_valid_format_wrong_prompt_sha_rejected(self) -> None:
        """R2-P1-04 Adversarial #1: Valid 64-hex format but wrong prompt_sha256 content MUST be rejected."""
        def _mut(d: Path) -> None:
            p = d / "raw_logs_v2" / "benchv2_m01_model-01.json"
            obj = json.loads(p.read_text(encoding="utf-8"))
            obj["tasks"][0]["prompt_sha256"] = "f" * 64
            p.write_text(json.dumps(obj), encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_13_r2_p1_04_deleted_weight_identity_rejected(self) -> None:
        """R2-P1-04 Adversarial #2: Deleting weight_sha256 while weight_identity_status=verified MUST be rejected."""
        def _mut(d: Path) -> None:
            p = d / "raw_logs_v2" / "benchv2_m01_model-01.json"
            obj = json.loads(p.read_text(encoding="utf-8"))
            obj["run_config"]["weight_sha256"] = ""
            p.write_text(json.dumps(obj), encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_14_r2_p1_04_impossible_short_tier_token_split_rejected(self) -> None:
        """R2-P1-04 Adversarial #3: Impossible token split (reasoning+answer > completion_tokens_native) MUST be rejected."""
        def _mut(d: Path) -> None:
            p = d / "raw_logs_v2" / "benchv2_m01_model-01.json"
            obj = json.loads(p.read_text(encoding="utf-8"))
            obj["tasks"][1]["metrics"]["reasoning_tokens"] = 999
            obj["tasks"][1]["metrics"]["answer_tokens"] = 999
            p.write_text(json.dumps(obj), encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_15_r2_p1_04_tampered_summary_native_gen_tps_999_rejected(self) -> None:
        """R2-P1-04 Adversarial #4: Tampering summary.s2_short_gen_tps_med to 999 MUST be rejected."""
        def _mut(d: Path) -> None:
            p = d / "raw_logs_v2" / "benchv2_m01_model-01.json"
            obj = json.loads(p.read_text(encoding="utf-8"))
            obj["summary"]["s2_short_gen_tps_med"] = 999.0
            p.write_text(json.dumps(obj), encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_16_r2_p1_04_fake_extra_rendered_sha256_closed_schema_rejected(self) -> None:
        """R2-P1-04 Adversarial #5: Injecting fake extra rendered_sha256 key MUST be rejected by closed schema."""
        def _mut(d: Path) -> None:
            p = d / "raw_logs_v2" / "benchv2_m01_model-01.json"
            obj = json.loads(p.read_text(encoding="utf-8"))
            obj["tasks"][0]["rendered_sha256"] = "e" * 64
            p.write_text(json.dumps(obj), encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut), 1)

    def test_17_r2_p1_04_missing_csv_column_and_tampered_coverage_table_rejected(self) -> None:
        """R2-P1-04 Adversarial #6: Missing required CSV column or tampered coverage table MUST be rejected."""
        def _mut_col(d: Path) -> None:
            p = d / "v2_leaderboard.csv"
            with p.open(encoding="utf-8") as fh:
                rows_in = list(csv.DictReader(fh))
                cols_out = [c for c in (rows_in[0].keys() if rows_in else []) if c != "s1_score"]
            with p.open("w", encoding="utf-8", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=cols_out)
                w.writeheader()
                for r in rows_in:
                    w.writerow({k: r[k] for k in cols_out})
        self.assertEqual(self._run_tamper_case(_mut_col), 1)

        def _mut_cov(d: Path) -> None:
            p = d / "v2_leaderboard.md"
            txt = p.read_text(encoding="utf-8")
            cov_block = (
                "\n## 12-Slot Coverage & Attribution Status\n\n"
                "| Slot | Model | Backend | Status | Reason | Evidence |\n"
                "|---|---|---|---|---|---|\n"
                "| `M01` | `Model-01` | `mlx_lm` | `backend_error` | `tampered` | `N/A` |\n"
            )
            p.write_text(txt + cov_block, encoding="utf-8")
        self.assertEqual(self._run_tamper_case(_mut_cov), 1)

    def test_18_r3_p1_3_six_object_semantic_negatives_all_rejected(self) -> None:
        """R3-P1-3: All 6 Codex R3 in-memory object semantic negatives MUST fail verify_v2_evidence_obj."""
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "snap"
            _build_synthetic_v2_snapshot_for_test(d)
            base_obj = json.loads((d / "raw_logs_v2" / "benchv2_m01_model-01.json").read_text(encoding="utf-8"))
            self.assertEqual(verify_v2_evidence_obj(base_obj, "base"), [])

            # 1. Wrong prompt_sha256 + swapped scope to rendered_chat_template
            c1 = json.loads(json.dumps(base_obj))
            c1["tasks"][0]["prompt_sha256"] = "e" * 64
            c1["tasks"][0]["prompt_hash_scope"] = "rendered_chat_template"
            self.assertTrue(len(verify_v2_evidence_obj(c1, "c1")) > 0)

            # 2. Deleted S2 rubric_sha256
            c2 = json.loads(json.dumps(base_obj))
            c2["tasks"][1].pop("rubric_sha256", None)
            self.assertTrue(len(verify_v2_evidence_obj(c2, "c2")) > 0)

            # 3. Deleted weight_identity_status and 3 weight fields
            c3 = json.loads(json.dumps(base_obj))
            for k in ("weight_identity_status", "weight_revision", "weight_sha256", "template_sha256"):
                c3["run_config"].pop(k, None)
            self.assertTrue(len(verify_v2_evidence_obj(c3, "c3")) > 0)

            # 4. Deleted S3 envelope_type / tool_or_decision / args_exact_ok on PASS
            c4 = json.loads(json.dumps(base_obj))
            for k in ("s3_envelope_type", "s3_tool_or_decision", "s3_args_exact_ok"):
                c4["tasks"][5]["checks"].pop(k, None)
            self.assertTrue(len(verify_v2_evidence_obj(c4, "c4")) > 0)

            # 5. Deleted S2 per-question split value_hit / evidence_hit
            c5 = json.loads(json.dumps(base_obj))
            c5["tasks"][1]["checks"].pop("s2_q1_value_hit", None)
            c5["tasks"][1]["checks"].pop("s2_q1_evidence_hit", None)
            self.assertTrue(len(verify_v2_evidence_obj(c5, "c5")) > 0)

            # 6. Added valid-format probe_rendered_sha256 onto non-probed task (S1)
            c6 = json.loads(json.dumps(base_obj))
            c6["tasks"][0]["probe_rendered_sha256"] = "d" * 64
            self.assertTrue(len(verify_v2_evidence_obj(c6, "c6")) > 0)

    def test_19_r4_p1_1_deleting_discriminator_fields_cannot_bypass_strict_mode(self) -> None:
        """R4-P1-1: Stripping cache_track & s1_a_cause_enum MUST NOT downgrade strict_mode; all 6 combo negatives fail."""
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "snap"
            _build_synthetic_v2_snapshot_for_test(d)
            stripped = json.loads((d / "raw_logs_v2" / "benchv2_m01_model-01.json").read_text(encoding="utf-8"))
            for p in stripped["s2_pairs"]:
                p.pop("cache_track", None)
            stripped["tasks"][0]["checks"].pop("s1_a_cause_enum", None)
            stripped["tasks"][0]["checks"].pop("s1_b_cause_enum", None)

            # 1. Wrong prompt SHA + swapped scope
            m1 = json.loads(json.dumps(stripped))
            m1["tasks"][0]["prompt_sha256"] = "e" * 64
            m1["tasks"][0]["prompt_hash_scope"] = "rendered_chat_template"
            self.assertTrue(len(verify_v2_evidence_obj(m1, "m1")) > 0)

            # 2. Deleted S2 rubric
            m2 = json.loads(json.dumps(stripped))
            m2["tasks"][1].pop("rubric_sha256", None)
            self.assertTrue(len(verify_v2_evidence_obj(m2, "m2")) > 0)

            # 3. Deleted weight identity status & 3 fields
            m3 = json.loads(json.dumps(stripped))
            for k in ("weight_identity_status", "weight_revision", "weight_sha256", "template_sha256"):
                m3["run_config"].pop(k, None)
            self.assertTrue(len(verify_v2_evidence_obj(m3, "m3")) > 0)

            # 4. Deleted S3 proof fields
            m4 = json.loads(json.dumps(stripped))
            for k in ("s3_envelope_type", "s3_tool_or_decision", "s3_args_exact_ok"):
                m4["tasks"][5]["checks"].pop(k, None)
            self.assertTrue(len(verify_v2_evidence_obj(m4, "m4")) > 0)

            # 5. Deleted S2 split hit fields
            m5 = json.loads(json.dumps(stripped))
            m5["tasks"][1]["checks"].pop("s2_q1_value_hit", None)
            m5["tasks"][1]["checks"].pop("s2_q1_evidence_hit", None)
            self.assertTrue(len(verify_v2_evidence_obj(m5, "m5")) > 0)

            # 6. Added probe SHA onto non-probed S1
            m6 = json.loads(json.dumps(stripped))
            m6["tasks"][0]["probe_rendered_sha256"] = "d" * 64
            self.assertTrue(len(verify_v2_evidence_obj(m6, "m6")) > 0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify_results.py",
        description="Independent verifier for 128club-bench baseline evidence and contributor submissions.",
    )
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parent),
        help="Path to repo_128club_bench root directory.",
    )
    parser.add_argument(
        "--check-submission",
        help="Validate a contributor .json or .csv submission file (v1.0/v1.1/v2.0) and exit.",
    )
    parser.add_argument(
        "--v2-dir",
        help="Verify a v2.0.0 batch output directory (SHA-256 manifest, raw_logs_v2/*.json, v2_leaderboard.{csv,jsonl,md}).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in anti-tampering negative tests and v1 preservation regression checks.",
    )
    args = parser.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(VerifyResultsTamperSelfTest)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    if args.check_submission:
        return check_submission(Path(args.check_submission))
    if args.v2_dir:
        return verify_v2_dir(Path(args.v2_dir))
    return verify_repo(Path(args.repo_root))


if __name__ == "__main__":
    raise SystemExit(main())
