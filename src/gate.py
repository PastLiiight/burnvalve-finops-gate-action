from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
from typing import Any

SKIP_DIRS = {
    ".git",
    ".gradle",
    ".idea",
    "build",
    "target",
    "out",
    "dist",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    ".terraform",
    "generated",
}

AUDITABLE_EXTS = {
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".kt",
    ".java",
    ".go",
    ".tf",
    ".tfvars",
    ".hcl",
    ".yaml",
    ".yml",
    ".json",
    ".sql",
}

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
LLM_CALL_RE = re.compile(r"(?:\.chat\.completions\.create\s*\(|\.messages\.create\s*\(|\.responses\.create\s*\(|\.generate_content\s*\(|\.generateContent\s*\(|\.invoke_model\s*\(|\.converse\s*\(|\bgenerateText\s*\(|\bstreamText\s*\(|\bChatCompletion\.create\s*\(|\bagent\.run\s*\()")
LOOP_RE = re.compile(r"(?:\bwhile\s*\(|\bwhile\s+[^:\n]+:|\bfor\s*\(|\bfor\s+[A-Za-z_][A-Za-z0-9_, ]*\s+in\b|\.forEach\s*\(|\.map\s*\(\s*async\b)")
BUDGET_GUARD_RE = re.compile(r"(?i)\b(?:max_iter(?:ations)?|max_steps|maxSteps|max_turns|token_budget|cost_cap|budget_usd|max_calls|MAX_STEPS|MAX_TURNS|MAX_TOKENS_TOTAL)\b")
MAX_TOKENS_RE = re.compile(r"(?i)\b(?:max_tokens|max_completion_tokens|maxOutputTokens|maxTokens|max_new_tokens)\b")
TIMEOUT_RE = re.compile(r"(?i)\b(?:timeout|request_timeout|timeout_ms|AbortSignal\.timeout)\b")
STREAM_TRUE_RE = re.compile(r"(?i)\bstream\s*[:=]\s*true\b")
UNBOUNDED_RETRY_RE = re.compile(r"(?i)(?:\bwhile\s*\(\s*true\s*\)|\bwhile\s+True\s*:|\bmax_retries\s*[:=]\s*(?:[2-9]\d+|None|Infinity)|\bmaxRetries\s*[:=]\s*(?:[2-9]\d+|Infinity)|\bstop_after_attempt\s*\(\s*[2-9]\d+\s*\))")
LEGACY_MODEL_RE = re.compile(r"(?i)[\"']((?:gpt-4-32k|gpt-4-0314|gpt-4-0613|claude-3-opus(?:-[0-9]+)?|claude-2(?:\.1)?|text-davinci-003|o1-pro))[\"']")
CACHE_BUST_PROMPT_RE = re.compile(r"(?i)(?:system|system_prompt|instructions)\s*[:=].*(?:datetime\.now|Date\.now|new\s+Date\(\)|uuid4?\(\)|time\.time\(\))")
OVERSIZED_INST_RE = re.compile(r"(?i)[\"']((?:db\.(?:r6g|r6i|r5|m6i|m6g|x2g)\.(?:8|12|16|24)xlarge|(?:p4d|p5|p4de|g5|g6|trn1|inf2)\.(?:12|16|24|48)xlarge|(?:m6i|c7g|r6i)\.(?:16|24|32)xlarge|a[23]-(?:highgpu|megagpu)-[48]g|Standard_N[CD]\d+ads[^\"']*))[\"']")
NAT_GW_RE = re.compile(r"(?i)(?:resource\s+\"aws_nat_gateway\"|Type\s*:\s*[\"']?AWS::EC2::NatGateway)")
CW_LOG_GROUP_RE = re.compile(r"(?i)(?:resource\s+\"aws_cloudwatch_log_group\"|Type\s*:\s*[\"']?AWS::Logs::LogGroup)")
S3_BUCKET_RE = re.compile(r"(?i)(?:resource\s+\"aws_s3_bucket\"|resource\s+\"google_storage_bucket\"|Type\s*:\s*[\"']?AWS::S3::Bucket)")
K8S_WORKLOAD_RE = re.compile(r"(?im)^\s*kind\s*:\s*(?:Deployment|StatefulSet|DaemonSet|CronJob)\b")
K8S_HIGH_REPLICAS_RE = re.compile(r"(?im)^\s*replicas\s*:\s*([1-9]\d+)\b")
S3_WILDCARD_TRIGGER_RE = re.compile(r"(?i)(?:s3:ObjectCreated:\*|events\s*=\s*\[\s*[\"']s3:ObjectCreated:\*[\"']\s*\])")
LAMBDA_RES_RE = re.compile(r"(?i)(?:resource\s+\"aws_lambda_function\"|Type\s*:\s*[\"']?AWS::Lambda::Function)")
DYNAMO_SCAN_RE = re.compile(r"(?:\.scan\s*\(\s*(?:TableName|table_name|params|\{)|\bScanCommand\s*\()")
BIGQUERY_SCAN_RE = re.compile(r"(?is)(?:bigquery|snowflake|athena)[\s\S]{0,120}\bSELECT\s+\*\s+FROM\b")
TOKEN_REDACT_RE = re.compile(r"(?i)\b(?:sk_live_|rk_live_|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,})[A-Za-z0-9_-]*\b")


def redact_secrets(text: str) -> str:
    return TOKEN_REDACT_RE.sub("[REDACTED_TOKEN]", text) if text else text


def fingerprint(rule_id: str, rel_path: str, evidence: str) -> str:
    norm = re.sub(r"\s+", " ", evidence.strip())[:180]
    digest = hashlib.sha256(f"{rule_id}|{rel_path.replace(chr(92), '/')}|{norm}".encode("utf-8")).hexdigest()[:16].upper()
    return f"BV-{digest}"


def is_auditable(rel_path: str) -> bool:
    low = rel_path.lower().replace("\\", "/")
    if low.endswith(".burnvalve.yml") or low.endswith(".burnvalve-baseline.json"):
        return False
    return pathlib.Path(low).suffix in AUDITABLE_EXTS


def load_baseline(root: pathlib.Path) -> set[str]:
    bf = root / ".burnvalve-baseline.json"
    if not bf.is_file():
        return set()
    try:
        data = json.loads(bf.read_text(encoding="utf-8"))
        return {str(x).strip() for x in data.get("findingIds", []) if str(x).strip()}
    except Exception:
        return set()


def load_policy_budget_cap(root: pathlib.Path) -> int | None:
    pf = root / ".burnvalve.yml"
    if not pf.is_file():
        return None
    try:
        for line in pf.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^\s*max_estimated_monthly_usd\s*:\s*(\d+)", line)
            if m:
                val = int(m.group(1))
                if val > 0:
                    return val
    except Exception:
        pass
    return None


def run_git(root: pathlib.Path, args: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        return proc.returncode, proc.stdout
    except Exception:
        return -1, ""


def resolve_base_ref(root: pathlib.Path, requested: str) -> str | None:
    candidates: list[str] = []
    if requested.strip():
        candidates.append(requested.strip())
    gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
    if gh_base:
        candidates.extend([f"origin/{gh_base}", gh_base])
    candidates.extend(["origin/main", "main", "origin/master", "master", "HEAD~1"])
    for ref in candidates:
        if ref.startswith("-"):
            continue
        rc, _ = run_git(root, ["rev-parse", "--verify", "--quiet", ref])
        if rc == 0:
            return ref
    return None


def parse_unified_diff(raw: str) -> dict[str, list[tuple[int, str]]]:
    out: dict[str, list[tuple[int, str]]] = {}
    cur_file: str | None = None
    cur_line = 0
    for line in raw.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
        elif line.startswith("+++ "):
            cand = line[4:].strip()
            if cand != "/dev/null":
                cur_file = cand[2:] if cand.startswith("b/") else cand
        elif line.startswith("@@ "):
            m = HUNK_RE.match(line)
            if m:
                cur_line = int(m.group(1))
        elif line.startswith("+") and not line.startswith("+++"):
            if cur_file:
                ln = cur_line if cur_line > 0 else 1
                out.setdefault(cur_file, []).append((ln, line[1:]))
                cur_line = ln + 1
        elif line.startswith(" "):
            if cur_line > 0:
                cur_line += 1
    return out


def collect_workspace_lines(target: pathlib.Path, root: pathlib.Path) -> dict[str, list[tuple[int, str]]]:
    out: dict[str, list[tuple[int, str]]] = {}
    if target.is_file():
        rel = str(target.relative_to(root) if target.is_relative_to(root) else target.name).replace("\\", "/")
        if is_auditable(rel):
            out[rel] = [(i + 1, l) for i, l in enumerate(target.read_text(encoding="utf-8", errors="ignore").splitlines())]
        return out
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            fp = pathlib.Path(dirpath) / fn
            try:
                rel = str(fp.relative_to(root)).replace("\\", "/")
            except ValueError:
                rel = str(fp).replace("\\", "/")
            if not is_auditable(rel) or fp.stat().st_size > 512 * 1024:
                continue
            out[rel] = [(i + 1, l) for i, l in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines())]
    return out


def collect_diff_lines(root: pathlib.Path, base_ref: str) -> dict[str, list[tuple[int, str]]]:
    rc, is_repo = run_git(root, ["rev-parse", "--is-inside-work-tree"])
    if rc != 0 or is_repo.strip() != "true":
        return collect_workspace_lines(root, root)
    resolved = resolve_base_ref(root, base_ref)
    if resolved:
        rc_mb, mb = run_git(root, ["merge-base", resolved, "HEAD"])
        base_oid = mb.strip() if rc_mb == 0 and mb.strip() else resolved
        rc_d, diff_out = run_git(root, ["diff", "-U0", "--no-color", f"{base_oid}...HEAD"])
        if rc_d == 0 and diff_out.strip():
            return {k: v for k, v in parse_unified_diff(diff_out).items() if is_auditable(k)}
    rc_w, work_out = run_git(root, ["diff", "-U0", "--no-color", "HEAD"])
    if rc_w == 0 and work_out.strip():
        return {k: v for k, v in parse_unified_diff(work_out).items() if is_auditable(k)}
    return {}


def audit_lines(file_map: dict[str, list[tuple[int, str]]], baseline: set[str]) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    folded = 0

    for rel_path, lines in sorted(file_map.items()):
        low = rel_path.lower()
        full_text = "\n".join(l for _, l in lines)
        is_tf = low.endswith((".tf", ".tfvars", ".hcl"))
        is_yaml = low.endswith((".yaml", ".yml", ".json"))
        has_budget = bool(BUDGET_GUARD_RE.search(full_text))

        def add(rule_id: str, sev: str, usd: int, driver: str, title: str, msg: str, ln: int, raw: str, cap: str) -> None:
            nonlocal folded
            clean_ev = redact_secrets(raw.strip())[:200]
            fid = fingerprint(rule_id, rel_path, clean_ev)
            if fid in baseline:
                folded += 1
                return
            findings.append(
                {
                    "id": fid,
                    "ruleId": rule_id,
                    "severity": sev,
                    "estMonthlyUsd": usd,
                    "driver": driver,
                    "title": title,
                    "message": msg,
                    "filePath": rel_path,
                    "line": ln,
                    "evidence": clean_ev,
                    "cap": cap,
                }
            )

        if is_tf or is_yaml:
            has_vpc_ep = "aws_vpc_endpoint" in full_text or "AWS::EC2::VPCEndpoint" in full_text
            has_s3_lc = "lifecycle" in full_text.lower()
            for idx, (ln, raw) in enumerate(lines):
                st = raw.strip()
                if not st:
                    continue
                m_inst = OVERSIZED_INST_RE.search(raw)
                if m_inst:
                    add("BV-IAC-OVERSIZED-INST", "CRITICAL", 3200, "Oversized IaC", f"Oversized high-cost cloud instance '{m_inst.group(1)}'", "Un-tiered oversized DB/GPU/EC2 instances burn thousands monthly.", ln, raw, 'instance_class = var.env == "prod" ? "db.r6g.large" : "db.t4g.medium"')
                if NAT_GW_RE.search(raw) and not has_vpc_ep:
                    add("BV-IAC-NAT-GW", "HIGH", 450, "NAT Egress", "NAT Gateway provisioned without S3/DynamoDB VPC Gateway Endpoint", "Routing S3/DynamoDB traffic through NAT Gateway incurs $0.045/GB data charges.", ln, raw, 'resource "aws_vpc_endpoint" "s3" { service_name = "com.amazonaws.${var.region}.s3" }')
                if CW_LOG_GROUP_RE.search(raw):
                    blk = "\n".join(lines[k][1] for k in range(idx, min(len(lines), idx + 12)))
                    if "retention_in_days" not in blk.lower() and "retentionindays" not in blk.lower():
                        add("BV-IAC-CW-RETENTION", "MEDIUM", 220, "Log Retention", "CloudWatch Log Group missing retention_in_days expiration", "Log groups retain data indefinitely by default, compounding storage costs.", ln, raw, "retention_in_days = 30")
                if S3_BUCKET_RE.search(raw) and not has_s3_lc:
                    add("BV-IAC-S3-LIFECYCLE", "MEDIUM", 280, "Storage Lifecycle", "Object storage bucket missing lifecycle expiration policy", "Unbounded object versions and incomplete uploads grow storage bills continuously.", ln, raw, 'resource "aws_s3_bucket_lifecycle_configuration" "lc" { ... }')
                if S3_WILDCARD_TRIGGER_RE.search(raw):
                    blk = "\n".join(lines[k][1] for k in range(max(0, idx - 3), min(len(lines), idx + 8)))
                    if "filter_prefix" not in blk.lower() and "filter_suffix" not in blk.lower():
                        add("BV-SVL-SELF-TRIGGER", "CRITICAL", 4500, "Recursive Lambda", "Wildcard s3:ObjectCreated:* trigger missing prefix/suffix filter", "Unfiltered S3-to-Lambda triggers cause infinite self-invocation billing loops.", ln, raw, 'filter_prefix = "incoming/"')
                if LAMBDA_RES_RE.search(raw):
                    blk = "\n".join(lines[k][1] for k in range(idx, min(len(lines), idx + 16)))
                    m_mem = re.search(r"(?i)memory_size\s*[:=]\s*(\d+)", blk)
                    m_to = re.search(r"(?i)timeout\s*[:=]\s*(\d+)", blk)
                    if m_mem and m_to and int(m_mem.group(1)) >= 3008 and int(m_to.group(1)) >= 600 and "reserved_concurrent_executions" not in blk.lower():
                        add("BV-SVL-LAMBDA-MAXMEM", "HIGH", 650, "Serverless MaxMem", "High-memory long-timeout Lambda missing reserved_concurrent_executions cap", "Uncapped high-memory Lambda functions burn rapidly during traffic spikes or retry loops.", ln, raw, "reserved_concurrent_executions = 25")

            if is_yaml and K8S_WORKLOAD_RE.search(full_text):
                has_limits = "limits:" in full_text.lower()
                has_hpa = "horizontalpodautoscaler" in full_text.lower()
                for ln, raw in lines:
                    if K8S_WORKLOAD_RE.search(raw) and not has_limits:
                        add("BV-IAC-K8S-NOLIMIT", "HIGH", 900, "K8s Limits", "Kubernetes workload missing container resources.limits", "Pods without CPU/memory limits trigger runaway node autoscaling.", ln, raw, 'limits: { cpu: "1000m", memory: "1Gi" }')
                    m_rep = K8S_HIGH_REPLICAS_RE.search(raw)
                    if m_rep and int(m_rep.group(1)) >= 10 and not has_hpa:
                        add("BV-IAC-K8S-REPLICAS", "MEDIUM", 700, "K8s Replicas", f"High static replicas ({m_rep.group(1)}) pinned without HPA", "High static replicas keep peak nodes running 24/7.", ln, raw, "Pair replicas: 2 with a HorizontalPodAutoscaler")
            continue

        for idx, (ln, raw) in enumerate(lines):
            st = raw.strip()
            if not st:
                continue
            if LLM_CALL_RE.search(raw):
                before = "\n".join(lines[k][1] for k in range(max(0, idx - 8), idx + 1))
                after = "\n".join(lines[k][1] for k in range(idx, min(len(lines), idx + 11)))
                if LOOP_RE.search(before) and not has_budget:
                    add("BV-AI-LOOP-CALL", "CRITICAL", 2400, "AI Token Loop", "Unbounded LLM API call inside loop without budget/step cap", "LLM calls inside loops without MAX_STEPS or token_budget can rack up thousands quickly.", ln, raw, "MAX_STEPS = 8; for item in items[:MAX_STEPS]: ...")
                if not MAX_TOKENS_RE.search(after):
                    add("BV-AI-NO-MAXTOKENS", "HIGH", 850, "AI Token Cap", "LLM completion call missing max_tokens / max_completion_tokens", "Omitting max_tokens allows unbounded output token generation.", ln, raw, "max_tokens=1024")
                if STREAM_TRUE_RE.search(after) and not TIMEOUT_RE.search(after) and not TIMEOUT_RE.search(before):
                    add("BV-AI-NO-TIMEOUT", "MEDIUM", 300, "AI Stream Timeout", "Streaming LLM call missing request timeout", "Stalled streams without timeouts hold billable serverless/worker slots.", ln, raw, "timeout=30.0")
            if UNBOUNDED_RETRY_RE.search(raw):
                near = "\n".join(lines[k][1] for k in range(max(0, idx - 3), min(len(lines), idx + 11)))
                if (LLM_CALL_RE.search(near) or any(k in near.lower() for k in ("openai", "anthropic", "bedrock", "fetch("))) and not BUDGET_GUARD_RE.search(near):
                    add("BV-AI-UNBOUNDED-RETRY", "CRITICAL", 1800, "Retry Storm", "Unbounded while-true or excessive retry loop around LLM/API call", "Infinite retries trigger catastrophic token/API bills during 429/5xx incidents.", ln, raw, "max_retries=3 with exponential backoff + circuit breaker")
            m_mod = LEGACY_MODEL_RE.search(raw)
            if m_mod:
                add("BV-AI-LEGACY-MODEL", "HIGH", 1200, "Legacy Model", f"Expensive legacy model '{m_mod.group(1)}' hardcoded", "Hardcoding legacy expensive model tiers inflates spend 5x-15x.", ln, raw, 'model=os.getenv("LLM_MODEL", "gpt-4o-mini")')
            if CACHE_BUST_PROMPT_RE.search(raw):
                add("BV-AI-CACHE-BUST", "MEDIUM", 450, "Cache Bust", "Volatile timestamp/UUID inside system prompt defeats prompt caching", "Dynamic prefix tokens invalidate LLM prompt cache hits on every call.", ln, raw, "Move timestamps into user message so system prompt stays static")
            if DYNAMO_SCAN_RE.search(raw):
                blk = "\n".join(lines[k][1] for k in range(idx, min(len(lines), idx + 6)))
                if "limit" not in blk.lower():
                    add("BV-DATA-FULL-SCAN", "HIGH", 1600, "Full Table Scan", "Unbounded DynamoDB table.scan() without Limit", "Full DynamoDB scans consume massive RCU capacity as tables grow.", ln, raw, "table.query(KeyConditionExpression=..., Limit=50)")
            if BIGQUERY_SCAN_RE.search(raw):
                add("BV-DATA-FULL-SCAN", "HIGH", 1600, "Full Table Scan", "Warehouse SELECT * query scans all columns", "Columnar warehouses bill per byte scanned; SELECT * multiplies query cost.", ln, raw, "SELECT id, created_at FROM dataset.events WHERE dt >= CURRENT_DATE - 7")

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    findings.sort(key=lambda f: (-sev_rank.get(f["severity"], 0), -f["estMonthlyUsd"], f["filePath"], f["line"]))
    return findings, folded


def build_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rules_map.setdefault(
            f["ruleId"],
            {"id": f["ruleId"], "shortDescription": {"text": f["title"]}, "help": {"text": f["cap"]}},
        )
        level = "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning"
        results.append(
            {
                "ruleId": f["ruleId"],
                "level": level,
                "message": {"text": f"[+${f['estMonthlyUsd']}/mo] {f['title']}: {f['message']} | Cap: {f['cap']}"},
                "partialFingerprints": {"burnvalveId": f["id"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["filePath"]},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BurnValve FinOps Gate",
                        "informationUri": "https://plugins.jetbrains.com/plugin/37459-burnvalve--cloud-finops-ai-spend-gate--mcp",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_summary(verdict: str, files_scanned: int, findings: list[dict[str, Any]], total_usd: int, cap_usd: int | None, breached: bool, folded: int) -> str:
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    cap_txt = f" | **Budget Cap**: ${cap_usd:,}/mo ({'BREACHED' if breached else 'OK'})" if cap_usd else ""
    lines = [
        f"## BurnValve Cloud FinOps & AI Spend Gate — `{verdict}`",
        "",
        f"- **Worst-Case Exposure**: **+${total_usd:,}/mo**{cap_txt} | **Files**: {files_scanned} | **Leaks**: {len(findings)} (CRITICAL={crit}, HIGH={high}) | **Folded**: {folded}",
        "",
    ]
    if not findings:
        lines.append("All checked AI/LLM SDK and Cloud IaC diffs passed with zero spend-leak traps.")
    else:
        lines.append("| Severity | Est. Monthly USD | Driver | Rule | Location | Spend Leak |")
        lines.append("| :--- | ---: | :--- | :--- | :--- | :--- |")
        for f in findings[:25]:
            lines.append(f"| `{f['severity']}` | +${f['estMonthlyUsd']:,}/mo | {f['driver']} | `{f['ruleId']}` | `{f['filePath']}:{f['line']}` | {f['title']} |")
    lines.extend(
        [
            "",
            "<details><summary>Cap AI token loops & cloud cost bombs locally before commit & in Claude Code / Cursor MCP</summary>",
            "",
            "Install [BurnValve for JetBrains IDEs (#37459)](https://plugins.jetbrains.com/plugin/37459-burnvalve--cloud-finops-ai-spend-gate--mcp) for real-time Commit Dialog blocking, Burn Ledger views, and a bundled zero-port `stdio` MCP server.",
            "</details>",
            "",
        ]
    )
    return "\n".join(lines)


def write_output(name: str, value: str) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def main() -> int:
    mode = os.environ.get("BV_MODE", "diff").strip().lower()
    path_arg = os.environ.get("BV_PATH", ".").strip() or "."
    base_ref = os.environ.get("BV_BASE_REF", "").strip()
    sarif_file = os.environ.get("BV_SARIF_FILE", "burnvalve.sarif.json").strip() or "burnvalve.sarif.json"
    fail_on_critical = os.environ.get("BV_FAIL_ON_CRITICAL", "true").strip().lower() == "true"
    write_summary = os.environ.get("BV_WRITE_SUMMARY", "true").strip().lower() == "true"
    raw_cap = int(os.environ.get("BV_BUDGET_CAP_USD", "0").strip() or "0")

    root = pathlib.Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
    target = (root / path_arg).resolve() if not pathlib.Path(path_arg).is_absolute() else pathlib.Path(path_arg).resolve()
    baseline = load_baseline(root)
    cap_usd = raw_cap if raw_cap > 0 else load_policy_budget_cap(root)

    if mode == "workspace":
        file_map = collect_workspace_lines(target, root)
    else:
        file_map = collect_diff_lines(root, base_ref)
        if path_arg not in (".", "./"):
            norm_prefix = path_arg.replace("\\", "/").strip("./")
            file_map = {k: v for k, v in file_map.items() if k == norm_prefix or k.startswith(norm_prefix + "/")}

    findings, folded = audit_lines(file_map, baseline)
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    total_usd = sum(f["estMonthlyUsd"] for f in findings)
    breached = cap_usd is not None and total_usd > cap_usd
    verdict = "BLOCK" if (crit > 0 or breached) else ("WARN" if findings else "PASS")

    sarif_path = pathlib.Path(sarif_file)
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.write_text(json.dumps(build_sarif(findings), indent=2) + "\n", encoding="utf-8")

    summary_md = render_summary(verdict, len(file_map), findings, total_usd, cap_usd, breached, folded)
    if write_summary:
        gh_sum = os.environ.get("GITHUB_STEP_SUMMARY")
        if gh_sum:
            with open(gh_sum, "a", encoding="utf-8") as fh:
                fh.write(summary_md)

    write_output("verdict", verdict)
    write_output("est-monthly-usd", str(total_usd))
    write_output("budget-breached", "true" if breached else "false")
    write_output("findings-count", str(len(findings)))
    write_output("critical-count", str(crit))
    write_output("sarif-file", str(sarif_path))

    print(f"BURNVALVE_VERDICT={verdict} USD={total_usd} BREACHED={breached} FILES={len(file_map)} FINDINGS={len(findings)} CRITICAL={crit} FOLDED={folded}")
    if fail_on_critical and (crit > 0 or breached):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
