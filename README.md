# BurnValve Cloud FinOps & AI Spend Gate Action

[![CI](https://github.com/PastLiiight/burnvalve-finops-gate-action/actions/workflows/ci.yml/badge.svg)](https://github.com/PastLiiight/burnvalve-finops-gate-action/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-181818.svg)](LICENSE)

100% offline, zero-dependency GitHub Action that blocks runaway AI/LLM token loops, prompt-cache busting, oversized Terraform/K8s/Serverless cost bombs, and monthly USD budget cap breaches in pull requests—reporting cleanly to **GitHub Job Summary** and **SARIF 2.1.0** with **zero cloud accounts, zero API keys, and zero PR comment spam**.

## Usage

```yaml
name: Cloud FinOps & AI Spend Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  burnvalve-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Audit AI & Cloud spend leaks
        uses: PastLiiight/burnvalve-finops-gate-action@v1.0.0
        with:
          mode: diff
          monthly-budget-cap-usd: "1500"
          sarif-file: burnvalve.sarif.json
          fail-on-critical: "true"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: burnvalve.sarif.json
```

## Stop Spend Leaks Before `git push` (IDE + Zero-Port MCP)

Install **[BurnValve for JetBrains IDEs (#37459)](https://plugins.jetbrains.com/plugin/37459-burnvalve--cloud-finops-ai-spend-gate--mcp)** for real-time Commit Dialog blocking, Burn Ledger views, and a bundled zero-port `stdio` MCP server for Claude Code, Cursor, and Codex, or configure our full 7-gate suite via [`PastLiiight/local-precommit-mcp-gates`](https://github.com/PastLiiight/local-precommit-mcp-gates).

## License

MIT — Copyright (c) 2026 [Past Light](https://pastlight.dev)
