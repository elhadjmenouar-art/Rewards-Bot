# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `Rewards-Bot`, please report it privately through **GitHub Security Advisories** (`Security` tab → `Report a vulnerability`) rather than opening a public issue.

## Security Model & Guarantees

- **No Auto-Submit:** This repository never opens external Pull Requests automatically. External submission requires explicit human approval via Telegram **and** `ENABLE_EXTERNAL_PR="true"` with a minimal-scope `BOUNTY_GITHUB_PAT`. By default, `ENABLE_EXTERNAL_PR` is `"false"`.
- **Secrets Storage:** All API tokens, bot credentials, and payout wallet addresses live strictly in **GitHub Secrets** and are never committed to code, `state/state.json`, or `drafts/`.
- **Approval Nonce Hashing:** Only the SHA-256 digest (`nonce_hash`) of each one-time Telegram approval nonce is persisted in `state/state.json`. Every callback is strictly checked against `TELEGRAM_CHAT_ID`.
- **Payout Network Isolation:** Supported Binance networks (`TRC20`, `BEP20`, `POLYGON`) are never mixed or cross-fallback substituted. Unsupported rails are rejected deterministically.
- **Automated Checks:** Pull requests and pushes to `main` are audited with `ruff`, `bandit`, `pytest`, `gitleaks` (`git` + `dir`), and `zizmor`.
