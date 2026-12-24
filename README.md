# Rewards-Bot

نظام أتمتة مجاني لاكتشاف وتجهيز مكافآت المصادر المفتوحة على GitHub باستخدام **GitHub Actions** و**Groq** وبوت تيليجرام `@bounty_scout_pr_bot`.

## قواعد الأمان الأساسية
- **ممنوع الإرسال التلقائي (`NO Auto-Submit`):** لا يُرفع أي Pull Request خارجي إلا بعد نقرك صراحةً على زر **`موافق - ارفع PR`** في تيليجرام (مع التحقق من `TELEGRAM_CHAT_ID` و`nonce` لمرة واحدة).
- **الرفع الخارجي معطّل افتراضياً:** يبقى معطلاً حتى تضيف سر `BOUNTY_GITHUB_PAT` بأقل صلاحيات وتغيّر `ENABLE_EXTERNAL_PR` إلى `"true"` في `.github/workflows/approval-poller.yml`.
- **عزل شبكات الدفع:** لا يتم خلط عناوين `TRC20` / `BEP20` / `POLYGON` أبداً، ولا تُرفق أي محفظة عند الغموض أو الشبكات غير المدعومة.
- **حماية الأسرار والحصة:** فحص دائم بـ `Gitleaks CLI` و`secret_guard.py` و`bandit` و`zizmor`، وحدّ يومي لطلبات Groq المجانية.

## الـ Workflows (مصممة لحصة 2,000 دقيقة/شهر لمستودع `PRIVATE`)
- `.github/workflows/scout.yml`: كل **6 ساعات** (`~240` دقيقة/شهر).
- `.github/workflows/approval-poller.yml`: كل **60 دقيقة** (`~720` دقيقة/شهر).
- `.github/workflows/ci-security.yml`: عند كل `push` / `pull_request` على `main`.

## الأسرار المطلوبة في GitHub Secrets
الموجودة مسبقاً:
- `TELEGRAM_BOT_TOKEN`
- `TELEGRAM_CHAT_ID`
- `GROQ_API_KEY`
- `PAYOUT_WALLET_TRC20`
- `PAYOUT_WALLET_BEP20`
- `PAYOUT_WALLET_POLYGON`

الاختياري لاحقاً (لتمكين رفع PR على مستودعات خارجية):
- `BOUNTY_GITHUB_PAT`

## التشغيل المحلي
```bash
uv sync --extra dev
uv run ruff check src tests
uv run pytest -v
uv run bounty-bot status
```