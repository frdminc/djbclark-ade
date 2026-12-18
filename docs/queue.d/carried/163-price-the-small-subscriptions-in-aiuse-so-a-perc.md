---
id: 163
status: open
---
**Price the small subscriptions in aiuse so a percent is dollars** (operator, 2026-12-03): several $10 to $20 plans are missing `monthly_price` in `~/.config/aiuse/config.toml`, so the first-use column cannot turn a remaining percent into headroom. 5% left of a $200 plan is far more room than 5% left of a $10 plan, and today those read the same. aiuse already does the conversion when the price is set (`src/aiuse/config.py` `plan_monthly_price`, `src/aiuse/report.py` around the monthly-price lookup), and the built-in defaults are the lowest tier, which understates a seat that was upgraded. Operator's list of which $10 to $20 subscriptions exist, then the prices in the toml (a change there is the operator's config, not this repo). Prepaid balances and PAYG (bedrock, venice, rfab, omp credits, Google welcome credit) stay balances, not a monthly price.
