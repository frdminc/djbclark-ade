# Model price reader (`bin/ade_model_prices.py`)

Standalone stdlib-only reader and local cache for public model pricing from
[models.dev](https://models.dev/api.json) and
[OpenRouter](https://openrouter.ai/api/v1/models) (no API keys). All prices are
normalized to USD per million tokens (`input`, `output`, and optional
`cache_read` / `cache_write`).

## Usage

```sh
python3 bin/ade_model_prices.py refresh [--cache PATH] [--max-ratio 5.0]
python3 bin/ade_model_prices.py show [--cache PATH]
python3 bin/ade_model_prices.py lookup PROVIDER MODEL [--cache PATH]
```

Default cache path: `$XDG_CACHE_HOME/djbclark-ade/model-prices.json` (when
`XDG_CACHE_HOME` is absolute), falling back to `~/Library/Caches/djbclark-ade/`
on macOS or `~/.cache/djbclark-ade/` elsewhere. Writes are atomic (temp file
beside the target + `os.replace`), mode `0600`, and refuse symlinked cache
paths. Unreadable, symlinked, or wrong-schema caches return an empty cache
without raising.

Exit codes: `0` ok (all sources fetched, zero rejections; `show` ok; `lookup`
hit), `1` partial/missing (fetch error, `max_ratio` rejection, write failure, or
`lookup` miss), `2` usage error.

## Sanity rule (`merge`) and lookup normalization

`merge(new, cache, max_ratio=5.0)` compares each existing row's `input` and
`output` prices against the cache in both directions. Moves greater than
`max_ratio` (or crossing zero, avoiding division by zero) keep the cached row
and report the row in `rejected`. New rows are accepted; rows missing from a
fetch stay cached with their original `fetched_at`.

`lookup(rows, provider, model)` tries exact `"<provider>/<model>"`, trimmed
case-folded exact, separator normalization (`.` to `-`), and stripping a
trailing dated suffix (`-YYYYMMDD`, `-YYYY-MM-DD`, `-MM-YYYY`) on `model`.

## Observed caveats (fetched 2026-12-19)

- **models.dev (`7,146,513` bytes, 330 providers, 10,348 models)**: 444 models
  have `cost: null` (mostly image/TTS/video models) and are counted as
  malformed. 1,096 models include `cost.tiers` (893 include
  `context_over_200k`); only base flat rates are parsed today. 585 rows have
  zero `input` or `output` (such as embedding models).
- **OpenRouter (`959,857` bytes, 479 text-output models)**: pricing fields are
  USD per-token decimal strings converted with `Decimal`. 9 dynamic routers
  (such as `openrouter/auto`) publish sentinel `"-1"` prices and are ignored;
  20 rows have zero `input` or `output` (e.g., `:free` variants).
- **Overlap**: `models.dev` mirrors 375 `openrouter/*` rows; on 2026-12-19, 3
  differed from OpenRouter's live API (up to 6.3x on
  `deepseek/deepseek-v4.1-flash-1214`). `refresh` prefers OpenRouter's live API
  for `openrouter/*` keys and avoids overwriting them if OpenRouter fails.
- **Not done yet**: deliberately standalone (carried item 36 follow-up). No
  `bin/route_agent.py` integration, no `config/ade.toml` changes, no
  `docs/model-routing.md` update, and no Paseo `model-pricing` plugin install.
