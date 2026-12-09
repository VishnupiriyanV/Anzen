<p align="center"><img src="logo.jpeg" width="120" alt="Anzen logo"></p>

# Anzen

**A pull request reviewer that checks whether Semgrep findings are real before it bothers you.**

Static analyzers are noisy. On the [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython), Semgrep's security rules flag 351 of 1,230 test cases, and **more than half of those flags are false positives** (precision 47.3%). Developers learn to ignore tools like that.

Anzen runs Semgrep on the lines a pull request adds. Then a language model reads each finding with its surrounding code and traces where the flagged value comes from. By default that's a free one on Groq, but Gemini, Claude, OpenAI and local models also work. Anzen posts:

- **One summary comment** on the PR, split into *likely real*, *needs a human look* and *likely false positive*. It is updated in place on every push.
- **Inline review comments** on the exact lines, with a ```` ```suggestion ```` block you can apply in one click when the model has a drop-in fix.
- **SARIF** for GitHub code scanning, and an optional failing check.

Nothing is ever hidden because a model said so. Likely false positives are collapsed in the summary and downgraded in SARIF, never dropped.

## Use it in a repository

```yaml
# .github/workflows/anzen.yml
name: Anzen
on: pull_request            # not pull_request_target

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
      - uses: VishnupiriyanV/Anzen@main
        with:
          api-key: ${{ secrets.GROQ_API_KEY }}   # free key: console.groq.com
```

Without an API key (for example on PRs from forks, which get no secrets), Anzen still posts Semgrep's findings, untriaged.

### Providers

| `provider` | Default model | Key | Cost |
|---|---|---|---|
| `groq` (default) | `openai/gpt-oss-120b` | `GROQ_API_KEY` | Free tier, rate-limited |
| `gemini` | `gemini-3.8-flash` | `GEMINI_API_KEY` | Free tier, rate-limited |
| `claude` | `claude-opus-5-5` | `ANTHROPIC_API_KEY` | Paid |
| `openai` | `gpt-6.2-sol` | `OPENAI_API_KEY` | Paid |
| `ollama` | set `model` | none | Free, runs on your machine |
| `openai` + `base-url` | set `model` | `api-key` | Any OpenAI-compatible API (OpenRouter, Together, LM Studio…) |

Each provider uses structured JSON output where the model supports it, and falls back to plain JSON mode where it doesn't.

| Input | Default | |
|---|---|---|
| `provider` | `groq` | See the table above |
| `api-key` | none | Enables triage |
| `model` | provider default | |
| `base-url` | none | OpenAI-compatible endpoint |
| `effort` | provider default | Reasoning effort: `low`, `medium`, `high` (Claude also `xhigh`, `max`) |
| `fail-on` | `high` | Fail the check on findings at this severity that aren't likely false positives; `never` to only comment |
| `semgrep-configs` | `p/security-audit p/secrets p/owasp-top-ten` | Space-separated Semgrep configs |
| `max-findings` | `50` | Cost cap per run |

## Run it locally

```bash
pip install semgrep git+https://github.com/VishnupiriyanV/Anzen
export GROQ_API_KEY=...             # or GEMINI_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY

anzen scan --base main              # findings on lines added since main
anzen scan --provider ollama --model qwen3:8b --base main   # fully local
anzen scan                          # the whole repository
anzen scan --base main --sarif out.sarif --json out.json --fail-on high
```

Without `--github`, nothing is posted anywhere: the summary and the inline comments it *would* post are printed. `--provider auto` (the default) uses the first key it finds: Groq, then Gemini, Claude, OpenAI.

## How it works

```
git diff base...head ──► changed files ──► semgrep ──► findings on added lines
                                                            │
             enclosing function + imports (Python AST),     ▼
             or ±30 lines for other languages ──────► LLM: verdict, confidence,
                                                     reasoning, drop-in fix (JSON schema)
                                                            │
                         PR summary ◄── inline comments ◄───┤
                                         SARIF / JSON ◄─────┘
```

Design choices worth knowing:

- **Only new problems.** Findings are kept only if they touch a line the PR adds, so old debt doesn't bury the review.
- **Structured output.** Verdicts come back through a JSON schema, not by splitting free text.
- **PR code is untrusted.** It goes to the model wrapped as untrusted input, and the prompt says comments claiming "this is safe" are not evidence. The worst a prompt injection can do is move a finding into the collapsed section, where it's still listed.
- **A PR can't hide its own code.** In PR mode `.semgrepignore` is read from the base branch, so editing it in the PR doesn't exclude anything.
- **Suggestions only where GitHub accepts them.** A suggestion replaces exactly the flagged lines, so it's offered only when all of those lines are in the diff. If one comment would be rejected, the others still post.

## Benchmark

`bench/owasp.py` scores Anzen on the OWASP Benchmark for Python: 1,230 test cases, 452 of them really vulnerable. A test case counts as flagged if any finding in its file survives triage.

| | Precision | Recall | False-positive rate | OWASP score (TPR − FPR) |
|---|---|---|---|---|
**CWE-matched (how OWASP scores tools: a flag counts only if its CWE is the test's CWE)**

| | Precision | Recall | False-positive rate | OWASP score (TPR − FPR) |
|---|---|---|---|---|
| Semgrep alone (`p/security-audit p/secrets p/owasp-top-ten`) | 51.3% | 13.3% | 7.3% | 0.059 |
| Semgrep + LLM triage | *not yet measured* | | | |

**Any finding in the file**

| | Precision | Recall | False-positive rate | TPR − FPR |
|---|---|---|---|---|
| Semgrep alone | 47.3% | 36.7% | 23.8% | 0.130 |
| Semgrep + LLM triage | *not yet measured* | | | |

Triage can only remove flags, so it can't raise recall. What matters is how many false positives it removes for each real vulnerability it wrongly drops.

```bash
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython
python bench/owasp.py --benchmark BenchmarkPython --provider off              # Semgrep only
python bench/owasp.py --benchmark BenchmarkPython --provider groq --limit 200
```

Results land in `bench/results/`, with every verdict and its reasoning so you can audit them.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install semgrep -e ".[dev]"
pytest
```

The tests run offline: they use local Semgrep rules and a stand-in triager.

## History

Anzen started as a 24-hour hackathon project: a React dashboard, a Flask API and MySQL around Semgrep and a Groq model, plus a VS Code extension and a Telegram bot. It was built by [Vishal M](https://github.com/Valiant-Vishal), [Deepthi Muthukumar](https://github.com/deepthimuthu77), [Nishanth S](https://github.com/NishanthGit3) and [Vishnupiriyan V](https://github.com/VishnupiriyanV). Version 2 rebuilds it as a pull request reviewer. The original code is in the git history before the v2 rewrite.
