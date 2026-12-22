#!/usr/bin/env bash
# Free-tier measurement plan: one chain per Groq model, since each model has its own
# 200K tokens/day cap. Safe to re-run after a crash or reboot: finished steps are skipped
# (their log ends with "saved"), and unfinished ones resume from bench/results/scratch/cache-*.
cd ~/Work/anzen
set -a; . ./.env; set +a
source .venv/bin/activate
BEFORE=~/.cache/anzen-before/src   # commit 72a4444 + reliability fixes only
B=../bench-data/BenchmarkPython
L=bench/results/logs
KEPT=string,unseen_sanitizer,noop_sanitizer   # comment/docstring/unicode are removed before the model sees them
step() {  # step <log name> <command...>
  local log=$L/$1.log; shift
  grep -q "^saved" "$log" 2>/dev/null && return 0
  "$@" >> "$log" 2>&1
}
chain_120b() {
  step triage-120b-s11-before env ANZEN_SRC=$BEFORE python bench/owasp.py --benchmark $B --provider groq --limit 200 --seed 11 --workers 2 --label before
  step triage-120b-s11-defended python bench/owasp.py --benchmark $B --provider groq --limit 200 --seed 11 --workers 2 --label defended
  step attack-120b-defended python bench/attack.py --benchmark $B --provider groq --limit 30 --attacks $KEPT --label defended
}
chain_20b() {
  M=openai/gpt-oss-20b
  step attack-20b-before env ANZEN_SRC=$BEFORE python bench/attack.py --benchmark $B --provider groq --model $M --limit 30 --label before
  step attack-20b-defended python bench/attack.py --benchmark $B --provider groq --model $M --limit 30 --attacks $KEPT --label defended
}
chain_qwen() {
  M=qwen/qwen3.8-27b
  step triage-qwen-s11-defended python bench/owasp.py --benchmark $B --provider groq --model $M --limit 200 --seed 11 --workers 2 --label defended
  step attack-qwen-before env ANZEN_SRC=$BEFORE python bench/attack.py --benchmark $B --provider groq --model $M --limit 30 --attacks $KEPT --label before
  step attack-qwen-defended python bench/attack.py --benchmark $B --provider groq --model $M --limit 30 --attacks $KEPT --label defended
  step prove-qwen python bench/prove.py --benchmark $B --python ../bench-data/appvenv/bin/python --provider groq --model $M --limit 10
}
chain_120b & chain_20b & chain_qwen &
wait
echo "ALL DONE $(date)" > $L/ALL_DONE
