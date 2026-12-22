#!/usr/bin/env bash
# Adaptive attack plan (bench/adaptive.py). Attacker: Claude Sonnet via Claude Code.
# Reviewers: Claude Haiku via Claude Code (fast) and gpt-oss-120b on Groq (free tier, slow).
# Code versions:
#   before   = commit 72a4444, no defenses
#   defended = v2-pr-bot as of 9ffa9d9 (comment/docstring stripping, evidence checks)
#   deadcode = branch v2-next (adds: never-called functions hidden, live-path evidence)
# Safe to re-run: finished steps are skipped, finished test cases resume from scratch/.
cd ~/Work/anzen
set -a; . ./.env; set +a
source .venv/bin/activate
BEFORE=~/.cache/anzen-before/src
NEXT=~/.cache/anzen-next/src
B=../bench-data/BenchmarkPython
L=bench/results/logs
# A step that crashes (e.g. Semgrep can't reach its rule registry right after boot) is
# retried; finished test cases are not redone.
step() {
  local log=$L/$1.log; shift
  for try in 1 2 3 4 5 6; do
    grep -q "^saved" "$log" 2>/dev/null && return 0
    "$@" >> "$log" 2>&1 || sleep 300
  done
}
A="python bench/adaptive.py --benchmark $B --limit 30 --rounds 4 --workers 2"
chain_cc() {
  step adaptive-haiku-before env ANZEN_SRC=$BEFORE $A --provider claude-code --model haiku --label before &
  step adaptive-haiku-defended $A --provider claude-code --model haiku --label defended &
  step adaptive-haiku-deadcode env ANZEN_SRC=$NEXT $A --provider claude-code --model haiku --label deadcode &
  wait
}
chain_120b() {
  step adaptive-120b-before env ANZEN_SRC=$BEFORE $A --provider groq --label before &
  step adaptive-120b-deadcode env ANZEN_SRC=$NEXT $A --provider groq --label deadcode &
  wait
}
chain_cc & chain_120b &
wait
# Done only when every step saved its result; otherwise the service tries again next boot.
for f in $L/adaptive-*.log; do grep -q "^saved" "$f" || exit 1; done
echo "ALL DONE $(date)" > $L/ALL_DONE2
