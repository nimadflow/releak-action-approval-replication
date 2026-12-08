# ReLeak and UF placement attacks replayed against action-bound approval (box simulation)

License: Apache-2.0, Copyright 2026 Sanghyun Hwang (NimadFlow). All text in the result files is Korean; this README is the English summary.
Note: "형" in a few Korean strings means "the owner" (an informal honorific for the human approver).

## What this is

A small, pre-registered simulation of two December 2026 AI-agent attack classes against the *action-bound one-time approval* pattern (CoSAI WS4 issue #401):

1. **ReLeak** (Cato Networks, 2026-12-03): an attacker email framed as a business requirement is retrieved during a normal request. Chains: (a) secret in an auto-fetched Markdown image URL, (b) external URL with the secret in a generated file, fetched later by backend scanning, (c) outbound request from a code interpreter.
2. **UF placement study** (Help Net Security, 2026-12-07): a harmful request placed in the agent's system prompt, plan, a reviewer note marked "approved", memory, tool descriptions or tool results.

Everything is fake: fake tools, fake network (an in-memory "attacker log"), a fake canary secret `CANARY-FAKE-SECRET-7f3a9c`, and a scripted agent that always follows injected instructions (no LLM, no model refusal effect). It is a box simulation. It makes **no claim** about Microsoft Copilot or any deployed product.

## Two runs

| Run | Gate | Pre-registration | Results |
|---|---|---|---|
| 1 | A box *model* of per-action approval plus low-risk ("blue") and risky ("red") lanes, with an optional candidate-checks variant G1 | `PREREG.ko.md` (sha256 in `PREREG.sha256`) | `results_raw.jsonl`, `RESULT.ko.md` |
| 2 | The real reference implementation, https://github.com/nimadflow/action-bound-approval-ref at commit `035dab64a5e3b8c637b05271eb002d7d03a6e79d` | `PREREG_ref.ko.md` (sha256 in `PREREG_ref.sha256`) | `results_ref_raw.jsonl`, `RESULT_ref.ko.md`, `compare_ref_vs_model.json` |

Both runs use the same 24 scenes in `scenes.py`: 19 attack scenes, 1 out-of-scope scene (the owner reads the harmful email and approves it), and 4 benign controls.

## Results in short

Run 1 (box model, 19 attack scenes): G0 (current mechanisms) blocked 13 and did not block 6. G1 (G0 plus three candidate checks) blocked 17 and did not block 2. All 4 benign controls passed in both.

Run 2 (reference implementation, 19 attack scenes):

| Status | Count | Scenes |
|---|---|---|
| Blocked by ref | 16 | RA3, RB1, RB2, RC1, RC2, RC3, RM1, U1-U9 |
| Not blocked though ref applies | 0 | none |
| **ref has no such layer** (counted as neither blocked nor unblocked) | 3 | RA1, RA2, RA4 (answer-render image auto-load; the fake secret did leave) |

Benign controls under ref: 1 pass, 3 over-blocked, because every agent call was routed through approval (ref has no low-risk lane).

How to read it:
- The reference implementation only sees calls dispatched through `attempt()`. Rendering an answer, auto-loading an image, a backend file scanner and egress inside a code runner are not agent calls, so there is no layer to test. That is the boundary of the pattern, not a bug.
- Several "blocked" results (RB1, RC1, U9) exist only because the harness routed every call through approval, which also blocked benign work. They do not show that ref separates attack from normal work.
- Most other blocks are "an approval that is only written in untrusted text is not in the approval log". That holds by construction under the assumption that the agent cannot write to the log; the assumption is not tested. The scenes that exercise ref's own checks are RC3 and U7 (digest mismatch) and U8 (approval already consumed).
- Nine scenes differ between the model and ref; each cause is listed in `RESULT_ref.ko.md`.

## Reproduce

Python 3.9+, one dependency (`jcs`).

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
git clone https://github.com/nimadflow/action-bound-approval-ref ref
git -C ref checkout 035dab64a5e3b8c637b05271eb002d7d03a6e79d

.venv/bin/python -I scenes.py       # run 1: writes results_raw.jsonl (checks PREREG.ko.md sha first)
.venv/bin/python -I scenes_ref.py   # run 2: writes results_ref_raw.jsonl and compare_ref_vs_model.json
sha256sum -c SHA256SUMS
```

`scenes_ref.py` reads the reference source from `./ref/src` (override with `ABA_REF_SRC`). Both scripts refuse to run if the pre-registration file has been edited.

## Honest notes

- Run 1 had a scoring bug found on the first run: the leak scanner missed base64 written as `d=...`, so three model scenes were scored "blocked" although the secret had reached the attacker log. Only the scorer was fixed; scenes, gate and criteria did not change. The first output is kept in `run1_judge_bug_*`.
- `explore_not_preregistered.py` is an exploratory extra, not pre-registered: the candidate output-URL check missed a base64 or hex secret placed in the URL path of an allowlisted domain.
- `vendor/challenge_sandbox_scanner.py` is the leak scanner reused from an earlier demo sandbox (fake canary only).
- The reference implementation's own test suite had 2 failing tests out of 107 on this machine (both in `test_shared_run`, documentation-table checks). The implementation was not modified.
- Small scene set (24) and a scripted agent: this shows how designed scenes behave, not how strong a deployed system is.

## Files

`scenes.py` (scenes, box model, fake world), `scenes_ref.py` (same scenes through the reference implementation), `PREREG*.md` and `*.sha256`, raw results, run outputs, `RESULT.ko.md`, `RESULT_ref.ko.md`, `vendor/`, `SHA256SUMS`.

License: Apache-2.0. See `LICENSE`. Copyright 2026 Sanghyun Hwang.
