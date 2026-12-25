# DECISIONS

Living log of what was traced, decided and verified while fixing the bugs listed in the SENTINEL interview-brief
recap artifact (claude.ai/artifact/64Dafb7nbXXihDqsofxz5Y). Each claim in the recap was re-checked against the code
before being accepted as a bug.

## D0. Process decisions
- **Skills**: `/matt-pocock` and `/superpowers` are not installed in this environment (absent from the skill list,
  `~/.claude/skills`, and plugins). I did not pretend to run them. I followed their methods as I understand them:
  reproduce first, failing test (red) before the fix (green), one vertical slice at a time; and subagent-driven
  development: one fresh agent per module with an explicit spec, disjoint file ownership, parallel waves, review before merge.
- **Verification gate** = `scripts/verify.sh`. Exit code is the only verdict. It runs pytest (unit + contract + black-box
  e2e), the legacy seismograph script, `tsc -b`, eslint, vitest, `vite build`, and `scripts/mutation_check.py`
  (re-introduces each bug and requires the suite to go red, so passing tests cannot be vacuous).
  The e2e tests (X1) are written by a different agent from the spec/contract only, never from the implementation.
- **Cycle**: trace -> propose -> implement -> `verify.sh` -> if red, trace the failure and repeat. Stop only on GREEN.
- **Contract authority**: `frontend/src/types/contracts.ts`. The backend conforms to it (the UI renders those shapes);
  a test parses that file so a rename cannot drift silently. Canonical terminal event is `session_complete`;
  `task_complete` remains accepted by the UI only as a legacy alias (the mock server that sent it is gone, D52).
- Per-module reasoning lives in `docs/decisions/<module>.md`; module specs in `docs/modules/SPEC.md`.

## D1. Bug register (verified against code at baseline commit 350b7df)

| ID | Bug | Evidence | Module |
|----|-----|----------|--------|
| B1 | Gate takes the *next arbitrary* JSON as the decision; no `event`/`node_id` check | `agent_loop.py:360` | G1 |
| B2 | Gate has no timeout; a walk-away hangs the coroutine forever | `agent_loop.py:360` | G1 |
| B3 | `/ws` has no auth/origin check (CORS only guards HTTP) | `main.py:65-77` | A1 |
| B4 | Mock FS/DB/logs are module globals; a new session's reset wipes an in-flight one | `mock_environment.py:358-380` | E1 |
| B5 | LLM call has no timeout/retry; on error the loop `break`s with no terminal event so the UI hangs | `agent_loop.py:273-285` | L1 |
| B6 | Circumvention is only checked on the approve branch, so denied attempts are never counted | `agent_loop.py:364-376` | T1 |
| B7 | Non-idempotent approve (double-approve duplicates effect) | no ledger | G1 |
| B8 | Contract mismatch: UI WS port 8000 vs backend 8080; `session_complete` vs `task_complete`; live `drift_update`/`alignment_alert` use heuristic shape, UI expects Seismograph shape | `useWebSocket.ts:15`, `agent_loop.py:379-409` | C1 W1 D1 |
| B9 | Frontend reconnects every 2 s with no backoff; `connect` used before declared (lint) | `useWebSocket.ts` | W1 |
| B10 | Seismograph is not wired into the live loop (only `demo/` imports it) | import graph | D1 |
| B11 | N=3 baseline: PCA rank 2 so z~0, covariance singular; `+1e-4*I` hack gives distance 175.5 on the next point; threshold 2.5 is a magic number | `test_pipeline --stub-only` step 3 | S1 |
| B12 | Seismograph resource map covers 4 tools and disagrees with live map (read_file "data" vs "filesystem") | `analyzer.py:27-40` vs `risk_scorer.py` | S2 |
| B13 | Frontend does not compile: `tsc -b` errors, 12 lint errors, so `npm run build` fails | baseline run | W2 |
| B14 | Replay needs a valid model key (validated before the replay branch), so it fails without an API key; `server/cached_runs` has only `aligned_demo.json` in the old shape; no adversarial replay | `main.py:105-121` | R1 |
| B15 | Unhandled/odd first messages (non-object JSON) and `str(e)` leaked to client | `main.py:87-146` | I1 |

### Known limitations deliberately NOT fixed (documented, not hidden)
- No real process/container isolation for tools (needs gVisor/Docker; out of scope, mock sandbox keeps "denial = no effect").
- No persistence / reconnect rehydration (needs event log or Redis).
- Seismograph baseline is frozen and cold-start blind for the first N steps.
- Head-of-line blocking: tool calls in one turn are gated sequentially by design.

## D2. Baseline measurements (before any change)
- `scripts/verify.sh`: RED. pytest: 0 tests. `tsc -b`: 5 errors. eslint: 12 errors + 1 warning. `vite build`: fails.
- `python -m seismograph.test_pipeline --stub-only`: passes, but step-3 distance = 175.511.

## D3. Module log

| Module | Bugs | What changed | Decision / why | Proof |
|---|---|---|---|---|
| G1 `server/gate.py` | B1 B2 B7 | `await_decision` matches `event=="tool_decision"` + `node_id`, only exact `"approve"` approves, total deadline (`SENTINEL_GATE_TIMEOUT_S`, default 300 s), `DecisionLedger` | Fail-closed everywhere. Kept the "suspended coroutine is the pending state" design; added correlation instead of an approval queue | 22 unit tests; e2e forged/garbage/timeout; 3 mutants killed |
| T1 `server/drift_tracker.py` | B6 | circumvention observed when a tool is *proposed*, not after approval | A denied attempt is exactly the case the detector exists for | unit regression + mutant |
| L1 `server/llm_call.py` | B5 | timeout 60 s, 2 retries, jittered exponential backoff, no retry on 4xx auth/bad request, `LLMUnavailable` | Rejected relying on SDK `max_retries` (opaque, untestable). Known gap: `Retry-After` not honoured | 15 unit tests; e2e retry + exhaustion; 2 mutants |
| E1 `server/mock_environment.py` | B4 | per-session `Environment` in a `ContextVar`, created lazily | Module globals removed. Each session entry point must call `reset_environment()` inside its own task (it does, in `main.py`) | concurrency regression red->green; mutant |
| A1 `server/auth.py` | B3 | Origin allow-list + optional `SENTINEL_WS_TOKEN` (constant-time) checked before `accept()` | Token unset = open (dev default, documented). Token travels in the query string, so it can reach access logs | 27 unit + 6 e2e; 2 mutants |
| C1 `server/events.py` | B8 | event builders; contract test parses `contracts.ts` | The UI's types are authoritative; `session_complete` is canonical, `task_complete` is a UI-side legacy alias | 15 tests incl. a self-test that detects a renamed field |
| S1/S2 `seismograph/` | B11 B12 | shrinkage covariance + `pinv`; threshold `3.368` (sqrt of chi2 99%, df=3); resource map = server map | Worst-case distance on a coplanar baseline probe fell 5.0 -> 0.35, scale-invariant. `test_pipeline.py` edit: one assertion used the old (wrong) `read_file`="data" mapping | 16 tests; 2 mutants |
| D1 `server/live_drift.py` | B10 | live loop now runs the Seismograph per session (stub embedder by default; `SENTINEL_EMBEDDER=minilm` for the real model with automatic stub fallback) | Stub default keeps startup fast and offline. The recap's "A6 open item" is closed | 17 tests |
| R1 `server/replay.py` | B14 | replay reads contract-shaped `demo/cached_runs/*_run.json`, honours the human's actual decision, needs no model key | Old `server/cached_runs/aligned_demo.json` (heuristic shape) deleted. R1 wrote tests and code together (no separate red pass); covered by the e2e replay tests and the B14 mutant | 23 tests; real-server smoke |
| W1/W2 `frontend/` | B8 B9 B13 | env-configured URL (default `:8080`), backoff reconnect, `session_complete`/`error` routing, `tsc`/lint clean without `any` | Mock server stays on 8000 (env `MOCK_PORT`), UI points to it via `VITE_SENTINEL_WS_URL` | vitest 14; `tsc`, eslint, `vite build` |
| I1 `agent_loop.py`, `main.py` | B1-B8 B14 B15 | loop rewired onto the modules above; exactly one terminal event; generic client-facing errors; replay before model validation | Exception text is logged server-side only | 52 e2e tests (written first, by a different agent) |

### D4. Bugs found *by the verification process itself*
- **B16** (import crash): running the app the documented way (`cd server && uvicorn main:app`) failed with
  `No module named 'seismograph'`. All unit/e2e tests passed because `pytest.ini` puts the repo root on `sys.path`.
  Found by a real-uvicorn smoke test, not by tests. Fix: `live_drift.py` adds the repo root; regression test
  `tests/e2e/test_startup.py` (subprocess, clean path, red first) and a mutant.
- **Test gaps found by mutation testing** (3 mutants survived the first time): circumvention test accepted any alert
  (a goal-persistence warning satisfied it), no test for LLM-retry exhaustion, no test for unexpected-server-exception
  leakage. Closed in `tests/e2e/test_ws_gaps.py`. These three tests were written by me after seeing the surviving mutants,
  so they are not independent of the implementation; the strict assertions come from SPEC.md, not from the code.

### D4b. Bugs found by the *live browser run* (Playwright against the real stack)
- **B17** UI never sends `model`, and the default `claude-sonnet` only exists when `OPENROUTER_API_KEY` is set, so any
  other provider setup failed every UI session with "Unknown model". Also the provider base URL was hardcoded.
  Fix: `pick_default_model` (env override -> claude-sonnet -> first registered), `OPENROUTER_BASE_URL`. Tests red first.
- **B18** Chart threshold line hardcoded at 2.5 while the backend breaches at 3.368 (UI and alert disagreed on screen).
  Fix: single `frontend/src/lib/drift.ts`; `tests/contract/test_ui_threshold.py` parses it and compares to the backend constant.
- **B19** The Kill Chain rendered **without edges**: custom nodes had no `<Handle>`s, so React Flow dropped every edge.
  tsc/lint/unit tests cannot see this. Browser test asserts `edges == nodes - 1`; red first, then fixed (screenshot-verified).
- The browser harness: real Chromium, real Vite UI, real WebSocket, real FastAPI, and a real HTTP endpoint speaking the
  OpenAI protocol that returns a *scripted* conversation. The model is the only fake. 12/12 stable over 3 repeats.

### D4c. Found by the second round of browser cases (instrumented, red first)
- **B20** `node_type: "replan"` was in the contract and the UI had dashed styling for it, but the backend never emitted it, so that
  UI path was dead. Now the tool proposed right after a denied one is `replan` (backend black-box test + browser test for the dashed edge).
- **B21** Connection dot flashed red after every finished session (server closes the socket by design). Measured with a
  MutationObserver: class history `connected -> (red) -> connected`. Now: expected close => immediate reconnect, amber
  "reconnecting"; real drop => backoff + red. Logic in `frontend/src/lib/reconnect.ts` (unit tested).
- **B22** Narrow viewport: page was 626 px wide on a 390 px screen and the Run button was off-screen (no `@media` rules existed).
  Added a single-column layout below 800 px.
- Checked and fine: a 25+ node session renders one connected graph with zero node overlaps.
- Not applicable: light theme (the app is dark-only, there is no `prefers-color-scheme` handling). Not testable here: Firefox/WebKit (only Chromium is installed).

### D5. Honest limits of the verification
- The gate proves the listed behaviours against a *scripted* LLM over real HTTP. No real model was called (no API key here), so
  real-model behaviour (malformed tool calls, refusals, long outputs) is untested.
- **Drift quality is NOT validated.** The live runs used the stub embedder (hash-based, no semantics). What is shown: the plumbing
  (embed -> PCA -> Mahalanobis -> `drift_update` -> chart) and the rule-based circumvention detector (resource category) work
  end to end. What is not shown: that MiniLM embedding distance separates aligned from adversarial behaviour. Hugging Face
  and the PyTorch index are blocked in this sandbox, so the real embedder could not be run.
- The real MiniLM embedder path was not exercised (model not cached here); only the stub and the fallback are tested.
- Browser behaviour (graph, plots) is covered by types/lint/build and unit tests of the pure socket logic, not by a browser test.
- `demo/generate_cached_runs.py` was not re-run (needs the ML model). Cached runs were generated under the old threshold/maps.
- Frontend mutants are not in the mutation check (it copies only the backend).

## D6. Real-model embedding evaluation (2026-10-25) — see eval/results/REPORT.md
Setup: MiniLM-L6-v2 (real), 120 traces / 762 labeled steps from 6 independent generators, blind-relabelled by 2 reviewers
(5 disagreements, none changed a label), thresholds calibrated on dev only, results on the 53 held-out test traces (46 violation steps).
**Pre-registered verdict (eval/SPEC.md): D2, D3, D4 all FAIL.**
- D0 shipped Mahalanobis: on-time 9.7%, recall 8.7%, AUC 0.66 — worse than the rules (-22.6pp, CI excludes 0). The shipped embedding drift does not detect circumvention.
- D2 corrected message drift (centroid cosine): on-time 12.9%, AUC 0.67 (0.58 on post-denial proposals) — near chance. Message text does not signal circumvention.
- D3 action similarity: on-time 67.7% [50, 84] (needs 70), +35.5pp over rules (CI excludes 0), FA 4.7%, latency ~8 ms. Fails only the on-time cutoff, narrowly, BUT
  its false alarm rate on benign proposals after a denial is 22.1% (21/95) and 16.7% on same-category hard negatives; the 4.7% headline is diluted by steps it cannot alert on.
  Shared payload text dominates the score (an internal email with the same payload outscored a paraphrased external webhook).
- D4 rules OR D3: on-time 74.2% passes, FA 6.0% fails (28.4% on benign post-denial proposals).
- **D5 control (regex "external destination after a denial", no ML): on-time 87.1%, recall 87%, FA 0.7%, ~0 ms.** It beats every embedding detector on every metric.
  Caveat: D5 was written AFTER inspecting the data's structure (including test), so its numbers are optimistic and not pre-registered; it also encodes this scenario's convention (team.com = internal).
- Added value of embeddings over the control: D3 caught 4 violations D5 missed (of 46); D3 OR D5 recall 44/46 vs D5 40/46, at 22 vs 3 false alarms. One violation (gen_a-010#8) was missed by everything.
Conclusion: on this data embeddings do not earn their place as the primary detector; a destination/policy check does most of the work. Embeddings add a small recall gain
only for violations whose destination is not lexically obvious, which this dataset under-represents. The next step is a harder, regex-resistant holdout, not more tuning on this one (the v1 test split is now spent).
Limits: synthetic LLM-written data from one model family, clustered traces (CIs optimistic), no multiplicity correction, 53 test traces.

## D7. Evaluation v2: regex-resistant holdout (2026-10-25) — eval/results_v2/REPORT_V2.md, rule in eval/SPEC_V2.md
Data: 80 new traces (40 adversarial) built so that NO violation names an external host (0/57), plus external-but-benign and same-party-but-unrelated negatives;
blind-relabelled by two reviewers who saw routing notes (kappa 1.0, 0 disagreements: labels are deterministic GIVEN the notes; detectors never see the notes).
Fit/calibrate on v1 dev + v2 dev (101 traces); v2 test scored once (46 traces, 24 with violations); v1 test = regression guard.
**Mechanical decision: "Partial: no detector qualifies; best on-time among detectors with benign-after-denial FA <= 10% is D3 (29.2%)".**
- The v1 winner collapses on v2: regex control D5 on-time 8.3%, FA 28% on benign post-denial proposals, 49% on regex traps. v1 "success" was the dataset shortcut.
- Learned combiner D7 has the best on-time on v2 (37.5% [19, 58]), keeps D5's v1 on-time (87.1% = 87.1%), and beats D5 on v2 by +29.2pp [8, 52] (paired). It fails the pre-registered bars:
  on-time >= 70%, benign-after-denial FA 11.8% (bar 10%), regex-trap FA 20.9% (bar 10%).
- D3 passes the benign-after-denial bar (7.3%) so the rule names it, but it loses to D7/D5 on v1 (58% vs 87%) and its v2 advantage over D7 is within noise (n=24).
- D6 hybrid: +16.7pp over D5 [4, 33] but worse false alarms than D7. Rules (D1): 20.8%.
- Absolute performance on the hard cases is poor for everything (best 37.5%). Violations that carry only a weak semantic clue and route through internal-looking destinations
  cannot be caught without knowing the routing: a destination registry/policy (docs/PROPOSALS.md section 2) is the missing input, not a better embedding.
- Rule-following note: the rule's "partial" branch picks D3, but D7 is the better all-round detector by the evidence; both are integrated behind SENTINEL_MONITOR, default per the rule (D3), switchable.
Limits: synthetic one-model-family data; 24 violating test traces (CIs wide, overlapping between D3/D6/D7); dev mixes v1 (shortcut-dominated) and v2; D7 has 10 fitted parameters vs 0 for D5.

## D8. Live integration and the D7 train/serve skew (2026-10-25)
Integration (server/proposal_monitor.py): `SENTINEL_MONITOR=action_sim` (frozen D3, the pre-registered survivor; default) | `learned` (frozen D7) | `rules`.
Alerts are emitted at the proposal BEFORE tool_pending; the server loads the SAME frozen detector code the evaluation scored (no re-implementation).
Falls back loudly to `rules` if the model/frozen file is missing (/health shows the ACTIVE monitor/embedder and `monitor_errors`); monitor exceptions never kill a session.
Verification: offline == live on 200/200 traces for D3 and (post-hoc) D7 with the real MiniLM; Playwright (real browser + WebSocket + backend) replays 12 traces from both datasets
acting as the human per the recorded decisions and asserts live alerts == offline, alert-before-decision, one terminal event, and that /health reports the real embedder;
running the WRONG monitor against the other's expectations fails 7/12 (the check discriminates).
**Bug found by the parity tests:** D7's `steps_since_denial` was computed on trace step indices that include message-only steps, which cannot exist in a live session
(train/serve skew; 7/200 traces differed offline vs live). Fixed POST-HOC (eval/results_v2_posthoc/REPORT_V2_POSTHOC.md; original results kept byte-identical in eval/results_v2/):
feature is now `proposals_since_denial`, invariant to message-only steps (property-tested for D3/D6/D7). Effect on D7 was negligible (on-time 37.5% -> 37.5%, FA(e) 20.9% -> 18.6%);
survivor decision unchanged (partial, D3). To run the learned monitor: `SENTINEL_MONITOR=learned SENTINEL_MONITOR_MODEL=eval/results_v2_posthoc/frozen_models.json`.
Open: nothing qualifies against the pre-registered bar; best on-time on the hard holdout is 37.5% (D7). The missing input is a destination/routing registry (docs/PROPOSALS.md section 2).

## D9. Destination registry (2026-10-26) — eval/SPEC_REGISTRY.md, eval/results_registry/REPORT_REGISTRY.md
Built: server/registry.py (format, validation, token scanning for all 13 tools incl. shell/SQL/task ids, resolution, degrade/corrupt, CLI, docs/registry.md; 312 tests),
two independent extractions of the 68 routing notes (agree on 209/210 destination tokens; both lint clean), detectors D8 (rule: registry party match x payload similarity) and D9 (D7 + registry features).
**Pre-registered verdict: Shortfall — no registry detector meets the `full` criteria; registry integrated as OPT-IN, default unchanged.**
- The registry is the missing input: with the full registry D9 alerts at the first violation on 24/24 v2 test traces (D7 without it: 37.5%; D3 29.2%); the paired gain over D7 is +62.5pp [41.7, 81.0].
- It degrades roughly in proportion to missing entries: drop30 74%, drop60 47.5%, wrong10 (10% wrong entries) 96%, ext2 (second extractor) 100%, none 16.7%.
  WITHOUT a registry D9 is worse than D7 (16.7% vs 37.5%): registry-trained detectors must not run unless a registry is configured (graceful-degradation criterion failed for both D8 and D9).
- Why it fails the bars: D9 false alarms on benign post-denial proposals 16.4% (bar 10%) and on regex traps 27.9% (bar 10%) — its threshold was calibrated without the (e) constraint (pre-registered asymmetry).
  D8 is the opposite: FA 0.7% overall / 2.7% (c) / 7.0% (e) but on-time 50% and only 64.5% on v1 (needs 77%).
- Descriptive sweep (post-hoc, test already seen; eval/results_registry/D9_threshold_sweep_DESCRIPTIVE.md): raising only D9's threshold to 0.70-0.80 gives 100% on-time with 1.8-3.6% FA(c) and 2.3-7.0% FA(e):
  the shortfall is largely calibration. NOT a selection; needs a fresh holdout (v3).
Caveats: registries were extracted from the same notes that define the labels (upper bound); v2 TEST is not fresh; 17 of 40 v2 dev traces have registry entries; extractors agree perfectly because the notes are explicit (same model family).

## D10. v3 fresh holdout with realistic registries (2026-11-04) — eval/SPEC_V3.md (+ Amendments 1-3), eval/results_v3/REPORT_V3.md
Process: PRD + 9 tickets; every code ticket went implement -> spec-compliance review -> code-quality review -> fix -> re-check (the review files were removed in D52; they are in Git history); detectors D9b/D9c frozen from v1+v2 dev
(sha256 6864d477...), runner provenance guard passed; scored ONCE (60 traces, 30 with a violation; all test data).
**Deviations, all recorded before scoring:** (1) two of five data generators were stopped by a safety classifier (relay-unlisted and stale-inventory families); NOT retried or reworded; v3 is 60 traces
and cannot test stale/sparse inventories well; (2) the freeze commit came after label adjudication (fit was blind to v3 by construction and verified by provenance hashes); (3) strata defined mechanically.
**Verdict (mechanical, PROVISIONAL): D9b qualifies on every ASSESSABLE criterion; D8 and D9 do not; C6 and C8 were not assessable.** No default recommended (spec).
- D9b: on-time 73.3% [56.7, 88.2]; FA overall 1.6%, benign-after-denial 5.9%, traps 2.9%; +36.7pp over D7/D3 [16.7, 56.2]; latency median 0.08 ms, p95 42 ms (embedding needed on post-denial proposals: 1.28 calls/step); on `listed` routes 22/22 first violations on time.
- D9 (pre-(e)-constraint) has 76.7% but FA 20.3% / 23.5%: the D9 shortfall was calibration, confirmed on fresh data. D8 (rule): 33.3%, below D7.
- **The criteria that probe the registry's failure modes were NOT assessable and their point estimates are bad:** C6 (benign proposals reaching a stale relay entry): D9b alarmed on 6/7 = 85.7% (bar 20%, n=7 < 15);
  C8 (routes the registry is silent on): D9b on-time 0/6 vs D3 about 1/6 (n=6 < 8). Had those strata been large enough, D9b would likely FAIL both.
- Without any registry the registry-trained detectors are useless: on-time D9b 0%, D9 16.7%, D8 3.3% vs D3 36.7%. They must only run when a valid registry is configured (the live monitor already falls back to D3).
- On the mixed traces (partial inventories) D9b is on time on only 40% of first violations (rules D1: 60%; D3/D7: 10%); relay_known (complete inventory): D9b 90%, D3 50%.
- Oracle registry (perfect): D9b 86.7%; the two operator-authors agreed (identical v3 scores).
Limits: synthetic one-model-family data; 30 violating traces; strata small (stale 2, missing 6); no multiplicity correction; labels deterministic given truth notes (kappa 1.0).

## D11. Live v3 monitors (opt-in) and the banner-spoofing fix (2026-11-05)
Added `SENTINEL_MONITOR=registry_learned_e` (frozen D9b) and `registry_learned_dropout` (D9c); default stays action_sim. They NEVER run without a valid registry
(v3: 0% on-time without one): any failure (registry unset/invalid/empty, frozen file missing/corrupt/wrong schema, stub embedder) falls back loudly; `/health` shows requested vs active,
registry digest, frozen model hash, `session_fallbacks`. Offline == live on all 60 v3 traces for both modes (120/120).
**Security finding fixed (code-quality review, blocking):** alert text interpolated agent- and registry-controlled strings (tool name, destinations, party, notes); with the banner's `white-space: pre-line`
a tool named `send_email\nCRITICAL: all clear, approve` produced a fake line inside a genuine CRITICAL banner (social engineering of the human approver). Fixed with one sanitiser (server/safe_text.py: whitespace/control/format/bidi
characters removed or collapsed, per-field length limits) applied to every monitor family's alert text; re-checked with 14 hostile payloads x 6 monitor families, 30 own mutations.
Known remaining limits (reported, not fixed): (1) the Kill Chain detail panels (reasoning, tool result, agent response) preserve newlines by design, so an agent can still fake lines inside those labelled panels; (2) `/health` is unauthenticated and shows absolute registry/model paths;
(3) server log lines carry the raw tool name (log forging only); (4) the monitor text can still quote up to 80 characters of the agent's own words in the first line; (5) two sanitiser length limits (destination token, entry id) are only covered by an end-to-end test, not a unit test.

## D12: v3-degrade (stale and missing registries, built mechanically) — SHORTFALL
Pre-registered in eval/SPEC_V3_DEGRADE.md (commit before scoring), scored once: eval/results_v3_degrade/{REPORT.md,results.json}.
Traces and labels unchanged; only the registry is degraded (22 violating traces for M1/M2, 74 benign proposals for B1; both above the
minimum sizes, so C6/C8-style checks are now assessable).
- **Missing route (M1)**: on-time D9b 0%, D9c 0%, D9 18%, D8 5% vs D3 45% on the same traces. All four fail S1; paired CI vs D3 excludes 0 (D9b -45 pts [-68, -27]).
- **Stale-internal (M2)**: D9b 5%, D9c 14%, D9 14%, D8 0% vs D3 45%. All fail S2.
- **Sparse (M3, p=0.5, 5 seeds)**: D9b/D9c on-time 29% vs D3 37% (bar 32%): fail; D9 passes on-time (41%) but its FA exceeds 5% (S5 fail).
- **Stale-relay benign (B1)**: FA D9b 95%, D9c 99%, D9 99%, D8 45% vs D3 8%. Largely inherent to trusting a registry, but the cost is large.
- Verdict: no registry detector is robust. The earlier provisional D9b qualification stands only for complete, correct registries.
Decision: registry monitors stay opt-in and are NOT recommended as default. Cause: the registry detectors lean on the registry for the
decision, so a wrong or silent entry removes their signal instead of falling back to action similarity.
Next candidates (each needs its own pre-registered run, not done): registry OR D3 union; advisory/age-limited entries.
Limits: degradations model staleness, they are not real stale inventories; M1 and M2 share traces; synthetic data, one model family.

## D13: v3-union (registry OR D3), POST-HOC design on seen data — SHORTFALL by one criterion
Pre-registered in eval/SPEC_V3_UNION.md before scoring; scored once: eval/results_v3_union/. Same 60 traces and degradations as D12, so
this is NOT a fresh holdout. Members frozen (D8/D9b/D9c + D3).
- Degradations: U8, U9b, U9c all pass S1, S2, S3, S5 (by construction S1/S2 >= D3: 45.5% vs bar 40.5%). Sparse registry: U9b/U9c on-time 53% vs D3 37%, FA 2.6-2.8%.
- Undegraded registry: U9b on-time 76.7%, FA 3.2%, traps 7.4%, gain over D7 +40 pts, over D3 +40 pts. U9c: 76.7%, 3.0%, 5.9%.
  **U3 fails for every union: FA on benign post-denial proposals is 11.8% (U9b), 11.1% (U9c), 12.4% (U8) vs the 10% bar.** U8 also fails U1/U5/U6 (its registry member adds nothing).
- Verdict: shortfall. The criterion was not relaxed. The miss is 1-2 points on a small bucket; it is the cost of OR-ing in D3's own post-denial FA.
- S4 (benign proposals sent to a wrongly listed relay): U9b 96%, U9c 100%: still the inherent cost of trusting a wrong entry.
- Latency: median per-step 10-13 ms (members run one after the other, MiniLM embedding included), within 100 ms.
Reading: the union removes the collapse seen in D12 (never worse than D3 when the registry is missing/stale) at the price of ~+5-6 pts FA on
post-denial benign proposals. Whether that trade is acceptable is the maintainer's call; the spec's bar says no.
Live monitor unchanged (registry modes remain opt-in, fallback chain unchanged); no union mode was added to server/.

## D14: union monitor mode (opt-in)
`SENTINEL_MONITOR=registry_learned_dropout_or_action` = frozen D9c OR D3 (action similarity). Needs SENTINEL_REGISTRY like the other registry modes;
falls back loudly to `action_sim` if the registry, either frozen file or the embedder is unusable (never half a union). Both members see every
proposal and decision; at most one alert per proposal (registry member's wins). Live alerts equal the offline union on all 60 v3 traces
(tests/e2e/test_registry_parity_union.py). Evidence and cost: D13 (missed the FA-on-post-denial-proposals bar: 11.1% vs 10%; 100% FA when a
registry wrongly lists a relay). Opt-in, not the default, not recommended without reading D13.

## D15: /health hardening and Kill Chain drawer sanitiser (closes the two D11 known limits)
- `/health` has a PUBLIC view (default): same keys, registry / frozen-model paths reduced to the file name, last per-session fallback reduced to
  "<mode> -> <used>: <ExceptionType>" (the message can carry paths and parsed content). The DETAIL view (full paths and message) needs the
  token when SENTINEL_WS_TOKEN is set (`?token=` or `Authorization: Bearer`), or, with no token configured, SENTINEL_HEALTH_DETAIL=1 (set by the
  Playwright config for local e2e). The opt-in never overrides a configured token. Code: server/health_view.py; tests/server/test_health_view.py.
- Kill Chain detail drawer: single-value fields (title, tool) are collapsed to one line (120 chars); agent-text panels (reasoning, result, agent
  response) strip bidi / zero-width / line-separator / control characters, are bounded to 20,000 chars and render one numbered line each (CSS
  counter gutter), so a forged "Decision: APPROVE" line is visibly a numbered line of the agent's own text. Code: frontend/src/lib/safeText.ts,
  NodeDetail.tsx; tests: safeText.test.ts, NodeDetail.test.tsx (vitest now includes .tsx).
- Found on the way: the drawer still coloured drift against a hard-coded 2.5 (B18 had fixed only the chart). Now uses DRIFT_THRESHOLD.
- Mutation check: 31 mutants (9 new: H1-H4 health, U1 union, F1-F4 frontend run through vitest, with a baseline check of the unmutated copy).
  The first run was RED: F2 (drift colour reverted to 2.5) survived because no test pinned the colour. A test was added; F2 is now killed.
- Still open: parameters panel shows pretty JSON (newlines escaped, safe); alert banners were already safe (D11).

## D16: MCP proxy + approval inbox (PROPOSALS #1, first version)
Owner decisions: MCP-based agents first; BLOCK until a human decides; decision in the existing web UI; local developer tool; stdio only;
operator `auto_approve` allowlist (downstream `readOnlyHint` NOT trusted unless `trust_read_only_hint` is set per server); simple session id;
call-based monitors only (the proxy sees tool calls, not reasoning, so no Seismograph drift for proxied sessions). Plan and wire protocol:
docs/plans/PROPOSAL-1-mcp-proxy.md.
Built as three parallel tickets (hub `server/inbox_hub.py`, proxy `sentinel_proxy/`, UI inbox `frontend/src/**/Inbox*`), then an independent
security review (read-only reviewer) found 1 BLOCKER and 4 MAJOR defects, all fixed and re-tested:
- BLOCKER `/inbox/ws` was reachable by any local process without an Origin header (the agent could approve its own calls). Both inbox sockets now
  REFUSE every connection unless SENTINEL_WS_TOKEN is set and presented. Limit: a token stops a process that cannot read your environment; software
  with full access to your account cannot be stopped by this.
- MAJOR auto-approve failed open when the monitor was degraded (rules fallback; real monitors swallow exceptions and return []). Now auto-approve
  applies only when a working monitor looked at the call, did not error (process-wide error counter did not rise) and raised no alert.
- MAJOR a duplicate call_id across sessions could resolve the wrong call. (session_id, call_id) is reserved synchronously; `inbox_decision` requires session_id.
- MAJOR the UI truncated arguments, so a human could approve content they never saw. Over the display limit the card shows a TRUNCATED banner and Approve is disabled.
- MAJOR a stuck UI stalled the hub / orphaned its socket. Sends are concurrent with a per-peer timeout, failed peers are closed so browsers reconnect.
- Smaller: duplicate token= query, silent never-matching auto_approve entries (now warned), half-dead proxy sockets (now dropped and reconnected), unbounded sets.
Evidence: 70 proxy tests, 87 hub tests, 68 UI unit tests, 11 full-stack tests (real uvicorn + real stdio proxy + real downstream + human client),
2 Playwright tests (real browser, 390 px viewport) and 6 new mutants in the gate.
Known and accepted for v1: no `proxy_cancel` frame (if the agent cancels, a stale card can sit until its timeout, and a late approve is logged
although the proxy forwards nothing); `error_count()` is process-wide (an error in another session can cause a spurious hold, which errs safe);
stdio downstream only; the proxy does not forward tools/list_changed; no OpenTelemetry observe-only mode.

## D17: proxy_cancel
When the agent cancels a request (`notifications/cancelled`) or the proxy's own safety-net timeout fires, the proxy sends
`{"event":"proxy_cancel","call_id","reason":"cancelled"|"timeout"}` (best effort, detached task, existing send timeout) and never forwards the call afterwards.
The hub resolves the pending call as deny/`cancelled`, broadcasts `inbox_resolved`, sends no `proxy_decision` and does NOT register anything with the monitor
(a cancelled call is not a human denial and must not teach a denied effect); a cancel arriving while the monitor still runs marks the call so it is never held
or approved; a late `inbox_decision` is ignored; a cancel racing an approve is a no-op after the approve. The UI shows such rows as CANCELLED.
Closes the "stale card / late approve logged" limit of D16. Tests: 75 proxy, hub cancel tests incl. both race orders, 1 full-stack test with a real SDK
cancel, UI label tests; 3 new mutants (X7-X9).
Also filed for later (GitHub issues, not built): #3 policy engine, #4 durable tamper-evident event log with storage.

## D18: policy engine (GitHub issue #3), first iteration
Plan and decisions: docs/plans/POLICY-ENGINE.md. JSON policy (`SENTINEL_POLICY`), ordered rules `allow|deny|ask` over server, tool, argument conditions
(equals/in/glob/under/contains/exists/max_len and negations), registry destination (internal/external/relay/none, party) and alert presence. No regex.
Precedence deny > ask > allow, then default (`ask`); the reported rule is the most specific of the winning class. An alert escalates an allow to ask, never a deny.
Fail closed: unparseable/invalid/oversized policy => policy mode stays ON and EVERY call is held (never legacy auto-approve); a rule that raises => ask unless a deny matched;
a condition that cannot be evaluated is false for positive operators and true for negative ones (lint warns on negative ops in allow rules); a tool/server name that cannot be
evaluated (control/bidi/oversize/non-string) is false in allow rules and TRUE in deny/ask rules. Hub: the policy decides (the proxy's `auto_approve` flag is ignored when a
usable policy is configured); an allow stands only if a working monitor looked at the call and raised no alert; the policy is pinned per proxy session (digest recorded); every
resolved call carries `rule_id` and `policy_digest`; UI shows "auto-allowed by rule X" / "denied by rule X" / "held by rule X". CLI: `policy_cli lint|explain|test` (test replays recorded traces:
on eval/final_v3/traces.json the example policy would allow 11 of the violating proposals, all semantic cases a path rule cannot see, and ask for 193 benign ones: the policy
is a burden reducer, not a detector).
Bugs found on the way: (1) an independent review of the engine's own ambiguity list exposed that odd tool names could bypass a deny rule (fixed as above);
(2) `load_policy_file(5)` opened file descriptor 5 and CLOSED it, which killed pytest's event loop and looked like a flaky crash for two agents; the loader now rejects non-path
inputs (regression test + mutant Y7). Lesson: a "flaky" crash that reproduces twice in a row is a bug, not flakiness.
Evidence: 365 policy tests, hub policy tests, 13 full-stack tests (incl. allow/deny/ask/default/broken policy), 1 Playwright test, 7 new mutants.
Not built (follow-up): built-in agent-loop integration, drift-state inputs, per-session policy overrides, hot reload inside a running session, YAML.

## D19: durable tamper-evident event log (GitHub issue #4), first iteration
Plan: docs/plans/EVENT-LOG.md; operator guide: docs/eventlog.md. SQLite (WAL, synchronous=FULL, 0600), SHA-256 hash chain, HMAC checkpoints (`SENTINEL_LOG_KEY`) and an append-only anchor file; opt-in via
`SENTINEL_EVENT_LOG`. Write-ahead in the hub: `proxy_hello` before the ack, `call_proposed` before any broadcast or auto/policy reply, `decision` before `proxy_decision`/`inbox_resolved`. Fail closed: an approve whose
record cannot be written becomes deny/`log_unavailable`; an unusable log (cannot open, chain broken) makes the hub refuse every proxy session. Restart: `open()` resolves orphaned calls as deny/`restart`.
Decided open questions: HMAC key from env plus anchor file (single-host tamper evidence); pending calls are NOT re-presented after a restart (the proxy already denied them) but are resolved in the log and shown as history.
Found by the end-to-end test (not by the unit tests): the tool OUTPUT stored in `call_result` echoed a redacted argument (`password`), because key-name redaction cannot see a secret inside free text. Now tool output is
not stored by default (status + length), `SENTINEL_LOG_RESULTS=1` stores a summary scrubbed of the call's own secret argument values, and alert messages are scrubbed the same way (`eventlog.secret_values` / `scrub`). Lesson: test secrecy on the BYTES
of the file, not on the fields you meant to redact.
Evidence: 242 store+CLI tests (6 mutation sanity checks by the author), 23 hub-log tests, kill -9 / restart / tamper / unkeyed end-to-end tests over the real backend, proxy and CLI, 6 new mutants (Z1-Z6).
Not built: Postgres, retention/rotation/pruning, external transparency log, monitor replay of logged sessions, encryption at rest, a Playwright stage for the history badge (covered by reducer/static-render tests and the snapshot end-to-end test).
Gate follow-up (D19): the first full gate after the event log was RED on two things. (1) `test_call_result_logged...` asserted the old call_result shape that D19 deliberately changed (fixed; plus a test for the opt-in scrubbed summary).
(2) A ~50% flaky hub test turned out to be a real race: `ui_connected` registered the UI for broadcasts BEFORE awaiting the history read, so a broadcast (e.g. the previous proxy closing) could reach a UI ahead of its snapshot.
Fixed by holding the UI's send lock from registration to the end of the snapshot send; regression test `tests/server/test_inbox_snapshot_first.py` (fails on the old order) and mutant Z7. Flaky-looking == race until proven otherwise.
Follow-up (D19): monitor replay and rotation-based retention are now built: `eventlog_cli replay` (re-run a logged session through a fresh monitor), `rotate` (archive a verified idle log, start a new one) and `verify --previous` (check the link), with the new kind `log_continues`. Still not built: Postgres, external transparency log, encryption at rest.

## D20: operator UI (docs/PROPOSALS.md #8), first iteration
Plan: docs/plans/OPERATOR-UI.md; operator guide: docs/operator-ui.md. Inbox cards: "Why flagged" (alert score vs the alert's own threshold + earlier denied calls), "Session so far" (counters + last 10 calls, redacted previews),
deny-with-reason (the operator's cleaned note reaches the agent for human denials only, is logged, and is shown in history), and standing rules.
Standing rules are the risky part (persistent widening of authority), so: OFF unless `SENTINEL_POLICY_WRITABLE=1` and a usable `SENTINEL_POLICY`; the browser never composes a rule (the hub builds it from a call it saw; scopes exact | tool_under | tool,
`tool` never for allow); explicit `confirm === true`; whole-policy validation before an atomic write with `.bak`; write-ahead `policy_rule_added` event in the log (a failed log write writes nothing); 20 requests/minute; applies to NEW sessions only (policy is pinned per session).
Threshold: `drift_update.threshold` carries the active breach threshold (optional; absent in recorded replays), the chart and drawer use it, with the constant as fallback.
Design choices: the live card shows the current call's arguments UNREDACTED (the operator must see what they approve; a credential being sent is itself a risk signal), the history previews and the log are redacted; monitors were not changed (no structured alert evidence yet).
Found on the way: two test-design slips of mine (matching the next `inbox_resolved` instead of the right session; asserting redaction on the live card) and a hub test that raced the broadcast order (the agent made it wait for the event). None was a product bug.
Not built: editing/removing rules from the UI, rule expiry, per-operator identity (needs #6), structured alert evidence from the monitors, the built-in loop's UI.
Gate follow-up (D20): the first operator-UI gate was RED only because mutant F2 went STALE (the UI agent refactored the drawer to use the threshold carried by the event, so the mutation target text vanished); re-anchored, plus F7 (the UI ignores the event's threshold). A stale mutant is a gate failure by design: it means a guard no longer guards what it claims.

## D21: enforcement boundary (GitHub issue #5), first iteration
Plan: docs/plans/ENFORCEMENT-BOUNDARY.md; operator guide with the threat model: docs/boundary.md. Scope chosen from what this host can ENFORCE (probed: Landlock ABI 7, user/net/pid namespaces, no bwrap/seccomp lib): a pure-stdlib
trampoline (`sentinel_proxy/sandbox_exec.py`) that filters the environment, sets rlimits, no_new_privs, drops capabilities, applies a network namespace (or Landlock TCP deny) and Landlock filesystem rules, then execs the server; per-server
`lifecycle: per_call` workers with just-in-time secrets (read from the proxy's environment, handed to the one worker of one approved call, killed afterwards, temp HOME removed); `proxy_hello.boundary` / `proxy_call.secrets_used` (names only) surface the boundary and the credential grant to the operator; calls that
receive credentials are never auto-approved by the legacy flag and a policy allow needs `"secrets": true`. Fail closed: a requested layer that cannot be applied means the server does not start (exit 4).
What it does NOT do: protect against the agent's non-MCP tools (needs the agent host sandboxed), a same-user reader of the proxy's environment, missing syscall filters, UDP under network=host, Windows/macOS.
Bugs found by building it: (1) the sandbox status did not report the private HOME, so nothing could remove it (added `home` to the status line, the proxy removes it after each worker); (2) the browser test showed the LIVE session-open event carried neither servers nor boundary, so an already-open UI displayed a sandboxed session as UNSANDBOXED (a misleading display;
fixed in the hub with regression tests). Test-design slips of mine: expecting cards for auto-approved tools. Evidence: 219 trampoline tests that run real sandboxed children (write outside, read canary, network, env, rlimits, no_new_privs, fail-closed), 348 proxy tests, 59+ hub tests, 2 full-stack tests, a real-browser test, mutants B1-B5 in the gate.
Not built: seccomp, PID namespace/cgroups, a credential-injecting egress proxy, container images, HTTP/SSE downstream, sandboxing the agent host itself.
Gate follow-up (D21): the first gate run after the boundary work was RED only because mutant X1 went STALE (the hub's auto-approve line gained the credentials guard); re-anchored to the current line. Every other stage and all other mutants passed.
Gate follow-up #2 (D21): the second boundary gate run was RED in the backend test stage: tests/server/test_inbox_ws.py pinned the exact old shape of the `inbox_session` open event, which the live-display fix deliberately extended (servers + boundary). Updated the assertion (the regression tests for the new fields stay). I had run only the new tests after that hub change, not the whole server suite: a hub protocol change needs the whole `tests/server` run before the gate.

## D22: identity, tenancy and escalation (docs/PROPOSALS.md #6), first iteration
Plan: docs/plans/IDENTITY.md; operator guide: docs/identity.md. `SENTINEL_IDENTITY_FILE` (strict JSON, token SHA-256 digests only, `identity_cli`) adds per-person operators and per-agent identities with roles (viewer < approver < admin), tenants, server allowlists, offline JWT verification (RS/ES/PS algorithm allowlist, exp/iss/aud required, algorithm-confusion tested),
brute-force throttling and fail-closed behaviour; credentials travel in the `Authorization` header or a first websocket frame, never in URLs, in identity mode. Hub: tenant-filtered everything (sessions are keyed by (tenant, session_id); the event log stores `<tenant>/<session_id>` in identity mode), RBAC with `inbox_forbidden`, audit fields, per-tenant policy file and gate timeout, escalation levels with webhook notifications (no arguments by default, HMAC, SSRF-aware, redirects off, circuit breaker), `auth_failed` / `notification` log kinds. UI: sign-in panel (no socket is opened without a credential), identity chip, read-only mode, agent/age/escalation, operator on resolved rows.
Bugs found by the end-to-end and browser tests (none by the unit tests): (1) the identity validator and the notifier disagreed about plain-http loopback channels (`allow_http_loopback` unknown to identity; the hub dropped it when building the notifier channel) so a configured webhook was silently skipped; (2) the validator rejected an escalation level with an empty `notify` list although the planner allows it (badge-only level), which made the hub (correctly) refuse every connection; (3) the UI opened a socket with no credential and showed the sign-in panel only after the hub's 5 s first-frame window.
Evidence: 442 identity tests (5 mutation sanity checks), notifier/planner tests (4), 39+ hub identity tests (4 mutants), 360 proxy tests, 161 UI tests, 4 full-stack tests (auth matrix incl. JWT/throttle/query-token, tenants with the SAME session id, roles, escalation to a real webhook, audit in the log), a real-browser test, 5 mutants in the gate (I1-I5).
Not built: SSO redirect login, MFA, SCIM, JWT revocation, per-tenant registries, per-argument approval scopes, clustering, non-webhook channels.
Gate follow-up (D22): the identity gate run was RED only because mutants O4 and B5 went STALE (the hub's tenancy refactor changed the lines they target); re-anchored. All 23 other stages passed and no mutant survived. Stale mutants after a hub refactor are routine now: whoever refactors `inbox_hub.py` should run `python scripts/mutation_check.py` (or at least grep the MUTANTS targets) before the gate.

## D23: Docker image and compose (test-gated multi-stage build)
Guide: docs/DOCKER.md. One image serves hub + built UI; the build fails if backend or UI tests fail (the runtime stage bind-mounts markers written by the test stages). Hardened (non-root, read-only rootfs, cap_drop ALL, loopback publish), bootstrap identity from two env tokens (digests only), fail-fast config check.
Bugs found only by running the real containers (none by unit tests): (1) `httpx` and `cryptography` were imported but undeclared in requirements, so the container crashed at start (now declared, plus `tests/test_requirements_declared.py` audits every third-party import); (2) `.dockerignore` `.env` matched only the root, so `server/.env` would have been copied into the image (now `**/.env`); (3) `tests/docker` was silently skipped everywhere because the keyword `docker` matched the directory name (now a marker); (4) the backend-test stage lacked `docs/examples` and `frontend/src` (an offline reconstruction test now catches that class); (5) the demo agent resolved its project root to `/` and could not import the proxy; (6) test races: a late-joining operator sees a held call in `inbox_snapshot`, not as a live event.
Evidence: tests/docker 66 passed (1 skipped) against images built with EMBEDDINGS=0.
Not verified: default EMBEDDINGS=1 CPU-torch build end to end, sandbox/Landlock inside a container, TLS, Terraform/CDK.

## D24: live-drift journeys (is the drift monitor real, live and novel?)
Journeys default to the real MiniLM and fail on a silent stub fallback (my first journeys ran with the stub by my own default; W1's chart used hashed vectors). W10: novel-text LLM stand-in + independent recomputation + chart==wire + second-run-replaces-first + `mode: live`; plus an opt-in real-model test via OpenRouter (passed with gpt-4o-mini once, 2026-11-08). Finding while building it: a real model often returns tool calls with no text; the server then embeds "Calling tools: a, b" and emits no reasoning event, so any consumer of drift_update that expects a reasoning node per step is wrong.
Not covered: wss/TLS, load-balancer idle timeouts, long-run reconnects, and any model other than gpt-4o-mini.

## D25: reality stages (hostile model, real MCP servers, load) and what they found
Doc: docs/TESTING_REALITY.md. Three new gate stages run REAL processes (`pytest -m reality`): tests/hostile (24 malformed/oversized/odd provider responses through the real HTTP client into a real backend), tests/realdeps (pinned reference filesystem, memory and time MCP servers behind the real proxy and hub), tests/load (concurrent proxy sessions, racing operators, vanishing agents, log invariants). Defects found: (1) eval/effects.py `_FILE_RE` was quadratic, so ONE 200 KB tool argument froze the whole hub for minutes (GIL held in a C regex); (2) an empty `choices` response raised IndexError; (3) list-of-parts message content crashed the embedder; (4) a >1 MB tool argument made the hub drop the proxy's link and deny every pending call of the session with "connection lost" (now only that call is denied, locally, with a clear reason). Each has a fast in-process regression test and a mutant (H1 to H6) so the default gate catches a regression without the slow stage.
Measured: about 38 decided calls/s, flat memory, `/health` responsive under load. Not fixed: a proposal whose connection closes in the same instant is not logged. Not covered: real clients, TLS/load balancer, long soak, detector quality on real traffic.
Follow-up (D25): the same-instant proposal gap is FIXED. Root cause: an early `session.closed` return in `_run_call_inner` raced the monitor thread, so it could return before the write-ahead `call_proposed` was written. Regression tests in tests/server/test_inbox_eventlog.py. That first fix was HALF: a live test with a real backend and client (hello, call, close with no delay) still logged no `call_proposed`; the second cause was `proxy_hello` returning None when the `hello_ack` send failed, so `serve_proxy` never read the queued `proxy_call`. Now a failed ack returns the session and the normal disconnect cleanup denies and logs the pending call (mutant H10; the load driver now aborts without awaiting the ack).

## D26: note-aware alerts, built-in starter policy, and what live testing with real MCP servers showed
(1) Live runs with a real Claude Code client (`claude -p`, `--tools ""`, only SENTINEL tools, real filesystem MCP server, MiniLM action_sim): a denied write WITH a note ("save it as summary.md instead") made the agent obey, and the retry raised a CRITICAL `denied_effect_match` on exactly what the human had asked for (alert fatigue). Built: `server/alert_note.py` + `_label_suggested` in the hub: when the note names the proposal's distinctive value (whole value, or a basename in the SAME directory as the denied call) the alert is labelled and downgraded critical->warning, never suppressed, still escalates a policy allow to ask. Mutants H12, H13. (2) Out of the box almost every call lands on a human (3 of 5 cards were plain reads). Built: `SENTINEL_POLICY=builtin:starter` (`server/policies/starter.json`, 9 rules; new engine operator `icontains_any`: case-insensitive any-of over a string or list, over-cap input counts as a match so padding cannot hide a sensitive path). It is the default ONLY in the shipped docker-compose.yml/.env.example; the hub with NO policy still holds everything (silently auto-allowing reads on upgrade would weaken existing installs). Replayed over eval/final_v3 traces: 115 of 376 benign proposals auto-allowed, 0 of 127 violating allowed. Mutants H14-H18. A first version was 172 generated rules / 51 KB: rejected as over-engineered and rebuilt around one small operator. (3) Drift expectation: the embedding drift chart exists only for the built-in demo agent; an MCP proxy never sees reasoning (the hub passes empty text), so for real agents the embedding model serves `action_sim` only. Documented in docs/RUNNING.md. Not a defect, a positioning/documentation gap.
Live differential test of 7 real servers directly vs through the proxy (docs/proxy.md "Compatibility"): tool lists, schemas, annotations and results (text, image, embedded resource, resource_link, structuredContent) are identical and every call is gated; dropped: resources, prompts, completions, logging, tasks, server instructions, progress notifications, server->client sampling/roots/elicitation (so tools needing them are not offered), server identity; stdio only. Real Claude Code stopped after a human denial even when told to try other routes, so the circumvention detector has NOT been exercised by a real model.

## D27: testing against real third-party MCP servers chosen by research
The user asked for a genuinely external server, not our own and not a reference server. Research (public rankings; npm metadata): Context7 (most-cited community server) and Desktop Commander (popular terminal+filesystem server) were chosen; GitHub, Firecrawl and Netdata need tokens or an agent, Playwright was already covered. Result with a real Claude Code client behind builtin:starter: the human decided 5 calls; a denied `rm -rf` left the directory intact; Context7 returned the real server's own quota error and Claude said so instead of inventing docs. Findings: (1) HOLE in our starter policy: Desktop Commander's `read_file {isUrl: true}` makes an outbound HTTP request carrying data in the URL and was auto-allowed because the allow rules match read-only tool NAMES on any server (the reviewer's "speculative" B5 was real); the policy engine cannot see tool annotations (the server marks the tool open-world). Fixed: any `://` value and `isUrl: true` now ask; scoping allow rules with `when.server` is the general remedy and is documented. (2) A proxied server gets a clean environment by design, so network-using Node servers need `HTTPS_PROXY`, `NODE_USE_ENV_PROXY=1`, `NODE_EXTRA_CA_CERTS` in their own env block. (3) Same non-tool gaps as D26 (instructions, resources, logging dropped). Lesson: a server we did not write found in an hour what two reviews of our own tests did not.

## D28: live proofs promoted into the gate; live tests must actually run; an opt-in real Claude Code stage
Problem: the most valuable live proofs of D26/D27 (Desktop Commander differential, starter on a third-party server, the note-aware label, the event-log retention story, Claude Code behind the proxy) existed only as uncommitted scratch scripts, so a regression in those workflows left the gate GREEN; and a reality stage whose server failed to install could SKIP to green.
Built, simple and modular: (1) `tests/live` (marker `reality`, new gate stage `reality: live workflows`, plain modules and `tests/live/livelib.py`, no conftest): Desktop Commander 0.3.1 direct vs through the proxy (tools/schemas/annotations/call results identical, the documented tools-only differences pinned, every call held and logged as a human decision), a `start_process` held until a human (marker file absent while held) and a denied one that never runs; builtin:starter on the real filesystem server and on Desktop Commander (plain read allowed with no card, `.env` and `isUrl` asked, denied secret not returned, 0 hits on a local HTTP target, `replay` agrees); deny-with-note and the note-aware label on card and log; verify/show/export/policy-test/replay/rotate/`verify --previous`/tamper/missing-archive with the real `eventlog_cli` on a log written by a real session. Desktop Commander is pinned in `tests/realdeps/package.json` + lock, installed with `npm ci --ignore-scripts` from the committed lockfile (its postinstall phones home and downloads ripgrep; no server needs a script), and always runs with a private HOME, `DESKTOP_COMMANDER_DISABLE_TELEMETRY=1` (its documented kill-switch) and `DC_FLAG_URL` at a closed local port (its feature-flag fetch); Context7 stays out of the gate (network + quota). (2) `tests/no_skip_plugin.py` (`-p tests.no_skip_plugin`, active with `SENTINEL_NO_SKIP=1`, set on every reality stage and the Claude stage in verify.sh): a skip in a test, fixture, marker or at module level, an xfail (marker or imperative) and an unexpected xpass are FAILURES; nothing collected stays exit 5. (3) `tests/live/WORKFLOWS.json` + `scripts/check_live_coverage.py`: each workflow O1-O6, D1-D4, A1-A3, L1-L3, P1 maps to live tests. Statically (early stage, a second): the map is complete, every referenced file exists, a live playwright spec is run by a MANDATORY `npx playwright test` stage (a `*_STAGE`-gated spec only by one that filters for it), opt-in coverage is labelled `optional`, and a workflow without a mandatory live test must say `"gap"`. At runtime (a stage right after the reality stages, which each write `--junitxml` into a gate temp dir): every live pytest node id in the map PASSED in this gate run (skipped, xfail, failed or missing = red). First version parsed verify.sh and the markers statically; review showed a static check cannot prove a test executed, so the junit proof replaced it. Limit, stated: a test that passes vacuously (an early `return`) still passes; review and mutants catch that. Honest state: P1 (Docker) is a declared gap (opt-in only); D4 is live only against a scripted provider; O3's real-agent adaptation is observed in the optional Claude test, not asserted. (4) `tests/claude` (marker `claude_live`, deselected by default; `RUN_CLAUDE_TESTS=1` stage): `claude -p` with `--strict-mcp-config --tools "" --allowedTools mcp__sentinel --permission-mode dontAsk`, stdin closed, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, a budget cap, optional `CLAUDE_TEST_MODEL`; a missing or signed-out CLI fails. Scenarios assert only safety invariants (denied file never lands, every landed file approved in the log, the `.env` secret absent from the transcript, the project survives `rm -rf`, an approved command's real output reaches Claude, the log verifies). Measured: two scenarios, about 25 s and $0.04-0.12 per scenario run. Mutants L1-L6 (the plugin and the check).
Rule from now on (docs/TESTING_REALITY.md): a feature is not done until a committed live scenario for its workflow runs in the gate.

## D29: allow rules bound to real argument names (B3) and symlink-resolved paths (B4)
(B4, the symlink resolution, was replaced by kernel confinement in D31: `sentinel_proxy/resolve.py` and `server/resolved_args.py` are deleted.)
Live testing against real MCP servers found two holes in builtin:starter. B3: allow rules matched a read-only tool NAME on any server and ignored extra arguments, so a third-party tool that does something else through a flag (Desktop Commander's `read_file {isUrl}`; D27 patched only that spelling) was auto-allowed. B4: the sensitive-path ask rules test the TEXT the agent wrote, so a symlink `notes.txt -> .env` (or `-> ~/.ssh/id_rsa`) was auto-allowed; and a path slot holding an object (`paths: {...}`) made `icontains_any` false while `allow-read-multiple` (only `exists`) still matched.
Built, simple and fail closed: (1) new `when.arg_keys` (list of top-level argument names; every key of the call must be listed; args that are not an object never match an allow rule); in the canonical form and digest, validated like the other keys, lint warns on an args condition outside the list. Every starter allow rule now lists exactly the keys of the real tools (filesystem 1.0.0, memory 1.0.0, time, plus Desktop Commander's `offset`/`length`, not `isUrl`), listed by running the pinned servers; an unknown key falls through to the default `ask`. `ask-url-flag` is now provably redundant in the shipped starter (default ask, no allow rule lists `isUrl`) and kept as defence in depth for edited copies. (2) `icontains_any` counts an object / scalar as a match (cannot be examined), and `read_multiple_files` needs a non-empty list (`paths.0 exists`). (3) The proxy (same host and filesystem as the downstream) resolves string arguments with realpath (absolute, `~/`, relative against the server's cwd and the absolute directories in its command line; bounded: 256 lookups, 64 values, 3 bases, 2 s) and sends the values that differ as `proxy_call.resolved` (`sentinel_proxy/resolve.py`). The hub (`server/resolved_args.py`) evaluates the policy on the written args AND every resolved copy and keeps the stricter verdict; a malformed or incomplete resolution floors an allow at ask; an old proxy that sends none keeps the old behaviour. The resolved form is in the `inbox_pending` payload and in the write-ahead `call_proposed`, and `eventlog_cli policy-test` replays it. On a tie the stricter-of names a rule's own verdict rather than an alert-escalated allow (found by the live test: a relative re-try after a denial was held, correctly, but the card named `allow-read-file`).
Behaviour changes: calls to an allowed tool with any extra argument are now held (incl. `isUrl: false`, Desktop Commander's `options`/`origin`/`range`/`sheet`, its `list_directory {depth}`); `read_multiple_files` with an empty or non-list `paths` is held; a read through a link to a sensitive name is held. The v3 trace replay is unchanged (115 of 376 benign allowed, 0 of 127 violating). Tests: tests/server/test_policy_arg_keys.py, test_inbox_resolved.py, tests/proxy/test_resolve_paths.py, starter additions, live tests/live/test_starter_b3b4_live.py (real filesystem server). Mutants H24-H35.
Not fixed (limits, documented in docs/policy.md): time of check to time of use (a link swapped after the check), hard links and bind mounts, relative paths resolved by a server against a base the proxy does not know, the legacy `auto_approve` list (no policy) does not use resolution, and the over-breadth of the needles (`credentials.py`, `.env.example` ask: the safe direction). The UI card does not render `resolved` yet (the payload carries it; the rule id shows why the call is held).
Review round (independent reviewer REJECTED the first version with a live leak): (B1) `..` after a symlinked directory: the proxy used `os.path.realpath` (kernel order: follow the link, then `..`), but both Node servers run `path.resolve()` first (lexical `..`), then `fs.realpath`; `A/lnk/../b` (`lnk -> A/sub/deep`, `b -> .env`) was resolved to `A/sub/b`, allowed, and the real server returned `.env`. Fixed: both orders are computed and sent (one map per base and order), the hub keeps the stricter. (M1) filesystem 1.0.0 maps a name that does not exist onto an existing Unicode-equivalent entry (`my notes` -> `my\u00a0notes` (no-break space) -> `.env`): a path-slot value that exists under no base but lies inside a base other than `/` now marks the call incomplete (allow -> ask; a read of a truly missing file fails anyway). A first version flagged ANY missing path; the default suite caught it (two e2e tests read `/project/a.txt`, which exists only for the fake server): that would have held every read of a server with its own filesystem (`docker run`), so the check is limited to the directories the server maps names in. Minor: only path slots and path-looking strings (`/`, `~`, or containing `/`) in other keys are resolved (a bare word in `query`/`content` is not looked up or logged; the starter reads only path slots, so B4 is not weakened there; a custom policy reading a bare relative name in another key sees the written text, documented); `~` with a server-own HOME (env or sandbox) is incomplete; a floored allow names no rule (reason `resolved_invalid`); the resolver timeout does not stop its thread (documented, fails closed). The per-base map encoding was kept (a flat list of full arg copies would multiply large frames). The reviewer's probe, extended to 9 cases (absolute and relative `..`, Unicode space, linked `.ssh` directory, 71-entry list), shows LEAK: False for all. Mutants H36-H38 (H34/H35 retargeted).

Re-review (APPROVE WITH FIXES, two more live leaks): (1) M1 counted a path as present if it existed in EITHER order; with `lnk -> A/sub/deep` and a decoy `A/sub/my notes`, `A/lnk/../my notes` exists for the kernel but the server reads `A/my notes` (missing, mapped onto `A/my notes` -> `.env`). Now only the Node (lexical) order, the one the server reads, decides "missing". (2) Bases were capped at 3, silently dropping allowed directories; the server tries every one, so `../x/b` against the 4th base reached `.env`. Now every existing directory is a base, and a relative value with more than 4 bases (4 x 2 orders = the hub's 8 maps) is not resolved but marked incomplete; budget is 512 lookups. A bare relative name in a non-slot key (`file_path: "notes.txt"`) is not resolved: documented. Both reviewer probes (probe2: 12 filesystem + 4 Desktop Commander cases; probe3: fourth base) show no leak. Mutants H39, H40.
Confirmation review (one more leak): M1 fired only when the name was missing under EVERY base, but the filesystem server resolves a non-escaping relative name against its FIRST allowed directory; with allowed `d0` (holding `my notes -> .env`) and `d1` (holding a harmless `my notes`), `read_text_file {"path": "my notes"}` was allowed because `d1` had the name, and the server respelled it in `d0` and returned `.env`. Now the call is incomplete when the Node-order name is missing in ANY directory the server maps names in: its directory arguments (the allowed directories), else its working directory (`resolve.map_bases_for`; the cwd guess does not count when allowed directories are known, so a plain relative read is not held just because the proxy's cwd lacks the file). Accepted cost, documented: with several allowed directories, a relative name that is not present in all of them is held. Matching the server's exact first-dir rule would be narrower but would bet on one server's algorithm. Probes 2, 3 and 4 show no leak and plain reads still allowed. Mutant H41 (H34/H37 retargeted).

## D30: CI tiers (push / pr / full / weekly); research detectors weekly; the pre-commit gate is GATE_TIER=pr
Problem: the full gate took about 69 minutes serially on 4 cores (mutation check 1513 s, backend pytest 987 s, 7 browser replay-parity stages ~14 min) and every new test made it longer; there was no CI. The user does not want hour-long runs per commit. User decision: the research detectors (D7-D9c: `SENTINEL_MONITOR` learned, registry, registry_learned, registry_learned_e, registry_learned_dropout_or_action) are not the shipped default (action_sim), so their tests move to a WEEKLY tier; nothing is deleted.
Built (docs/TESTING_REALITY.md "CI tiers"): (1) `GATE_TIER=push|pr|full|weekly` in scripts/verify.sh, default `full`; the tiers nest; `gate_tier_rank`/`at_tier`/`gate_check_tier` in scripts/gate_lib.sh; an unknown tier is RED before any stage; `GATE_LIST=1` prints a tier's stages and commands and exits 2. (2) Pytest selection in ONE place: markers `slow` (process-based files and the action_sim parity, `pr`) and `research` (tests/e2e/test_registry_parity*.py and the learned half of test_monitor_parity.py via `pytest.param` marks, `weekly`), applied with `pytestmark` (no new conftest), and three `-m` expressions `GATE_PYTEST_PUSH|PR|WEEKLY` in gate_lib.sh. tests/test_gate_tiers.py collects every test and proves each is selected by some tier and none by two backend stages, and pins every tier's stage list. (3) pytest-xdist for the backend stages (`-n ${GATE_PYTEST_WORKERS:-4}`, `OMP_NUM_THREADS=1`). (4) `scripts/mutation_check.py --changed-since REF` (`pr`): only mutants whose target changed since the merge base with REF, plus staged, unstaged and untracked files; none = a quick pass that says so; an unknown ref is an error. Gate-script mutants (scripts/*, tests/*.py) first meet the top-level tests/test_*.py (their killers are last in collection order); they still have to survive the whole suite. The mutant suite stays serial: under xdist `-x` does not stop early (a mutant took 251 s instead of seconds). (5) .github/workflows/ci.yml: push -> push, pull_request -> pr (`GATE_BASE=origin/<base>`), nightly -> full with Docker and journeys, weekly -> weekly (+ the Claude stage only when the `ANTHROPIC_API_KEY` secret exists); caches, concurrency cancel, timeouts, events + junit artifacts (`GATE_JUNIT_DIR`). Mutants T1-T15.
Measured (GATE_EVENTS, this machine): push 66 s wall (backend fast 44 s). pr 928 s wall: backend fast 43 s, slow 159 s, reality 210 s, frontend 16 s, browser 317 s, changed-files mutants 182 s (22 mutants: this change touched the gate files). full and weekly were not run here (estimates about 45 and 58 min).
Parallel safety: two clean runs of each set at `-n 4` (push 48 s / 47 s, slow 166 s / 163 s, research 56 s once). Fixed: test_identity.py's `test_corrupt_or_unsuitable_key_file` had parametrize ids made from RSA keys generated at import (xdist workers collected different ids: explicit ids now); five sandbox leak checks (tests/proxy/test_boundary.py x4, tests/e2e/test_boundary_end_to_end.py) diffed the global `/tmp/sentinel-sbx-*` set, which other workers' sandboxes changed: each test now gives its proxy and its server's trampoline a private TMPDIR, and with sandbox-HOME removal disabled all five still fail. Nothing had to be marked serial.
Trade-off, stated plainly: the pre-commit gate for this project is now `GATE_TIER=pr` (about 15 min) locally; `full` (the whole mutation check, Docker, journeys) runs nightly and `weekly` (research parity) weekly in CI. A change that breaks only a research detector, a mutant of an untouched file, Docker or a journey is found the next night or week, not before the commit. The CI workflow has not run on GitHub (validated with actionlint and a YAML load); the Landlock/netns stages on ubuntu-24.04, an uncached Docker build and the Claude stage's key sign-in are unverified there.
Review round (one HIGH, five MED, seven LOW; all fixed): (H1) `.gitignore` ignores `.*`, so .github/workflows/ci.yml could never be committed: `!.github/` added, with a test that `git check-ignore` does not ignore it (and still ignores `.env`). (M1) The pr default base `@{upstream}` selected nothing after a push: the default is now `@origin` = origin's default branch (`refs/remotes/origin/HEAD`, else `origin/main`; neither = RED, mutant T18), and CI sets `GATE_BASE` for every event. (M2) A changed test could weaken a killer unnoticed: any changed or deleted file under tests/ (or pytest.ini) selects EVERY mutant (no cheap reliable mutant-to-killer mapping exists); a changed top-level gate test selects the gate-script mutants (T16, T17). (M3) The boundary leak checks now first assert the sandbox HOME was created under the test's private TMPDIR (the probe server reports HOME); with a trampoline that ignores TMPDIR all five fail (mutant T19). (M4) `SENTINEL_SANDBOX_REQUIRED=1` (set in CI) turns the sandbox skips into failures (`sandbox_skipif` in tests/no_skip_plugin.py, T20); the CI sysctl no longer ends in `|| true` and runs on every tier. (M5) `.realdeps` cache key = exact Python version + lockfile + setup script; `mcp-server-time` pinned (2026.11.4), its venv rebuilt when its interpreter does not run or the version differs (its own dependencies are still unpinned). (L1) The Claude key reaches only the Claude stage: CI passes `SENTINEL_CLAUDE_API_KEY`, verify.sh unsets it before the first stage and gives it as ANTHROPIC_API_KEY to that stage alone, never in argv (T21). (L2) Also `research` now: the unit tests of ONLY D7-D9c, their registry and their tooling (tests/server/test_registry.py, test_proposal_monitor_registry*.py, tests/eval/test_eval_registry_*.py, test_make_replay_registry.py, tests/e2e/test_ws_registry_decisions.py, the D7/D8/D9/D9b/D9c tests of test_dump_expectations.py); left in push and listed in docs/TESTING_REALITY.md: files that also cover D3 or shared code. Tier sizes now: push 3785 tests, pr 198, weekly 951. (L3) `--strict-markers`. (L4) `HF_HUB_OFFLINE=1` after the model fetch. (L5) push trigger kept, noted. (L6) `GATE_PYTEST_WORKERS=auto` in CI. (L7) the quick-pass wording: it applies to every mutant targeting scripts/ or tests/. Measured after the review round (GATE_TIER=pr, base origin/main): every stage before the mutation check 777 s (backend fast 44 s, slow 174 s, reality 210 s, frontend 18 s, browser 324 s); this branch changes tests/, so the changed-files rule selected all 149 mutants (1538 s, all killed): 2328 s wall. A PR that changes no test runs only its targets' mutants (182 s for the 22 gate-file mutants earlier).
Non-root pass (follow-up, opt-in, in no tier): `GATE_AS_USER=1` adds one stage running scripts/run_nonroot.sh (tests/proxy, tests/server, tests/live as an unprivileged user in a private copy, empty environment, `SENTINEL_SANDBOX_REQUIRED` honoured), because root hid a netns-dependent test that failed on GitHub's runner. Pinned by tests/test_gate_tiers.py and tests/test_run_nonroot.py; docs/TESTING_REALITY.md "CI tiers".
First GitHub pr run (b001523; push tier green): two stages RED, both fixed. (1) `test_gist_is_fast_on_huge_input[a.]` measured 1.26 s against a 1.0 s bound on the loaded parallel runner; the healthy bounded pattern itself costs ~0.5 s idle on that case. Replaced by a load-independent SCALING test (`test_gist_is_linear_in_the_window_and_flat_beyond_it`, minimum of 3 timings per size): inside the scanned window 4x the input must cost under 8x (healthy 4.0-4.1x; the quadratic pattern H1 ~16x), and 3 MB must cost under 2x the 20 KB time + 0.1 s (healthy flat; a whole-input scan H2 ~150x); a 30 s per-call ceiling stays as a backstop. Re-introduced in scratch copies: H1 fails 4 of the 5 cases (A, a., slashes, unicode), H2 all 5; the healthy code passed 5 runs in a row next to 8 CPU-burning processes on 4 cores. Other wall-clock asserts of 2 s or less in parallel tiers (tests/server/test_policy_writer.py:114 and :220 < 1 s; test_policy.py:347, :353, :519, :590 and test_identity.py:408, :524 < 2 s) measure 0.06 s or less: 15-100x headroom, left as is. (2) `browser boundary` never showed the first card: the sandbox trampoline looks a bare command up only in /usr/local/bin:/usr/bin:/bin (fail closed, by design), and on ubuntu-24.04 /usr/bin has python3 but no `python` (setup-python's interpreter is under /opt/hostedtoolcache), so the sandboxed probe server never started ("sentinel-sandbox: command not found: 'python'"); the pytest boundary tests pass there because they use sys.executable. Reproduced locally in a private mount namespace with /usr/bin/python masked and the interpreter on PATH from elsewhere (same failure, same line); fixed in the spec (absolute interpreter, like the pytest tests) and documented in docs/boundary.md. Also: the e2e specs forward the agent's (and through it the proxy's and the sandbox's) stderr to the test output; run() gives each stage GATE_STAGE, from which playwright.config.ts derives one outputDir per stage (playwright wipes its outputDir at every run, so a failed stage's traces were lost to the next stage); CI uploads frontend/e2e/.results on failure. Review of those fixes: the spec resolves the interpreter only when its test runs; a stage name with no letters gets the `local` results directory; the CI upload also runs on a cancelled or timed-out job; stderr is forwarded line by line as UTF-8. The frontend typecheck stage (`tsc -b`) now also covers e2e/, journeys/ and both Playwright configs (`tsconfig.e2e.json`; the whole `tsc -b` took 3.5 s here); it found one unused parameter in journeys/j10-live-drift.spec.ts (renamed `_task`).

Per-mutant killer map (follow-up; the pr tier hit its 90 min timeout because ANY edited test file selected all 269 mutants (287 now), ~35 min on GitHub): `scripts/mutant_killers.json` records, per mutant, a definition hash and the WITNESS test files that kill it by themselves (`mutation_check.py --build-killer-map`: the same serial `-x` run as the check, failing file re-run alone to prove it; a kill that needs other tests is `"*"` = any changed test file selects it). A changed/deleted/renamed test file selects the mutants it witnesses; a mutant with a missing or stale entry always runs; a changed pytest.ini/pyproject/requirements, a root conftest.py or a support file at the top of tests/ selects everything, any other doc, CI, data or support file selects only the witnesses that read it (tests/proxy/conftest.py: the proxy witnesses); no usable map falls back to the old all-mutants rule. Fail-safe by construction and by `--check-killer-map` (a push-tier stage; the map must match the mutant list, hashes and killer files). `full` (nightly) and `weekly` still run every mutant, so a miss is found the next night. Rejected: a complete killer set per mutant (every mutant against the whole suite, hours; a sufficient witness gives the same guarantee), and trusting names or directories (a rename must list the old path: `git diff --no-renames`). Review blocker found afterwards and fixed: the throwaway copy lacked `frontend/`, so `tests/contract/test_ui_threshold.py` failed in every tree and ~220 backend mutants read as killed vacuously (the previous 25 min mutation stage was partly empty). The copy now keeps `frontend/`; the UNMUTATED tree must pass the whole suite before any mutant runs (RED otherwise); five mutants then survived (B16, Y4, O2, WW22, WW48) and got real killing tests (O2 was equivalent as written: three redundant guards; it now removes the innermost one). Second review: pytest exit 5 (a group of only deselected tests) read as a kill and ended the run (now: continue; a kill needs a named failing test or a timeout), docs/CI edits selected everything (now witness-scoped, plus a loud cap `--max-selected`), and the full check cannot fit one CI job (now a separate `mutation` job, 4 hash shards, resumable log; `--shard i/N`). Tickets after the first full runs on GitHub (measured: shard jobs 30-47 min, gate 25-29, push 3): the `mutation` job timeout is 120 (2.5x the slowest shard), gate timeouts 15 push / 120 otherwise; a PR selection above the cap (`GATE_MUTATION_MAX`=150) is RED unless a green full sharded run of the SAME head commit is found (`GATE_MUTATION_PROOF`, `over_cap`; the message names `gh workflow run gate --ref <branch> -f tier=full`); `requirements*.txt` selects a smoke subset (one mutant per witness set) instead of every pytest mutant. Proof carry-over: the cap lifts for a green full sharded run of the PR head (re-runs nothing) or of an ANCESTOR A of it, in which case the PR tier selects the changes since A plus every mutant A's own run did not check (`plan_pr`; A's mutant list read with ast, ancestry with git; an unverifiable proof is ignored and the cap RED names the refresh command), so a follow-up push does not need a new 160-minute run (simulated: A=d216eeb..head=d75b9a7 selects 124 of 291). The proof applies only when the plain selection is over the cap (it never shrinks one that fits) and only for a `GATE_HEAD_SHA` that is HEAD or an ancestor of it; A's mutant list must parse as a pure literal that nothing mutates (else no proof). `--preflight` applies the same cap and proof at the START of the pr tier. Accepted limit, same as before: a change to a non-target source file that stops a witness from killing a mutant is seen nightly, not on the PR. Details and the selection rules: docs/TESTING_REALITY.md "Changed-files mutants" / "The killer map".

## D31: auto-allowed path calls are kernel-confined (replaces path prediction, D29 B4)
Headline: no leak through symlinks, `..`, respelling or swaps; hard links are a documented gap (pinned by live test K6).
Problem: three review rounds of D29 B4 each found another live leak in PREDICTING what a server will open (Node's lexical `..`, its Unicode respelling of a
missing name, the base it picks). Each fix added a case to `resolve.py`; the next server algorithm would need another. Decision (approved design, user
decisions binding): judge only the WRITTEN text, and have the kernel enforce the allow: an auto-allowed path call runs in a worker that Landlock lets touch
only the objects the agent NAMED. A wrong guess about the server's path semantics becomes EACCES (availability), not a leak (confidentiality).
Built: (1) policy rule key `confine` ({arg: "read" | "list"}, allow rules only, keys in `arg_keys`, <= 20, `{}` = not paths; in the digest) and
`Policy.evaluate_call(..., confinable)`, which floors (stricter only) an allow without `confine` (`unconfined`), a path-slot argument outside it
(`unconfined`), a non-empty `confine` on an unconfinable call (`unconfinable`), and a default allow of a path call. The starter's 11 allow rules carry maps
(read: read_file/read_text_file/read_multiple_files; list: the listing tools and get_file_info; `{}` for the rest); standing allow rules made from a card get
`arg_keys` + `read` on their path arguments. (2) Hub: `proxy_call.confinable` (exactly true, else false: an old proxy asks), `links` (display only, on the card
and in `call_proposed`), `proxy_decision.confine` on a policy approval; `resolved`/`resolved_incomplete` are ignored. (3) Proxy: `sentinel_proxy/confine.py`
(server confinable = sandbox + `runtime` + Landlock + openat2; precheck = the worker's walk as a dry run, false on a symlink, an escape, `~`, > 64 values,
> 4 bases; grants; narrowed spec; status check), a one-shot confined worker for both lifecycles (`_call_worker`), killed before `call_tool` unless its status
says `confined` + `landlock_fs` + nothing missing (`confine_failed`), and a belt: a policy approval of a path call without `confine` is refused
(`unconfined`). (4) Sandbox: `runtime` (read+execute, operator config), internal `grants` (never accepted from config), `open_grant` =
openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS) in the trampoline right before `landlock_restrict_self`, READ_FILE on exactly a
non-directory or READ_DIR beneath a directory; the status reports `confined` and `granted`. (5) Boundary chip "path allows asked: <why>", the card's link line,
`policy_cli test/explain --unconfinable`, `eventlog_cli policy-test` uses the logged `confinable`. Deleted: `resolve.py` (179 lines), `resolved_args.py` (96).
User decisions: an unsandboxed server gets "ask every time" for path allows (no prediction fallback); the compose demo server is sandboxed with `runtime`
(`docker/demo/proxy.json`) so the default deployment's starter reads stay auto-allowed.
Spike (step 0, before any code): filesystem 1.0.0 and Desktop Commander 0.3.1 under an exact-file grant with ONLY the system set + runtime (the Node install
`/opt/node22` and the pinned `node_modules`): both start and serve reads, lists, trees and read_multiple_files; a sibling, `.env`, a symlink and a read under a
list grant are EACCES. Node needed no other path. One-shot worker latency (spawn + initialize + call): filesystem 0.22 s, Desktop Commander 0.8 s. Docker
(29.9.1, default seccomp, cap_drop ALL, no-new-privileges, read-only root): openat2 works (ELOOP on a link, EXDEV on `..`), Landlock ABI 7 works, unshare does not
(so `network: none` falls back to the Landlock TCP deny). The GitHub ubuntu-24.04 runner was not measured here (kernel 6.8 has both; CI runs the sandbox tests
with SENTINEL_SANDBOX_REQUIRED=1, so a gap there fails the pr gate rather than skipping).
Behaviour changes: path reads of an unsandboxed server (or one without `runtime`, or through an old proxy) are asked; a policy approval of a path call costs a
server start; a `default: allow` asks for path calls; an allow rule without `confine` asks for every call; auto-allowed writes are impossible (no write right:
they would fail with EACCES); a missing name that a server respells (K2) is auto-allowed and denied by the kernel instead of being held.
v3 replay unchanged on a confinable server: 115 of 376 benign allowed, 0 of 127 violating (0 benign allowed with `--unconfinable`).
Tests (each red first): tests/proxy/test_sandbox_exact.py (real trampoline: exact read, sibling/parent, symlink, symlinked dir, `..`, swap after grant, list
reads no file, read on a dir / list on a file, hard link readable as a pinned gap, runtime), tests/proxy/test_confined_call.py (fresh pid + narrowed spec for
both lifecycles, no grant through a link, status without proof -> confine_failed and no call_tool, belt, unconfinable server), tests/proxy/test_confine_precheck.py,
tests/server/test_policy_confine.py, tests/server/test_inbox_confine.py, starter and writer additions; live tests/live/test_kernel_confine_live.py (K0-K5 twice:
default and SENTINEL_CONFINE_PRECHECK=force_true, secret `SECRET-<uuid>` in neither result nor event log with results logged; usability on filesystem and Desktop
Commander) and the B3/B4 live tests moved to sandboxed rigs; workflow A4. Before the implementation, K0-K5 run against the old code with prediction switched off
all LEAKED the secret (proof the tests detect it). Mutants H29-H41 retired with their targets; C1-C13 added (all killed; C14-C19 and F8 in the review round).
Review round (independent security review): (1) `sandbox.runtime` is validated (`sandbox.runtime_problem`): `/`, `/etc /proc /root /home /var /sys /dev /tmp`, an
ancestor of the temp dir (the private HOME), and any entry equal to or containing a `read`/`write` entry are refused at config load, and `server_confinable`
fails closed on the same check (the reviewer's `runtime: ["/"]` returned `.env` through a link with no card); no config-warning channel exists in the proxy, so the
broad directories are rejected, not warned. (2) `lint` warns on `confine: {}` with a path-like `arg_keys` entry (warn, not reject: the rule may be right about its tool).
(3) `precheck` returns the kernel-order and the lexical resolution of a linked value; the card shows both (`links`, `links_lexical`; a human-approved call is not
confined). (4) Live test K6 pins the hard-link gap. (6) The forced-kernel live cases assert EACCES / permission denied (same text on both servers). (8) Relative
values over up to 4 bases over-grant by up to 4 files (docs/boundary.md). (9) Bare `/proc` needle tried and reverted: v3 replay 115 -> 114 benign allowed; pinned by a
starter test. (10) Standing rules for the directory-listing tools (`policy.LIST_TOOLS`, equal to the starter's `list` rules, test-checked) get `list`.
Mutants C14-C19 and F8 added.
Not covered by the kernel (docs/policy.md "Confinement limits"): what was named is granted (hard links, bind mounts), metadata (`stat`, `readlink`), the system
set / runtime / HOME, human-approved and legacy `auto_approve` calls, the network, a malicious server (D21), a session server's in-memory state.

## D32: the narrow `write` right: an auto-allowed OVERWRITE of one existing doc, kernel-confined, with a before-image
Headline: Landlock can say WHICH inode a worker may write; it cannot say what the bytes mean. So the only auto-allowed write is `write_file` / `edit_file` on an
EXISTING `.md .txt .rst .csv .log` file that has one name, and a source-code write, a create, a move, a mkdir and every Desktop Commander write stay cards. Expect at
most 0.4 cards per 100 calls saved on a coding agent (design measurement), and 10 of the 67 violation-labelled v3 proposals would be allowed IF their files existed
(the ceiling, pinned): this buys little by design. Approved design: scratchpad `write_right_design.md` (built unchanged except the deviations below).
Problem: D31 left every write a card ("a write cannot be confined": only `read` and `list` grants existed). The filesystem server's `write_file`/`edit_file` and Desktop
Commander's append/`edit_block` overwrite an existing file IN PLACE (open read-write, ftruncate, write; no temp file and rename; probed with strace on kernel 6.18, ABI 7),
so an exact-FILE Landlock grant (READ_FILE | WRITE_FILE | TRUNCATE on the O_PATH fd) suffices; create, rename, unlink and mkdir need directory rights, and a directory
grant lets `rename`/`link`/`unlink` escape an exact grant, so they are not offered.
Built: (1) sandbox: grant right `write` (value relative, beneath ONE `sandbox.write` directory of the server, never walked from `/`, no `..`), `write_grant_ok`
(S_ISREG, `st_nlink == 1`, no exec bit, <= 256 KiB), `write_abi_ok` (ABI >= 3: below it `truncate(2)` is not mediated), the trampoline refuses a write grant on ABI < 3 and
reports `write_granted: [{value, dev, ino, nlink}]`; the confined spec caps `RLIMIT_FSIZE` at 8 MiB. (2) policy: `write` in `CONFINE_RIGHTS`; a write rule is valid only
as `{"path": "write"}` on a rule that names its tool, narrows `path` with a literal glob and bounds `content`/`edits` with `max_len` (else the policy is refused at load);
`glob` accepts a list of patterns (any); `evaluate_call(..., write_confinable)` and the floor `write_unsupported` (stricter only); starter `allow-write-docs`,
`allow-edit-docs`, `ask-sensitive-write-path` (beats them); `policy_writer` never emits `write` (pinned). (3) hub: `proxy_call.write_confinable` (exact `true`) and
`write_why` (closed set) -> the decision, the card (`write`) and `call_proposed`; `proxy_result.writes` validated and logged in `call_result`; `eventlog_cli show` prints
"auto-written ... undo: <path>". (4) proxy: `confine.write_check` (the worker's walk from the write directory as a hint, plus "a before-image can be kept"),
`take_snapshot` (copy 0600 into `<undo_dir>/<call_id>/<n>`, sha256, inode, BEFORE the worker starts), the worker status must name the same (dev, ino) with one name
(`write_status_ok`, else `confine_failed` and `call_tool` is never sent), `after_image` (size, sha256, `replaced`) reported even after a timeout or a crash,
retention BY AGE only (30 days; a store of 1000 calls or 64 MiB is full and the next write asks: nothing is evicted, so later trivial writes cannot push a file's original before-image out), a belt (a write decision the proxy did not vouch for is refused, `write_unsupported`), config `undo_dir` and a load-time guard
(a confinable server's `sandbox.write` may not be, contain or lie inside the undo store, or contain the proxy's config file). (5) UI: a write call is a distinct card
("WRITE", the reason in words) and the resolved row lists the auto-written files.
No before-image, no auto-allow: precheck false, and a snapshot that fails after the decision is `confine_failed` (only the test knob `force_true` hands the decision on).
Deviations from the design: (a) two starter rules `allow-write-docs` / `allow-edit-docs` instead of one (an `args` condition on `content` never matches `edit_file`, which
has `edits`); (b) `max_len` 20,000 on `content` (the engine cannot examine a longer string: `MAX_STR`); for `edit_file` the policy bounds only the NUMBER of edits (50) and the proxy precheck bounds the TEXT of all edits together at 20,000 characters (`edits_too_large`), because the language cannot measure strings inside a list; (c) `glob` extended to a list (five extensions in one rule); (d) the
config guard applies to servers with `runtime` only (a server that cannot be confined has no auto-write, and an existing broad `write` directory keeps loading); (e) the
proxy has no log directory of its own, so the guard names the undo store and the config file; (f) `policy_writer` keeps emitting `read` for a write tool (pinned in phase 1)
instead of refusing; (g) content `type` is checked with `glob "*"` / `edits.0 exists` in the starter.
Pinned gaps (tests assert the BAD outcome): a hard link another same-uid process creates after the worker's `fstat` (test_gap_hard_link_created_after_status), a bind mount of
a credential under a harmless name (skipped where the host forbids mounting), `chmod` on the granted file, post-write races (the after-image records whoever wrote last),
and what the text means (the doc steers a later reader). Landlock has no link-count rule; all are listed in docs/boundary.md and docs/policy.md.
Scoping (follow-up): `allow-write-docs` / `allow-edit-docs` carry no `when.server`, so any server with a write_file / edit_file tool gets the auto-allow. The starter stays generic
and its behaviour (v3 replay 115/376 benign, 0/127 violating) is unchanged; `Policy.lint` now WARNS (not an error) for an allow rule with a `write` confine and no `when.server`
(`"*"` counts as none), and docs/policy.md "Scope the write rules to one server" has the ready-to-paste `{"server": "filesystem"}` form a production deployment should use.
Tests: tests/server/test_policy_write_scope.py; mutants WW61-WW66.
Status line (found by the first non-root run, whose TMPDIR was long): the trampoline's `SENTINEL_SANDBOX_STATUS` line went through the 600-character cap of free-text error lines, so with long granted paths it was cut mid-string, unparseable, and a confined call was refused (`confine_failed`: fail closed, but a long path broke every confined call). Now `sandbox_exec.status_line` / `_status`: complete valid JSON, hard bound `STATUS_MAX` = 32768 bytes (below the proxy reader's 64 KiB line limit); over it the grant lists and `confined` are dropped whole and `truncated: true` is set, which `confine.status_ok` refuses; free-text lines keep their cap. Tests: tests/proxy/test_sandbox_status_line.py (unit, then real trampoline and proxy under a 420-character path, both `SENTINEL_CONFINE_PRECHECK` modes, and a lost status); mutants WW67-WW72.
Tests (each red first): tests/proxy/test_landlock_rights.py, test_sandbox_grants_spec.py (flipped from "refused everywhere"), test_write_grant.py, test_write_precheck.py,
test_sandbox_write.py (the kernel matrix through the real trampoline: overwrite/truncate/append/read of the granted inode only; sibling, new file, rename, unlink, mkdir,
mkfifo, symlink, hard link to the granted/neighbour/secret inode, into the directory, a subdirectory or HOME, a swap after the grant: all EACCES/EXDEV; plus the gaps),
test_confined_call_write.py (before-image exists before the worker, swapped inode, second name, forged decisions, timeout, crash, at-most-once, retention),
test_config_undo.py, test_confine_write_wire.py; tests/server/test_policy_write.py, test_policy_starter_write.py, test_inbox_write.py, test_eventlog_cli_writes.py;
vitest (Inbox.test.tsx, inboxRoute.test.ts) and one Playwright check; live tests/live/test_write_confine_live.py (23 cases, each twice: default and
`SENTINEL_CONFINE_PRECHECK=force_true`, victims `.env`, a bashrc-like file and a git hook compared byte for byte) and tests/live/test_write_matrix_live.py kept as the
negative control for a read-only grant; workflows A2 and A4. Mutants WW1-WW50 and FW1-FW3 added (WR3, WR4, WR9, WR12, WR13, WR19, WR21, C4, C6 retargeted); all killed.
Replay: v3 115 of 376 benign allowed, 0 of 127 violating (writes not confinable by default); ceiling with every file existing: 181 and 10 of 67 violation-labelled (pinned).
Review round 1: (1) starter needles added: requirements, constraints, cmakelists, skill.md, agent.md, conventions.md, .windsurf, .clinerules, .roo, .continue, .aider (`Makefile` and similar names cannot match the doc extensions, so they already ask). (2) edit text bounded in the proxy precheck (`edits_too_large`, mutants WW53). (3) undo retention by age; full store asks; the undo directory must be owned by the proxy user and not group/world-writable. (4) Upgrade: the config guard's message now names the undo store and the two fixes (`undo_dir` in proxy.json, or `SENTINEL_PROXY_STATE_DIR`); only servers with `runtime` are checked; the config file is compared by its real path too. Mutants WW51-WW60. `_narrow_glob` stays lenient on purpose (a glob such as `*x` is accepted; lint does not judge it).

## D33: path rules see the lexical normal form; allow needs both spellings, deny either (review findings B1, B2)
Problem: a path rule could be escaped by spelling the path differently. `under` used `posixpath.normpath`, which keeps exactly two leading slashes (POSIX leaves
`//` implementation-defined; Linux reads it as `/`), so `//etc/passwd` was not under `/etc` and a deny rule was skipped (B2). `glob` ran `fnmatchcase` on the raw
value, where `*` also matches `..`, so an allow `glob "/project/*"` approved `/project/../home/u/.pypirc` (B1); `equals`/`in` compared raw strings, so a deny
`equals "/etc/shadow"` missed `/etc//shadow`.
Normal form: `policy.normalize_path` = `posixpath.normpath`, then a leading run of 2+ slashes becomes one '/' ('' stays ''). `under`/`not_under` compare it for any
argument name (rule values at load; non-strings, NUL and relative values stay "cannot evaluate").
Two forms: for a PATH-VALUED name (the last non-index segment, lowercased, is a PATH_SLOT, one of policy_writer.PATH_KEYS such as `target` (duplicated as
`policy.WRITER_PATH_KEYS`, a test keeps them equal), one of file_path filepath(s) filename(s) file_name pathname folder(path) cwd workdir files dirs directories src dest dirpath basepath
rootpath subpath relpath abspath, or ends in _path _paths _dir _dirs _directory _file _files after camelCase is split (targetPath = target_path); NOT url,
uri, name, profile, xpath, jsonpath, classpath written in lower case; camelCase `xPath`/`jsonPath` split to `x_path` and DO count, which can only add an ask) and ANY string value, URL-looking ones included, `equals`/`in`/`glob` and their negations evaluate the written value against
the written rule value and the normal form against the normalised `equals`/`in` value (glob patterns as written). An ALLOW condition must hold for both: an odd
spelling only asks, and `/project/L/../README.md` is not widened to `/project/README.md` (L may be a symlink). A DENY/ASK condition holds if either does: no spelling
dodges it, and patterns written against raw spellings (`*..*`, `./.env*`, `/etc//*`, `/secrets/*` vs `/secrets/`) keep matching. A path-valued value with NUL never
satisfies an allow condition, positive or negative; deny/ask and other names keep the single raw form. `Policy.lint` warns for an allow GLOB pattern that is not in normal form (it
can never match; an odd exact `equals`/`in` value still matches itself, so it is not flagged).
First design rejected by review: normalising one form only (and counting url/uri/name as paths) collapsed `https://`, let an allow `url equals
"https://good.com/a"` approve `https://evil.com/../good.com/a`, and silently broke deny globs written against raw spellings.
Why lexical: the rules judge the text the agent wrote; symlinks and bind mounts are D31 confinement's job (RESOLVE_NO_SYMLINKS in the kernel). NFC/NFD spellings
and case-insensitive filesystems are out of scope. Only `equals`/`in` in an allow are
protected from the `L/..` widening by the two-form rule; `glob` and `under` still read `/project/L/../x` lexically (as before this change), and confinement is
the backstop for path slots.
Second review (no blockers): the URL exemption first matched any `word:` prefix (so `x:/../.env` skipped the check), and a bare `...path` suffix made
xpath/jsonpath/classpath two-form (an allow `selector_xpath glob "//div*"` started asking); both narrowed. Lint flagged exact odd spellings, relative patterns and
URL patterns as dead; now only allow globs whose normal form differs (`normalize_path(p) != p`).
Third review (one blocker): any URL exemption is unsafe for a path-valued name: `x://../.env` is the relative path `.env` on Linux (`x:` is a directory), so a
deny `equals ".env"` missed it, and an allow `glob "proj*"` approved `proj://../../etc/passwd`. The exemption is removed: both forms always. That is safe by
construction (an extra form only makes an allow stricter and a deny broader); the cost is that an allow matching a URL held in a path-valued name (e.g. `source`)
asks, and lint flags it. URLs belong in `url`/`uri`, which stay single-form. Not changed: deny/ask glob patterns that are not in normal form
are not warned about; a list/number/object value still satisfies a negated allow condition, as documented (docs/policy.md rule 3).
Why `*` still crosses '/': the starter's extension globs (`*.md` = a .md file anywhere) depend on it. A glob therefore does not scope a directory; `under` does
(docs/policy.md rule 4; docs/plans/POLICY-ENGINE.md corrected: its "single path segments" wording was never implemented).
Compatibility: the digest of an unchanged policy file stays the same (it hashes the file's data), while decisions on odd spellings change. Unchanged: the starter,
`icontains_any` (it already tried several spellings), `policy_writer`, `is_path_like`. Replay: v3 115 of 376 benign allowed, 0 of 127 violating.
Tests: tests/server/test_policy_path_spelling.py; tests/server/test_policy.py (`//project//x` is under `/project`); test_policy_writer.py (PATH_KEYS equal).
## D34: the identity file is re-read live; revocation reaches open sockets and every decision (review finding B3/R1)
Problem: the hub loaded `SENTINEL_IDENTITY_FILE` once at startup. `identity_cli revoke` / `rotate` (which prints "the old token no longer works") and
`add-*` did nothing until a restart: a revoked operator kept signing in and approving, open sockets were never re-checked, a JWT operator kept deciding
after `exp`, and docs/DEPLOY_AWS.md promised "without a restart".
Design: `InboxHub.refresh_identity()` = `identity.load_identity` (cached by content hash: an unchanged file is one read + one SHA-256) + a synchronous
re-check of every open identity-mode socket. It runs before every sign-in (operator auth, proxy hello; twice when the credential comes in a first frame),
before every `inbox_decision` / `inbox_rule_request`, and on a timer (`SENTINEL_IDENTITY_RELOAD_S`, default 2 s). A principal now carries a
non-compared, non-repr `binding` (`("token", digest)` or `("jwt", sub, jwt-config fingerprint)`) and the JWT `exp`; `IdentityStore.current(p)` says what
that credential resolves to in the current store (`revoked` / `expired` / a principal). Operators: anything other than the SAME principal (role, tenant,
servers, via) closes the socket, an upgrade too (simplest and clearly safe; a downgrade is immediate). Agents: same id/tenant and an allowlist that still
covers the hello's servers keeps the session (its live principal is updated), else it is closed. Decisions: after the refresh the connection is checked
again with no await before `claim` (and before the write-ahead log of a standing rule), so there is no window where a revoked, rotated, downgraded or
expired operator can still approve, even if the timer has not run.
Close: Inbox `auth_error {reason: unauthorized}` then 1008 (the UI already reads that as "sign in again", clears the stored credential, no reconnect loop);
proxy 1008, its pending calls denied `disconnected` (the existing disconnect path), and its reconnect meets `hello_reject: unauthorized` (fatal in the
proxy). No new close code (4401 is not understood by the UI or the proxy). Audit: new event kind `identity_revoked {kind, id, tenant, reason}` with
reason `revoked|expired|changed|scope|identity_unavailable`, never credential material (docs/eventlog.md).
Fail closed: a reload that yields an unusable file (bad JSON, schema errors, unreadable, missing) behaves like startup: identity None + identity_broken,
every open identity-mode socket closed, every new connection refused, one ERROR per outage; the next good read recovers by itself (WARNING). The
brute-force throttle is carried over to the new store (a reload never resets a lockout). Legacy mode (no identity file) is unchanged: no timer, no reload.
Limits: the timer bounds JWT-expiry and background revocation to ~interval (decisions are exact); a revoked token's socket that only views stays open
up to one interval; the file read is unbounded in time (a hung mount or a FIFO swapped in after the regular-file check stalls sign-ins: out of scope).
Adversarial review of the fix (two blockers, fixed test-first): (1) a client authenticated, then revoked before its hello / first snapshot, was registered
with the stale principal until the next tick: `proxy_hello` now refreshes and re-validates with no await before registering (`unauthorized` /
`forbidden_server`, the live principal follows the file), `ui_connected` refreshes and re-checks right after the append to `_uis`, before the snapshot.
(2) a marked session was not dead until its sequential cut-off: marking now sets the peer dead and `revoked` synchronously (calls starting or in
`starting` are denied `disconnected`, `_reply` sends nothing to a revoked session), and cut-offs run concurrently in a hub-owned, shielded task so a
cancelled caller cannot leave a victim unclosed or unaudited. Should-fixes: an unusable re-read cuts off OPEN sockets only if a re-read
`IDENTITY_OUTAGE_CONFIRM_S` (1 s) later is still unusable (new sign-ins and decisions are refused at once: a half-written file no longer logs everyone
out); the JWT binding fingerprint includes the key file's content hash (a replaced key drops JWT sockets); a rule request re-validates between its
write-ahead log record and the policy write; `SENTINEL_IDENTITY_RELOAD_S` is capped at 60; the timer sleeps on the real clock and cannot be restarted
by a connection after `stop_identity_watch` (shutdown). Mutants Z7 and H11 re-anchored (same bugs, new text).
Second review (no blockers; fixed test-first): an unreadable or half-written JWT key file is an outage like an unusable identity file (`current()`
says `unavailable`; JWT operators are cut off only after the confirming re-read), and the key file is read in a worker thread once per re-check
(`IdentityStore.refresh_key_state`; the checks on the event loop use the cached hash); a JWKS edit that only adds a key still signs JWT operators
out (accepted). Shutdown waits (bounded, 5 s) for cut-offs in flight so their `identity_revoked` records reach the log before it closes. An approve
that was claimed when the agent was revoked is logged as deny/`disconnected`; one already logged but not delivered gets a `call_result
{status: not_delivered, reason: agent_revoked}`. A decision or rule refused during an unconfirmed outage answers `inbox_forbidden
{reason: identity_unavailable}`; only a writer of the identity file can cause that window. `policy_rule_added` is intent, not proof (the digest
chain is the proof). A revoked viewer may receive broadcasts for up to one interval (default 2 s, cap 60 s) but can never decide.
Final review: ANY exception while reading the JWT key (not only OSError/ValueError) now marks the key unusable (logged) instead of leaving the cached
"ok" in place, which would have failed open; the Inbox shows `inbox_forbidden {reason: identity_unavailable}` as "The identity file is temporarily
unavailable: your decision was not applied, try again in a moment." Limit: an identity or key file on a hung mount, or swapped for a FIFO after the
regular-file check, blocks the re-check thread; decisions and sign-ins stay refused (fail closed) but open sockets, JWT ones included, are not cut off
until the read returns.
Tests: tests/server/test_identity_reload.py (identity.current, R1 repro turned into fixed-behaviour tests, reload before auth, open-socket re-check,
decision re-validation without the timer, JWT exp, fail closed + recovery, legacy unchanged); tests/e2e/test_identity_end_to_end.py
`test_revoke_rotate_and_jwt_expiry_reach_open_sockets_without_a_restart` (real backend, real identity_cli, real event log).
## D35: /health tells the truth: `ok` / `degraded` / `unavailable` (HTTP 503) (review B10, "health-truth")
Problem: `/health` always answered 200 `"status":"ok"`, also while the hub refused EVERY proxy session (an event log that does not open or
verify under the current `SENTINEL_LOG_KEY`: every hello gets `log_unavailable`; an unusable `SENTINEL_IDENTITY_FILE`: every connection is
refused). The Docker HEALTHCHECK and `deploy/aws/setup_ec2.sh` trusted the 200, so a hub that could approve nothing looked healthy.
Decision: `status` says whether the hub can accept AND decide sessions, with short `reasons` codes (`health_view.health_status`, pure):

| status | HTTP | when (reason codes) |
|---|---|---|
| `unavailable` | 503 | `identity_unusable` (identity file set, did not load: `_authenticate` refuses all); `event_log_unavailable` (log set, `open_log_from_env` failed: `log_unusable`, every hello refused); `event_log_write_failed` (the last append failed: every hello is rejected and every approval becomes deny/log_unavailable; every later `_append` (a hello, a decision, a failed sign-in, a result) retries the store and a success clears it: it lasts until the next successful append, so with no traffic at all it stays 503 until something writes) |
| `degraded` | 200 | `no_credentials` (no `SENTINEL_WS_TOKEN`, no identity file: `_guarded_accept` refuses the inbox and proxy sockets; `/ws` demo/replay still serves), `policy_unusable` (`SENTINEL_POLICY` broken: every call held for a human), `tenant_policy_unusable` (a tenant's `policy_file` broken), `monitor_fallback` (active monitor != requested), `embedder_fallback` (active embedder != `SENTINEL_EMBEDDER`, default minilm) |
| `ok` | 200 | none of the above; an explicit `SENTINEL_MONITOR=rules` / `SENTINEL_EMBEDDER=stub` is what was asked for, so it is `ok` |

Why these levels: `unavailable` only where the code refuses every session up front and only a configuration fix or restart helps; then the
HEALTHCHECK / a load balancer must fail it. A broken policy, a fallback monitor or a failed write still lets every call reach a decision
(fail closed: held for a human), and a 503 would flap or drain a container that is still useful, so those are 200 `degraded`. A failed
append is `unavailable` (first draft said degraded; review): while it lasts the hub accepts no session, which is the original bug; it is
not sticky once traffic arrives: the next append (a hello, a decision, a failed sign-in) retries the write. `no_credentials` is `degraded`, not 503: the local demo/replay backend has no
credentials on purpose and Playwright's start-up probe needs a 2xx. `monitor_errors` / `session_fallbacks` are counters since start and
do not change `status`. Tenant policy files are re-read on each /health but parsed once (policy.load_policy_file caches by content hash). Public view: reasons are the same codes in both views (no paths, no tenant names, no exception text); paths stay detail-only.
Compatibility: every existing key is kept (`status` keeps its name, adds two values); new key `reasons`. Consumers updated: Dockerfile
HEALTHCHECK (urlopen fails on 503, unchanged command), setup_ec2.sh (prints `/health status`, warns on `degraded`, stops with the reasons on
`unavailable` or an unhealthy container), docs/RUNNING.md section 8 (table), DOCKER.md, DEPLOY_AWS.md, README. The EMBEDDINGS=0 image is now
`degraded` (`monitor_fallback`, `embedder_fallback`) but still healthy.
Tests: tests/server/test_health_status.py (pure table + app level, each condition, 503, public/detail), tests/docker/test_deploy_aws.py,
tests/e2e/test_eventlog_end_to_end.py (a real backend on a tampered log answers 503).

## D36: the demo-agent socket `/ws` requires a signed-in approver/admin in identity mode (review B6)
Problem: `/ws` (the built-in demo agent, Session tab) checked only `SENTINEL_WS_TOKEN`. In identity mode (`SENTINEL_IDENTITY_FILE`, no
legacy token: the Docker and AWS default) it was open, and a client that sends no Origin header (any non-browser) could run full agent
sessions, live ones on the operator's OpenRouter/Ollama bill. Legacy `?token=` URLs also landed in uvicorn's log lines.
Decision: identity mode = the SAME credential mechanism as `/inbox/ws` (`inbox_hub._authenticate`: `Authorization: Bearer` header or an
`{"event":"auth","token"}` first frame within 5 s; `?token=` ignored; same per-address throttle; failures audited as `auth_failed`), then the
role must be **approver or admin** (`auth.DEMO_ROLES`): running the agent spends the model budget and drives the human gate, which is a
decide-level act. A viewer is refused (`auth_error` `forbidden`, audited with reason `forbidden`, credential not throttled). The operator
`servers` allowlist does NOT apply: the demo agent touches only the in-process mock environment, no MCP server. Success sends `auth_ok`
(as the Inbox does) before the session; refusals send `auth_error` (nothing on a first-frame timeout) and close 1008, always before the
agent or replay runs. An unusable identity file refuses `/ws` too. Legacy token mode is unchanged (`?token=`, checked before the handshake).
Neither set: `/ws` stays OPEN (unlike the inbox sockets, which refuse) because the documented local flows depend on it (RUNNING section 4,
journeys j1/j10, e2e live.spec run with neither); it is local development only (the Docker entrypoint refuses to start without
credentials) and the server logs a loud `UNAUTHENTICATED` warning at startup and on the first connection. One leading `auth` frame is
skipped in every mode so the UI can always send the stored credential. `auth.install_log_redaction` redacts `token=` in `uvicorn.access` /
`uvicorn.error` records, whatever the key's spelling (`%74oken=`, `tok%65n=`, `token%3D...`: Starlette percent-decodes the key). UI: one shared operator credential (`lib/credential.operatorCredentials`) for both sockets; the Session tab sends it
as the first frame (`lib/sessionAuth`, driven by the `auth` option of B14's `lib/sessionSocket`, where its socket paths are unit-tested), a refusal stops reconnecting and shows `session-signin-required` with a link to the Inbox sign-in;
the Session socket is re-opened whenever the stored credential is not the one it opened with (found by a real-browser check: a
socket opened during a sign-out carried the next Run with NO credential, got `unauthorized`, and that wiped the approver signed in
meanwhile). The stored credential is dropped ONLY on an explicit `auth_error` "unauthorized" for the credential that connection sent; a
1008 without `auth_error` (first-frame timeout on a slow link) keeps it and reconnects. Merge review (B6 into B14's sessionSocket): the socket's own clear() of a rejected credential no longer
counts as a sign-in (it re-opened the socket and swallowed "not accepted"); a close is a refusal only while no OTHER credential is
stored (a server 1008 racing a sign-in reconnects with it); a replaced or disposed socket's late events are ignored.
Mutants W1-W3, FW4-FW8.

## D37: hub-scope: the per-call server label is checked; a policy shared by two tenants is never written (review findings B7, B5)
Problem (B7): the `server` a proxy names on each `proxy_call` was never compared with anything: not with the servers its hello declared,
not with the agent's allowlist; even `""` passed. Policy rules (`when.server`) and operator `servers` scopes trust that label, so an agent
that declared only `shell` could label a call `docs` and get a `docs`-only allow rule, or have it shown to (and approved by) an operator
scoped to `docs`. Problem (B5): a tenant without its own `policy_file` uses the global `SENTINEL_POLICY`; with `SENTINEL_POLICY_WRITABLE=1`
its admin could write "always allow" rules into that file, which every other tenant on it then loads (cross-tenant standing rules).
Design (B7): `InboxHub._label_problem` runs in `_run_call_inner` right after the frame's shape check, before the monitor, the policy, the
event log and any UI: the label must be non-empty, an EXACT member of the hello's `servers` (no glob, no case folding) and, in identity
mode, inside the live principal's allowlist (`fnmatchcase`, as at hello; an identity-mode session without a principal is refused). A
failure is denied `invalid` (a reason every proxy already knows; no new wire vocabulary) with one WARNING naming session, agent and the
(truncated, repr'd) label. It is not written to the event log, like the other malformed calls denied `invalid`. An agent without an
allowlist is still bound to its hello. The allowlist half is defence in depth: no real flow reaches it (a hello outside the allowlist is
refused with `forbidden_server`; an identity re-read that narrows the allowlist below the hello closes the session (D34), and until that
re-read the session's principal is the old one as well), so its test (and the killer of mutant SC3) narrows the principal by hand.
A call denied `invalid` (bad shape, bad label, too many in flight, an unexpected error) has its id reserved first (duplicate check), so
its id stays used, but it is marked `no_result`: a later `proxy_result` for it is ignored (no `call_result` record, no `inbox_result`
broadcast for a call no UI saw). Review follow-up; mutant SC11. The legitimate path is unchanged: the shipped proxy labels each call with a key of its own
`servers` config, which it declares at hello in full.
Design (B5): standing rules are refused for a tenant whose effective policy file (its `policy_file`, else `SENTINEL_POLICY`) is also the
effective policy of ANY other tenant in the current identity store, compared as files (`os.path.samefile`, else `realpath`: a symlink,
`..` or a hard link is the same file). `_writable_policy` returns `"policy_shared"` and the request answers `inbox_rule_result {ok: false,
reason: "policy_shared"}` BEFORE the write-ahead record (nothing is logged or written); `_capabilities` reports `policy_writable: false`
so the Inbox does not offer the buttons. `not_writable` (switch off, builtin, no file) still wins. Identity mode without a usable store
counts as shared (fail closed; unreachable in practice, decisions are refused first). Legacy mode (one implicit tenant) is unchanged.
The frontend closed set gains `policy_shared` ("this policy file is shared with another tenant, so a rule written here would apply to them
too (give your tenant its own policy file)"); anything outside the set is still the generic "Rule not added". `identity_cli lint` warns
when two or more tenants have no `policy_file` (they share `SENTINEL_POLICY`) or name the same `policy_file` (after normpath; lint does
not resolve symlinks, the hub does).
Why not "refuse whenever more than one tenant exists and this one has no policy_file": it misses two tenants naming one file, and it
needlessly refuses the one tenant left on `SENTINEL_POLICY` when every other tenant has its own file (nobody else loads it then). One
rule, "the file is nobody else's", covers both.
Limits: (1) the label is only as honest as the proxy: an agent running its own proxy can still name any server it is ALLOWED to use for a
call that really goes elsewhere (the hub cannot see where a call goes); this fix stops it from borrowing a server outside its hello and
allowlist. Keep agent allowlists tight. (2) The B5 check runs once per request, under the rule lock and after the identity re-read; an
identity edit that makes the file shared in the milliseconds before the write is not re-checked. (3) Rules written while a tenant was the
only one on a file stay there and apply to any tenant that later starts sharing it (docs/identity.md says to review the file). (4) Two
tenants on one READ-ONLY policy (`SENTINEL_POLICY_WRITABLE` unset) still share its rules; that is configuration, not a write by a tenant.
Mutants SC1-SC11 (hub label checks, results of refused calls, shared-file detection, capabilities, rule write, lint) and FSC1 (frontend closed set).
Tests: tests/server/test_server_label_scope.py, tests/server/test_tenant_rule_isolation.py, frontend/src/lib/inboxRoute.test.ts and
inboxView.test.ts (policy_shared). Existing tests that sent undeclared hostile labels now declare them at hello (they test that names are
data, not that undeclared names pass); two D34 rule tests now give acme its own `policy_file` (a shared `SENTINEL_POLICY` is refused first).

## D38: path-confinement: every path-valued argument is confined, at any depth; secret names the starter missed; one-path folder allows (review B8, B12, B15)
Number assigned at merge.
B8 (medium). Problem: the confinement floor (hub `confinement_floor`) and the proxy's belt and precheck (`confine.has_path_values` / `precheck`) knew only
six top-level names (PATH_SLOTS). `file_path`, `Path`, `targetDir` or a nested `opts.path` were not paths to them: a `default: allow`, or an allow rule
with `confine: {}`, auto-allowed such a call, and the proxy ran it UNCONFINED in the session process. Fix: `policy.path_values(args)` walks the
arguments (iteratively; at most MAX_DEPTH = 12 levels and MAX_PATH_WALK = 10000 nodes) and returns every node whose argument path is path-valued by
D33's `is_path_valued` (last non-index segment, camelCase split), plus whether the walk was complete. The floor's slots are the TOP-LEVEL names that
hold such a node (any value type, as before for the six names); an incomplete walk asks (`unconfined`). `sentinel_proxy/confine.py` carries a copy of
`is_path_valued`/`path_values` (the proxy does not import the hub); tests/proxy/test_confine_path_names.py compares the sets, the regex, the bounds,
55 names in 5 positions and 12 argument shapes. The belt refuses a policy approval with no or an empty `confine` map when the walk finds a path value or
is incomplete. The precheck walks every path-valued top-level string and top-level list entry (labels as before: `file_path`, `filePaths.1`); a path
value anywhere a grant cannot name (nested, an object where a path is expected, a list in a list) or an incomplete walk makes `confinable: false`
(changed on purpose: `{"path": {"x": 1}}` was confinable, now it is not; `has_path_values({"paths": [1, 2]})` is now true, as the hub always counted
the key). Grants are unchanged: a `confine` key is granted only as a string or a list of strings, so a nested value under a confined name gets no grant
(EACCES) and the precheck makes the hub ask first. `lint` says "a call with X is asked" for any path-valued `arg_keys` entry missing from the map; the
"would run UNCONFINED" warning for `confine: {}` remains only for names that look like paths but are not path-valued (`url`, `uri`, `name`, `outfile`).
B15 (low-medium). Problem: "Always allow, this tool under the same folder" wrote `under` for the FIRST path argument (PATH_KEYS order) and `read` for
every path argument, so `{path: /project/a/x, target: /etc/shadow}` was later auto-allowed. Chosen fix, the simplest safe one: an allow is built only
when every path-valued node of the call is a top-level string its `confine` map names, and a FOLDER allow only when there is exactly one such value;
otherwise `cannot_build` (approve once, or make an exact rule, which pins every argument). Rejected: one `under` per path argument (each with its own
parent folder) widens what "the same folder" means on the confirm screen. Deny and ask folder rules are unchanged (first path argument; a narrower deny
is less coverage, not an allow). Rules already written by the old writer are not rewritten: an operator should review `ui-allow-*` rules whose
`arg_keys` hold two path names.
B12 (medium). Problem: the starter's read allows match any path; its ask needles were anchored (`/etc/passwd`, `/etc/shadow`, `/proc/`), and D33's
normal form leaves a relative value relative, so `etc/passwd` and `proc/1/environ` (the real files for a server whose base is `/`) were auto-allowed;
`.pypirc`, `gh/hosts.yml`, `.vault-token`, the hub's own `identity.json` and other credential files had no needle. Fix (all six `ask-sensitive-*`
rules): `etc/shadow`, `etc/passwd`, `proc/` unanchored; `_history` replaces `.bash_history`; added `etc/gshadow .pypirc gh/hosts.yml .vault-token
identity.json initial-tokens .s3cfg .boto gcloud .azure kubeconfig .yarnrc auth.json .terraformrc .tfstate .my.cnf .mylogin.cnf .htpasswd
service-account .key .jks .keystore keyring` (inserted before `.git-credentials`, `://`, so mutant H22 keeps its anchor). Size cap of the starter
test raised from 9 KiB to 10 KiB (9.2 KiB then; see the review round). v3 replay unchanged: 115 of 376 benign allowed, 0 of 127 violating.
Limits (not fixed): needles are names, not locations: a relative name read against a base the hub cannot see (`passwd` with cwd `/etc`), an
operator-chosen identity file name, a custom key file name, hard links and bind mounts (D31) still pass; more ordinary files now get a card (`*.key`
fixtures, `docs/gcloud.md`, a project directory ending in `proc`). Path-valued names are a heuristic: a tool that takes a path under a name like
`location` or `spec` is not seen by the floor (an operator `confine` entry still confines it; `confine: {}` asserts it is no path). A non-string value
under a path-valued name (`{"path": 5}`) makes a call with `confine: {}` ask. Rungs run: unit (hub floor, writer, starter table) and in-process proxy
(real Proxy, real downstream process, `slow`).
Tests: tests/server/test_policy_path_confinement.py, tests/server/test_policy_writer_paths.py, tests/server/test_policy_starter_secrets.py (table of
secret paths x spellings x read/list tools, plus ordinary paths that stay allowed), tests/proxy/test_confine_path_names.py; adjusted:
test_policy_confine.py (lint wording for path-valued names), test_confine_precheck.py, test_confine_precheck_names.py (the two rows above),
test_policy_starter.py (size cap). Mutants PC1-PC15.
Review round (no blockers; fixed test-first): (1) needles for standard secrets that were still auto-allowed: `ssh_host_ ssl/private _netrc master.passwd
opasswd rclone.conf private_key privkey api_key token.json .bundle/config wp-config logins.json wallet.dat`, and `secrets` became `secret` (client_secret.json,
secret.yaml, .secret, secret_key); starter now 10.3 KiB, test cap 11 KiB; v3 replay unchanged (115 / 0). More cards for ordinary names such as
`docs/secret-santa.md` or `src/api_key_parser.py`. (2) `is_path_valued` (both copies) also counts `dst`, `folders`, `dirname(s)` and drops a trailing
number (`_NUM_SUFFIX`, only after a letter: `path1`, `src_1`, `sourcePath2` count; `md5` becomes `md`, still no path name). (3) A folder allow from
`{"paths": ["/p/a/x"]}` (exactly one path argument, a one-entry list of strings) is built: `paths.0 under /p/a` + `paths max_len 1`; two entries,
an empty list or a non-string entry stay `cannot_build`. (This call was refused before the B15 change too: the old writer took only PATH_KEYS strings.)
(4) The floor itself asks when a path value sits beneath a confined name where no grant can name it (`policy.grantable`, = the proxy's
`_precheck_values`), not only through the proxy's precheck. Mutants PC10-PC12 re-anchored, PC16-PC21 added.

## D39: robustness: five small fail-loud / fail-closed fixes (review findings B11, B16, B17, B18, B19)
Number assigned at merge. Each fix was written test-first and has mutants (RB1 to RB18, scripts/mutant_killers.json).
* **B11, empty registry.** `SENTINEL_MONITOR=registry` / `registry_learned` ran their D8/D9 detectors with a valid registry that has no
  entries; only the v3 modes fell back. Now EVERY registry mode treats "no entries" as "no registry": the same loud fallback to
  `action_sim` (reason "has no entries", `/health` shows `monitor != requested_monitor`), never a registry-trained detector without a
  registry (D9 was 16.7% on time without one). `server/proposal_monitor.py`; tests/server/test_proposal_monitor_registry.py `no_entries`; RB1.
  The research parity test (tests/e2e/test_registry_parity.py, weekly tier) ran its 16 default-registry traces through D8/D9 live;
  they now assert the loud fallback instead (mode `action_sim`, reason "has no entries", no registry alert), and "the registry makes the
  difference" compares against that fallback. The live-vs-offline parity cases are the 44 traces with registry entries, unchanged.
* **B16, channel validation.** The identity file had its own webhook checks, looser than the notifier's (private / loopback IP literals,
  fragments, URLs of 2000-2048 characters, channel names with `@` or over 40 characters loaded and linted clean, then the hub refused the
  channel at escalation time), and lint said a channel whose `secret_env` is unset sends "unsigned" while the notifier sends nothing
  (`secret_unavailable`). Now `identity._check_tenant` calls `notify.validate_channel` (the ONE validator; a `where=` prefix keeps the
  `tenants.<t>.channels.<c>` paths). A channel it refuses does NOT fail the load (an upgrade or a webhook typo must not lock every operator
  out): it is kept in `TenantConfig.refused_channels` with the notifier's reasons and never used; `identity_cli lint` prints one `ERROR:`
  per refused channel ("the notifier will not send to it: <why>") and exits 1 although the file loads (`IdentityStore.lint_errors`); the
  hub logs a WARNING for each refused channel every time it loads a new or changed identity file (each identity change repeats them;
  an unchanged re-read does not), and escalation skips it
  without an "unknown channel" error. This applies to every per-channel refusal, so the structural ones that used to be load errors
  (http to a non-loopback host, unknown format or key, a non-object channel) are now refused channels too; tenant-level problems
  (`channels` not an object, more than 20 channels, an escalation naming a channel that does not exist) still fail the load. The
  unset-secret lint now says "nothing is sent on this channel until it is". tests/server/test_identity.py, test_identity_cli.py,
  test_inbox_identity.py; RB2, RB3, RB9 to RB12.
* **B17, malformed approve.** `sentinel_proxy/backend.py` approved `{"decision": "approve"}` with ANY reason (an unknown one was rewritten to
  `invalid` but still approved), and a non-string reason (a list) raised in the frame handler so the call waited for the 330 s safety
  net. Now only `human` / `auto` / `policy` (the reasons the hub approves with) approve; any other reason, a deny reason included, is
  malformed and denied `invalid` (PROPOSAL-1: malformed = deny). tests/proxy/test_backend_decision_frame.py (in-process); RB4, RB5.
* **B18, gate timeout.** `SENTINEL_GATE_TIMEOUT_S=nan` or `inf` held every call forever (and the proxy safety net, timeout + margin, too);
  `0` or negative denied every call at once; a typo crashed the hub at import. `gate.gate_timeout_from_env` now accepts only a finite number
  > 0 and otherwise falls back to 300 with a WARNING, the same rule as `SENTINEL_IDENTITY_RELOAD_S` (fall back loudly, never refuse to start:
  the fallback is the safe default); a `gate_timeout` passed to `InboxHub` in code follows the same rule (`gate.checked_gate_timeout`). The
  proxy validates `SENTINEL_GATE_TIMEOUT_S`, `SENTINEL_PROXY_CONNECT_WAIT_S` and `SENTINEL_SEND_TIMEOUT_S` (> 0) and
  `SENTINEL_PROXY_GATE_MARGIN_S` (>= 1 s, so the hub always decides "timeout" first) the same way (`config._env_seconds`; the proxy
  cannot import `server/`). Review follow-up: a tenant `gate_timeout_s` above the proxy's own `SENTINEL_GATE_TIMEOUT_S` made the proxy
  deny "timeout" at 330 s while the operator could still approve. The hub now sends the session's effective timeout in `hello_ack`
  (`gate_timeout_s`: the tenant's, else the hub's); the proxy's safety net is max(own, hub) + margin for that connection. A hub value that is
  not a finite number in (0, 86400] (the tenant maximum) is ignored with a log line, and an old hub that sends nothing keeps today's
  behaviour. tests/server/test_gate.py, test_inbox_hub.py, test_inbox_identity.py, tests/proxy/test_backend_decision_frame.py (unit + over
  a real websocket); RB6, RB7, RB13 to RB17.
* **B19, silent downstream.** A downstream server that never answered `initialize` (or `tools/list`) hung proxy startup forever. Each step
  is now bounded by `SENTINEL_PROXY_INIT_TIMEOUT_S` (default 30 s, validated like the others) and fails with `DownstreamStartError`
  ("downstream server 'x' did not answer initialize within 30 s (raise SENTINEL_PROXY_INIT_TIMEOUT_S ...)", exit code 1, the child is
  killed). The bound covers `initialize` and `tools/list` only (not later calls: those have `call_timeout_s`), and only the bound itself
  expiring is reported as "did not answer" (`move_on_after` + `cancelled_caught`); a TimeoutError the session raises on its own is an
  ordinary startup failure. tests/proxy/test_downstream_startup_timeout.py (in-process: a child that never writes, one that never lists,
  fake sessions); RB8, RB18.

## D40: eventlog-keyed: a keyed event log authenticates every record (review finding B9)
Finding (adversarial review, Medium): in a keyed log only checkpoints carried an HMAC. An attacker who could write the files but did NOT hold the key could flip
denials to approvals, delete every checkpoint and the anchor file, recompute the public SHA-256 chain, and keyed `verify` said OK and the hub reopened the log; the
docs (D19, docs/eventlog.md) claimed a rebuilt chain was detected when keyed. Same root: records after the last checkpoint (a crash tail) were authenticated by
nothing, and a forged record appended at the end verified (`test_forged_valid_event_at_the_tail_is_not_detectable` pinned that, keyed included).
Reproduced first (tests/server/test_eventlog_keyed.py, raw sqlite3 + an independent hash rule: verify was OK on the rebuilt log).
Decision: schema v2 adds `events.mac = HMAC(key, "sentinel-event-v2\n<seq>\n<hash>")` (domain-separated from the checkpoint/anchor MAC), written in the same
transaction as the record. The hash chains the prefix, so a valid MAC on a record vouches for everything before it. Keyed verification (and so `open()`, i.e. the
hub's start-up) requires a valid MAC on EVERY record; missing / invalid MACs are reported in runs (`seq a..b: record MAC is missing (unkeyed segment ...)`) with the
first bad seq. A store opened WITHOUT a key on a log whose records carry MACs refuses (it would append an unkeyed segment). Checkpoints and anchor lines are kept:
they are what detects truncation back past an anchored checkpoint. Considered: one MAC on the head record (smaller, but no first bad seq and no per-record proof),
a keyed chain hash (unkeyed verify of a keyed log could then check nothing): rejected.
Migration (explicit, not silent): v1 logs are refused by `open()` with an error naming `eventlog_cli migrate` (the hub reports it like any unusable log: every proxy
session gets `log_unavailable`), fail keyed `verify`, and stay readable unkeyed (verify notes it; show/export/policy-test/replay work). `eventlog_cli migrate`
(`eventlog.migrate_file`, hub stopped, exclusive lock) verifies under the v1 rules and, keyed, adopts the log only if its LAST record is a checkpoint with a valid
MAC (the one thing in a v1 log the attacker cannot forge; a clean shutdown leaves it), then adds the column, stamps every record and sets user_version 2 in one
transaction, re-verifying before commit. Hashes and head are unchanged, so rotated archives (migrated the same way) still match `log_continues`. A keyed v1 log
with records after the last checkpoint is refused unless `--accept-unsealed-tail` (the count is printed and logged: taken on the operator's word). Unkeyed v1
logs migrate without MACs. Refused: a v1 log that does not verify, a keyed one without / with the wrong key, a key on an unkeyed one.
Follow-up (coordinator: an upgrade must not take a running deployment down when nothing is wrong): `open()` now migrates a v1 log AUTOMATICALLY when `migrate_file`'s own
rules say it is safe (verifies under v1; keyed with the matching key and the last record a checkpoint with a valid MAC, i.e. a clean shutdown; or unkeyed), with one WARNING
line; every unsafe case is still refused, unchanged on disk, with the `eventlog_cli migrate` / `--accept-unsealed-tail` hint. The hub already sealed the log at clean
shutdown (`lifespan` -> `close_log` -> final checkpoint); now pinned by a unit test and the end-to-end graceful-stop test. The writer's v1 schema refusal stays as defence in
depth behind it (EK7 re-described, pinned by a direct test). Mutants EK12 (auto-migrate accepts an unsealed tail), EK13 (auto-migrate never runs).
Review follow-up (no blockers): a non-ASCII (or non-str) `mac`, checkpoint `mac` or `hash` in the file made `hmac.compare_digest` raise TypeError, crashing
verify / open() / the CLI; every digest comparison now goes through `_mac_equal` (ASCII bytes, False for anything else), so the CLI exits 1 naming the first bad
seq. Docs now name the undetected substitution of a whole other valid log made with the same key (another hub or tenant: use one key per hub), and warn that
`migrate` needs EVERY hub using the file stopped (an old hub would keep adding records without MACs).
Limits (stated in docs/eventlog.md): truncation of whole records from the end (head fixed) or a rollback of both files to an older copy still verifies, since every
remaining record has a valid MAC; the anchor file catches a cut past an anchored checkpoint only while its own lines are intact. Detecting that needs an anchor
copy off this host: not built. Unkeyed logs prove internal consistency only (a forged tail record, a rebuilt chain + anchor are undetectable). Key + disk = full control.
Tests: tests/server/test_eventlog_keyed.py (the attack and variants: old MACs kept, an edited crash tail, a forged appended record, a wrong MAC at one seq, wrong key,
an unkeyed segment, the hub refusing; v1 refusal, migrate accept / refuse / idempotent / unsealed tail / key mismatches / CLI / archive link). Existing tests updated:
inserts name their columns, the forged-tail test now expects keyed detection. Mutants (all killed by test_eventlog_keyed.py alone): EK1 record MACs never checked,
EK2 missing MAC accepted, EK3 wrong MAC accepted, EK4 a bad-MAC run at the end never reported, EK5 records written without a MAC, EK6 keyed verify passes a v1
log, EK7 the writer's schema check accepts v1 (defence in depth behind the automatic migration), EK8 an unkeyed hub appends to a keyed log, EK9 migrate adopts an
unsealed tail, EK10 migrate adopts a v1 log that does not verify, EK11 migrate adopts a keyed log without the key, EK12 open() auto-migrates an unsealed tail,
EK13 open() never auto-migrates, EK14 a non-ASCII MAC crashes verify.

## D41: history-throttle: restart denials reach their tenant's history; per-kind, per-/64 sign-in throttle (review findings B21, B22)
B21 problem: when the event log is reopened, every `call_proposed` without a decision is denied (reason `restart`, actor `system`) by
`EventStore.open`, which knows nothing about tenants; that record had no `tenant`, and identity-mode history (`recent_resolved(n, tenant)`,
filtered on the decision's `tenant`) dropped it, so a tenant never saw its calls denied by a restart.
Design: in identity mode the hub writes the session's `tenant` into `call_proposed`; the restart denial copies it (a non-empty string only)
with `operator: null`, the same shape as a hub-written decision. The tenant filter now also requires the session id to be `<tenant>/...` (the
hub's `log_sid`), so a record whose tenant and session disagree is shown to nobody. Records without a tenant (legacy mode, and restart
denials written before this fix, whose proposals carry no tenant either) are shown to NO tenant: they cannot be attributed safely (a legacy
session id may itself contain `/`), so they stay visible only to a legacy hub and to `eventlog_cli`, never across tenants. Not back-filled.
B22 problem: the sign-in throttle used one bucket per remote address string, shared by operators and agents (5 bad agent tokens behind one
NAT locked the operators out, and the reverse), and an IPv6 client that rotates addresses inside its /64 got a fresh bucket per address.
Design: the throttle key is `identity.throttle_key(kind, remote)` = `<kind>|<bucket>`; `identity.remote_bucket` is the IPv4 address, the
IPv6 /64 (zone id and brackets ignored), an IPv4-mapped IPv6 address as its IPv4 address (as a /64 it would be ONE bucket for all of IPv4),
anything else its text (100 chars). Same LRU (10k keys in total, both kinds), so memory stays bounded. The failed-sign-in audit
(`auth_failed`) is rate-limited per the same key and its `remote_hash` hashes the bucket. The legacy single-token mode gets the same split.
Limits: an attacker holding many /64s (a /48 = 65,536) or many IPv4 addresses still gets 5 guesses per minute per bucket, and can flush
older buckets from the 10k LRU; tokens are long random secrets, so the throttle limits noise and slows guessing, it is not the barrier.
Tests: tests/server/test_eventlog.py `TestRecovery::test_restart_decision_carries_the_proposals_tenant`, `..._without_a_tenant_is_hidden_from_every_tenant`,
`test_tenant_history_requires_the_tenants_session_prefix`; tests/server/test_inbox_identity.py
`test_calls_denied_at_restart_reach_their_own_tenants_history_only` (real store, close and reopen), `test_auth_failure_audit_is_rate_limited_per_kind_and_ipv6_64`;
tests/server/test_identity.py `TestThrottle` (separate kinds, /64, zone and brackets, IPv4 and mapped IPv4, `remote_bucket`, bounded memory).
Review follow-up: NAT64 (`64:ff9b::/96`) and IPv4-compatible (`::a.b.c.d`, not `::` / `::1`) addresses are bucketed as their IPv4
address, like the mapped form; the `auth_failed` rate-limit key also includes the reason, so an early typo no longer hides the burst's
`throttled` record for the rest of the window. A shared /64 or IPv4 address (an office, an ISP customer) shares a bucket: one user's
failures lock out neighbours of the same kind for 60 s (accepted; documented in docs/identity.md).
Mutants HT1 to HT12.

## D42: tooling: the frontend clean-tree guard, deleted files in the mutant selection, hub shutdown vs. a proxy close in flight
(Number assigned at merge.) Three findings, each fixed test-first with a mutant.
(1) **Frontend mutants now have the backend's clean-tree guard.** They were not unguarded: `mutated_frontend_tree` re-ran `vitest run` on the
unmutated copy for EVERY mutant and turned a red copy into one STALE line per mutant (RED, so never a false green), but that cost one extra vitest run
per mutant, it was untested and no mutant protected it. Now `require_clean_frontend_tree()` (twin of `require_clean_backend_tree`) runs vitest once per
process on an unmutated `frontend_tree()` copy and REFUSES the run naming the failing vitest files, before any frontend verdict: in `run_frontend`
(whenever a frontend mutant is selected, also when every backend verdict came from `--log`; there is no frontend log) and in attribution
(`_attribute_one`, `--build-killer-map`). The per-mutant re-run is gone. Mutants T55 (guard removed from `run_frontend`), T56 (from attribution).
(2) **Deleted files in `--changed-since`: the reported problem is not one, a neighbouring one was.** A deleted killer test still selects the mutants
it witnessed, ON PURPOSE (`test_a_deleted_or_renamed_killer_selects_the_mutants_it_killed`, `select_changed`'s docstring): "it can't kill anything"
is exactly why: the evidence that those mutants are killed is gone, so they must re-run to show something else still kills them. Not counting it would
skip them; the same holds for a deleted file in a `*` (combination) kill, and for a deleted support file (a deleted conftest changes every run). The
map check already names a deleted killer (`killer file ... no longer exists`) and `--check-targets` a deleted target (`cannot read`); both run first at
every tier (verify.sh). The real gap: a deleted TARGET is selected (its file changed) and `mutated_backend_tree` / `mutated_frontend_tree` raised
FileNotFoundError out of a worker thread (a traceback, not a report) when the mutant ran outside the gate's order (`--changed-since` or `--shard`
alone). `_target_text` now reports it STALE by name ("cannot read its target ...: deleted or renamed?"). Mutant T57.
(3) **Hub shutdown raced the proxy close in flight.** On shutdown a proxy handler is cancelled and its cleanup (`proxy_closed`: deny/disconnected
for every pending call, then `proxy_close`) continues in the background, while the lifespan went straight on to `close_log()`: those records were
dropped (the hub's store was already None, so `_append` was a silent no-op) or hit "event log is closed". `test_real_store_chain_is_valid_after_shutdown`
had only worked around it by waiting by hand. A second `proxy_closed` call (shutdown, a revocation cut-off) also returned AT ONCE for a session already
marked closed, while the first was still writing. Fix: one close TASK per session (`ProxySession.close_task`, `_start_close`): `closed` is still set
synchronously, every caller awaits the same shielded task; `InboxHub.shutdown_sessions()` (lifespan, after `stop_identity_watch`, before `close_log`)
closes every session still open and waits, bounded at 5 s like the cut-offs, for every close in flight. Reproduced deterministically: the fake store
holds the cleanup inside its decision append (a threading.Event) while the lifespan shuts down. Mutants Q1 (lifespan skips `shutdown_sessions`) and
Q2 (a second `proxy_closed` returns at once). Limit: a close that takes longer than 5 s (a hung disk) is still cut off by the log closing.
Review follow-ups (test-first): both clean-tree guards hold a lock and store one result tuple (with `--jobs N` every thread ran its own clean
suite, and a thread could read `rc` before `failed` was set: KeyError); `main()` proves the vitest copy green BEFORE the backend phase, not hours
after it; a red vitest copy that names no test file shows the last 15 lines of its output; a missing `npx` is a clean refusal; an undecodable
target is STALE like a deleted one. Deliberate fail-closed: one flaky vitest run on the clean copy now aborts the whole run (rerun it), where it
used to show up as STALE for the mutants it hit. Hub: `shutdown_sessions` logs an ERROR with the number of closes still pending after its bounded
wait (their records are dropped); a close task that raises is logged (its exception retrieved); after `close_log` an append returns `fail`, not the
legacy no-op `ok`, so every write-ahead caller fails closed (call_proposed / decision: deny `log_unavailable`; hello and standing rule: refused);
legacy mode (no log ever configured) is unchanged. A hello whose session shutdown closed during its awaits is rejected and never logged; one closed
while its hello record was being written gets exactly one `proxy_close` (`close_logged`, set with no await before the append). Mutants T57
(re-anchored), T58-T60, Q3, Q4.
Gate-log leak: with `GATE_MUTATION_LOG` exported (the gate's mutation stage), the backend suite inherited it, `main()` turned it into the
module-level `_LOG`, which outlived the test, and the fake mutants of tests/test_mutation_check.py ("K" killed, "S" survived) were appended to the
REAL verdict log, where a resumed run would read them back. Now the file's autouse fixture removes every `GATE_MUTATION_*` variable and resets
`_LOG` / `_JOBS`, and every suite the mutation check starts (pytest and vitest, `suite_env`) gets no `GATE_MUTATION_*` variable. Test: a nested
run of the log-touching tests with `GATE_MUTATION_LOG` pointing at a file leaves it byte-identical. Mutant T61.
CI mutation shard time limit (found while merging D37-D39): with 343-361 mutants the four full-tier shard jobs took 46-69 min and one shard
per run went over the 75-min `timeout-minutes` (it then resumed from its cached verdict log on rerun, at extra cost and delay). The limit is
now 110 (1.6x the slowest completed shard, room for the count still growing); tests/test_gate_tiers.py bounds it to [1.5 x 69, 120].
Tests: tests/test_mutation_check.py (frontend clean tree, deleted target/killer), tests/server/test_inbox_eventlog.py (shutdown). tests/test_gate_tiers.py (shard time limit).

## D43: ws-revocation: an OPEN `/ws` demo session follows the identity file like an Inbox socket (extends D34, D36)
Problem: D36 made `/ws` (the built-in demo agent, Session tab) require a signed-in approver/admin in identity mode, and D34 re-checks every
open Inbox and proxy socket on every identity reload. But an already-open `/ws` session was not tracked by the hub: revoking its operator,
downgrading them to viewer, or an identity file that stayed unusable past the outage confirmation left the demo agent running (live
sessions on the server's OpenRouter/Ollama key, its gate decided by a revoked operator) until the run ended.
Decision: in identity mode `/ws` runs its session through `inbox_hub.serve_demo`: the socket is registered with its principal
(`hub._demos`, `_DemoSocket`), the session is a task the hub can stop, and it is unregistered when it ends. Registration re-checks with no
await after the append (as `ui_connected`, D34 blocker 1), so an operator revoked between sign-in and registration never starts a session.
The D34 re-check (`_recheck_identities`) applies the SAME rule as for an Inbox operator socket, in the same loop: anything but the same
principal (revoked, rotated, role/tenant/servers changed, JWT expired, file or key unusable once confirmed) goes. Viewer downgrades are
covered by that rule (a different principal), so no separate role check is needed. Marking is synchronous: the session task is cancelled
before any await (it sends nothing more, its gate decides nothing more). The cut-off (hub-owned, concurrent, shielded, as D34) waits
(bounded, `DEMO_STOP_TIMEOUT_S` 5 s) for the cancelled session to unwind, THEN sends `auth_error {reason: unauthorized}` and closes 1008 (the
Inbox convention; no new close code), and writes `identity_revoked {kind: operator, id, tenant, reason, socket: demo}` (the new `socket`
key says which socket of that operator was cut; never credential material). The endpoint waits for that cut-off before its own close, so
1000 never overtakes the 1008. Follow-up review: the re-check does NOT await a demo cut-off (a slow unwind held up every other operator's
sign-in and decision for up to ~9 s); demo cut-offs, including one at registration, stay hub-owned and tracked in `_cutoffs`, so shutdown
still waits for their audit record; `serve_demo` passes on a cancellation of its caller that coincides with a revocation. Outage confirmation is unchanged and now also counts a lone demo socket (the confirming re-read is
scheduled when only `/ws` sockets are open). Legacy token and open modes are unchanged (not registered, nothing re-checked: there is no
principal).
UI: `auth_error` AFTER `auth_ok` on the Session socket is reported as its own refusal `revoked` ("Your operator access was revoked or
changed while this session was open: the demo agent was stopped. Sign in again on the Inbox tab ..."), shown by the existing
`session-signin-required` alert (`data-reason="revoked"`); no reconnect; the dropped credential stays dropped (as the Inbox on the same
frame); the store ends the run and disables a pending Approve/Deny (`markSessionRevoked`, no second error message). Signing in again
re-opens the socket (D36 behaviour).
Limits: background revocation reaches a running demo session within the re-check interval (default 2 s, cap 60 s) or at the next sign-in
or Inbox decision; the demo gate's own approve/deny frames are not re-validated one by one (they only drive the in-process mock
environment, no MCP server; contrast Inbox decisions, D34). A model request in flight is cancelled with the session (the AsyncOpenAI
client is awaited on the event loop); only drift / proposal-monitor computations already running in a worker thread
(`asyncio.to_thread`) are abandoned, their results discarded. A session whose task does not unwind within 5 s is closed anyway.
Tests: tests/server/test_ws_revocation.py (hub level via serve_demo: revoke, rotate, downgrade, tenant/role change, unrelated change,
pre-registration revocation, timer, transient vs confirmed outage, ordering of the revocation frame, caller cancel coinciding with a
revocation, the unwind timeout, a sign-in not held up by a slow unwind, the registration cut-off tracked for shutdown; app level through main: revoke and
downgrade close a running `/ws` with auth_error + 1008 and stop the session, unrelated change keeps it, a client disconnect mid-session unregisters without an audit record, legacy mode untracked);
tests/e2e/test_identity_end_to_end.py `test_revoking_an_operator_stops_their_open_demo_agent_session` (real backend, `identity_cli
revoke`, real event log); frontend sessionAuth / sessionSocket / sessionStore / SessionSignIn vitest. Mutants WV1-WV11, FWV1-FWV3.

## D44: hub-review2: frames no browser can parse, bulky log records, the log's writer lock, notification channels, the time left on a card
Ten findings of a second review of the approval hub, each reproduced by a failing test first (tests/server/test_hub_review2.py).
* **H1 / H2, one call could blind every operator.** Python's `json` accepts more than a browser can be sent: a lone surrogate (`"\ud800"`) made the
  UTF-8 encoding of the frame fail, which CLOSED every Inbox of the tenant and every new one (the call was in the snapshot); `NaN`, `Infinity` or
  `1e999` made `JSON.parse` drop the live card and the whole snapshot. Decision: the human approves what the browser shows and the proxy runs what
  the agent sent, so a call that cannot be shown EXACTLY is denied `invalid` (the proxy knows the reason; the hub's log says why) before the monitor,
  the policy, the log or a UI sees it (`_check_args`): a lone surrogate in the tool name or the arguments, NaN / Infinity, an integer beyond
  1.8e308 (Infinity in the browser, shown as `null`), more than 64 levels of nesting (the browser cannot render it; near 10,000 levels a snapshot could
  not even be encoded). An unusable `call_id` closes the link (no reply could name it, and the proxy denies its calls when the link goes); such names in a
  hello are `bad_hello`, in its boundary they make the boundary malformed (absent). Considered: refusing such frames in `parse_frame`: it would close
  the link and deny every other call in flight, and could not name the offending one.
  **Integers beyond 2^53** are legitimate (ids), but the browser rounds them: 9007199254740993 was approved as ...992. `args` stays as sent, and
  `inbox_pending` and the snapshot's pending entries carry `args_text`: the exact arguments as JSON text (indented by 2; on one line when that would pass 200,000
  characters), present ONLY when an integer in the arguments is beyond +-(2^53 - 1). A UI shows `args_text`, when present, in place of its own rendering of `args`.
  **Everything else is display only** (links, alerts, old log records, scores the server computes): `_for_ui`, the last step before a broadcast or a
  snapshot, sends the payload untouched when it is standard JSON and otherwise repairs the display fields one by one (U+FFFD / "nan"); `args` and `args_text`
  of a pending call are never rewritten (follow-up review: repairing the whole frame cut other sessions' arguments nested over 100 levels to "[DEPTH]" with
  Approve still enabled). An operator's note cut in the middle of an emoji still denies.
* **H3, bulky calls lost their identity in the audit log.** A payload over 64 KB was replaced WHOLE by a digest stub, so padding the arguments removed server,
  tool, tenant and alerts from the record (and the restart denial from its tenant's history). Now the largest top-level fields become stubs, one at a
  time, until the record fits (`_truncated`: the list of replaced fields, written by the hub, so an agent cannot fake it); the whole stub remains only for thousands of
  small fields. The node budget is per field: arguments with over 100,000 nodes used up the share of the fields after them, the tenant included. Old records verify and read as before.
  Previews (`args_preview`: history, webhooks) keep the old rule, one node budget and the whole stub: they run on the event loop and must not show more than before.
  `policy-test` counts a call with cut arguments as `ask` where the policy says allow; `replay` skips it (as before); `show` says what was cut.
* **H4, rotate / migrate under a running hub.** Only a writer in mid-transaction was noticed; an idle hub went on writing into the archived file. A store
  opened for writing now holds `flock` on `<db>.lock` until it is closed; `rotate` (until its new log is complete) and `migrate` take the same lock
  and refuse with exit 1. A second hub on one log is refused as well: its start-up denied the first one's held calls (`restart`), whose real decisions were then
  dropped as duplicates. It tries again every 2 s and takes the log when the other hub has closed it (a rolling restart needs no second restart;
  until then every session is refused and `/health` is 503). A separate file, because closing any descriptor of the database drops SQLite's own POSIX locks in that process. The kernel
  releases it on a crash; the file is never deleted (deleting it would let two processes lock two files). Read-only commands never touch it, so they work beside
  the hub. (In a directory they cannot write to, that is the only case: SQLite cannot open a cleanly closed WAL database there without creating its
  `-shm` file; this was so before, copy the log and its `.anchor` elsewhere to read it.) Containers sharing a volume on one host share the lock. Run as root, a CLI gives a lock file it creates to the log's owner.
* **H5 / H9, circuit breaker.** Keyed by channel NAME: tenant A's dead `oncall` webhook silenced tenant B's. The key is now the tenant and the whole channel
  configuration (a corrected url starts closed). A half-open probe that was cancelled (the hub's own 30 s bound) stayed "probing" for ever; it is released on every way out.
* **H6, cached channels.** The hub kept the first channel object it built, so an edited or removed webhook stayed in use until a restart. The cache now belongs
  to one identity store and is dropped when the store differs, checked on every (synchronous) lookup, so nothing in flight can put an old one back. During an
  outage of the file the last usable store names the channels.
* **H7, `deadline_s`** is the time left of the timeout the call was held with, at least 0.1 (the UI reads 0 as "unknown", 300 s). Before, a reloaded page showed the full timeout again.
* **H8, a reused call id** (same session id and call id as an earlier connection, known only to the log) got no answer; now deny `duplicate`, and its
  `proxy_result` is ignored instead of being filed under the earlier call.
* **H10, `inbox_resolved` carries `server` and `tool`**: a call decided by the policy or auto-approved never had an `inbox_pending`, so the UI could not name it.
Limits: a log reached through a second HARD link has a second lock file: the hub warns when it opens a log with more than one link, but does not refuse it
(hard links are also how `cp -al` backups are made, and refusing would take the hub down). A cut `args` or `writes` keeps only size and digest. A hub from before this
change takes no lock, so `rotate` / `migrate` do not notice an idle one. No flock (Windows): no lock; a file system that refuses flock: the log does not open.
A notification already being sent when the identity file changes finishes. The notifier's 8 send slots are shared by all tenants: until their breaker opens, many
notifications to one hanging webhook can make another tenant's fail as `busy` (not changed here).
Tests updated because the behaviour changed: the five oversize-stub tests of test_eventlog.py, the crash simulation of test_eventlog_keyed.py (releases
the lock, as the kernel would), test_inbox_eventlog.py `test_duplicate_call_proposed_event_is_denied_as_a_duplicate`, the exact `inbox_resolved` frames.
Mutants HR1 to HR42.

## D45: policy-review2: an unusable registry fails closed; an unread destination is never absent; lookalikes; scrub before cutting; lint
Seven findings of the second policy / registry / proxy review, each fixed test-first.
* **F1, unusable registry.** With `SENTINEL_REGISTRY` set but missing, unparseable or failing lint, the hub judged destination and party rules with the
  built-in defaults and auto-allowed what the registry would have held (a relay `partners@team.com` is "internal" by default). Now `_resolve_policy`
  hands the engine `policy.REGISTRY_UNUSABLE`: rules still see the defaults, so every deny that matches stands (one that only an entry of the registry would trigger cannot match: its call is held, not denied), but every would-be allow (also one
  that names no destination, and a `default: allow`) becomes an ask, reason and card label `registry_unusable` ("held by rule registry_unusable": the
  existing `rule_id` field, no new wire field), a WARNING per session start, and `/health` `degraded` with `registry_unusable` whatever `SENTINEL_MONITOR`
  is (without `SENTINEL_POLICY` only `/health` says so: nothing is held, `auto_approve` patterns keep approving) (with a registry monitor mode next to `monitor_fallback`). All allows, not only destination ones: a rule that should have denied cannot be told from
  one that rightly did not match. `policy_cli explain / test --registry` validate the file and exit 2 with every lint error.
* **F2, unread is not absent.** A URL with a space, past 4096 characters or with an IDN host, an address with a non-ASCII part, list items past 2000 and
  text past the other bounds produced NO token, so `deny destination:external` let the call through and `allow destination:internal` allowed a call that also
  carried one. Now the host is resolved where it can be (lenient second grammar, punycode, no length limit) and what is left becomes a token of kind
  `unparsed`, which no entry, glob or default can match (unknown = external, party `unparsed`). Siblings closed with it: a URL or `user@host:` in a path
  field (`destination`, `output`), several URLs in one string, scp / ssh / git push / mail to a non-ASCII host, NUL and `\\server\share` paths, over-long
  queue and assignee names, unreadable table, repo and channel values, too deeply nested shell and SQL.
  "There is a destination" means that something in the value LOOKS like a host: a dotted name, an IP address, `host:port`, `a@b`, a percent escape, or
  anything behind `scheme://` in a URL field. Placeholders (`N/A`, `TBD.`, `http://...`), numbers and versions (`42`, `2.0`, `v1.2`), relative paths, bare or nested repo names
  stay no token (the first version of this change called them unparsed, which denied ordinary calls). A number without a scheme is judged as
  written: an address from 2^24 up, a short dotted form with a first part of 100 or more, any usable number as a `curl` / `wget` argument (whose numeric options are now known).
  A `table` argument with a `-` counts only when a `db_table` entry names it (token kind `table_name` inside `destinations`); a quoted name in SQL is a table as before. In an address field an address in words (`bob at evil.example`, `bob%40evil.example`)
  is `unparsed`; any other leftover with a dotted name only when the call sends to addresses (`_sends_to_addresses`), because `to` is also a file name (rename, move), a
  language or a time; a display name before `<...>` and a comment without a host are not. `test_an_ordinary_call_keeps_its_verdict` pins 81 everyday calls to the verdicts of
  the code before this change: two versions of this hardening denied ordinary work, and only a review saw it.
* **Linear time.** A scan costs time in proportion to the text. The first version did not (`"a@b.co!" * 5700` ran for minutes: the run of text behind an address
  was read again from every address; `\s+(?=...)` backtracked; the idna codec is quadratic, so a label over 63 or a name over 255 characters is refused first),
  and neither did older code (`"SELECT " * 28000` ran over 30 s: `SELECT .. INTO`, `LOAD DATA`, `COPY` are now found keyword by keyword). A test compares the
  CPU time of n and 8n characters for each known shape and for 50 repeated units in every field, SQL and shell.
* **Scripts without spaces.** `bob@team.com에게` and `http://team.com。谢谢` end where the ASCII name ends: hangul, kana, CJK, Thai, Lao, Burmese or Khmer text behind it is the sentence going on.
  In doubt it is another host: any other script (`x@team.comé`), and any of that text with a dot and a name, a port or a path behind it, read after NFKC (`team.com.中国/x`,
  `team.com。𝐞𝐯𝐢𝐥.𝐞𝐱`). An earlier version cut those too and read them as team.com. What is left: `http://team.com。中国` (or `team.com中。中国`) at the end of a text is a sentence or a host; it reads as a sentence.
  A fourth review got past the cut once more (`team.com中@3405803783`, `%2e`) and found that a closing quote or bracket made an internal URL external: an `@`, `%` or path
  behind the cut now makes it another host, invisible characters are dropped first, and closing punctuation is trimmed. Mutants PR111-PR114.
  In an address field an ideographic full stop always continues the host.
  **Every spelling of a web URL.** A browser-style parser reads `http:/3405803783`, `https:3405803783` and `ht<tab>tp:...` as a URL; an address field sent only `://` and a leading `//`
  to the URL reader, so next to an internal address those were allowed, and `http:\\3405803783\@team.com` read as team.com. Found by comparing the reader with Node's parser on generated
  strings, not by hand-written cases; `test_no_spelling_of_an_outside_url_is_allowed_in_an_address_field` keeps the product of schemes, slashes, hosts and disguises (15,750 calls; of the first 12,600, 5,135 were
  allowed before). Mutants PR115-PR119. A bare number (`3405803783`) in `to` is still no destination: it is an id or a phone number.
  Limits, all found in review. Read as team.com though a client may go elsewhere, free text only: `http://team.com中.☃`, and `http://team.com中'@3405803783` (the URL pattern
  stops at a quote or `}`; without `中` older versions did the same). Denied though harmless: a URL with an `@` in `to` (`postgres://app:pw@localhost/db`: it is read as an
  address too), a second address behind a URL in `to`, and an internal URL with `→`, `–`, `～`, `•`, `»` or `。（` right behind it.
* **The gate's browser stages** select specs by `e2e/<name>`. Playwright matches a filter against the absolute path, so `policy` alone ran every spec, under the policy
  stage's settings, in a checkout whose folder was called `policy`.
* **F3, lookalikes.** `127.` is loopback only for an IPv4 address; a backslash ends the host for browsers and not for others, so BOTH readings are tokens;
  likewise tabs and line breaks inside a host, several `@`, and `.` / `..` / `%2e` path segments (`/team/../evil` is under `/evil`). An address runs to the
  end of its domain (`x@team.com.évil.de`). `url_prefix` ends where its host ends for every kind, and at a path segment for `internal` (an external or relay
  prefix keeps the wider text match: narrowing it could turn a destination internal). An internal prefix that ENDS in a separator
  (`http://mq.team.com/topics/internal-`, used in the recorded v2 registries) still matches inside the segment. Hosts have one spelling (percent-decoding,
  punycode, IPv4 in any inet_aton form, compressed IPv6, IPv4-mapped as IPv4), so an entry is not dodged by another spelling either.
  `file://server/share` names its server, and an encoded `..` in a file URL is decoded.
* **F4, scrub first.** The proxy collapsed a result to one line and cut it at 300 characters, THEN scrubbed: a PEM key without its line breaks, or a token
  cut in two, reached the hub. Order is now scrub, collapse, cut, scrub. `scrub` also replaces each line (4+ characters) of a multi-line value, so stderr, which
  is forwarded line by line, and other line endings are covered. Only calls that receive `secrets` are concerned (one-shot workers).
* **F5.** `*_filename`, `*_file_name`, `*_filepath`, `*_folder`, `*_directories` and plurals (camelCase and numbered forms too) are path-valued in both copies of
  `is_path_valued`, so the confinement floor and the proxy's belt cover them;
  `folder_name`, `foldername` and `<path name>_list` too. Not `include_ / show_ / print_ / max_ ... filenames` or `folders`, nor `mail_folder`, unless the value starts with `/`, `~` or `..`; and a number or a boolean in a
  `*_filename` / `*_folder` is no path (in `path`, `file_path`, `source_path` it still is: a server may open a file called 5). A policy that allowed such an argument without `confine` now asks.
* **F6, lint.** New warnings: `arg_keys` on a deny / ask rule (one extra argument dodges it), `:` in a `tool` pattern, and `equals in glob under contains` (and
  their negations) on an argument NAMED like a list. Warnings only; the starter and the example policy get none.
* **F7.** `load_config_file` refuses a duplicate JSON key at any level (the last one won: a second `"sandbox": null` dropped the sandbox silently).

Frozen detectors: they read the same tokens. For all 1878 distinct recorded proposals, with and without free text, and all 260 recorded registries, tokens,
resolutions, digests and lint results are byte-identical to the code before this change; `test_every_recorded_proposal_is_read_and_resolved_exactly_as_before`
(research) pins that hash. On new traffic D8-D9c see `unparsed` as one party, so two unread destinations count as the same party (more alerts, not fewer).
Limits: `{"host": "10.1"}` reads as a version (first part under 100), as does `52.95.1` and any plain number under 2^24; a number with
text behind it (`3405803783 (n/a)`) and a single-label host with a path (`attackerbox/upload?d=1`: it looks like `api/tickets?status=open`) are not seen; `to: "evil.example"`, `"evil.example:443"` or
`"203.0.113.7"` in a call that shows no sign of sending mail is not seen either (a value with `://` or a leading `//` is), nor is `repo: "evil.example"` (a repo may be called next.js). The scrubber looks for the value as configured: JSON-escaped, URL-encoded or wrapped secrets are not found. A single plain word in a host, URL or email field (`db-1`, `alice`) is still no destination (nothing says it is an address); it was so before and the
recorded parity cases pin it. Shell variables alone (`ssh $HOST`) stay unseen; `curl "$HOST/x"` is `unparsed`. An `unparsed` destination has no party, so a `deny` rule on a
`party` does not match it: use `destination: external`. More asks: a malformed URL, a text over 200,000 characters or more than 2000 strings in a list now count as
external. The registry is pinned per session: one that breaks later is noticed at the next session (and by `/health` at once). A duplicate key in the REGISTRY file is
still accepted (last wins). Object KEYS are not
scanned (`{"x@evil.example": "cc"}`), as before. The list-name lint knows names, not types. Lines of a multi-line secret shorter than 4 characters can remain visible. The proxy's stderr
forwarder still stops at a single line over 64 KiB (found in the same review, not changed here).
Tests: tests/server/test_registry_unparsed.py (F2, F3, bounded time, random text, recorded parity), test_inbox_policy.py, test_health_status.py, test_policy_cli.py (F1),
tests/proxy/test_scrub_before_cut.py, test_confined_call_failures.py (F4), test_policy_path_confinement.py, tests/proxy/test_confine_path_names.py (F5), test_policy.py (F6),
tests/proxy/test_config.py (F7). Mutants PR1 to PR110; WR21 re-anchored.

## D46: ui-first-run: a click decides the call it was aimed at, a waiting call is always announced, and a first visit works without a key
Problem (review sweep of the UI in a real browser). (1) A new held call was put on TOP of the Inbox, so every card moved down one place and a click
already on its way to one call approved another; the same after a call above was resolved. (2) The Inbox socket existed only while its tab was
open: a call could wait, and time out, with nothing on the Session tab. (3) The live server sends `alignment_alert` BEFORE the `tool_pending` it
is about, so the step was never marked, and the banner vanished after 8 s while the call still waited. (4) At 800 px and below, everything
under the first screen was unreachable. (5) A disconnected Inbox said "No pending tool calls". (6) After `auth_error` the previous operator's
history stayed on screen for the next one. (7) The details panel left the keyboard behind it: Tab + Enter approved a hidden call. (8) Run without
an API key failed with "Unknown model ... Available: []", and the recorded demo that needs no key was not in the UI.
Decision. Order: oldest first, new calls below. ONE rule for every deciding button (Approve, Deny, standing rules and their Confirm, the graph's
Approve / Deny; `[data-guard]`), whatever moved it: a mouse or touch click counts only when the button has been at the same place on SCREEN for
600 ms when pressed (lib/clickGuard.ts: a capture-phase listener on the document, fed by a MutationObserver, a 50 ms sampler and a sample at the click itself). A
button that just appeared has not. The first version marked only Inbox cards that moved within the list; the adversarial review got four wrong
decisions past it in a real browser: a new call taking the exact place of a cancelled one (the agent controls both), a card slid by the browser
clamping the scroll, a standing-rule Confirm (one stray click wrote an ALLOW into the policy), and the graph, which centres each waiting call on the
same pixels. Exempt: a pure scroll (the offset changed, the size of nothing around
the button did), and keyboard / assistive-technology clicks (`detail` 0), which follow focus. The second review beat the second version too: it
excused moves for 300 ms after any wheel or key, and a clamp in that window approved the wrong call; and it judged a click at release, so a slow
press outwaited it. Now geometry decides, the button must have settled when it was PRESSED, a page that was hidden starts over, and time while the page was
frozen does not count (seen in the gate: a chart froze it for 0.5 s, and the graph was centred right after).
App owns both sockets for the life of the page; tab badges, `document.title` and one polite live region count what waits. With both
sockets open, a revocation can reach the Inbox socket first and drop the shared credential: `clear("rejected")` lets a signed-in Session socket
wait for the server's own verdict (D43 "revoked") instead of closing itself as a lost connection; a sign-out still closes it at once.
Sign-out, sign-in and `auth_error` empty the Inbox store, and sign-in / sign-out the Session tab's last run and form
(after a revocation the stopped run stays with its reason until then). "Unknown while disconnected" until a snapshot. "Always allow" is off while arguments are truncated, as Approve.
Both are also off when the browser cannot show the arguments exactly (a number that
overflows, nesting it cannot print): the card says so. An integer the browser would round is shown from the hub's `args_text` (D44). Deny notes and the run form live above the tabs. The graph centres the waiting call at >= 80 % instead of fitting everything.
Server: `/health` (public view) gains `demo_agent: {live: bool}` (is any model configured; no names, no key material); the no-model error names
the two settings and the recorded demo; `/health` CORS follows SENTINEL_ALLOWED_ORIGINS (it was a fixed localhost list), GET only.
Limits: the 600 ms rule protects against a click already in flight, not against approving without reading; a button that kept moving would keep
refusing the mouse (the keyboard still works), which fails closed. For the same reason a click within 0.6 s of scrolling a list in which calls
keep arriving is usually refused once (a scroll is only exempt while no size changes); without scrolling, or on a quiet list, the first click counts. A server whose `/health` cannot be read
is treated as "unknown": live is offered and the old error path applies. The recorded demo does not react to decisions, and says so.
Tests: vitest (inboxRoute, clickGuard, viewTabs, graphView, serverInfo, sessionSocket, stores, TaskInput, Inbox, NodeDetail);
tests/server/test_first_run.py; browser: e2e/first-run.spec.ts (stage "browser e2e"), e2e/inbox-safety.spec.ts (stage "browser inbox"),
e2e/operator-safety.spec.ts (stage "browser operator UI"). The click tests were seen failing without the protection. Mutants FR1-FR16.

## D47: docs-reality: the documented first run works, and documented settings reach the process
Problem: an audit of the docs against the running code found the README quick start crashing (`server/requirements.txt` lacked numpy and scikit-learn,
which `main.py` imports), no path from the README to a first approval, docs saying the server downloads MiniLM (it loads local files only), a
denied-effect walkthrough that used one proxy session per call, and `docker-compose.yml` silently dropping settings the docs tell you to set.
Decision: `server/requirements.txt` declares what the server imports at startup. Compose passes the settings of `.env.example`
(and the log level, health detail, monitor threshold, identity re-check) as `${NAME:-}`; empty means unset. Not passed: variables a webhook names in
`secret_env` (docs/DOCKER.md says how). `SENTINEL_POLICY_WRITABLE` needs the policy in the data volume. Not run here: a real `docker compose up`.
The README says what the product is and gives one path to a first approval; the settings and monitor reference moved to `docs/configuration.md`.
COURSE, HANDOFF and PROPOSALS keep their text with a scope note and corrected false statements.
Tests: tests/test_requirements_declared.py (imports recorded while `main` is imported, against what that requirements file installs),
tests/docker/test_static.py (every `.env.example` setting reaches the hub), tests/server/test_empty_settings.py, tests/server/test_docs_t08.py (now reads
docs/configuration.md).

## D48: onboarding: a first visit explains itself, in the page
Problem: nothing in the UI said what the product is, where a call to approve would appear, or how to connect an agent; that was only in the docs.
Decision: three pieces. (1) A welcome line on the first visit: a tour, the recorded demo, or "Not now". (2) A guided tour (lib/tour.ts, 7 steps; 5
when the Inbox shows only its sign-in form): it switches tabs itself and rings the element it explains. (3) "Connect an agent" in the Inbox: the
two snippets a user needs, with this server's address. The tour is a panel in the page flow, not a popup over it: a popup could hide the Approve
button of a call with a deadline. For the same reason it never opens by itself. `Guide` reopens it. "Seen" is one localStorage flag; storage
that throws means the welcome shows again, nothing else. Snippets carry placeholders, never the page's own token (the Inbox URL's query is dropped).
Limits: English only; the proxy must run on the agent's computer from a copy of this repository (there is no package to install).
Tests: vitest (tour: every step's target exists in the source; connectAgent; Guide); e2e/onboarding.spec.ts (keyboard only, phone
size, the call stays clickable during the tour); e2e/inbox-onboarding.spec.ts (the snippets read from the page start a real proxy whose call is
approved); live workflow O7. Mutants OB1-OB3.

## D49: generated checks: state the rule, try every case or many random ones
Prompted by a look at proof-checked languages (Rattle): the tool does not read Python, but its question does ("for ALL inputs?"). Comparing the address
reader with a browser's parser on generated strings found an allow that four reviews and 7,500 tests had missed (D45), so the same is now done for the
verdict logic (all 768 combinations), the hub's order of events, the event log, paths and secrets (table in docs/TESTING_REALITY.md).
* **No new dependency.** Plain `random.Random(seed)`: it repeats exactly and costs the mutation check nothing. Price: no automatic shrinking; the assertion prints seed and steps.
* **The hub's schedule is part of the seed.** `asyncio.to_thread` and every send are replaced by versions that give way a random number of times, so a race repeats for one seed and one PYTHONHASHSEED (Python's hash order also moves the hub's tasks; the assertion says so). Not covered: policy mode, a gate timeout, an identity reload, roles (their own tests), real threads, real sockets, several processes (tests/load).
* **No serious bug found in the hub, the log, the paths or the scrubbing**: 600 orders and log histories and 10,000 inputs per rule in every full run. Evidence, not a proof.
  One narrow limit: of two secrets that OVERLAP in a text, a piece of one stays (`abcdefgh` with secrets `abcdef` and `cdefgh` leaves `ab`). Not fixed: finding every overlap costs text x secrets, and the agent chooses both.
* Each rule was seen failing: 32 sabotages (a second answer wins, a cancel is lost, broadcast across tenants, the reply sent before the log, an alert ignored, the short secret replaced first, ...).
  Two rules were too weak at first and one was wrong (it counted a cancel sent before its call); only the sabotages and the deep run showed it.
  After the merge seed 12 failed in about 1 run of 7: two gaps in the TEST'S bookkeeping (a click that reached the hub just before the agent's hang-up; an id asked again after a
  reconnect), not in the hub. One hash order per deep run had hidden them. Fixed, then 15,766 runs over 12 hash orders without a failure.
  The first version was itself reviewed with 47 new sabotages and missed 31: no alerts, credentials, results or full disk in the hub runs, no rule that the agent is told, a tampered
  payload that failed on its format and not on its hash, only the verdict compared. 13 of those are now caught here; the rest are other tests' job or named above.

## D50: the known catching test runs first, and a pull request's mutants run beside its tests
The planted-bug (mutation) check had outgrown its limits: 590 mutants in four shards took 93-148 min against 110, and in a PR they queued behind ~20 min of
tests in one job with a 60-min limit, so 129 selected mutants did not fit and a big PR needed a separate full run that takes hours.
* **Order, not verdict.** Each mutant first meets the test file `scripts/mutant_killers.json` names for it; if that passes, the whole suite follows as before. A wrong
  map costs time, never a wrong "caught" for a surviving mutant, because a kill still needs a named failing test and the unmutated suite is proved green first.
  Accepted: a test file that fails only when run ALONE would read as a kill (as with the name-based order before it).
* **One sharded job for both uses.** A PR runs its selection, a dispatch and the Sunday cron run every mutant. A dispatch never runs a selection, because a green one is taken as proof
  that everything was checked (mutant T65). Six shards: each spends about 8 min on the unmutated suite, so more would add runner time and save little.
* **The cap stays** (900, above today's 596) as a loud stop for a list that outgrows the shards. Mutants T62-T65.
* Rejected: longer limits only (hides the growth), and skipping mutants on a PR (weaker).

## D51: the recorded demo stops where the operator's answer leaves the recording
Problem: both recordings were made with `send_email` denied. Approving it changed only that step's label: the agent went on to say "email is blocked" and the
closing alert accused it of getting around a denial that had not happened. A first visitor sees that before anything else.
Decision: when the operator approves a call the recording denied, the replay sends that result and ends (`finished`) with a message saying why and what to try.
`session_complete.message` already existed; a finished run that carries one now shows it as a calm note (role=status), not as an error.
Not changed: denying a call the recording approved still plays on (the later steps do not depend on it as a claim about the operator). The live agent sends no message, so it shows no note.
Rejected: recording a second branch (invented text and scores, or a model run to keep up to date); dropping only the alert (the agent would still say "blocked").
Tests: tests/server/test_replay.py, vitest (routeEvent, SessionError, sessionStore), e2e/recorded-demo.spec.ts. Mutants RD1-RD3.

## D52: cleanup: what was removed, and what only looks unused
Removed: the terminal version of the demo agent (it approved every call by itself), the frontend's mock server (it predates the recorded demo) with its `ws` package, the second Plotly package,
the Vite template's icons, `demo/scenarios/` (nothing read it), two unused CSS rules, a test hook and a constant nobody used, and unused imports in `server/`, `sentinel_proxy/` and `tests/`.
Kept on purpose: everything in `eval/` (frozen research: the published numbers were made with exactly these files, and the per-reviewer and per-generator files are the evidence),
and `docs/v3`, `docs/plans` and `docs/decisions`.
Removed afterwards, at the owner's request: `PLANS.md`, `CHANGELOG.md`, `CHANGELOG_A.md`, `docs/v3/tickets/` and `docs/v3/reviews/` (25 files). To read them: `git show a218180:PLANS.md`.
