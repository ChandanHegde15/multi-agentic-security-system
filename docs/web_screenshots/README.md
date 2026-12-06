# Web Application Screenshots

Genuine screenshots captured directly from the running React + Vite frontend (`http://127.0.0.1:5173`) connected to the FastAPI backend (`http://127.0.0.1:8000`) via headless Google Chrome. Every screenshot shows live output produced by the existing five-agent pipeline and the local `qwen2.5:7b` Ollama model where applicable.

## Screenshot Inventory

| File | View / Stage Represented | Context & What It Demonstrates |
|---|---|---|
| [`01_scan_form.png`](./01_scan_form.png) | Scan Input Form | Landing view showing backend status (`API Online`), local Evidence Store index count (`full`, 111,380 records), local Ollama readiness (`qwen2.5:7b`), aggregate KPI cards, and input tabs (`Files / ZIP`, `GitHub URL`, `Paste Snippet`). |
| [`02_live_scan_progress.png`](./02_live_scan_progress.png) | Live Scan Progress | Real-time polling during an `LLM-U` (`qwen2.5:7b`) scan on the `Demo Mixed Project` (`requirements.txt` + `package.json`), showing completed stages (`Agent 1`, `Agent 2`), active `Agent 3` spinner, pending stages, and the **Scan Configuration & Details** card in progress. |
| [`03_results_table.png`](./03_results_table.png) | Results Overview & Scan Configuration | Completed `R0` (`snapshot`) scan showing **Scan Configuration & Details** (`Recommender Mode`, `Registry Mode`, `Evidence Store`, `Scan Time`), **Print Report** / **Export JSON Report** controls, and the full 7-package **Results Overview** table. |
| [`04_agent1_extraction.png`](./04_agent1_extraction.png) | Agent 1 — Dependency Extraction | Extracted dependencies (`stage_version: agent1/0.1`), normalized names, source files, version constraints, and deterministic intake rule explanations. |
| [`05_agent2_registry.png`](./05_agent2_registry.png) | Agent 2 — Evidence Collection | Per-package registry statuses (`found`, `not_found`, `security_placeholder`, `lookup_error`, `invalid_response`) and evidence store matches/notices. |
| [`06_agent3_risk.png`](./06_agent3_risk.png) | Agent 3 — Risk Assessment | Side-by-side comparison of v2 per-family risk findings (`typosquat_listed`, `registry_security_hold`, `vulnerable`, `unknown`) and the frozen v1 baseline score. |
| [`07_agent4_recommendation.png`](./07_agent4_recommendation.png) | Agent 4 — Recommendation & Remediation | Recommended actions (`replace -> string-width`, `remove`, `abstain`), backend indicator (`rules`), and rule rationales. |
| [`08_agent5_verification.png`](./08_agent5_verification.png) | Agent 5 — Verification | Independent deterministic verdicts (`Verified (accept)` / `Needs Review (abstain)`) and rule IDs (`a5.verdict.*`) across all scanned packages. |
| [`09_rejected_agent5_verification.png`](./09_rejected_agent5_verification.png) | Rejected Recommendation with Agent 5 Checks | Genuine `LLM-U` (`ollama/qwen2.5:7b`) run on `strign-width`: Agent 4 proposed `investigate` citing `is_typosquat_of` with `0 evidence ID(s)`, and Agent 5's deterministic gate **rejected** it (`claims_supported = fail`, verdict `Rejected (reject)`). |

## Capture Notes

- Captured against local servers (`127.0.0.1:8000` and `127.0.0.1:5173`) using headless Google Chrome (`1440x900`).
- Demo inputs use test fixtures (`requirements.txt`, `package.json`); no uploaded packages were installed or executed, and no private dataset records or credentials appear in the captures.
