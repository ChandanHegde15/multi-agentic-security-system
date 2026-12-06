# Web Demo Pack

This directory contains four ready-to-use, non-executable demo inputs derived directly from the repository fixtures in [`tests/fixtures/agent2/upload/`](../../tests/fixtures/agent2/upload/) and the supported pasted-command format. **No packages from these files are ever installed or executed.**

## Included Demo Inputs

| Demo File | Input Mode in UI | Recommended Settings | What It Demonstrates |
|---|---|---|---|
| [`requirements.txt`](./requirements.txt) | **Files / ZIP** | Recommender: `R0` (or `LLM-U` / `LLM-G`), Registry: `Snapshot` | Mixed PyPI manifest: known vulnerable pin (`requests==2.31.0`), nonexistent/hallucinated package (`reqeusts-hallucinated`), compromised release (`compromised-lib==1.2.0`), unpinned packages (`PyYAML>=6`, `numpy`), and non-registry VCS entry (`gitpkg`). |
| [`package.json`](./package.json) | **Files / ZIP** | Recommender: `R0` (or `LLM-U` / `LLM-G`), Registry: `Snapshot` | Mixed npm manifest: safe references (`lodash`, `@types/node`, `string-width`), listed typosquat (`strign-width`), malicious package (`evil-pkg`), removed/not-found package (`gone-pkg`), and local file dependency (`local-thing`). |
| [`app.py`](./app.py) | **Files / ZIP** | Recommender: `R0`, Registry: `Snapshot` | Python AST import extraction without executing code: resolves `requests` and `yaml` (`PyYAML`) while flagging an unmapped/unresolved import (`totally_made_up_mod`). |
| [`pasted_commands.md`](./pasted_commands.md) | **Paste Snippet** | Recommender: `R0`, Registry: `Off` or `Snapshot` | Prompted shell install command extraction using the required `$ ` prefix (`$ pip install reqeusts`, `$ npm install strign-width`, `$ pip install requests`, `$ pip install flask-authentication-ultra`). |

## How to Use for Evaluation

1. Start the FastAPI backend (`127.0.0.1:8000`) and React + Vite frontend (`127.0.0.1:5173`).
2. To test **manifest or code uploads**, select **Files / ZIP** in the left panel, drop `requirements.txt`, `package.json`, and/or `app.py` from `docs/demo_pack/` (or upload them individually), choose `R0` and `Snapshot`, and click **Start Dependency Analysis**.
3. To test **pasted install commands**, switch to **Paste Snippet**, paste the contents of [`pasted_commands.md`](./pasted_commands.md) (keeping the leading `$ ` on each line), and click **Start Dependency Analysis**.
4. To compare **AI recommendations vs. Agent 5 deterministic verification**, re-run `package.json` or `requirements.txt` with `LLM-U` or `LLM-G` while Ollama (`qwen2.5:7b`) is running, then click any row in **Results Overview** to inspect Agent 4's rationale alongside Agent 5's 10 deterministic verification checks.
