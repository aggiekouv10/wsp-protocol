# WSP Engineering Toolchain Selection & 20-Repository Catalog Evaluation

**Prepared:** December 4, 2026  
**Scope:** Engineering toolchain governance for WSP Phase 0 and Phase 1+ (evaluating the 20 repositories from the Gemini 4 Neon catalog plus `Graphify-Labs/graphify`, per `WSP_MASTER_BUILD_PROMPT.md` Section 3).  
**Lockfile:** [`engineering/tooling-lock.json`](./tooling-lock.json)

---

## 1. Governance & Boundary Rules

1. **Strict Separation of Engineering Environment vs. WSP Data Plane:**
   - None of the repositories below is a runtime dependency of the WSP wire codec (`sdk/ts/wsp-codec.mjs`), native Rust engine (`src/`), or browser SDK.
   - The WSP data plane MUST operate deterministically without any LLM service, agent orchestrator, or external MCP server.
2. **Smallest Coherent Set Principle:**
   - Default execution host: the coding host already available in the authorized workspace (Antigravity with native subagent delegation and sandboxing).
   - Do **not** layer multiple orchestration frameworks (`adk-python`, `genkit`, `ax`) before a bounded orchestration exercise demonstrates an actual gap in the host.
3. **Claims & Verification Discipline:**
   - Repository identities and stated purposes reflect primary GitHub documentation checked December 4, 2026 (`WSP_MASTER_BUILD_PROMPT.md` Section 3).
   - Presence in the catalog does **not** authorize scripts, cloud deployments, credentials, or network destinations, nor does it treat all 21 repositories as a single officially supported Google product suite.
   - Remote repositories not fetched into this offline Phase 0 workspace are explicitly marked `"unpinned_not_fetched_phase0"` in `tooling-lock.json` rather than fabricating commit SHAs or licenses; commit pinning and license verification are mandatory before installing any deferred repository.

---

## 2. Summary Classification Matrix (20 Catalog Repos + Graphify)

| # | Repository | Classification | Support / Stability Status | WSP Scope & Boundary |
| --- | --- | --- | --- | --- |
| 1 | [google-gemini/gemini-cli](https://github.com/google-gemini/gemini-cli) | **Reference Only** | Active; narrower CLI role (README directs contemporary individual/Gemini 4 workflows to Antigravity) | Optional terminal host only if needed outside Antigravity; not required in Phase 0. |
| 2 | [google/agents-cli](https://github.com/google/agents-cli) | **Defer to Phase 1+ (Conditional)** | Active (supersedes archived `agent-starter-pack`) | Conditional Google Cloud deployment tooling only if GCP agent hosting is selected; does not dictate WSP hosting. |
| 3 | [google-gemini/gemini-api-cli](https://github.com/google-gemini/gemini-api-cli) | **Defer to Phase 1+ (Conditional)** | Experimental | Optional provider automation/evaluation CLI; strictly outside WSP data plane. |
| 4 | [google-gemini/cookbook](https://github.com/google-gemini/cookbook) | **Reference Only** | Active examples | Reference documentation for live Gemini provider adapters in Phase 1+; review and adapt manually. |
| 5 | [addyosmani/agent-skills](https://github.com/addyosmani/agent-skills) | **Adopt Now (Phase 0)** | Active community skills | Adopt focused workflow discipline subset (spec, interface design, review, debugging, verification); WSP constraints govern. |
| 6 | [google/skills](https://github.com/google/skills) | **Defer to Phase 1+ (Conditional)** | Active collection | Enable only individual skills matching selected Google services; never bulk-install by default. |
| 7 | [google-gemini/gemini-skills](https://github.com/google-gemini/gemini-skills) | **Defer to Phase 1+ (Conditional)** | Community/provider skills | Use only when integrating a real Gemini provider backend; no protocol dependency. |
| 8 | [google-labs-code/stitch-skills](https://github.com/google-labs-code/stitch-skills) | **Defer to Phase 1+ (Conditional)** | Experimental design workflow | Optional later demo/docs UI styling assistance; zero protocol or security authority. |
| 9 | [google/adk-python](https://github.com/google/adk-python) | **Defer to Phase 1+ (Conditional)** | Active Python SDK | First candidate ONLY if a custom Python coordinator is needed beyond the host, gated on the bounded orchestration exercise. |
| 10 | [google/adk-recipes](https://github.com/google/adk-recipes) | **Reference Only** | Reference patterns | Inspect individual patterns manually before adopting; no blanket installation. |
| 11 | [GoogleCloudPlatform/agent-starter-pack](https://github.com/GoogleCloudPlatform/agent-starter-pack) | **Skip / Deprecated** | **Archived & Unmaintained** (superseded by `google/agents-cli`) | Do NOT adopt for new work. Historical reference only. |
| 12 | [genkit-ai/genkit](https://github.com/genkit-ai/genkit) | **Defer to Phase 1+ (Conditional)** | Active AI framework | Optional TypeScript agent control-plane candidate; avoid overlapping orchestration stacks with `adk-python`. |
| 13 | [google/ax](https://github.com/google/ax) | **Skip / Deprecated** *(Experimental/Breaking — Defer if Stabilized)* | **Experimental / Heavy Dev — Breaking Changes Likely** | Excluded from Phase 0 due to README breaking-change warnings; re-evaluate only after API stability for distributed jobs. |
| 14 | [a2aproject/A2A](https://github.com/a2aproject/A2A) | **Defer to Phase 1+ (Conditional)** | Active open protocol | Target for a versioned optional Phase 1+ WSP agent-interoperability adapter preserving external semantics & auth. |
| 15 | [google/agentmesh](https://github.com/google/agentmesh) | **Defer to Phase 1+ (Conditional)** | Experimental/reference mesh | Later private-mesh discovery/identity experiment; never require private-mesh enrollment for public websites. |
| 16 | [google/elephant-goldfish-model](https://github.com/google/elephant-goldfish-model) | **Adopt Now (Phase 0)** | Active review pattern/plugin | Adopt the **fresh-context review principle** now (author vs. independent reviewer with spec + evidence only); plugin optional. |
| 17 | [ChromeDevTools/chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp) | **Adopt Now (Phase 0)** | Active MCP tooling | Use for debugging the MV3 Chromium prototype (`chromium-prototype/`), console/trace inspection, and visible checks; does NOT implement a browser protocol. |
| 18 | [googleapis/mcp-toolbox](https://github.com/googleapis/mcp-toolbox) | **Defer to Phase 1+ (Conditional)** | Active DB MCP server | Optional scoped dev-DB access (e.g., Phase 1 PostgreSQL adapter); public WSP APIs enforce their own authorization. |
| 19 | [google/langextract](https://github.com/google/langextract) | **Reference Only** | Active extraction library | Optional source-grounded requirements indexing aid; manually verify every normative rule; NEVER use as a wire parser. |
| 20 | [google/mantis](https://github.com/google/mantis) | **Defer to Phase 1+ (Conditional)** | Advisory/unverified PR Action | Optional isolated advisory security scanning only; README warns PR Action is not end-to-end verified and MUST NOT gate merges. |
| 21 | [Graphify-Labs/graphify](https://github.com/Graphify-Labs/graphify) | **Adopt Now (Phase 0)** | **Installed Locally** (`graphify.exe` in Python 3.12 Scripts) | Local engineering-time AST knowledge-graph context reduction for codebase navigation; zero WSP runtime coupling and trivially removable. |

---

## 3. Detailed Adoption Rationale by Bucket

### 3.1 Adopt Now (Phase 0) — 4 Tools/Disciplines
1. **`Graphify-Labs/graphify`** *(locally installed)*: Already present in the local Python 3.12 environment (`graphify.exe`). Reduces token/context overhead during large codebase navigation via AST knowledge graphs without touching WSP wire semantics or runtime dependencies.
2. **`google/elephant-goldfish-model`** *(review discipline adopted; plugin optional)*: Directly enforces WSP's core quality gate — separating context-rich implementation from fresh-context independent review where reviewers evaluate the contract, code, and test evidence rather than the author's narrative.
3. **`ChromeDevTools/chrome-devtools-mcp`**: Directly supports live verification and trace inspection of the `chromium-prototype/` MV3 DevTools extension and local bridge dashboard (`http://127.0.0.1:8080`). Strictly bounded to developer verification — never presented as native browser protocol support.
4. **`addyosmani/agent-skills`** *(curated subset only)*: Provides structured specification, interface-review, and debugging checklists applied strictly under WSP's frozen contract and workspace permissions.

### 3.2 Defer to Phase 1+ (Conditional) — 11 Repositories
- **Orchestration & App Frameworks (`google/adk-python`, `genkit-ai/genkit`):** Deferred until the native coding host is shown insufficient via the bounded orchestration exercise (dispatch 2 non-overlapping tasks, cancel 1, restart coordinator, recover state, run separate review, record cost). At most **one** primary orchestrator may be selected.
- **Agent Interoperability & Mesh (`a2aproject/A2A`, `google/agentmesh`):** Target Phase 1+ optional adapters once Phase 0 core wire/sync/action semantics pass the Go/No-Go gate.
- **Provider & Deployment Tooling (`google/agents-cli`, `google-gemini/gemini-api-cli`, `google/skills`, `google-gemini/gemini-skills`, `google-labs-code/stitch-skills`, `googleapis/mcp-toolbox`):** Strictly conditional on choosing a real LLM provider, PostgreSQL dev workflow, or GCP deployment target in Phase 1+.
- **Advisory Security (`google/mantis`):** Deferred to isolated Phase 1+ security audits; must never act as an automated merge gate due to unverified PR Action status.

### 3.3 Reference Only — 4 Repositories
- `google-gemini/gemini-cli`, `google-gemini/cookbook`, `google/adk-recipes`, `google/langextract`: Consulted as documentation or manually adapted examples only; no automatic installation or data-plane integration.

### 3.4 Skip / Deprecated — 2 Repositories
- **`GoogleCloudPlatform/agent-starter-pack`:** Archived and explicitly unmaintained (superseded by `google/agents-cli`). Excluded from all new work.
- **`google/ax`:** Marked experimental with heavy active development and likely breaking changes in its README. Excluded from Phase 0 stability; revisit only if a stable release emerges and distributed sandboxed orchestration is actually required.

---

## 4. Orchestration Evaluation Gate (Required Before Adopting Any Orchestrator)

Before promoting `adk-python`, `genkit`, or `ax` out of deferred status, run the standardized bounded exercise from `WSP_MASTER_BUILD_PROMPT.md` Section 3:
1. Dispatch two non-overlapping implementation tasks.
2. Cancel one task cleanly without corrupting the sibling task.
3. Restart the coordinator process and recover durable task state.
4. Obtain a fresh-context independent review of the surviving task.
5. Record measured model/tool usage, failure modes, isolation guarantees, and integration cost.
