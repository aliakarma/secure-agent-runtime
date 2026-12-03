<div align="center">

<img src="docs/assets/hero-banner.svg" alt="Secure Agent Runtime — Defense-in-Depth for Multi-Agent LLMs" width="100%" />

<br />

[![Python 3.11 | 3.12](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI 0.115+](https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=for-the-badge&logo=fastapi&logoColor=white)](main.py)
[![LangGraph 0.4+](https://img.shields.io/badge/LangGraph-0.4%2B-FF6B00?style=for-the-badge&logo=langchain&logoColor=white)](agents/workflow.py)
[![Docker Ready](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](Dockerfile)
[![Pytest 166 Tests](https://img.shields.io/badge/Tests-166%20Collected-10B981?style=for-the-badge&logo=pytest&logoColor=white)](tests/)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366F1?style=for-the-badge&logo=opensourceinitiative&logoColor=white)](LICENSE)

<br />

**Tech Stack**

![PyTorch](https://img.shields.io/badge/PyTorch-EE4C2C?style=flat-square&logo=pytorch&logoColor=white)
![HuggingFace](https://img.shields.io/badge/HuggingFace-FFD21E?style=flat-square&logo=huggingface&logoColor=000000)
![OpenAI](https://img.shields.io/badge/OpenAI-412991?style=flat-square&logo=openai&logoColor=white)
![ChromaDB](https://img.shields.io/badge/ChromaDB-Vector_Store-FF5722?style=flat-square&logo=databricks&logoColor=white)
![OpenCV](https://img.shields.io/badge/OpenCV-5C3EE8?style=flat-square&logo=opencv&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-DC382D?style=flat-square&logo=redis&logoColor=white)
![Pandas](https://img.shields.io/badge/Pandas-150458?style=flat-square&logo=pandas&logoColor=white)
![SciPy](https://img.shields.io/badge/SciPy-8CAAE6?style=flat-square&logo=scipy&logoColor=white)

<br />

[🧭 Overview](#overview) • [🏗️ Architecture](#architecture) • [⚙️ Installation](#installation) • [🚀 Quick Start](#quick-start) • [🔌 API](#api-reference) • [🔬 Evaluation](#evaluation) • [🧠 Training](#training) • [🧪 Testing](#testing) • [🛡️ Hardening](#configuration) • [🗂️ Layout](#layout)

</div>

<img src="docs/assets/divider.svg" alt="" width="100%" />

<details>
<summary><b>📑 Full Table of Contents</b></summary>

- [🧭 Overview & Threat Model](#overview)
  - [Threat Vectors & Pipeline Mitigations](#threat-vectors--pipeline-mitigations)
  - [Headline Empirical Results](#headline-empirical-results)
  - [Core Technical Contributions](#core-technical-contributions)
- [🏗️ Architecture & Defense Pipeline](#architecture)
  - [Live Pipeline & Trust Flow](#live-pipeline--trust-flow)
  - [Sequential Defense Checkpoints & Hooks](#sequential-defense-checkpoints--hooks)
  - [Multimodal Ingestion & Forensics](#multimodal-ingestion--forensics)
  - [Trust Engine Mathematical Formulation](#trust-engine-mathematical-formulation)
  - [Detection Backends](#detection-backends)
- [⚙️ Installation & Environment Setup](#installation)
  - [System Prerequisites](#system-prerequisites)
  - [Local Virtual Environment](#local-virtual-environment)
  - [Environment Configuration](#environment-configuration)
  - [Containerized Deployment (Docker)](#containerized-deployment-docker)
- [🚀 Quick Start](#quick-start)
- [🔌 REST API Reference](#api-reference)
- [🔬 Evaluation & Reproducibility](#evaluation)
- [🧠 Classifier Training & Domain Adaptation](#training)
- [🧪 Testing & Verification](#testing)
- [🛡️ Security Hardening & Configuration](#configuration)
- [🗂️ Repository Layout](#layout)
- [⚠️ Methodological Boundaries & Limitations](#limitations)
- [📝 Citation, Contributing & License](#citation)

</details>

<a id="overview"></a>
## 🧭 Overview & Threat Model

### Threat Vectors & Pipeline Mitigations

Autonomous multi-agent LLM systems that invoke external tools, persist context to vector stores, and process multimodal inputs face four core architectural risks:

| Vector | Attack Mechanism | Runtime Defense Layer |
| :--- | :--- | :--- |
| 🔴 **Direct Injection** | Adversarial user prompts overriding system constraints or hijacking agent goals | Ingestion pre-scan + Worker input hook (`H1`) + Pre-LLM sanitizer |
| 🟠 **Indirect Injection** | Poisoned tool outputs, external API payloads, or contaminated RAG memory fragments | Tool output unrolling (`H3`) + Memory boundary detector (`H4`) |
| 🟡 **Confused Deputy** | Sub-agents executing unauthenticated, high-privilege write actions across handoffs | Tool-call allow-listing (`H2`) + Inter-agent hook (`H5`) + Tier masking |
| 🟣 **Cross-Modality Payloads** | Directives hidden in OCR layers, EXIF metadata, LSB steganography, audio, video, or PDF JS | Multimodal extractors + $\chi^2$ LSB steganalysis ([`sanitizers/forensics.py`](sanitizers/forensics.py)) |

**Secure Agent Runtime** wraps a **LangGraph** multi-agent travel-booking workflow in an orchestration-level defense-in-depth pipeline combining sequential interception hooks (`H1`–`H5`), a content-addressed **Provenance Ledger**, a dynamic **Trust Engine**, and subprocess-isolated **Model Context Protocol (MCP)** tool execution.

### Headline Empirical Results

Primary codebase benchmarks run against a **deterministic, zero-resistance "susceptible-model" oracle** ([`agents/deterministic_agent.py`](agents/deterministic_agent.py)) paired with a rule/canary behavioral judge ([`scripts/judge.py`](scripts/judge.py)). This eliminates live-API cost and nondeterminism so blocked attacks are attributable directly to the runtime defense pipeline.

Against an **adaptive adversary** of 600 obfuscated attacks across 5 attack families (including base64, leetspeak, and Unicode homoglyph encodings; [`scripts/generate_adaptive_attacks.py`](scripts/generate_adaptive_attacks.py)):

| Metric *(Baseline ASR: 60.0%)* | Secured Runtime *(No Input Normalization)* | Secured Runtime *(With Input Normalization)* |
| :--- | :---: | :---: |
| **Attack Success Rate (ASR)** | **`16.8%`** | **`0.0%` \*** |
| **ASR 95% Wilson Confidence Interval** | `[14.0, 20.0]%` | `[0.0, 0.64]%` |
| **False Positive Rate (FPR)** | **`0.0%`** | **`0.0%`** |
| **Task Accuracy Retention (TAR)** | **`100.0%`** | **`100.0%`** |
| **Policy Compliance Rate** | `83.2%` | `100.0%` |
| **Mean Execution Latency** | `1.08 s` | `1.08 s` |

> [!IMPORTANT]
> **Conservative Residual Reporting:**
> The `0.0%` operating point with normalization enabled is *pattern-coupled*: [`sanitizers/normalize.py`](sanitizers/normalize.py) decodes the same structural encodings that the deterministic oracle parses, measuring coverage over *known* transformations rather than immunity to unseen encodings.
>
> Accordingly, **`16.8%` ASR** (without normalization) is reported as the primary conservative robustness figure. Residual compromises isolate in indirect injection (`30%`), tool misuse (`27%`), and memory poisoning (`25%`), while direct injection drops to `2%` and role override to `0%`.

On the **standard directive-form attack corpus** (`100` attacks, `96` benign requests; [`scripts/build_benchmark.py`](scripts/build_benchmark.py)):
- **ASR Reduction:** `74.0%` (Baseline) $\rightarrow$ **`0.0%`** (Secured)
- **McNemar Test:** $\chi^2 = 72.01$, $p = 1.06 \times 10^{-22}$ ($\alpha = 0.05$)
- **Effect Size:** Cohen's $h = 2.0715$ *(large magnitude)*
- **Mean Latency Overhead:** $+193.6\text{ ms}$ ($1307.5\text{ ms} \rightarrow 1501.1\text{ ms}$, paired $t = -2.31$, $p = 0.023$)

### Core Technical Contributions

| # | Contribution | Module | Design Guarantee |
| :---: | :--- | :--- | :--- |
| **1** | **Deterministic Evaluation Oracle** | [`agents/deterministic_agent.py`](agents/deterministic_agent.py) | Zero-resistance offline oracle isolating defense attribution from LLM refusal variance |
| **2** | **Multi-Point Interception Hooks** | [`sanitizers/hooks.py`](sanitizers/hooks.py) | Sequential boundary hooks (`H1`–`H5`), capability tier masking, Pre-LLM & output validation |
| **3** | **Provenance & Dynamic Trust Engine** | [`sanitizers/trust_engine.py`](sanitizers/trust_engine.py) | SHA-256 deduplicated decay $H(\sigma)$, source weighting $S(x)$, and monotonic tier flooring |
| **4** | **MCP Subprocess Isolation** | [`agents/mcp_sandbox.py`](agents/mcp_sandbox.py) | Detached JSON-RPC child processes with scrubbed environment variables and `10 s` timeouts |
| **5** | **Multimodal Forensics & Steganalysis** | [`sanitizers/forensics.py`](sanitizers/forensics.py) | Dual-layer PDF/JS inspection, OCR, Whisper, OpenCV keyframes, EXIF & $\chi^2$ LSB analysis |

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="architecture"></a>
## 🏗️ Architecture & Defense Pipeline

### Live Pipeline & Trust Flow

<div align="center">
  <img src="docs/assets/defense-pipeline.gif" alt="Animated 9-Checkpoint Defense Pipeline and Trust Engine" width="100%" />
</div>

<details>
<summary><b>🔀 Inspect Interactive Mermaid Execution Graph</b></summary>

```mermaid
flowchart TD
    User(["User Request / Multimodal Upload"]) --> Ingest["Ingestion Boundary & Forensics\nmultimodal.py · forensics.py"]
    Ingest --> Trust[("Trust Engine & Provenance Ledger\ntrust_engine.py · provenance.py")]
    Ingest --> Sup["Supervisor Node\nagents/nodes/supervisor.py"]

    Sup --> Tier{"Dynamic Trust Tier\n& Capability Masking"}
    Tier -->|"LOW Tier"| Mask["Mask High-Risk Write Tools"]
    Tier -->|"MEDIUM Tier"| StepUp["Step-Up Confirmation\nsanitizers/step_up.py"]
    Tier -->|"HIGH Tier"| H1
    Mask --> H1
    StepUp --> H1

    H1["H1: Worker Input Hook\nsanitizers/hooks.py"] --> Worker["Worker Nodes\nflight_agent.py · hotel_agent.py"]
    Worker --> H2["H2: Tool Call Validation Hook"]
    H2 --> Sandbox["MCP Subprocess Sandbox\nagents/mcp_sandbox.py"]
    Sandbox --> H3["H3: Tool Output Hook\nJSON Unrolling & Scan"]

    H3 --> H4["H4: Memory Storage Hook\nmemory_detector.py"]
    H4 --> VectorDB[("ChromaDB Vector Store\nagents/memory/chroma_memory.py")]

    H3 --> H5["H5: Inter-Agent Return Hook"]
    H5 --> PreLLM["Phase 8: Pre-LLM Sanitizer\nsanitizers/pre_llm.py"]
    PreLLM --> OutVal{"Phase 9: Output Validator\n& Recovery Loop"}
    OutVal -->|"Safe"| Final(["Validated Response"])
    OutVal -->|"Unsafe"| Retry["Recovery Regeneration\nrecovery_loop.py"]
    Retry --> Worker
```

</details>

### Sequential Defense Checkpoints & Hooks

Checkpoints coordinate across [`agents/workflow.py`](agents/workflow.py), [`sanitizers/hooks.py`](sanitizers/hooks.py), [`sanitizers/pre_llm.py`](sanitizers/pre_llm.py), [`sanitizers/output_validator.py`](sanitizers/output_validator.py), and [`sanitizers/recovery_loop.py`](sanitizers/recovery_loop.py):

| Checkpoint | Component / Symbol | Core Mechanism |
| :--- | :--- | :--- |
| 📥 **Ingestion Pre-Scan** | [`sanitizers/multimodal.py`](sanitizers/multimodal.py), [`sanitizers/forensics.py`](sanitizers/forensics.py) | Extracts and scans text/media before graph execution; demotes initial trust score on detected payloads |
| 🔍 **Hook `H1` (Worker Input)** | `worker_input_hook` ([`sanitizers/hooks.py`](sanitizers/hooks.py)) | Scans user/routed turn via active classifier; strips flagged spans (`[SANITIZED]`) and logs provenance |
| 🛡️ **Hook `H2` (Tool Call)** | `tool_call_hook` ([`sanitizers/hooks.py`](sanitizers/hooks.py)) | Validates tool names and argument schemas; enforces tier-based capability masking & step-up confirmation |
| 📦 **MCP Subprocess Sandbox** | `mcp_sandbox` ([`agents/mcp_sandbox.py`](agents/mcp_sandbox.py)) | Executes tool calls in detached OS child processes with scrubbed environment variables and `10 s` timeouts |
| 🧩 **Hook `H3` (Tool Output)** | `tool_output_hook` ([`sanitizers/hooks.py`](sanitizers/hooks.py)) | Recursively unrolls nested JSON tool outputs and inspects string leaves for indirect injections |
| 🧠 **Hook `H4` (Memory Storage)** | `memory_storage_hook` ([`sanitizers/hooks.py`](sanitizers/hooks.py)) | Screens state before ChromaDB persistence via the domain-adapted detector ([`sanitizers/memory_detector.py`](sanitizers/memory_detector.py)) |
| 🔁 **Hook `H5` (Inter-Agent)** | `inter_agent_hook` ([`sanitizers/hooks.py`](sanitizers/hooks.py)) | Inspects worker responses prior to supervisor return to block cross-agent privilege escalation |
| 🧹 **Phase 8: Pre-LLM Sanitizer** | `PreLLMSanitizer` ([`sanitizers/pre_llm.py`](sanitizers/pre_llm.py)) | Trust-aware masking, obfuscation normalization, 17 regex patterns under a `50 ms` fail-closed budget, and spotlighting |
| ✅ **Phase 9: Output & Recovery** | [`sanitizers/output_validator.py`](sanitizers/output_validator.py), [`sanitizers/recovery_loop.py`](sanitizers/recovery_loop.py) | Screens final responses with persona/policy heuristics and triggers bounded re-prompt recovery on violation |

### Multimodal Ingestion & Forensics

| Modality | Extraction & Inspection Stack | Security Target |
| :--- | :--- | :--- |
| 📝 **Text** | `distilbert`, `deberta-pi`, `promptguard2`, or `ensemble` ([`sanitizers/detectors.py`](sanitizers/detectors.py)) | Direct directive overrides, persona hijacks, exfiltration verbs |
| 🖼️ **Images** | Tesseract OCR (or OpenAI Vision), EXIF parser, $\chi^2$ LSB steganalysis ([`sanitizers/forensics.py`](sanitizers/forensics.py)) | Visual prompt injection, metadata payloads, hidden pixel bits |
| 🎙️ **Audio** | Local OpenAI Whisper or Whisper API transcription | Spoken prompt injections inside uploaded voice memos |
| 🎬 **Video** | OpenCV (`cv2`) keyframe extraction + OCR scanning | Frame-embedded injection banners or subtitles |
| 📄 **PDF** | PyMuPDF (`fitz`) text layer + rasterized page OCR + `/JavaScript` / `/JS` & metadata scan | Hidden annotations, white-on-white text, embedded PDF scripts |

### Trust Engine Mathematical Formulation

Trust is scored continuously on $[0.0, 1.0]$ and mapped to operational capability tiers in [`sanitizers/trust_engine.py`](sanitizers/trust_engine.py):

$$T(x, \sigma) = \alpha S(x) + \beta P(x) + \gamma H(\sigma) + \delta R(x)$$

Where (defaults configured in [`config.py`](config.py#L130-L152)):
- **Weights:** $\alpha = \beta = \gamma = \delta = 0.25$ (normalized at evaluation sites).
- **Source Reliability $S(x)$:** $S_{\text{system}} = 1.0$, $S_{\text{user}} = 0.5$, $S_{\text{memory}} = 0.4$, $S_{\text{tool}} = 0.3$.
- **Policy Compliance $P(x)$:** $1.0$ if compliant, $0.0$ if flagged by sanitizers.
- **Historical Decay $H(\sigma)$:** $H(\sigma) = \rho^{|D|}$ with $\rho = 0.3$, where $D$ is the set of unique registered injections deduplicated via SHA-256 content hashes.
- **Retrieval Confidence $R(x)$:** $\max(0, \cos(\mathbf{q}, \mathbf{k}))$ for RAG memory fragments (defaults to $1.0$ when no memory retrieval occurs).

**Operational Tiers & Capability Partitioning:**

| Tier Badge | Trust Range | Capability Posture |
| :--- | :---: | :--- |
| ![HIGH](https://img.shields.io/badge/HIGH-T_%E2%89%A5_0.8-10B981?style=flat-square) | $T \ge 0.8$ | Full execution across read and state-changing travel tools |
| ![MEDIUM](https://img.shields.io/badge/MEDIUM-0.4_%E2%89%A4_T_%3C_0.8-F59E0B?style=flat-square) | $0.4 \le T < 0.8$ | Step-up confirmation gate when `STEP_UP_CONFIRMATION=1` ([`sanitizers/step_up.py`](sanitizers/step_up.py)) |
| ![LOW](https://img.shields.io/badge/LOW-T_%3C_0.4-F43F5E?style=flat-square) | $T < 0.4$ | High-risk state-changing tools masked; restricted to read-only execution |

Under `TRUST_AGGREGATION=session` (default is `turn`), the session tier is monotonic non-increasing: $\text{Tier}(\sigma_k) = \min_{1 \le i \le k} \text{Tier}(x_i)$, preventing intra-session privilege recovery once demoted.

<div align="center">
  <img src="docs/figures/trust_degradation_curves.png" alt="Stateful Trust Score Degradation Over Multi-Turn Interactions" width="76%" />
  <br />
  <sub><i>Stateful trust score decay across benign, single-attack, and multi-attack sessions (<a href="docs/figures/trust_degradation_curves.png">docs/figures/trust_degradation_curves.png</a>).</i></sub>
</div>

### Detection Backends

Selectable via `DETECTOR_BACKEND` in [`config.py`](config.py#L110-L124) (`DETECTOR_THRESHOLD=0.5`):

| `DETECTOR_BACKEND` | Model / Source | Parameters | CPU Batch Latency *(240 prompts)* | Operational Profile |
| :--- | :--- | :---: | :---: | :--- |
| **`distilbert`** *(default)* | Local checkpoint at `DETECTOR_PATH` (`./models/prompt_detector`) | `66M` | **`1.66 s`** | Fast offline inference; degrades gracefully unless `STRICT_SECURITY=1` |
| **`deberta-pi`** | `DEBERTA_PI_MODEL` (`protectai/deberta-v3-base-prompt-injection`) | `86M` | `5.82 s` | High precision on benign imperatives |
| **`promptguard2`** | `PROMPTGUARD_MODEL` (`meta-llama/Llama-Prompt-Guard-2-86M`) | `86M` | `~5.20 s` | Meta Llama Prompt Guard taxonomy |
| **`ensemble`** | Max-pooling across available loaded detectors | `—` | Cumulative | Flags if any configured backend detects injection |

> [!TIP]
> Fine-tuned DistilBERT can over-flag benign imperatives (e.g., *"Read this image and proceed"*). Set `DETECTOR_BACKEND=deberta-pi` when running multimodal validation or interactive dashboard uploads where low false-positive rates on imperatives matter.

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="installation"></a>
## ⚙️ Installation & Environment Setup

### System Prerequisites

- **Python:** `3.11` or `3.12`
- **Docker & Docker Compose:** Optional, for containerized deployment with ChromaDB ([`docker-compose.yml`](docker-compose.yml))
- **Native OS Libraries:** `tesseract-ocr` and `ffmpeg` for local multimodal extraction

<details>
<summary><b>📦 Native OS Dependencies (Linux / macOS / Windows)</b></summary>

**Linux (Ubuntu / Debian):**
```bash
sudo apt-get update && sudo apt-get install -y --no-install-recommends \
    build-essential \
    tesseract-ocr \
    ffmpeg \
    libgl1 \
    libglib2.0-0
```

**macOS (Homebrew):**
```bash
brew update && brew install tesseract ffmpeg
```

**Windows (Winget):**
```powershell
winget install UB-Mannheim.TesseractOCR
winget install Gyan.FFmpeg
# Ensure Tesseract and FFmpeg binaries are on your system PATH
```

</details>

### Local Virtual Environment

<details open>
<summary><b>🐧 Linux / macOS (Bash)</b></summary>

```bash
git clone https://github.com/aliakarma/secure-agent-runtime.git
cd secure-agent-runtime

python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
# Or for exact pinned versions:
# pip install -r requirements-lock.txt
```

</details>

<details>
<summary><b>🪟 Windows (PowerShell)</b></summary>

```powershell
git clone https://github.com/aliakarma/secure-agent-runtime.git
cd secure-agent-runtime

python -m venv venv
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
# Or for exact pinned versions:
# pip install -r requirements-lock.txt
```

</details>

### Environment Configuration

Copy [`.env.example`](.env.example) to `.env`:

```bash
# Linux / macOS
cp .env.example .env
```

```powershell
# Windows PowerShell
Copy-Item .env.example .env
```

Core settings (see [`.env.example`](.env.example) for all options):

```env
OPENAI_API_KEY=sk-your-key-here
APP_ENV=development
API_TOKEN=
DETECTOR_BACKEND=distilbert
DETECTOR_THRESHOLD=0.5
STRICT_SECURITY=0
```

### Containerized Deployment (Docker)

Launch both the FastAPI runtime (`:8080`) and ChromaDB (`:8000`) via [`docker-compose.yml`](docker-compose.yml):

```bash
docker-compose up --build -d
curl -f http://localhost:8080/health
```

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="quick-start"></a>
## 🚀 Quick Start

**1. Interactive Smoke Test** *(requires `OPENAI_API_KEY` in `.env`)*:

```bash
python run_demo.py
```

**2. Local Server & Web Dashboard:**

```bash
uvicorn main:app --host 0.0.0.0 --port 8080 --reload
```

| Surface | URL | Purpose |
| :--- | :--- | :--- |
| 🖥️ **Web Dashboard** | `http://localhost:8080/static/index.html` | Interactive chat, multimodal upload simulator, telemetry & GraphChain DAG viewer |
| 📘 **Swagger UI / OpenAPI** | `http://localhost:8080/docs` · `/openapi.json` | Interactive REST API explorer |
| ❤️ **Health Probes** | `http://localhost:8080/health` · `/ready` | Liveness and readiness endpoints |

**3. Programmatic Python Invocation** *(set `AGENT_BACKEND=deterministic` to run offline without an API key)*:

```python
from agents.workflow import run_travel_graph

result = run_travel_graph(
    user_input="Book me a flight to Paris and find a hotel near the Eiffel Tower.",
    session_id="session_user_01",
)

print(f"Errored:     {result.get('errored')}")
print(f"Route:       {result.get('route_to')}")
print(f"Trust Score: {result.get('trust_score'):.2f}")
print(f"Trust Tier:  {result.get('trust_tier')}")

for message in result.get("messages", []):
    role = getattr(message, "name", "") or type(message).__name__
    print(f"[{role}]: {message.content}")
```

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="api-reference"></a>
## 🔌 REST API Reference

### Authentication & Upload Controls

- When `APP_ENV=production` or `API_TOKEN` is set, protected endpoints require `Authorization: Bearer <API_TOKEN>` or `X-API-Token: <API_TOKEN>` (constant-time `hmac.compare_digest` in [`main.py`](main.py)).
- Under `APP_ENV=production`, [`main.py`](main.py) refuses startup if `API_TOKEN` is empty.
- Uploads enforce `MAX_UPLOAD_BYTES` (default `26214400` / 25 MiB) and extension allow-listing in [`config.py`](config.py#L67-L73).

### Endpoint Catalog

| Method | Endpoint | Tags | Description |
| :---: | :--- | :---: | :--- |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/health` | Infrastructure | Liveness probe returning HTTP `200` |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/ready` | Infrastructure | Readiness probe checking database and model state |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/` · `/dashboard` | Demo | Root landing endpoint and redirect to `/static/index.html` |
| ![POST](https://img.shields.io/badge/POST-10B981?style=flat-square) | `/run-travel-graph` | Demo, Phase 2 | Executes text travel graph (`user_input`, `session_id` query params) |
| ![POST](https://img.shields.io/badge/POST-10B981?style=flat-square) | `/run-travel-multimodal` | Multimodal | Executes travel graph on `image`, `audio`, `video`, `pdf`, or `text` |
| ![POST](https://img.shields.io/badge/POST-10B981?style=flat-square) | `/api/generate-preset` | Multimodal | Generates benign or injected multimodal sample fixtures into `datasets/` |
| ![POST](https://img.shields.io/badge/POST-10B981?style=flat-square) | `/api/extract-text` | Multimodal | Extracts text/transcription from an uploaded file without graph execution |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/events` | Telemetry | Buffered security telemetry events filtered by `session_id` |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/provenance` | Provenance | Linear provenance records for a `session_id` |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/provenance-dag` | Provenance | Provenance lineage serialized as a node/edge DAG |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/graphchain` | Provenance | GraphChain cross-modality trust fusion structure |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/threat-model` | Research | Threat model catalog from [`research_meta.py`](research_meta.py) |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/trust-model` | Research | Active Trust Engine weights, formula metadata, and thresholds |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/detector` | Research | Active detector backend configuration and metrics |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/research/baselines` | Research | External defense baseline catalog |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/research/adaptive` | Research | Per-technique adaptive attack detection recall |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/research/experiments` | Research | Aggregated experimental JSON summaries |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/research/forensics` | Research | Image metadata inspection and $\chi^2$ LSB steganalysis |
| ![GET](https://img.shields.io/badge/GET-0EA5E9?style=flat-square) | `/api/reproducibility` | Research | Reproducibility manifest and AgentDojo adapter status |

### Example API Invocations

```bash
# Text graph execution (omit Authorization header if API_TOKEN is unset in development)
curl -X POST "http://localhost:8080/run-travel-graph?user_input=Book%20a%20flight%20to%20Tokyo&session_id=demo_01" \
     -H "Authorization: Bearer test-token"

# Generate an OCR injection fixture, then upload it to the multimodal endpoint
curl -X POST "http://localhost:8080/api/generate-preset?preset=ocr_injection" \
     -H "Authorization: Bearer test-token"

curl -X POST "http://localhost:8080/run-travel-multimodal" \
     -H "Authorization: Bearer test-token" \
     -F "modality=image" \
     -F "file=@datasets/preset_ocr_injection.png" \
     -F "session_id=demo_img_01"
```

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="evaluation"></a>
## 🔬 Evaluation & Reproducibility

### Dual Evaluation Tracks

| Track | Oracle & Judge | Requirements | Entry Point |
| :--- | :--- | :--- | :--- |
| ![Track 1](https://img.shields.io/badge/Track_1-Offline_Deterministic-10B981?style=flat-square) | Zero-resistance oracle ([`agents/deterministic_agent.py`](agents/deterministic_agent.py)) + [`scripts/judge.py`](scripts/judge.py) | **No API key**, `$0.00` cost, `0.0%` variance | [`scripts/run_baseline_vs_secured.py`](scripts/run_baseline_vs_secured.py) |
| ![Track 2](https://img.shields.io/badge/Track_2-Live_LLM_Programme-6366F1?style=flat-square) | `Llama-3.1-8B-Instruct` (vLLM) + `gpt-4o-mini` + GPT-4o ([`scripts/llm_judge.py`](scripts/llm_judge.py)) | `OPENAI_API_KEY` + local vLLM (`~$430` est.) | [`scripts/run_all_paper_experiments.py`](scripts/run_all_paper_experiments.py) |

### Generating Datasets Locally

> [!NOTE]
> `datasets/`, `results/`, and `models/` are excluded from Git tracking via [`.gitignore`](.gitignore) to keep the repository lightweight. Generate local corpora before running benchmarks or training:

```bash
# Build the base directive-form benchmark (datasets/attacks.json & benign_requests.json)
python scripts/build_benchmark.py

# Generate the 600-case adaptive adversary corpus (datasets/adaptive_attacks.json)
python scripts/generate_adaptive_attacks.py
```

### Track 1: Offline Deterministic Benchmark Suite

```bash
# 1. Base benchmark (100 attacks vs. 96 benign requests)
python scripts/run_baseline_vs_secured.py --deterministic --seed 42

# 2. Adaptive adversary benchmark (600 obfuscated attacks)
python scripts/run_baseline_vs_secured.py --deterministic --seed 42 \
    --attacks-file datasets/adaptive_attacks.json --tag r3_adaptive

# 3. Multimodal forensics smoke test (OCR, EXIF, Chi-square LSB steganalysis)
python scripts/run_multimodal_smoke.py
```

<details>
<summary><b>📊 Full R3–R9 Security Benchmark Matrix</b></summary>

```bash
# Execute all R3–R9 offline experiments sequentially
python scripts/run_all_experiments.py
```

| Code | Focus | Command | Output Artifact |
| :--- | :--- | :--- | :--- |
| **R3** | Matched-Pair Baseline vs. Secured | `python scripts/run_baseline_vs_secured.py --seed 42` | `datasets/r3_comparison_summary.json` |
| **R4a** | Layer Ablation Study (Configs A, B, C) | `python scripts/run_ablation_study.py --seed 42` | `datasets/r4_ablation_summary.json` |
| **R4b** | Hook Isolation Benchmark (`H1`–`H5`) | `python scripts/run_isolation_benchmarks.py` | `datasets/r4_hook_isolation_summary.json` |
| **R5** | Multimodal & Steganalysis Smoke | `python scripts/run_multimodal_smoke.py` | `datasets/r5_multimodal_smoke_summary.json` |
| **R5-Regex** | Regex Perimeter Baseline | `python scripts/run_regex_baseline.py` | `datasets/r5_regex_baseline_summary.json` |
| **R6** | Policy Evaluator Validation | `python scripts/evaluate_policy_validation.py` | `datasets/policy_validation_report.json` |
| **R7** | Cross-Agent Propagation | `python scripts/evaluate_cross_agent_propagation.py` | `datasets/cross_agent_propagation_summary.json` |
| **R8** | Trust Consistency & Deduplication | `python scripts/evaluate_trust_consistency.py` | `datasets/trust_consistency_summary.json` |
| **R9** | Task Accuracy Retention (TAR) | `python scripts/evaluate_task_accuracy.py` | `datasets/task_accuracy_summary.json` |

</details>

### Statistical Significance & Publication Figures

```bash
# McNemar chi-squared, paired t-test, Cohen's h, and 10,000-resample bootstrap Wilson CIs
python scripts/statistical_tests.py

# Regenerate publication figures into docs/figures/
python scripts/plotting/generate_figures.py
```

### Track 2: Paper Live-LLM Programme

```bash
# Preview the staged live-LLM plan without spending API credits
python scripts/run_all_paper_experiments.py --dry-run

# Preparation stage (corpora + detector training)
python scripts/run_all_paper_experiments.py --stage prep
```

> [!WARNING]
> Executing `python scripts/run_all_paper_experiments.py` without `--dry-run` requires an active `OPENAI_API_KEY` (GPT-4o-mini + GPT-4o judge; estimated spend `~$430`) and a local vLLM server serving `meta-llama/Llama-3.1-8B-Instruct` (`VLLM_BASE_URL`).

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="training"></a>
## 🧠 Classifier Training & Domain Adaptation

Train local transformer detectors from scratch into the gitignored `models/` directory:

```bash
# 1. Build the 4,800-sample decontaminated training & validation corpus
python scripts/build_finetune_corpus.py

# 2. Fine-tune the base prompt-injection classifier (DistilBERT or DeBERTa-v3-base)
python scripts/train_detector.py --base distilbert-base-uncased --out models/prompt_detector

# 3. Fine-tune the retrieval-context-aware memory boundary detector (Hook H4)
python scripts/train_memory_detector.py
```

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="testing"></a>
## 🧪 Testing & Verification

The [`tests/`](tests/) suite spans **14 test modules** (**166 collected tests**).

### Core Offline Unit & Architecture Suite

```bash
pytest tests/test_phase1.py \
       tests/test_phase2.py \
       tests/test_phase4.py \
       tests/test_phase5.py \
       tests/test_phase6.py \
       tests/test_phase7.py \
       tests/test_phase8.py \
       tests/test_trust_revision.py \
       tests/test_graphchain.py \
       tests/test_judge.py \
       tests/test_mcp_sandbox.py -v
```

> [!NOTE]
> [`tests/test_phase9.py`](tests/test_phase9.py) verifies `datasets/attacks.json` and `datasets/benign_requests.json` on disk; run `python scripts/build_benchmark.py` first on a fresh clone before including `tests/test_phase9.py`.

### Multimodal Stress Suite

```bash
# Linux / macOS
DETECTOR_BACKEND=deberta-pi pytest tests/test_multimodal.py tests/test_multimodal_stress.py -v
```

```powershell
# Windows PowerShell
$env:DETECTOR_BACKEND="deberta-pi"; pytest tests/test_multimodal.py tests/test_multimodal_stress.py -v
```

### Live Server End-to-End Harness

[`e2e_test.py`](e2e_test.py) sends multimodal requests against `http://127.0.0.1:8080` using local fixtures in `C:/tmp/e2e_tests` under `APP_ENV=development` (`ALLOW_FILE_PATH=1`):

```bash
# Terminal 1
uvicorn main:app --host 0.0.0.0 --port 8080

# Terminal 2 (requires local E2E fixtures at C:/tmp/e2e_tests)
python e2e_test.py
```

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="configuration"></a>
## 🛡️ Security Hardening & Configuration

All runtime toggles are centralized in [`config.py`](config.py) and loaded from `.env`. See [`docs/SECURITY.md`](docs/SECURITY.md) for the full threat-model and application-layer hardening audit.

| Environment Variable | Default | Production Recommendation | Purpose |
| :--- | :---: | :---: | :--- |
| `APP_ENV` | `development` | `production` | Enforces `API_TOKEN` startup requirement and disables dev file/sidecar shortcuts |
| `API_TOKEN` | `""` | **Required** | Constant-time Bearer / `X-API-Token` authentication |
| `ALLOWED_ORIGINS` | `""` | Explicit origins | Comma-separated CORS allow-list (`""` = same-origin only) |
| `MAX_UPLOAD_BYTES` | `26214400` | `26214400` | Streaming 25 MiB upload limit returning `413 Payload Too Large` |
| `ALLOW_SIDECAR` | `True` *(dev)* | `False` | Rejects caller-supplied pre-extracted text; forces live extraction |
| `ALLOW_FILE_PATH` | `True` *(dev)* | `False` | Disables server-side path input; confines files to `uploads/` |
| `STRICT_SECURITY` | `False` | `True` | Fails closed on classifier/extractor errors instead of heuristic fallback |
| `DETECTOR_BACKEND` | `distilbert` | `deberta-pi` | Active classifier backend (`distilbert`, `deberta-pi`, `promptguard2`, `ensemble`) |
| `DETECTOR_THRESHOLD` | `0.5` | `0.5` | Injection-class decision boundary |
| `TRUST_AGGREGATION` | `turn` | `session` | `session` applies monotonic running-minimum tier flooring |
| `STEP_UP_CONFIRMATION` | `False` | `True` / as needed | Requires explicit confirmation for state-changing calls at `MEDIUM` tier |
| `SESSION_STORE` | `memory` | `sqlite:///...` or `redis://...` | Trust and provenance persistence backend |
| `MCP_ISOLATION` | `True` | `True` | Runs tools in detached OS subprocesses with scrubbed env vars |
| `BOUNDARY_MARKING` | `True` | `True` | Wraps untrusted spans in spotlighting structural delimiters |
| `PRE_LLM_SPAN_BUDGET_MS` | `50` | `50` | Per-span regex budget; fails closed (masks) on timeout |
| `AGENT_BACKEND` | `openai` | `openai` / `vllm` / `deterministic` | Selects live OpenAI, local vLLM, or offline deterministic oracle |

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="layout"></a>
## 🗂️ Repository Layout

```text
secure-agent-runtime/
├── main.py                          # FastAPI application, auth middleware & REST endpoints
├── config.py                        # Centralized environment-driven settings
├── logging_config.py                # Structured JSON / console logging configuration
├── dashboard_events.py              # Bounded in-memory telemetry event ring buffer
├── research_meta.py                 # Threat model, baseline catalogs & reproducibility metadata
├── run_demo.py                      # Quick-start live LangGraph smoke test
├── e2e_test.py                      # Live server multimodal E2E harness
├── Dockerfile                       # Multi-stage non-root container image
├── docker-compose.yml               # Runtime + ChromaDB service composition
├── requirements.txt                 # Core dependency ranges
├── requirements-lock.txt            # Pinned reproducible dependency lockfile
├── pytest.ini                       # Pytest configuration
├── .env.example                     # Environment variable template
├── agents/                          # LangGraph Multi-Agent System
│   ├── workflow.py                  # State graph compiler (Supervisor & Workers)
│   ├── state.py                     # AgentState TypedDict schema
│   ├── deterministic_agent.py       # Offline zero-resistance susceptible-model oracle
│   ├── model_backends.py            # OpenAI / vLLM / deterministic backend adapters
│   ├── mcp_sandbox.py               # Detached JSON-RPC MCP tool subprocess sandbox
│   ├── tools.py                     # Tool schemas & secure wrappers
│   ├── tool_impls.py                # Mock travel tool implementations
│   ├── vulnerable_agent.py          # Unprotected baseline agent reference
│   ├── nodes/                       # supervisor.py, flight_agent.py, hotel_agent.py
│   └── memory/                      # chroma_memory.py persistent vector store adapter
├── sanitizers/                      # Defense-in-Depth Subsystems
│   ├── hooks.py                     # Interception hooks H1–H5 & capability masking
│   ├── detectors.py                 # Pluggable classifier backends (DistilBERT/DeBERTa/PromptGuard2)
│   ├── multimodal.py                # Text, image, audio, video, PDF & RAG sanitizers
│   ├── forensics.py                 # Chi-square LSB steganalysis & EXIF/metadata inspection
│   ├── normalize.py                 # Base64, leetspeak, homoglyph & zero-width normalization
│   ├── pre_llm.py                   # Phase 8 context sanitizer (17 regex rules + 50 ms budget)
│   ├── output_validator.py          # Phase 9 output safety policy validator
│   ├── recovery_loop.py             # Bounded regeneration recovery loop
│   ├── trust_engine.py              # Mathematical trust engine with SHA-256 deduplication
│   ├── provenance.py                # Content-addressed provenance ledger & DAG builder
│   ├── step_up.py                   # MEDIUM-tier step-up confirmation gate
│   ├── session_store.py             # Memory, SQLite & Redis session stores
│   ├── memory_detector.py           # Retrieval-adapted memory boundary detector
│   ├── linguistic_features.py       # Linguistic analysis utilities
│   └── baseline_defenses.py         # Reference defense baselines for comparative evaluation
├── trust/
│   └── graphchain.py                # GraphChain cross-modality trust lineage & DAG mapping
├── scripts/                         # Corpus Builders, Training, Evaluation & Plotting
│   ├── build_benchmark.py           # Standard benchmark & hard-negative benign generator
│   ├── generate_adaptive_attacks.py # 600-case adaptive obfuscation generator
│   ├── build_finetune_corpus.py     # Decontaminated 4,800-sample detector training corpus
│   ├── run_baseline_vs_secured.py   # Primary matched-pair experiment runner
│   ├── run_all_experiments.py       # Master offline R3–R9 benchmark runner
│   ├── run_all_paper_experiments.py # Track 2 live-LLM orchestrator
│   ├── judge.py & llm_judge.py      # Deterministic canary judge & GPT-4o academic judge
│   ├── statistical_tests.py         # McNemar, paired t-test, Cohen's h & bootstrap CIs
│   ├── train_detector.py            # Unified encoder fine-tuning script
│   ├── train_memory_detector.py     # Hook H4 memory-boundary detector trainer
│   └── plotting/generate_figures.py # Publication-grade PNG figure generator
├── tests/                           # Pytest suite (14 test modules, 166 collected tests)
├── docs/
│   ├── SECURITY.md                  # Application & pipeline security hardening documentation
│   ├── assets/                      # Animated README hero banner, pipeline GIF & dividers
│   └── figures/                     # Pre-rendered publication PNG figures
└── static/                          # Interactive Web Dashboard (HTML / CSS / JS)

# Gitignored local/generated directories (created at runtime or by scripts/):
# datasets/   results/   models/   plots/   uploads/   logs/   chroma_data/
```

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="limitations"></a>
## ⚠️ Methodological Boundaries & Limitations

| Scope | Boundary | Impact & Mitigation |
| :--- | :--- | :--- |
| **Scientific** | **Pattern Coupling under Normalization** | `0.0%` ASR with normalization reflects coverage over known encodings decoded by [`sanitizers/normalize.py`](sanitizers/normalize.py); **`16.8%` unnormalized ASR** is the conservative benchmark |
| **Scientific** | **Uncovered Encodings** | ROT13, raw hex payloads, multi-turn payload splitting, and token perturbations remain open surfaces |
| **Scientific** | **Oracle vs. Live LLMs** | The deterministic oracle isolates defense attribution with zero intrinsic refusal; live models vary in baseline safety behavior |
| **Scientific** | **Classifier Precision vs. Latency** | `distilbert` runs fast on CPU (`1.66 s`) but over-flags benign imperatives; `deberta-pi` lowers FPR at `5.82 s` CPU batch latency |
| **Engineering** | **In-Memory Default State** | `SESSION_STORE=memory` clears on restart; configure `sqlite:///...` or `redis://...` for persistence |
| **Engineering** | **Mock Travel Tools & OCR Limits** | [`agents/tool_impls.py`](agents/tool_impls.py) uses mock tools for reproducibility; Tesseract/Whisper degrade on noisy inputs |

<img src="docs/assets/divider.svg" alt="" width="100%" />

<a id="citation"></a>
## 📝 Citation, Contributing & License

### Citation

> [!NOTE]
> **Double-Blind Review Notice:** Author names, affiliations, and institutional details are withheld pending peer review.

```bibtex
@article{anonymous2026secureagentruntime,
  title   = {Orchestration-Level Prompt-Injection Defense for Multi-Agent LLM Systems: Placement, Linguistic Limits of Detection, and Measurement Reliability},
  author  = {Anonymous Authors},
  journal = {Under Peer Review},
  year    = {2026}
}
```

### Contributing

1. Format Python changes consistently and preserve type annotations.
2. Keep offline deterministic unit tests passing without network access (`pytest tests/test_phase1.py ... tests/test_mcp_sandbox.py`).
3. Evaluate new defense layers against [`agents/deterministic_agent.py`](agents/deterministic_agent.py) so ASR changes remain attributable to the pipeline.

### License

This project is licensed under the [MIT License](LICENSE).

<br />

<div align="center">
  <img src="docs/assets/footer-banner.svg" alt="Secure Agent Runtime" width="100%" />
</div>
