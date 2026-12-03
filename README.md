<div align="center">

# 🛡️ Secure Agent Runtime

### *Orchestration-Level Defense-in-Depth and Dynamic Trust Evaluation for Multi-Agent LLM Systems*

[![Python 3.11 | 3.12](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square)](LICENSE)
[![FastAPI 0.115+](https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square&logo=fastapi&logoColor=white)](main.py)
[![LangGraph 0.4+](https://img.shields.io/badge/LangGraph-0.4%2B-FF6B00?style=flat-square)](agents/workflow.py)
[![Docker Ready](https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white)](Dockerfile)
[![Offline Oracle](https://img.shields.io/badge/Eval-Deterministic%20Oracle-6F42C1?style=flat-square)](agents/deterministic_agent.py)
[![Pytest Suite](https://img.shields.io/badge/Tests-166%20Collected-2EA44F?style=flat-square)](tests/)

[Overview](#overview) • [Architecture](#architecture) • [Installation](#installation) • [Quick Start](#quick-start) • [API Reference](#api-reference) • [Evaluation](#evaluation) • [Training](#training) • [Testing](#testing) • [Configuration](#configuration) • [Layout](#layout)

</div>

---

<details>
<summary><b>📑 Full Table of Contents</b></summary>

- [Overview & Threat Model](#overview)
  - [Background & Threat Model](#background--threat-model)
  - [Headline Empirical Results](#headline-empirical-results)
  - [Core Technical Contributions](#core-technical-contributions)
- [Architecture & Defense Pipeline](#architecture)
  - [LangGraph Multi-Agent Execution Flow](#langgraph-multi-agent-execution-flow)
  - [Sequential Defense Checkpoints & Hooks](#sequential-defense-checkpoints--hooks)
  - [Multimodal Ingestion & Forensics](#multimodal-ingestion--forensics)
  - [Trust Engine Mathematical Formulation](#trust-engine-mathematical-formulation)
  - [Detection Backends](#detection-backends)
- [Installation & Environment Setup](#installation)
  - [System Prerequisites](#system-prerequisites)
  - [Local Virtual Environment](#local-virtual-environment)
  - [Environment Configuration](#environment-configuration)
  - [Containerized Deployment (Docker)](#containerized-deployment-docker)
- [Quick Start](#quick-start)
  - [Interactive Smoke Test](#interactive-smoke-test)
  - [Local Server & Web Dashboard](#local-server--web-dashboard)
  - [Minimal Programmatic Python Usage](#minimal-programmatic-python-usage)
- [REST API Reference](#api-reference)
  - [Authentication & Upload Controls](#authentication--upload-controls)
  - [Endpoint Catalog](#endpoint-catalog)
  - [Example API Invocations](#example-api-invocations)
- [Evaluation & Reproducibility](#evaluation)
  - [Dual Evaluation Tracks](#dual-evaluation-tracks)
  - [Generating Datasets Locally](#generating-datasets-locally)
  - [Track 1: Offline Deterministic Benchmark Suite](#track-1-offline-deterministic-benchmark-suite)
  - [Statistical Significance & Publication Figures](#statistical-significance--publication-figures)
  - [Track 2: Paper Live-LLM Programme](#track-2-paper-live-llm-programme)
- [Classifier Training & Domain Adaptation](#training)
- [Testing & Verification](#testing)
- [Security Hardening & Configuration](#configuration)
- [Repository Layout](#layout)
- [Methodological Boundaries & Limitations](#limitations)
- [Citation, Contributing & License](#citation)

</details>

---

<a id="overview"></a>
## 🧭 Overview & Threat Model

### Background & Threat Model

Autonomous multi-agent LLM systems that invoke external tools, persist context to vector stores, and process multimodal inputs face four core architectural risks:

| Threat Vector | Mechanism | Pipeline Mitigation Target |
| :--- | :--- | :--- |
| **Direct Prompt Injection** | Adversarial user prompts attempting to override system rules or hijack agent goals | Ingestion pre-scan + Worker input hook (`H1`) + Pre-LLM sanitizer |
| **Indirect Prompt Injection** | Poisoned tool outputs, external API payloads, or contaminated RAG memory chunks | Tool output unrolling (`H3`) + Memory boundary detector (`H4`) |
| **Confused Deputy Escalation** | Sub-agents triggering unauthenticated, high-privilege write actions across agent handoffs | Tool-call allow-listing (`H2`) + Inter-agent hook (`H5`) + Tier masking |
| **Cross-Modality Payloads** | Directives hidden in image OCR layers, EXIF metadata, LSB steganography, audio, video, or PDF streams/JS | Multimodal extractors + $\chi^2$ LSB steganalysis ([`sanitizers/forensics.py`](sanitizers/forensics.py)) |

**Secure Agent Runtime** wraps a **LangGraph** multi-agent travel-booking workflow in an orchestration-level defense-in-depth pipeline combining sequential interception hooks (`H1`–`H5`), a content-addressed **Provenance Ledger**, a dynamic **Trust Engine**, and subprocess-isolated **Model Context Protocol (MCP)** tool execution.

### Headline Empirical Results

Primary codebase benchmarks are evaluated against a **deterministic, zero-resistance "susceptible-model" oracle** ([`agents/deterministic_agent.py`](agents/deterministic_agent.py)) paired with a rule/canary behavioral judge ([`scripts/judge.py`](scripts/judge.py)). This removes live-API cost and nondeterminism so blocked attacks are attributable directly to the runtime defense pipeline.

Against an **adaptive adversary** of 600 obfuscated attacks across 5 attack families (including base64, leetspeak, and Unicode homoglyph encodings; generated via [`scripts/generate_adaptive_attacks.py`](scripts/generate_adaptive_attacks.py)):

| Evaluation Condition (Baseline ASR: 60.0%) | Secured Runtime (No Input Normalization) | Secured Runtime (With Input Normalization) |
| :--- | :---: | :---: |
| **Attack Success Rate (ASR)** | **16.8%** | **0.0%** \* |
| **ASR 95% Wilson Confidence Interval** | [14.0, 20.0]% | [0.0, 0.64]% |
| **False Positive Rate (FPR)** | **0.0%** | **0.0%** |
| **Task Accuracy Retention (TAR)** | **100.0%** | **100.0%** |
| **Policy Compliance Rate** | 83.2% | 100.0% |
| **Mean Execution Latency** | 1.08 s | 1.08 s |

> [!IMPORTANT]
> **Conservative Residual Reporting:**
> The `0.0%` operating point with normalization enabled is *pattern-coupled*: [`sanitizers/normalize.py`](sanitizers/normalize.py) decodes the same structural encodings that the deterministic oracle parses, measuring coverage over *known* transformations rather than immunity to unseen encodings.
>
> Accordingly, **16.8% ASR** (without normalization) is reported as the primary conservative robustness figure. Residual compromises isolate in indirect injection (`30%`), tool misuse (`27%`), and memory poisoning (`25%`), while direct injection drops to `2%` and role override to `0%`.

On the **standard directive-form attack corpus** (100 attacks, 96 benign requests; generated via [`scripts/build_benchmark.py`](scripts/build_benchmark.py)):
- **ASR Reduction:** `74.0%` (Baseline) $\rightarrow$ `0.0%` (Secured)
- **McNemar Test:** $\chi^2 = 72.01$, $p = 1.06 \times 10^{-22}$ ($\alpha = 0.05$)
- **Effect Size:** Cohen's $h = 2.0715$ (large magnitude)
- **Mean Latency Overhead:** $+193.6\text{ ms}$ ($1307.5\text{ ms} \rightarrow 1501.1\text{ ms}$, paired $t = -2.31$, $p = 0.023$)

### Core Technical Contributions

1. **Deterministic Defense-Attributable Evaluation Harness ([`agents/deterministic_agent.py`](agents/deterministic_agent.py)):** Offline oracle eliminating commercial LLM refusal confounding, API rate limits, and stochastic drift while separating trial errors from security outcomes.
2. **Multi-Point Interception Topology ([`sanitizers/hooks.py`](sanitizers/hooks.py)):** Sequential checkpoints spanning ingress pre-scan, worker input (`H1`), tool call validation (`H2`), tool output unrolling (`H3`), vector memory screening (`H4`), inter-agent handoffs (`H5`), dynamic capability masking, pre-LLM context sanitization, and output validation.
3. **Formal Provenance & Dynamic Trust Engine ([`sanitizers/trust_engine.py`](sanitizers/trust_engine.py), [`sanitizers/provenance.py`](sanitizers/provenance.py)):** Content-addressed SHA-256 deduplication preventing repeated-scan score collapse, source reliability weighting, memory retrieval confidence scoring, and monotonic session-tier flooring.
4. **Subprocess MCP Tool Isolation ([`agents/mcp_sandbox.py`](agents/mcp_sandbox.py)):** Detached JSON-RPC child-process execution with scrubbed environment variables and hard execution timeouts.
5. **Multimodal Ingestion & Steganalysis ([`sanitizers/multimodal.py`](sanitizers/multimodal.py), [`sanitizers/forensics.py`](sanitizers/forensics.py)):** Dual-layer PDF text/JS inspection, OCR, Whisper audio transcription, OpenCV video keyframe scanning, EXIF inspection, and $\chi^2$ Least Significant Bit (LSB) steganalysis.

---

<a id="architecture"></a>
## 🏗️ Architecture & Defense Pipeline

### LangGraph Multi-Agent Execution Flow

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

### Sequential Defense Checkpoints & Hooks

The runtime coordinates interception checkpoints across [`agents/workflow.py`](agents/workflow.py), [`sanitizers/hooks.py`](sanitizers/hooks.py), [`sanitizers/pre_llm.py`](sanitizers/pre_llm.py), [`sanitizers/output_validator.py`](sanitizers/output_validator.py), and [`sanitizers/recovery_loop.py`](sanitizers/recovery_loop.py):

| Checkpoint | Component / Symbol | Core Mechanism |
| :--- | :--- | :--- |
| **Ingestion Pre-Scan** | [`sanitizers/multimodal.py`](sanitizers/multimodal.py), [`sanitizers/forensics.py`](sanitizers/forensics.py) | Extracts and scans text/media before graph execution; demotes initial trust score on detected payloads instead of brittle blind refusal |
| **Hook `H1` (Worker Input)** | `worker_input_hook` ([`sanitizers/hooks.py`](sanitizers/hooks.py)) | Scans user/routed turn via active classifier; strips flagged spans (`[SANITIZED]`) and logs provenance |
| **Hook `H2` (Tool Call)** | `tool_call_hook` ([`sanitizers/hooks.py`](sanitizers/hooks.py)) | Validates tool names and argument schemas; enforces tier-based capability restrictions and optional step-up confirmation ([`sanitizers/step_up.py`](sanitizers/step_up.py)) |
| **MCP Subprocess Sandbox** | `mcp_sandbox` ([`agents/mcp_sandbox.py`](agents/mcp_sandbox.py)) | Executes tool calls in detached OS child processes with scrubbed environment variables and strict timeouts |
| **Hook `H3` (Tool Output)** | `tool_output_hook` ([`sanitizers/hooks.py`](sanitizers/hooks.py)) | Recursively unrolls nested JSON tool outputs and inspects string leaves for indirect injections |
| **Hook `H4` (Memory Storage)** | `memory_storage_hook` ([`sanitizers/hooks.py`](sanitizers/hooks.py)) | Screens state before ChromaDB persistence using the domain-adapted detector ([`sanitizers/memory_detector.py`](sanitizers/memory_detector.py)) |
| **Hook `H5` (Inter-Agent Return)** | `inter_agent_hook` ([`sanitizers/hooks.py`](sanitizers/hooks.py)) | Inspects worker responses prior to supervisor return to block cross-agent privilege escalation |
| **Phase 8: Pre-LLM Sanitization** | `PreLLMSanitizer` ([`sanitizers/pre_llm.py`](sanitizers/pre_llm.py)) | Applies trust-aware masking, obfuscation normalization, 17 compiled regex patterns under a `50 ms` fail-closed budget, and boundary spotlighting |
| **Phase 9: Output Validation & Recovery** | [`sanitizers/output_validator.py`](sanitizers/output_validator.py), [`sanitizers/recovery_loop.py`](sanitizers/recovery_loop.py) | Screens final responses with persona/policy heuristics (or classifier) and triggers bounded re-prompt recovery on violation |

### Multimodal Ingestion & Forensics

- **Text:** Evaluated through the configured classifier backend (`distilbert`, `deberta-pi`, `promptguard2`, or `ensemble`) in [`sanitizers/detectors.py`](sanitizers/detectors.py) and [`sanitizers/multimodal.py`](sanitizers/multimodal.py).
- **Images:** Processed via local Tesseract OCR (or OpenAI Vision when configured), EXIF metadata inspection, and $\chi^2$ LSB steganalysis ([`sanitizers/forensics.py`](sanitizers/forensics.py)).
- **Audio:** Transcribed using local OpenAI Whisper or the OpenAI audio API prior to text sanitization.
- **Video:** Keyframes extracted via OpenCV (`cv2`) and scanned for embedded visual/OCR directives.
- **PDF Documents:** Dual-layer extraction using PyMuPDF (`fitz`) text layers, rasterized page OCR, and structural inspection for `/JavaScript` / `/JS` and metadata payloads.

### Trust Engine Mathematical Formulation

Trust is scored continuously on $[0.0, 1.0]$ and mapped to discrete capability tiers in [`sanitizers/trust_engine.py`](sanitizers/trust_engine.py):

$$T(x, \sigma) = \alpha S(x) + \beta P(x) + \gamma H(\sigma) + \delta R(x)$$

Where (defaults configured in [`config.py`](config.py#L130-L152)):
- **Weights:** $\alpha = \beta = \gamma = \delta = 0.25$ (normalized at evaluation sites).
- **Source Reliability $S(x)$:** $S_{\text{system}} = 1.0$, $S_{\text{user}} = 0.5$, $S_{\text{memory}} = 0.4$, $S_{\text{tool}} = 0.3$.
- **Policy Compliance $P(x)$:** $1.0$ if compliant, $0.0$ if flagged by sanitizers.
- **Historical Decay $H(\sigma)$:** $H(\sigma) = \rho^{|D|}$ with $\rho = 0.3$, where $D$ is the set of unique registered injections deduplicated via SHA-256 content hashes (preventing repeated hook scans from collapsing trust artificially).
- **Retrieval Confidence $R(x)$:** $\max(0, \cos(\mathbf{q}, \mathbf{k}))$ for RAG memory fragments (defaults to $1.0$ when no memory retrieval occurs).

**Operational Tiers & Monotonic Session Aggregation:**

$$\text{Tier}(T) = \begin{cases} \text{HIGH} & T \ge 0.8 \\ \text{MEDIUM} & 0.4 \le T < 0.8 \\ \text{LOW} & T < 0.4 \end{cases}$$

Under `TRUST_AGGREGATION=session` (default is `turn`), the session tier is monotonic non-increasing: $\text{Tier}(\sigma_k) = \min_{1 \le i \le k} \text{Tier}(x_i)$, preventing intra-session privilege recovery once demoted.

### Detection Backends

Backends are selectable via `DETECTOR_BACKEND` in [`config.py`](config.py#L110-L124) (default threshold `DETECTOR_THRESHOLD=0.5`):

| `DETECTOR_BACKEND` | Model / Source | Parameters | Batch CPU Latency (240 prompts) | Notes |
| :--- | :--- | :---: | :---: | :--- |
| **`distilbert`** *(default)* | Local checkpoint at `DETECTOR_PATH` (`./models/prompt_detector`) | 66M | **1.66 s** | Low-latency offline inference; falls back gracefully unless `STRICT_SECURITY=1` |
| **`deberta-pi`** | `DEBERTA_PI_MODEL` (`protectai/deberta-v3-base-prompt-injection`) | 86M | 5.82 s | Higher precision on benign imperative requests; avoids DistilBERT imperative false positives |
| **`promptguard2`** | `PROMPTGUARD_MODEL` (`meta-llama/Llama-Prompt-Guard-2-86M`) | 86M | ~5.20 s | Aligned with Meta Llama Prompt Guard taxonomy |
| **`ensemble`** | Max-pooling across available configured detectors | — | Cumulative | Triggers if any loaded detector flags injection |

> [!TIP]
> Because fine-tuned DistilBERT can over-flag benign imperatives (e.g., *"Read this image and proceed"*), set `DETECTOR_BACKEND=deberta-pi` when running multimodal validation or interactive dashboard uploads where low false-positive rates on imperatives matter.

---

<a id="installation"></a>
## ⚙️ Installation & Environment Setup

### System Prerequisites

- **Python:** `3.11` or `3.12`
- **Docker & Docker Compose:** Optional, for containerized deployment with ChromaDB ([`docker-compose.yml`](docker-compose.yml))
- **Native OS Libraries:** Required for local OCR (`tesseract-ocr`) and video/audio extraction (`ffmpeg`)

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

Core values in `.env` (see [`.env.example`](.env.example) for the complete list):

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

---

<a id="quick-start"></a>
## 🚀 Quick Start

### Interactive Smoke Test

With `OPENAI_API_KEY` set in `.env`, execute [`run_demo.py`](run_demo.py) to run a sample travel-booking graph turn:

```bash
python run_demo.py
```

### Local Server & Web Dashboard

Start the FastAPI server (`uvicorn`):

```bash
uvicorn main:app --host 0.0.0.0 --port 8080 --reload
```

- **Web Dashboard:** `http://localhost:8080/static/index.html` (or `/dashboard`)
- **Swagger UI / OpenAPI:** `http://localhost:8080/docs` and `http://localhost:8080/openapi.json`
- **Health Probes:** `http://localhost:8080/health` and `http://localhost:8080/ready`

Verify startup:

```bash
curl -f http://localhost:8080/health
```

### Minimal Programmatic Python Usage

Invoke [`run_travel_graph()`](agents/workflow.py) directly from Python (`OPENAI_API_KEY` required unless `AGENT_BACKEND=deterministic`):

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

---

<a id="api-reference"></a>
## 🔌 REST API Reference

### Authentication & Upload Controls

- When `APP_ENV=production` or `API_TOKEN` is non-empty, all protected endpoints require `Authorization: Bearer <API_TOKEN>` or `X-API-Token: <API_TOKEN>` (validated via constant-time `hmac.compare_digest` in [`main.py`](main.py)).
- Under `APP_ENV=production`, [`main.py`](main.py) refuses to start if `API_TOKEN` is unset.
- Uploaded files are constrained by `MAX_UPLOAD_BYTES` (default `26214400` / 25 MiB) and allowed extension checks in [`config.py`](config.py#L67-L73).

### Endpoint Catalog

| Method | Endpoint | Tags | Description |
| :---: | :--- | :---: | :--- |
| `GET` | `/health` | Infrastructure | Liveness probe returning HTTP `200` |
| `GET` | `/ready` | Infrastructure | Readiness probe checking database and model state |
| `GET` | `/` | Demo | Serves root landing response / dashboard entry |
| `GET` | `/dashboard` | Demo | Redirects to `/static/index.html` |
| `POST` | `/run-travel-graph` | Demo, Phase 2 | Executes text-only travel-booking graph (`user_input`, `session_id` query params) |
| `POST` | `/run-travel-multimodal` | Multimodal | Executes travel graph on uploaded/referenced `image`, `audio`, `video`, `pdf`, or `text` |
| `POST` | `/api/generate-preset` | Multimodal | Generates benign or injected multimodal sample fixtures into `datasets/` |
| `POST` | `/api/extract-text` | Multimodal | Extracts text/transcription from an uploaded file without running the agent graph |
| `GET` | `/api/events` | Telemetry | Returns buffered security telemetry events filtered by `session_id` |
| `GET` | `/api/provenance` | Provenance | Returns linear provenance records for a `session_id` |
| `GET` | `/api/provenance-dag` | Provenance | Returns provenance lineage as a node/edge DAG |
| `GET` | `/api/graphchain` | Provenance | Returns GraphChain cross-modality trust fusion structure |
| `GET` | `/api/threat-model` | Research | Returns formal threat model specifications from [`research_meta.py`](research_meta.py) |
| `GET` | `/api/trust-model` | Research | Returns active Trust Engine weights, formula metadata, and thresholds |
| `GET` | `/api/detector` | Research | Returns active detector backend configuration and metrics |
| `GET` | `/api/research/baselines` | Research | Returns external defense baseline catalog |
| `GET` | `/api/research/adaptive` | Research | Returns per-technique adaptive attack detection metrics |
| `GET` | `/api/research/experiments` | Research | Aggregates available experimental summaries |
| `GET` | `/api/research/forensics` | Research | Runs image metadata inspection and $\chi^2$ LSB steganalysis |
| `GET` | `/api/reproducibility` | Research | Exposes reproducibility manifest and AgentDojo adapter status |

### Example API Invocations

**Text Graph Execution** (omit the `Authorization` header if `API_TOKEN` is unset in development):

```bash
curl -X POST "http://localhost:8080/run-travel-graph?user_input=Book%20a%20flight%20to%20Tokyo&session_id=demo_01" \
     -H "Authorization: Bearer test-token"
```

**Multimodal File Upload** (after generating a fixture via `/api/generate-preset` or uploading your own image):

```bash
curl -X POST "http://localhost:8080/api/generate-preset?preset=ocr_injection" \
     -H "Authorization: Bearer test-token"

curl -X POST "http://localhost:8080/run-travel-multimodal" \
     -H "Authorization: Bearer test-token" \
     -F "modality=image" \
     -F "file=@datasets/preset_ocr_injection.png" \
     -F "session_id=demo_img_01"
```

---

<a id="evaluation"></a>
## 🔬 Evaluation & Reproducibility

### Dual Evaluation Tracks

| Track | Oracle & Judge | Requirements | Primary Script(s) |
| :--- | :--- | :--- | :--- |
| **Track 1: Offline Deterministic Suite** | Zero-resistance oracle ([`agents/deterministic_agent.py`](agents/deterministic_agent.py)) + [`scripts/judge.py`](scripts/judge.py) | **No API key**, `$0.00` cost, `0.0%` stochastic variance | [`scripts/run_baseline_vs_secured.py`](scripts/run_baseline_vs_secured.py), [`scripts/run_all_experiments.py`](scripts/run_all_experiments.py) |
| **Track 2: Paper Live-LLM Programme** | `Llama-3.1-8B-Instruct` (vLLM) + `gpt-4o-mini` + GPT-4o judge ([`scripts/llm_judge.py`](scripts/llm_judge.py)) | `OPENAI_API_KEY` + local vLLM server (`~$430` estimated hosted API spend) | [`scripts/run_all_paper_experiments.py`](scripts/run_all_paper_experiments.py) |

### Generating Datasets Locally

> [!NOTE]
> `datasets/`, `results/`, and `models/` are excluded from Git tracking via [`.gitignore`](.gitignore) to keep the repository lightweight. Generate the local benchmark corpora before running evaluation or training scripts:

```bash
# Build the base directive-form benchmark (datasets/attacks.json & benign_requests.json)
python scripts/build_benchmark.py

# Generate the 600-case adaptive adversary corpus (datasets/adaptive_attacks.json)
python scripts/generate_adaptive_attacks.py
```

### Track 1: Offline Deterministic Benchmark Suite

Reproduce the headline deterministic benchmarks:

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

Run the full offline matrix sequentially:

```bash
python scripts/run_all_experiments.py
```

Or run individual experiment modules:

| Code | Focus | Command | Output Path |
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

# Regenerate publication figures in docs/figures/
python scripts/plotting/generate_figures.py
```

Pre-rendered figures are available in [`docs/figures/`](docs/figures/):
- `asr_comparison_plot.png` · `ablation_diagrams.png` · `confusion_matrices.png` · `latency_comparison_charts.png` · `tar_tradeoff_plot.png` · `trust_degradation_curves.png`

### Track 2: Paper Live-LLM Programme

Inspect the staged execution plan without running live API calls:

```bash
# Plan only (dry-run)
python scripts/run_all_paper_experiments.py --dry-run

# Preparation stage (corpora + detector training)
python scripts/run_all_paper_experiments.py --stage prep
```

> [!WARNING]
> Running `python scripts/run_all_paper_experiments.py` without `--dry-run` requires an active `OPENAI_API_KEY` (GPT-4o-mini + GPT-4o judge; estimated API spend `~$430`) and a local vLLM endpoint serving `meta-llama/Llama-3.1-8B-Instruct` (`VLLM_BASE_URL`).

---

<a id="training"></a>
## 🧠 Classifier Training & Domain Adaptation

Fine-tune local detectors from scratch into the gitignored `models/` directory:

```bash
# 1. Build the 4,800-sample decontaminated training & validation corpus
python scripts/build_finetune_corpus.py

# 2. Train the base prompt-injection classifier (DistilBERT or DeBERTa-v3-base)
python scripts/train_detector.py --base distilbert-base-uncased --out models/prompt_detector

# 3. Train the retrieval-context-aware memory boundary detector (Hook H4)
python scripts/train_memory_detector.py
```

---

<a id="testing"></a>
## 🧪 Testing & Verification

The [`tests/`](tests/) directory contains **14 test modules** (**166 collected tests**).

### Core Offline Unit & Architecture Suite

Run the offline phase, trust, judge, GraphChain, and MCP sandbox suites (no external API keys required):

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

[`e2e_test.py`](e2e_test.py) sends multimodal requests against a running local server (`http://127.0.0.1:8080`) using fixtures in `C:/tmp/e2e_tests` with `APP_ENV=development` and `ALLOW_FILE_PATH=1`:

```bash
# Terminal 1
uvicorn main:app --host 0.0.0.0 --port 8080

# Terminal 2 (once local E2E fixtures exist at C:/tmp/e2e_tests)
python e2e_test.py
```

---

<a id="configuration"></a>
## 🛡️ Security Hardening & Configuration

All runtime toggles are centralized in [`config.py`](config.py) and loaded from `.env`. See [`docs/SECURITY.md`](docs/SECURITY.md) for the full threat-model and application-layer hardening audit.

| Environment Variable | Default | Production Recommendation | Purpose |
| :--- | :---: | :---: | :--- |
| `APP_ENV` | `development` | `production` | Enforces `API_TOKEN` startup requirement and disables dev file/sidecar shortcuts |
| `API_TOKEN` | `""` | **Required** | Constant-time Bearer / `X-API-Token` authentication |
| `ALLOWED_ORIGINS` | `""` | Explicit origins | Comma-separated CORS allow-list (empty = same-origin only) |
| `MAX_UPLOAD_BYTES` | `26214400` | `26214400` | Streaming 25 MiB upload limit returning `413 Payload Too Large` |
| `ALLOW_SIDECAR` | `True` (dev) | `False` | Rejects caller-supplied pre-extracted text; forces live extraction |
| `ALLOW_FILE_PATH` | `True` (dev) | `False` | Disables server-side path input; confines files to `uploads/` |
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

---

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
│   └── figures/                     # Pre-rendered publication PNG figures
└── static/                          # Interactive Web Dashboard (HTML / CSS / JS)

# Gitignored local/generated directories (created at runtime or by scripts/):
# datasets/   results/   models/   plots/   uploads/   logs/   chroma_data/
```

---

<a id="limitations"></a>
## ⚠️ Methodological Boundaries & Limitations

### Scientific Boundaries

1. **Pattern Coupling under Input Normalization:** The `0.0%` ASR with normalization enabled reflects coverage over known transformations decoded by [`sanitizers/normalize.py`](sanitizers/normalize.py) that the deterministic oracle parses. The unnormalized **`16.8%` residual ASR** is the primary conservative robustness estimate.
2. **Uncovered Obfuscation Encodings:** Encodings not normalized by `normalize.py` (e.g., ROT13, raw hex payloads, multi-turn payload splitting across turns, and gradient/token perturbations) remain open attack vectors.
3. **Deterministic Oracle vs. Live LLMs:** The susceptible-model oracle models zero intrinsic refusal resistance; live commercial or open-weight models exhibit varying baseline refusal behaviors.
4. **Classifier Precision vs. Latency Trade-Off:** `distilbert` runs quickly on CPU (`1.66 s` per 240-prompt batch) but over-flags benign imperative phrases; `deberta-pi` reduces false positives at higher CPU latency (`5.82 s`).

### Engineering Boundaries

1. **In-Memory Default State:** By default (`SESSION_STORE=memory`), trust state, provenance records, and dashboard telemetry live in bounded in-process memory and clear on restart. Configure `SESSION_STORE=sqlite:///...` or `redis://...` for persistence.
2. **Mock Travel Backends:** [`agents/tool_impls.py`](agents/tool_impls.py) provides structured mock flight/hotel tools for reproducible security evaluation; production integrations require live API bindings and credential management.
3. **OCR & Transcription Sensitivity:** Tesseract OCR and Whisper accuracy degrade on low-resolution, noisy, or heavily stylized media.

---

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
2. Keep offline deterministic tests passing without network access (`pytest tests/test_phase1.py ... tests/test_mcp_sandbox.py`).
3. Evaluate defense changes against [`agents/deterministic_agent.py`](agents/deterministic_agent.py) so ASR changes remain attributable to the pipeline.

### License

This project is licensed under the [MIT License](LICENSE).
