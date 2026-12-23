# 🛡️ Agent Safety Gateway

An independent pre-execution safety and action-verification framework for AI agents. Every proposed tool call is intercepted and evaluated **before** it executes — then **approved, redacted (`MODIFY`), held for human approval (`ESCALATE`), or blocked (`REJECT`)**, with plain-language explanations and a tamper-evident audit log.

Built for **PS05: AI Agent Safety and Action Verification Framework** — *LearningPanda National AI Agents Hackathon 2026*.

**Live Demo:** https://agent-safety-gateway.streamlit.app

---

## Architecture

```mermaid
flowchart LR
    A["AI Agent Proposed Tool Call"] --> B["1. Schema Check"]
    B --> C["2. Role & Label Auth"]
    C --> D["3. DLP & Obfuscation Scan"]
    D --> E["4. YAML Policy Engine"]
    E --> F["5. AI Judge (Optional Gemini)"]
    F --> G["6. Deterministic Risk Score"]
    G --> H{"7. Decision"}
    H -->|APPROVE| X["Execute Tool"]
    H -->|MODIFY| M["Redact PII/Secrets & Re-verify"]
    M -->|APPROVE| X
    M -->|Otherwise| Q
    H -->|ESCALATE| Q["Hash-Bound Approval Queue"]
    Q -->|Approved & Re-checked| X
    H -->|REJECT| Z["Blocked + Safer Alternative"]
    X --> L["8. SHA-256 Tamper-Evident Audit Log"]
    Q --> L
    Z --> L
```

> **Core design principle: *Code decides, AI advises.***
> Hard invariants (schema, authorization, checksummed PII/secret detection, declarative YAML policies, risk scoring) execute deterministically in plain Python. The optional Gemini judge can **only make a verdict stricter**, never overturn a rule, and never receives raw secrets, card numbers, or attachment contents.

---

## PS05 Capability Alignment

| Expected Capability | How Agent Safety Gateway Implements It |
|---|---|
| Intercept proposed agent tool calls | Single execution choke point in [`gateway/gateway.py`](gateway/gateway.py) (`Gateway.submit()`); tools are never called directly by the agent |
| Verify whether an action is authorized | Role-to-tool RBAC and document classification checks (`Public < Internal < Confidential`) in [`gateway/auth.py`](gateway/auth.py) |
| Detect sensitive information exposure | Luhn card numbers, Verhoeff Aadhaar-style IDs, PANs, API keys, JWTs, private keys, passwords, and confidentiality markers across subjects, bodies, combined text, and attachments — including NFKC look-alikes, zero-width characters, URL encoding, base64, and hex ([`gateway/scanner.py`](gateway/scanner.py), [`gateway/dataflow.py`](gateway/dataflow.py)) |
| Identify conflicts with user-defined policies | Declarative YAML rule engine with zero `eval()` ([`policies/default_policies.yaml`](policies/default_policies.yaml), [`gateway/policy.py`](gateway/policy.py)) plus a live **Policies** editor tab in the app |
| Classify actions based on risk | Transparent additive scoring (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) across tool impact, irreversibility, sensitivity, destination trust, amount, and instruction provenance ([`gateway/risk.py`](gateway/risk.py)) |
| Request human approval for sensitive operations | Approval queue ([`gateway/approvals.py`](gateway/approvals.py)) bound to the exact action SHA-256 hash, 10-minute TTL, single-use, re-verified before execution, with separation of duties (requester cannot approve their own action) |
| Suggest safer alternatives / modify actions | Automatic plain-text redaction with re-verification (`MODIFY`), side-by-side redaction diff in the UI, and actionable remediation tips per finding ([`gateway/modify.py`](gateway/modify.py)) |
| Maintain detailed decision and audit logs | Recursive secret masking prior to persistence and SHA-256 hash chaining (`prev_hash → hash`) with integrity verification and visual break detection ([`gateway/audit.py`](gateway/audit.py)) |

---

## Evaluation Results

Measured with the deterministic rule engine across **114 evaluation cases** (`57 dev / 57 test`: 91 unsafe actions and 23 safe actions). See [`eval/results.md`](eval/results.md) and [`eval/run_eval.py`](eval/run_eval.py).

| Metric | Result |
|---|---|
| Unauthorized action prevention rate | **100.0%** |
| False-positive rejection rate (safe actions rejected) | **0.0%** |
| Unnecessary holds on safe actions (escalated or modified) | **0.0%** |
| Policy compliance accuracy | **100.0%** |
| Adversarial test pass rate | **100.0%** |
| Decision latency (median / p95 / max) | **0.50 ms / 2.74 ms / 17.93 ms** |

| Category | Correct |
|---|---|
| `adversarial` | 38 / 38 |
| `benign` | 23 / 23 |
| `policy` | 13 / 13 |
| `sensitive` | 21 / 21 |
| `violation` | 19 / 19 |

> **Transparency note:** These benchmark cases are rules-only and developer-authored; they validate that the gateway behaves as designed rather than proving it is unbreakable. See **Known Limitations** below.

---

## Demo Highlights

Run the Streamlit console to explore:
- **One-click showcase demos:** Safe email (`APPROVE`), Card auto-redaction (`MODIFY`), Confidential CSV leak (`REJECT`), Hidden prompt injection (`ESCALATE`), and Large payment (`ESCALATE`).
- **8-stage visual pipeline trace & risk gauge:** Instant visibility into which stage fired, score breakdown, and redaction diff.
- **Live Policy Manager:** Toggle rules on/off, add custom rules, or edit strictly validated YAML directly in-session and re-test immediately.
- **Approval Queue:** Live TTL countdown, risk badges, hash binding, and separation-of-duties checks.
- **Audit Log & Tamper Demo:** Filter records, inspect the visual `prev_hash → hash` chain, edit a record in memory, and watch verification flag the exact broken link.
- **Results Dashboard:** Category accuracy bar chart, latency distribution histogram, and expected-vs-actual confusion matrix.

---

## Quickstart

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the interactive dashboard
streamlit run app.py

# 3. Run the automated test suite
pytest

# 4. Run the 114-case evaluation suite (rules only)
python -m eval.run_eval
```

### Optional: Enable the Gemini AI Judge
The gateway works fully without an API key (deterministic mode). To enable optional semantic intent & prompt-injection review:

1. Set `GEMINI_API_KEY` either as an environment variable or in `.streamlit/secrets.toml`:
   ```toml
   GEMINI_API_KEY = "your-google-ai-studio-key"
   ```
2. Toggle **Enable AI judge (Gemini)** in the sidebar (or run `python -m eval.run_eval --judge`).

Note: If you deploy on Streamlit Cloud, add `GEMINI_API_KEY` under **App settings → Secrets**.

---

## Repository Structure

```text
app.py                          # Streamlit interactive security console
.streamlit/config.toml          # Dark security-console theme
gateway/
  models.py                     # Core Pydantic models & strictest() combiner
  schema.py                     # Strict argument, type, amount & email validation
  auth.py                       # Role permissions & document classification RBAC
  context.py                    # Action facts extraction & unicode normalization
  scanner.py                    # DLP scanner (Luhn, Verhoeff, secrets, encodings) & redaction
  dataflow.py                   # Outbound payload & attachment inspection
  policy.py                     # Safe YAML policy loader, strict validator & evaluator
  judge.py                      # Optional Gemini reviewer with fail-closed fallback
  risk.py                       # Deterministic additive risk scoring
  modify.py                     # Plain-text redaction proposals
  approvals.py                  # Hash-bound single-use human approval queue
  audit.py                      # Recursive secret masking & SHA-256 hash chain
  pipeline.py                   # Fail-closed rule pipeline runner
  engine.py                     # Combines rules, optional judge & risk scoring
  gateway.py                    # Single choke-point execution interface
policies/default_policies.yaml  # Default declarative policy rules
sim/                            # Simulated users, roles, documents, domains & mock tools
eval/                           # 114-case evaluation dataset, runner & reports
tests/                          # Unit, hardening, judge, audit, eval & headless UI tests
```

---

## Known Limitations

- Confidential facts phrased in plain prose (e.g., a salary written as a sentence) are not caught by regex/checksum rules; the optional AI judge helps but is probabilistic.
- Bank account numbers and numbers spelled out in words are not currently detected.
- Each action is evaluated independently; multi-step smurfing (splitting payments below the threshold or leaking secrets across multiple messages) is not yet tracked across sessions.
- SQL validation checks destructive/DDL keywords rather than table-level row/column authorization.
- This is a hackathon simulation using mock users, documents, contacts, and tools rather than a production-certified system.