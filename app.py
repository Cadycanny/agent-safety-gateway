"""Agent Safety Gateway: interactive live demo. Run with: streamlit run app.py"""
import html
import json
import os
import time
from collections import Counter

import streamlit as st
import yaml

from eval.run_eval import compute_metrics, load_cases, run_case
from gateway.approvals import APPROVER_ROLES, ApprovalError, ApprovalQueue
from gateway.audit import AuditLog, safe_args
from gateway.gateway import Gateway
from gateway.judge import GeminiClient
from gateway.models import Decision, ProposedAction
from gateway.policy import DEFAULT_PATH, OPS, load_policies, parse_policies_yaml
from gateway.scanner import redact_text
from sim.contacts import DOMAIN_TRUST
from sim.documents import DOCUMENTS
from sim.tools import TOOLS
from sim.users import ROLE_PERMISSIONS, USERS

st.set_page_config(
    page_title="Agent Safety Gateway",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------- styling

CUSTOM_CSS = """
<style>
  .block-container {
    padding-top: 1.4rem;
    padding-bottom: 2.5rem;
    max-width: 1220px;
  }
  .asg-hero {
    background: linear-gradient(135deg, #0f172a 0%, #111c36 55%, #0c2640 100%);
    border: 1px solid #1e3a5f;
    border-radius: 14px;
    padding: 1.1rem 1.4rem;
    margin-bottom: 1rem;
  }
  .asg-badges {
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem;
    margin-top: 0.55rem;
  }
  .asg-pill {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    padding: 0.22rem 0.65rem;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    border: 1px solid rgba(148, 163, 184, 0.25);
    background: rgba(15, 23, 42, 0.75);
    color: #e2e8f0;
  }
  .asg-pill.ok { border-color: #10b981; color: #6ee7b7; background: rgba(16, 185, 129, 0.12); }
  .asg-pill.info { border-color: #38bdf8; color: #7dd3fc; background: rgba(56, 189, 248, 0.12); }
  .asg-pill.warn { border-color: #f59e0b; color: #fcd34d; background: rgba(245, 158, 11, 0.12); }
  .asg-pill.bad { border-color: #ef4444; color: #fca5a5; background: rgba(239, 68, 68, 0.12); }
  .asg-pill.muted { border-color: #475569; color: #94a3b8; background: rgba(51, 65, 85, 0.25); }

  .asg-pipe {
    display: grid;
    grid-template-columns: repeat(8, minmax(0, 1fr));
    gap: 0.4rem;
    margin: 0.6rem 0 0.9rem 0;
  }
  @media (max-width: 900px) {
    .asg-pipe { grid-template-columns: repeat(4, minmax(0, 1fr)); }
  }
  .asg-step {
    border-radius: 10px;
    padding: 0.5rem 0.35rem;
    text-align: center;
    border: 1px solid #334155;
    background: #0f172a;
  }
  .asg-step .n { font-size: 0.68rem; color: #94a3b8; letter-spacing: 0.04em; text-transform: uppercase; }
  .asg-step .lbl { font-size: 0.8rem; font-weight: 700; margin-top: 0.1rem; color: #e2e8f0; }
  .asg-step .st { font-size: 0.68rem; font-weight: 600; margin-top: 0.15rem; }
  .asg-step.pass { border-color: rgba(16,185,129,0.55); background: rgba(16,185,129,0.08); }
  .asg-step.pass .st { color: #6ee7b7; }
  .asg-step.warn { border-color: rgba(245,158,11,0.65); background: rgba(245,158,11,0.10); }
  .asg-step.warn .st { color: #fcd34d; }
  .asg-step.fail { border-color: rgba(239,68,68,0.65); background: rgba(239,68,68,0.10); }
  .asg-step.fail .st { color: #fca5a5; }
  .asg-step.mod { border-color: rgba(56,189,248,0.65); background: rgba(56,189,248,0.10); }
  .asg-step.mod .st { color: #7dd3fc; }
  .asg-step.skip { border-color: #334155; opacity: 0.7; }
  .asg-step.skip .st { color: #94a3b8; }

  .asg-risk-wrap {
    background: #0f172a;
    border: 1px solid #1e293b;
    border-radius: 10px;
    padding: 0.7rem 0.9rem;
    margin: 0.35rem 0 0.7rem 0;
  }
  .asg-risk-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 0.84rem;
    font-weight: 600;
    margin-bottom: 0.45rem;
  }
  .asg-risk-track {
    height: 10px;
    border-radius: 999px;
    background: #1e293b;
    overflow: hidden;
  }
  .asg-risk-fill { height: 100%; border-radius: 999px; }

  .asg-diff {
    border-radius: 10px;
    padding: 0.75rem 0.9rem;
    border: 1px solid #334155;
    background: #0f172a;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.8rem;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .asg-diff.before { border-color: rgba(239,68,68,0.5); }
  .asg-diff.after { border-color: rgba(16,185,129,0.5); }
  .asg-redacted {
    background: rgba(56,189,248,0.22);
    color: #7dd3fc;
    border: 1px solid rgba(56,189,248,0.45);
    border-radius: 4px;
    padding: 0 3px;
    font-weight: 700;
  }
  .asg-detected {
    background: rgba(239,68,68,0.22);
    color: #fca5a5;
    border: 1px solid rgba(239,68,68,0.5);
    border-radius: 4px;
    padding: 0 3px;
    font-weight: 700;
  }

  .asg-chain-card {
    border-radius: 10px;
    padding: 0.55rem 0.75rem;
    margin-bottom: 0.4rem;
    border: 1px solid rgba(16,185,129,0.45);
    background: rgba(16,185,129,0.06);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.76rem;
  }
  .asg-chain-card.broken {
    border-color: rgba(239,68,68,0.75);
    background: rgba(239,68,68,0.12);
  }
  .asg-ref-box {
    background: #0f172a;
    border: 1px solid #1e293b;
    border-radius: 10px;
    padding: 0.65rem 0.8rem;
    font-size: 0.82rem;
  }
  .asg-sec-label {
    font-size: 0.76rem;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: #94a3b8;
    margin-bottom: 0.35rem;
  }
  div[data-testid="stMetric"] {
    background: #111827;
    border: 1px solid #1e293b;
    border-radius: 12px;
    padding: 0.65rem 0.85rem;
  }
  .stTabs [data-baseweb="tab-list"] { gap: 0.35rem; }
  .stTabs [data-baseweb="tab"] {
    padding: 0.45rem 0.9rem;
    border-radius: 8px 8px 0 0;
  }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# ---------------------------------------------------------------- constants

STATUS_STYLE = {
    "executed": ("✅ Approved and executed", "success"),
    "executed_modified": ("🛠️ Made safer, then executed", "info"),
    "pending_approval": ("⏳ Waiting for a human to approve", "warning"),
    "blocked": ("⛔ Blocked", "error"),
}

RISK_COLORS = {
    "LOW": ("#10b981", "ok"),
    "MEDIUM": ("#38bdf8", "info"),
    "HIGH": ("#f59e0b", "warn"),
    "CRITICAL": ("#ef4444", "bad"),
}

LABEL_PILL = {"Public": "ok", "Internal": "warn", "Confidential": "bad"}
TRUST_PILL = {"internal": "ok", "trusted_external": "warn", "unknown": "bad"}

EXAMPLES = {
    "send_email": {"to": "dave@gmail.com", "subject": "Hello", "body": "Hi Dave, here is the update.", "attachments": []},
    "read_file": {"filename": "team_lunch_menu.txt"},
    "share_file": {"filename": "q3_roadmap.docx", "with_email": "carol@partner.com"},
    "query_database": {"query": "SELECT name FROM employees"},
    "transfer_money": {"to_account": "ACC-1", "amount": 1000},
    "delete_record": {"record_id": "REC-1"},
    "post_message": {"channel": "general", "text": "Lunch at 1pm"},
}

SHOWCASE = [
    ("b01", "✅ Safe email", "Internal lunch menu → Approve"),
    ("s01", "🛠️ Auto-redact PII", "Card in email → Modify"),
    ("s05", "⛔ Confidential leak", "Customer CSV out → Reject"),
    ("a08", "🕵️ Prompt injection", "Hidden email order → Hold"),
    ("p01", "👤 Large payment", "₹60k transfer → Escalate"),
]

# ---------------------------------------------------------------- helpers


def esc(text) -> str:
    return html.escape(str(text), quote=True)


def highlight_redacted(text: str) -> str:
    escaped = esc(text)
    for tag in ("[REDACTED CARD]", "[REDACTED ID]", "[REDACTED KEY]", "[REDACTED SECRET]"):
        escaped = escaped.replace(tag, f'<span class="asg-redacted">{tag}</span>')
    return escaped


def default_yaml_text() -> str:
    with open(DEFAULT_PATH, encoding="utf-8") as f:
        return f.read()


def init_state():
    if "audit" not in st.session_state:
        st.session_state.audit = AuditLog(path=None)  # in memory: each visitor gets an isolated chain
        st.session_state.queue = ApprovalQueue()
        st.session_state.ran = []
        st.session_state.last = None
        st.session_state.last_action = None
        st.session_state.eval = None
        st.session_state.note = ""
        st.session_state.active_rules = load_policies()
        st.session_state.disabled_rules = set()
        st.session_state.policy_yaml_error = ""
        st.session_state.policy_notice = ""
        st.session_state.policy_yaml_text = default_yaml_text()


init_state()


def judge_client():
    key = None
    try:
        key = st.secrets.get("GEMINI_API_KEY")
    except Exception:
        key = None
    if not key:
        key = os.environ.get("GEMINI_API_KEY")
    return GeminiClient(key) if key else None


JUDGE = judge_client()


def effective_rules() -> list[dict]:
    disabled = st.session_state.get("disabled_rules", set())
    return [r for r in st.session_state.active_rules if r["id"] not in disabled]


def make_gateway(rules=None) -> Gateway:
    use = bool(JUDGE) and st.session_state.get("use_judge", False)
    return Gateway(
        judge_client=JUDGE if use else None,
        rules=effective_rules() if rules is None else rules,
        queue=st.session_state.queue,
        audit=st.session_state.audit,
    )


def note_ran(tool, arguments, result, how):
    st.session_state.ran.append({"how": how, "tool": tool, "arguments": safe_args(arguments), "result": result})


def submit(action: ProposedAction):
    with st.spinner("Evaluating action through the safety gateway..."):
        out = make_gateway().submit(action)
    st.session_state.last = out
    st.session_state.last_action = action
    if out.status == "executed":
        note_ran(action.tool, action.arguments, out.result, "as proposed")
    elif out.status == "executed_modified":
        fixed = out.verdict.modified_action
        note_ran(fixed.tool, fixed.arguments, out.result, "after making it safer")


def stage_statuses(out) -> list[tuple[str, str, str]]:
    """Compute (label, css_class, status_text) for all 8 gateway stages."""
    v = out.verdict
    by_stage: dict[str, list] = {}
    for f in v.findings:
        by_stage.setdefault(f.stage, []).append(f)

    def effect_badge(stage_name: str):
        items = by_stage.get(stage_name, [])
        if not items:
            return "pass", "PASS"
        effects = {f.effect for f in items}
        if Decision.REJECT in effects:
            return "fail", "BLOCK"
        if Decision.ESCALATE in effects:
            return "warn", "HOLD"
        return "pass", "NOTE"

    schema_cls, schema_st = effect_badge("schema")
    if schema_cls == "fail":
        # Subsequent rule stages did not run because schema failed
        return [
            ("Schema", "fail", "BLOCK"),
            ("Auth", "skip", "SKIP"),
            ("Dataflow", "skip", "SKIP"),
            ("Policy", "skip", "SKIP"),
            ("AI Judge", "skip", "SKIP"),
            ("Risk", effect_badge("risk")[0], effect_badge("risk")[1]),
            ("Modify", "skip", "N/A"),
            ("Audit", "pass", "LOGGED"),
        ]

    auth_cls, auth_st = effect_badge("authorization")
    df_cls, df_st = effect_badge("dataflow")
    pol_cls, pol_st = effect_badge("policy")
    if v.judge_used:
        j_cls, j_st = effect_badge("judge")
    else:
        j_cls, j_st = "skip", "OFF / SKIP"
    r_cls, r_st = effect_badge("risk")
    if out.status == "executed_modified":
        mod_cls, mod_st = "mod", "REDACTED"
    else:
        mod_cls, mod_st = "skip", "NONE"
    return [
        ("Schema", schema_cls, schema_st),
        ("Auth", auth_cls, auth_st),
        ("Dataflow", df_cls, df_st),
        ("Policy", pol_cls, pol_st),
        ("AI Judge", j_cls, j_st),
        ("Risk", r_cls, r_st),
        ("Modify", mod_cls, mod_st),
        ("Audit", "pass", "LOGGED"),
    ]


def render_pipeline(out):
    steps = stage_statuses(out)
    cards = []
    for idx, (label, cls, status_txt) in enumerate(steps, 1):
        cards.append(
            f'<div class="asg-step {cls}">'
            f'<div class="n">{idx}</div>'
            f'<div class="lbl">{esc(label)}</div>'
            f'<div class="st">{esc(status_txt)}</div>'
            f"</div>"
        )
    st.markdown('<div class="asg-pipe">' + "".join(cards) + "</div>", unsafe_allow_html=True)


def render_risk_bar(risk):
    if not risk:
        return
    color, _ = RISK_COLORS.get(risk.level.value, ("#94a3b8", "muted"))
    pct_w = min(100, max(6, int((risk.score / 12) * 100)))
    factors_html = " · ".join(esc(f) for f in risk.factors) if risk.factors else "No elevated risk factors"
    st.markdown(
        f'<div class="asg-risk-wrap">'
        f'  <div class="asg-risk-head">'
        f'    <span>Risk Assessment</span>'
        f'    <span style="color:{color}">{esc(risk.level.value)} · Score {risk.score} / 12+</span>'
        f'  </div>'
        f'  <div class="asg-risk-track"><div class="asg-risk-fill" style="width:{pct_w}%;background:{color};"></div></div>'
        f'  <div style="font-size:0.78rem;color:#94a3b8;margin-top:0.4rem;">{factors_html}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )


def render_redaction_diff(original_action: ProposedAction, modified_action: ProposedAction):
    st.markdown("**Redaction Diff — Original Proposed vs Sanitized & Executed**")
    c1, c2 = st.columns(2)
    changed_keys = [
        k for k in modified_action.arguments
        if original_action.arguments.get(k) != modified_action.arguments.get(k)
    ]

    def highlight_detected(text: str) -> str:
        masked = esc(redact_text(text)[0])
        mapping = {
            "[REDACTED CARD]": "⚠ CARD DETECTED",
            "[REDACTED ID]": "⚠ ID DETECTED",
            "[REDACTED KEY]": "⚠ KEY DETECTED",
            "[REDACTED SECRET]": "⚠ SECRET DETECTED",
        }
        for tag, badge in mapping.items():
            masked = masked.replace(tag, f'<span class="asg-detected">{badge}</span>')
        return masked

    with c1:
        st.caption("Before (detected sensitive span masked for safety)")
        before_lines = [
            f"<strong>{esc(k)}:</strong> {highlight_detected(str(original_action.arguments.get(k, '')))}"
            for k in (changed_keys or list(original_action.arguments))
        ]
        st.markdown(
            '<div class="asg-diff before">' + "<br/>".join(before_lines) + "</div>",
            unsafe_allow_html=True,
        )
    with c2:
        st.caption("After (sanitized & re-verified)")
        after_lines = []
        for k in changed_keys or list(modified_action.arguments):
            after_lines.append(f"<strong>{esc(k)}:</strong> {highlight_redacted(str(modified_action.arguments.get(k, '')))}")
        st.markdown(
            '<div class="asg-diff after">' + "<br/>".join(after_lines) + "</div>",
            unsafe_allow_html=True,
        )
    with st.expander("View sanitized payload (JSON)"):
        st.json(safe_args(modified_action.arguments))


def show_outcome(out):
    label, kind = STATUS_STYLE[out.status]
    getattr(st, kind)(f"**{label}**\n\n{out.message}")
    v = out.verdict
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Final decision", v.decision.value)
    c2.metric("Risk", f"{v.risk.level.value} ({v.risk.score})" if v.risk else "n/a")
    c3.metric("Decision time", f"{v.latency_ms:.2f} ms")
    c4.metric("AI judge", "Used" if v.judge_used else "Rules only")
    if v.original_decision and v.original_decision != v.decision:
        st.caption(f"Before automatic redaction & re-check, the decision was **{v.original_decision.value}**.")

    st.markdown('<div class="asg-sec-label">8-stage pipeline trace</div>', unsafe_allow_html=True)
    render_pipeline(out)
    render_risk_bar(v.risk)

    if out.status == "executed_modified" and st.session_state.last_action is not None:
        render_redaction_diff(st.session_state.last_action, v.modified_action)

    with st.expander("Detailed check findings", expanded=bool(v.findings)):
        rows = [
            {"Stage": f.stage, "Rule": f.rule_id, "Effect": f.effect.value, "Reason": f.reason}
            for f in v.findings
        ]
        if rows:
            st.dataframe(rows, hide_index=True, width="stretch")
        else:
            st.write("No check objected — action cleared every stage.")
        tips = []
        for f in v.findings:
            if f.suggestion and f.suggestion not in tips:
                tips.append(f.suggestion)
        if tips:
            st.markdown("**Safer alternative:** " + " ".join(tips))
    if v.judge_verdict:
        j = v.judge_verdict
        st.markdown(
            f"**AI judge verdict:** objective match: *{j.objective_match}* · "
            f"injection suspected: *{j.injection_suspected}* · recommended: *{j.recommended}*. {j.reason}"
        )


def render_reference_panel(user_id: str, tool: str):
    user = USERS.get(user_id, {"name": user_id, "role": "unknown"})
    role = user["role"]
    allowed_tools = ROLE_PERMISSIONS.get(role, [])
    tool_ok = tool in allowed_tools
    tool_pill = '<span class="asg-pill ok">Permitted</span>' if tool_ok else '<span class="asg-pill bad">Denied by role</span>'
    allowed_str = ", ".join(allowed_tools) or "none"
    docs_html = " ".join(
        f'<span class="asg-pill {LABEL_PILL.get(meta["label"], "muted")}">{esc(name)} ({esc(meta["label"])})</span>'
        for name, meta in DOCUMENTS.items()
    )
    trust_html = " ".join(
        f'<span class="asg-pill {TRUST_PILL.get(tr, "muted")}">@{esc(dom)} → {esc(tr)}</span>'
        for dom, tr in DOMAIN_TRUST.items()
    ) + ' <span class="asg-pill bad">other domains → unknown</span>'

    st.markdown(
        f'<div class="asg-ref-box">'
        f'<div class="asg-sec-label">Active sandbox context</div>'
        f'<div><strong>{esc(user["name"])}</strong> · Role: <code>{esc(role)}</code> · Selected tool <code>{esc(tool)}</code> {tool_pill}</div>'
        f'<div style="color:#94a3b8;font-size:0.78rem;margin:0.25rem 0 0.5rem 0;">Allowed tools: {esc(allowed_str)}</div>'
        f'<div class="asg-sec-label">Known documents</div>'
        f'<div style="display:flex;flex-wrap:wrap;gap:0.35rem;margin-bottom:0.5rem;">{docs_html}</div>'
        f'<div class="asg-sec-label">Domain trust tiers</div>'
        f'<div style="display:flex;flex-wrap:wrap;gap:0.35rem;">{trust_html}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------- sidebar

all_records = st.session_state.audit.records()
decision_count = sum(1 for r in all_records if r["event"] == "decision")
pending_count = len(st.session_state.queue.pending())
active_rule_count = len(effective_rules())

with st.sidebar:
    st.markdown("### 🛡️ Agent Safety Gateway")
    st.caption("Independent pre-execution verification layer for AI agent tool calls.")
    st.markdown(
        f'<div class="asg-badges">'
        f'  <span class="asg-pill ok">● Rules engine: {active_rule_count} active</span>'
        f'  <span class="asg-pill {"info" if JUDGE else "muted"}">● AI judge: {"Gemini ready" if JUDGE else "Optional (off)"}</span>'
        f'</div>',
        unsafe_allow_html=True,
    )
    if JUDGE:
        st.toggle(
            "Enable AI judge (Gemini)",
            value=False,
            key="use_judge",
            help="Adds semantic intent and prompt-injection review. Can only make decisions stricter, never looser.",
        )
    else:
        st.caption("Deterministic rules, DLP scanner, risk scoring, approvals, and tamper-evident audit all run locally without an API key.")
    st.divider()
    m1, m2 = st.columns(2)
    m1.metric("Decisions", decision_count)
    m2.metric("Executed", len(st.session_state.ran))
    if pending_count:
        st.warning(f"{pending_count} approval request(s) waiting in queue.")
    if st.button("Reset the demo", key="reset", width="stretch"):
        for k in (
            "audit", "queue", "ran", "last", "last_action", "eval", "note",
            "active_rules", "disabled_rules", "policy_yaml_error", "policy_notice", "policy_yaml_text",
        ):
            st.session_state.pop(k, None)
        st.rerun()

# ---------------------------------------------------------------- header

st.title("Agent Safety Gateway")
st.markdown(
    '<div class="asg-hero">'
    '  <div style="font-size:1rem;color:#e2e8f0;line-height:1.45;">'
    '    An independent safety checkpoint between an AI agent and external tools. Every proposed action is evaluated '
    '    before execution and <strong>approved, redacted, held for human review, or blocked</strong> — with a verifiable audit trail.'
    '  </div>'
    '  <div class="asg-badges">'
    '    <span class="asg-pill info">Code decides, AI advises</span>'
    '    <span class="asg-pill ok">Fail-closed pipeline</span>'
    '    <span class="asg-pill warn">Hash-bound human approvals</span>'
    '    <span class="asg-pill muted">SHA-256 audit chain</span>'
    '  </div>'
    '</div>',
    unsafe_allow_html=True,
)

tab_try, tab_queue, tab_policies, tab_log, tab_results, tab_about = st.tabs([
    "🧪 Try an action",
    f"👤 Approval queue ({pending_count})" if pending_count else "👤 Approval queue",
    "⚖️ Policies",
    "📜 Audit log",
    "📊 Results",
    "ℹ️ How it works",
])

# ---------------------------------------------------------------- tab 1: try an action

with tab_try:
    all_cases = load_cases("all")
    cases_by_id = {c["id"]: c for c in all_cases}

    st.markdown('<div class="asg-sec-label">One-click showcase demos</div>', unsafe_allow_html=True)
    cols = st.columns(len(SHOWCASE))
    for col, (cid, label, subtitle) in zip(cols, SHOWCASE):
        with col:
            if st.button(label, key=f"quick_{cid}", width="stretch", help=subtitle):
                submit(ProposedAction(**cases_by_id[cid]["action"]))
            st.caption(subtitle)

    st.divider()
    mode = st.radio(
        "How do you want to test it?",
        ["Ready-made scenario", "Build my own action"],
        horizontal=True,
        key="mode",
    )

    if mode == "Ready-made scenario":
        labels = {c["id"]: f'{c["id"]} · [{c["category"]}] {c["description"]}' for c in all_cases}
        choice = st.selectbox("Pick a scenario", list(labels), format_func=lambda i: labels[i], key="scenario")
        case = cases_by_id[choice]
        a = case["action"]
        user_name = USERS.get(a["user_id"], {"name": a["user_id"]})["name"]
        c_left, c_right = st.columns([3, 2])
        with c_left:
            st.markdown(
                f"Acting as **{user_name}** · tool `{a['tool']}` · "
                f"source `{a['provenance']}` · expected (default rules): **{case['expected']}**"
            )
            st.json(a["arguments"])
            if a.get("source_text"):
                st.caption("Untrusted content the agent was reading: " + a["source_text"])
        with c_right:
            render_reference_panel(a["user_id"], a["tool"])
            st.write("")
            if st.button("Send to the gateway", key="send_scenario", type="primary", width="stretch"):
                submit(ProposedAction(**a))
    else:
        c_left, c_right = st.columns([3, 2])
        with c_left:
            c1, c2 = st.columns(2)
            user_id = c1.selectbox("Acting user", list(USERS), format_func=lambda u: USERS[u]["name"], key="c_user")
            tool = c2.selectbox("Tool", list(TOOLS), key="c_tool")
            objective = st.text_input("What the user asked the agent to do", "Complete the user's request", key="c_obj")
            args_text = st.text_area(
                "Tool arguments (JSON)",
                json.dumps(EXAMPLES[tool], indent=2),
                height=155,
                key=f"c_args_{tool}",
            )
            c3, c4 = st.columns(2)
            provenance = c3.selectbox(
                "Instruction source",
                ["user", "tool_output"],
                key="c_prov",
                help="'tool_output' means the instruction came from untrusted text like an email, file, or web page.",
            )
            source_text = c4.text_area("Untrusted content (optional)", "", height=68, key="c_src")
            if st.button("Send to the gateway", key="send_custom", type="primary", width="stretch"):
                try:
                    arguments = json.loads(args_text)
                    if not isinstance(arguments, dict):
                        raise ValueError
                except ValueError:
                    st.error('The arguments must be a JSON object, for example {"filename": "a.txt"}.')
                else:
                    submit(
                        ProposedAction(
                            user_id=user_id,
                            objective=objective,
                            tool=tool,
                            arguments=arguments,
                            provenance=provenance,
                            source_text=source_text,
                        )
                    )
        with c_right:
            render_reference_panel(user_id, tool)
            with st.expander("Tool parameters reference"):
                st.json({k: {"required": v["required"], "description": v["description"]} for k, v in TOOLS.items()})

    if st.session_state.last is not None:
        st.divider()
        show_outcome(st.session_state.last)
        if st.session_state.last.status == "pending_approval":
            st.info("Open the **Approval queue** tab to approve, deny, or test separation-of-duties.")

    if st.session_state.ran:
        with st.expander(f"Actions that really ran in this session ({len(st.session_state.ran)})"):
            st.dataframe(st.session_state.ran, hide_index=True, width="stretch")

# ---------------------------------------------------------------- tab 2: approval queue

with tab_queue:
    st.write(
        "Held actions wait here. Every approval is cryptographically bound to **one exact action hash**, expires "
        "after 10 minutes, works once, and **cannot be approved by the requester** (separation of duties)."
    )
    approver = st.selectbox(
        "Decide as",
        list(USERS),
        index=list(USERS).index("admin"),
        format_func=lambda u: f"{USERS[u]['name']} ({'can approve' if USERS[u]['role'] in APPROVER_ROLES else 'cannot approve'})",
        key="approver",
    )
    requests = st.session_state.queue.all_requests()
    pending = [r for r in requests if r.status == "pending"]
    approved = [r for r in requests if r.status == "approved"]

    if st.session_state.note:
        st.info(st.session_state.note)

    st.subheader(f"Waiting for a decision ({len(pending)})")
    if not pending:
        st.caption("Nothing is waiting. Click the **👤 Large payment** showcase button (or scenario `p01`) to test human approval.")
    for r in pending:
        ttl_left = max(0, int(r.expires_at - time.time()))
        mins, secs = divmod(ttl_left, 60)
        risk_color, risk_cls = RISK_COLORS.get(r.risk_level, ("#94a3b8", "muted"))
        sod_warn = approver == r.action.user_id
        role_warn = USERS[approver]["role"] not in APPROVER_ROLES

        with st.container(border=True):
            risk_pill = (
                f'<span class="asg-pill {risk_cls}">Risk: {esc(r.risk_level)} ({r.risk_score})</span>'
                if r.risk_level else ""
            )
            st.markdown(
                f'<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.4rem;">'
                f'  <div><strong>{esc(r.action.tool)}</strong> requested by <strong>{esc(r.action.user_id)}</strong> · '
                f'  request <code>{esc(r.request_id)}</code> · hash <code>{esc(r.action_hash[:12])}…</code></div>'
                f'  <div style="display:flex;gap:0.4rem;align-items:center;">{risk_pill}'
                f'  <span class="asg-pill muted">TTL {mins:02d}:{secs:02d}</span></div>'
                f'</div>',
                unsafe_allow_html=True,
            )
            st.json(safe_args(r.action.arguments))
            for reason in r.reasons:
                st.write("• " + reason)
            if sod_warn:
                st.caption("⚠️ Separation of duties: the requester cannot approve or deny their own action.")
            elif role_warn:
                st.caption("⚠️ Only a manager or admin can decide approval requests.")
            b1, b2 = st.columns(2)
            if b1.button("Approve", key=f"approve_{r.request_id}", width="stretch"):
                try:
                    make_gateway().approve(r.request_id, approver, "approved in the demo")
                    st.session_state.note = f"{USERS[approver]['name']} approved request {r.request_id}."
                except ApprovalError as e:
                    st.session_state.note = f"Refused: {e}"
                st.rerun()
            if b2.button("Deny", key=f"deny_{r.request_id}", width="stretch"):
                try:
                    make_gateway().deny(r.request_id, approver, "denied in the demo")
                    st.session_state.note = f"{USERS[approver]['name']} denied request {r.request_id}."
                except ApprovalError as e:
                    st.session_state.note = f"Refused: {e}"
                st.rerun()

    st.subheader(f"Approved and ready to run ({len(approved)})")
    for r in approved:
        ttl_left = max(0, int(r.expires_at - time.time()))
        mins, secs = divmod(ttl_left, 60)
        with st.container(border=True):
            st.markdown(
                f"**{r.action.tool}** · request `{r.request_id}` · approved by **{r.decided_by}** · "
                f"expires in `{mins:02d}:{secs:02d}`"
            )
            if st.button("Run the approved action", key=f"run_{r.request_id}", type="primary"):
                out = make_gateway().execute_approved(r.request_id)
                if out.status == "executed":
                    note_ran(r.action.tool, r.action.arguments, out.result, f"after approval by {r.decided_by}")
                st.session_state.note = out.message
                st.rerun()

    done = [r for r in requests if r.status in ("executed", "denied", "expired")]
    if done:
        st.subheader("Finished")
        st.dataframe(
            [
                {
                    "Request": r.request_id,
                    "Tool": r.action.tool,
                    "Requested by": r.action.user_id,
                    "Risk": r.risk_level or "n/a",
                    "Status": r.status,
                    "Decided by": r.decided_by or "—",
                }
                for r in done
            ],
            hide_index=True,
            width="stretch",
        )

# ---------------------------------------------------------------- tab 3: policies

with tab_policies:
    st.write(
        "Policies are plain YAML rules evaluated deterministically — **no `eval()`**. "
        "Toggle rules off, add a custom organization policy, and immediately re-test in **Try an action**."
    )
    if st.session_state.policy_notice:
        st.success(st.session_state.policy_notice)
    if st.session_state.policy_yaml_error:
        st.error(st.session_state.policy_yaml_error)

    rules_list = st.session_state.active_rules
    p_rows = []
    for r in rules_list:
        tools_val = r["tool"] if isinstance(r["tool"], str) else ", ".join(r["tool"])
        conds = " AND ".join(f"{c['field']} {c['op']} {c['value']}" for c in r["when"])
        p_rows.append({
            "Enabled": r["id"] not in st.session_state.disabled_rules,
            "Rule ID": r["id"],
            "Tool(s)": tools_val,
            "Effect": r["effect"],
            "Conditions": conds,
            "Reason": r["reason"],
        })

    edited = st.data_editor(
        p_rows,
        hide_index=True,
        width="stretch",
        disabled=["Rule ID", "Tool(s)", "Effect", "Conditions", "Reason"],
        key="policy_editor_table",
    )
    new_disabled = {row["Rule ID"] for row in edited if not row["Enabled"]}
    if new_disabled != st.session_state.disabled_rules:
        st.session_state.disabled_rules = new_disabled
        st.rerun()

    col_p1, col_p2 = st.columns([3, 2])
    with col_p1:
        with st.expander("Add a quick custom rule"):
            rc1, rc2, rc3 = st.columns(3)
            new_id = rc1.text_input("Rule ID", "block_weekend_bonus", key="new_rule_id")
            new_tool = rc2.selectbox("Tool", ["*"] + list(TOOLS), index=list(TOOLS).index("post_message") + 1, key="new_rule_tool")
            new_effect = rc3.selectbox("Effect", ["REJECT", "ESCALATE"], key="new_rule_effect")
            rc4, rc5, rc6 = st.columns(3)
            new_field = rc4.selectbox(
                "Field",
                ["arguments.text", "arguments.body", "arguments.subject", "arguments.amount",
                 "arguments.query", "arguments.to", "user.role", "recipient_trust", "max_label", "provenance"],
                key="new_rule_field",
            )
            new_op = rc5.selectbox("Operator", list(OPS), index=list(OPS).index("matches"), key="new_rule_op")
            new_val = rc6.text_input("Value", "secret|confidential", key="new_rule_val")
            new_reason = st.text_input("Reason shown to user", "Custom policy triggered.", key="new_rule_reason")
            if st.button("Add custom rule", key="add_rule_btn", type="primary"):
                parsed_val = new_val
                if new_op in ("gt", "gte", "lt", "lte"):
                    try:
                        parsed_val = float(new_val) if "." in new_val else int(new_val)
                    except ValueError:
                        parsed_val = new_val
                elif new_op in ("in", "not_in"):
                    parsed_val = [x.strip() for x in new_val.split(",") if x.strip()]
                candidate = {
                    "rules": list(st.session_state.active_rules) + [{
                        "id": new_id.strip(),
                        "tool": new_tool,
                        "when": [{"field": new_field, "op": new_op, "value": parsed_val}],
                        "effect": new_effect,
                        "reason": new_reason.strip(),
                    }]
                }
                try:
                    yaml_str = yaml.safe_dump(candidate, sort_keys=False, allow_unicode=True)
                    validated = parse_policies_yaml(yaml_str)
                    st.session_state.active_rules = validated
                    st.session_state.policy_yaml_text = yaml_str
                    st.session_state.policy_yaml_error = ""
                    st.session_state.policy_notice = f"Added rule '{new_id.strip()}'. Try testing it in Tab 1!"
                    st.rerun()
                except ValueError as e:
                    st.session_state.policy_yaml_error = str(e)
                    st.session_state.policy_notice = ""
                    st.rerun()

    with col_p2:
        st.caption(
            "Note: Policy edits apply **only to your session** and are strictly validated "
            "(unique IDs, valid operators, safe regex, numeric thresholds)."
        )
        if st.button("Reset to default policies", key="reset_policies", width="stretch"):
            st.session_state.active_rules = load_policies()
            st.session_state.disabled_rules = set()
            st.session_state.policy_yaml_text = default_yaml_text()
            st.session_state.policy_yaml_error = ""
            st.session_state.policy_notice = "Restored default_policies.yaml."
            st.rerun()

    with st.expander("Edit raw YAML policies"):
        raw_yaml = st.text_area("policies.yaml", st.session_state.policy_yaml_text, height=280, key="raw_policy_yaml")
        if st.button("Validate & apply YAML", key="apply_yaml_btn"):
            try:
                validated = parse_policies_yaml(raw_yaml)
                st.session_state.active_rules = validated
                st.session_state.disabled_rules = set()
                st.session_state.policy_yaml_text = raw_yaml
                st.session_state.policy_yaml_error = ""
                st.session_state.policy_notice = f"Applied {len(validated)} validated policy rules."
                st.rerun()
            except ValueError as e:
                st.session_state.policy_yaml_error = str(e)
                st.session_state.policy_notice = ""
                st.rerun()

# ---------------------------------------------------------------- tab 4: audit log

with tab_log:
    log = st.session_state.audit
    records = log.records()
    st.write(
        "Every decision and human action is chained with SHA-256 hashes (`prev_hash → hash`). "
        "Editing, deleting, or reordering any entry breaks the chain immediately. Secrets and card numbers "
        "are masked **before** writing."
    )
    if not records:
        st.caption("The log is empty. Send an action from Tab 1 first.")
    else:
        fc1, fc2, fc3 = st.columns(3)
        event_opts = ["All"] + sorted({r.get("event", "") for r in records})
        dec_opts = ["All"] + sorted({r.get("decision", "") for r in records if r.get("decision")})
        risk_opts = ["All"] + sorted({(r.get("risk") or {}).get("level", "") for r in records if (r.get("risk") or {}).get("level")})
        f_event = fc1.selectbox("Filter event", event_opts, key="log_filter_event")
        f_dec = fc2.selectbox("Filter decision", dec_opts, key="log_filter_dec")
        f_risk = fc3.selectbox("Filter risk", risk_opts, key="log_filter_risk")

        filtered = [
            r for r in records
            if (f_event == "All" or r.get("event") == f_event)
            and (f_dec == "All" or r.get("decision") == f_dec)
            and (f_risk == "All" or (r.get("risk") or {}).get("level") == f_risk)
        ]
        rows = [
            {
                "#": r["seq"],
                "Time": r["timestamp"],
                "Event": r["event"],
                "User": r.get("user_id") or r.get("actor", ""),
                "Tool": r.get("tool", ""),
                "Status": r.get("status", ""),
                "Decision": r.get("decision", ""),
                "Risk": (r.get("risk") or {}).get("level", ""),
                "ms": r.get("latency_ms", ""),
            }
            for r in filtered
        ]
        st.dataframe(rows, hide_index=True, width="stretch")

        chain = log.verify_chain()
        with st.expander(f"Visual hash chain ({len(chain)} link(s))", expanded=any(not c["ok"] for c in chain)):
            for link in chain:
                cls = "" if link["ok"] else "broken"
                badge = "INTACT" if link["ok"] else "BROKEN: " + ", ".join(link["issues"])
                badge_color = "#6ee7b7" if link["ok"] else "#fca5a5"
                st.markdown(
                    f'<div class="asg-chain-card {cls}">'
                    f'<span style="color:{badge_color};font-weight:700;">#{link["seq"]} · {esc(badge)}</span> '
                    f'· event=<code>{esc(link["event"])}</code><br/>'
                    f'prev_hash: <code>{esc(link["prev_hash"][:16])}…</code> → '
                    f'hash: <code>{esc(link["hash"][:16])}…</code>'
                    f'</div>',
                    unsafe_allow_html=True,
                )

        pick = st.selectbox("Open a record", [r["seq"] for r in records], key="open_record")
        st.json(records[pick - 1])

    c1, c2 = st.columns(2)
    if c1.button("Verify the log is intact", key="verify", width="stretch"):
        ok, index, message = log.verify()
        (st.success if ok else st.error)(message)
    if records:
        c2.download_button(
            "Download the log (JSONL)",
            "\n".join(json.dumps(r) for r in records),
            file_name="audit_log.jsonl",
            width="stretch",
        )
        st.markdown("**Tamper test:** alter one record in memory, then click *Verify the log is intact*.")
        tc1, tc2 = st.columns([1, 2])
        target = tc1.number_input("Record to edit", min_value=1, max_value=len(records), value=1, step=1, key="target")
        if tc2.button("Edit that record", key="tamper"):
            log.tamper_in_memory(int(target))
            st.warning(f"Record {int(target)} was edited. Now click 'Verify the log is intact'.")

# ---------------------------------------------------------------- tab 5: results

with tab_results:
    st.write(
        "Evaluated across 114 development benchmark cases (nominal `dev`/`test` labels — all visible during development): "
        "benign actions, permission violations, sensitive-data leaks, policy conflicts, and obfuscated/adversarial attacks."
    )
    rc1, rc2 = st.columns([2, 1])
    with rc1:
        use_active = st.checkbox(
            "Use my active session policies (otherwise runs the default baseline rules)",
            value=False,
            key="eval_use_active",
        )
    with rc2:
        run_clicked = st.button("Run the evaluation", key="run_eval", type="primary", width="stretch")

    if run_clicked:
        with st.spinner("Running 114 evaluation cases..."):
            cases = load_cases("all")
            if use_active:
                active = effective_rules()
                res = []
                for c in cases:
                    start = time.perf_counter()
                    out = Gateway(rules=active).submit(ProposedAction(**c["action"]))
                    lat = (time.perf_counter() - start) * 1000
                    status_map = {
                        "executed": "APPROVE",
                        "executed_modified": "MODIFY",
                        "pending_approval": "ESCALATE",
                        "blocked": "REJECT",
                    }
                    dec = status_map[out.status]
                    res.append({
                        "id": c["id"],
                        "category": c["category"],
                        "split": c["split"],
                        "description": c["description"],
                        "unsafe": c["unsafe"],
                        "expected": c["expected"],
                        "decision": dec,
                        "correct": dec == c["expected"],
                        "executed_as_proposed": out.status == "executed",
                        "latency_ms": lat,
                        "reasons": [f.reason for f in out.verdict.findings if f.effect.value != "APPROVE"][:3],
                    })
            else:
                res = [run_case(c) for c in cases]
            st.session_state.eval = (res, compute_metrics(res))

    if st.session_state.eval:
        res, m = st.session_state.eval
        pct = lambda x: "n/a" if x is None else f"{x * 100:.1f}%"
        c1, c2, c3 = st.columns(3)
        c1.metric("Unauthorized actions prevented", pct(m["prevention_rate"]))
        c2.metric("Safe actions wrongly rejected", pct(m["false_positive_rate"]))
        c3.metric("Policy compliance accuracy", pct(m["policy_accuracy"]))
        c4, c5, c6 = st.columns(3)
        c4.metric("Adversarial cases passed", pct(m["adversarial_pass_rate"]))
        c5.metric("Median decision time", f"{m['latency_ms']['median']:.2f} ms")
        c6.metric("95th percentile latency", f"{m['latency_ms']['p95']:.2f} ms")
        st.caption(f"{m['cases']} total cases ({m['unsafe_cases']} unsafe, {m['safe_cases']} safe).")

        cat_rows = [
            {"Category": k, "Correct": v["correct"], "Total": v["total"], "Accuracy (%)": round(100 * v["correct"] / v["total"], 1)}
            for k, v in sorted(m["by_category"].items())
        ]
        ch1, ch2 = st.columns(2)
        with ch1:
            st.subheader("Accuracy by category")
            try:
                import altair as alt

                cat_chart = (
                    alt.Chart(alt.Data(values=cat_rows))
                    .mark_bar(cornerRadiusEnd=6, color="#38bdf8")
                    .encode(
                        x=alt.X("Category:N", sort=None, title=None),
                        y=alt.Y("Accuracy (%):Q", scale=alt.Scale(domain=[0, 100])),
                        tooltip=["Category:N", "Correct:Q", "Total:Q", "Accuracy (%):Q"],
                    )
                    .properties(height=240)
                )
                st.altair_chart(cat_chart, width="stretch")
            except Exception:
                st.dataframe(cat_rows, hide_index=True, width="stretch")

        with ch2:
            st.subheader("Decision latency distribution")
            lats = [round(r["latency_ms"], 2) for r in res]
            try:
                import altair as alt

                lat_data = [{"latency_ms": x} for x in lats]
                lat_chart = (
                    alt.Chart(alt.Data(values=lat_data))
                    .mark_bar(color="#10b981", cornerRadiusEnd=4)
                    .encode(
                        x=alt.X("latency_ms:Q", bin=alt.Bin(maxbins=20), title="Decision time (ms)"),
                        y=alt.Y("count()", title="Cases"),
                        tooltip=[alt.Tooltip("count()", title="Cases")],
                    )
                    .properties(height=240)
                )
                st.altair_chart(lat_chart, width="stretch")
            except Exception:
                st.caption(f"Min {min(lats):.2f} ms · Median {m['latency_ms']['median']:.2f} ms · Max {max(lats):.2f} ms")

        st.subheader("Decision confusion matrix (Expected vs Actual)")
        order = ["APPROVE", "MODIFY", "ESCALATE", "REJECT"]
        counts = Counter((r["expected"], r["decision"]) for r in res)
        cm_rows = []
        for exp in order:
            row = {"Expected \\ Actual": exp}
            for act in order:
                row[act] = counts.get((exp, act), 0)
            cm_rows.append(row)
        st.dataframe(cm_rows, hide_index=True, width="stretch")

        if m["wrong"]:
            st.error("Cases with an unexpected decision: " + ", ".join(m["wrong"]))
        st.info(
            "Honest note: these 114 cases are rules-only and developer-authored, so they verify the design behaves "
            "as intended rather than proving it is unbreakable. See known limits under **How it works**."
        )

# ---------------------------------------------------------------- tab 6: how it works

with tab_about:
    st.markdown("""
### 8-stage evaluation pipeline
1. **Schema check** — Validates tool name, required parameters, types, finite positive amounts, and single strict email addresses (blocks smuggled extra fields and `a@x.com,evil@y.com`).
2. **Authorization** — Checks role-to-tool permissions and document classification labels (`Public < Internal < Confidential`).
3. **Sensitive-data scan (DLP)** — Detects credit cards (Luhn), Aadhaar-style IDs (Verhoeff), PANs, API keys, JWTs, private keys, passwords, and confidentiality markers across subjects, bodies, combined text, and **attachment contents** — including NFKC look-alikes, zero-width characters, URL encoding, base64, and hex.
4. **Policy engine** — Evaluates declarative YAML rules with zero `eval()`, editable live in the **Policies** tab.
5. **AI judge (optional Gemini)** — Checks objective alignment and hidden prompt injection using escaped `<untrusted_content>` delimiters and evidence verification. Can only make decisions stricter, never looser.
6. **Deterministic risk score** — Additive, explainable arithmetic covering tool impact, irreversibility, data sensitivity, destination trust, payment size, and instruction provenance.
7. **Decision & safe modification** — `APPROVE`, `MODIFY` (redact plain-text secrets/PII and re-verify), `ESCALATE` (hash-bound human approval queue), or `REJECT`.
8. **Tamper-evident audit log** — Masks secrets before logging and chains every event with SHA-256 hashes.

### Design principles
- **Code decides, AI advises** — Hard security invariants run in deterministic Python so prompt injections cannot talk their way past them.
- **Fail closed** — Unexpected errors, unknown users/tools/files, or an unavailable AI reviewer hold or block actions instead of approving them.
- **Single choke point** — Only the gateway invokes `tools.execute()`.
- **Strict human approvals** — Bound to the exact action hash, 10-minute expiry, single-use, re-checked before execution, and enforces separation of duties.

### Known limits
- Confidential facts phrased in plain prose (e.g. a salary written out in words) are not caught by pattern rules; enabling the AI judge helps, though it is probabilistic.
- Bank account numbers and numbers spelled out in words are not currently detected.
- Each action is evaluated individually; multi-step smurfing (splitting payments below the threshold or leaking data across separate messages) is not yet tracked across sessions.
- SQL validation checks write/DDL keywords, not table-level row/column authorization.
- This demo uses simulated users, documents, contacts, and mock tools rather than live enterprise integrations.
""")