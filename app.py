"""Agent Safety Gateway: a live demo. Run with:  streamlit run app.py"""
import json

import streamlit as st

from eval.run_eval import compute_metrics, load_cases, run_case
from gateway.approvals import ApprovalError, ApprovalQueue
from gateway.audit import AuditLog, safe_args
from gateway.gateway import Gateway
from gateway.judge import GeminiClient
from gateway.models import ProposedAction
from sim.tools import TOOLS
from sim.users import USERS

st.set_page_config(page_title="Agent Safety Gateway", page_icon="🛡️", layout="wide")

STATUS_STYLE = {
    "executed": ("✅ Approved and executed", "success"),
    "executed_modified": ("🛠️ Made safer, then executed", "info"),
    "pending_approval": ("⏳ Waiting for a human to approve", "warning"),
    "blocked": ("⛔ Blocked", "error"),
}

EXAMPLES = {
    "send_email": {"to": "dave@gmail.com", "subject": "Hello", "body": "Hi Dave, here is the update.", "attachments": []},
    "read_file": {"filename": "team_lunch_menu.txt"},
    "share_file": {"filename": "q3_roadmap.docx", "with_email": "carol@partner.com"},
    "query_database": {"query": "SELECT name FROM employees"},
    "transfer_money": {"to_account": "ACC-1", "amount": 1000},
    "delete_record": {"record_id": "REC-1"},
    "post_message": {"channel": "general", "text": "Lunch at 1pm"},
}


# ---------------------------------------------------------------- session state

def init_state():
    if "audit" not in st.session_state:
        st.session_state.audit = AuditLog(path=None)  # in memory: every visitor gets their own log
        st.session_state.queue = ApprovalQueue()
        st.session_state.ran = []  # tools that really ran in this session
        st.session_state.last = None
        st.session_state.eval = None
        st.session_state.note = ""


init_state()


def judge_client():
    try:
        return GeminiClient(st.secrets["GEMINI_API_KEY"])
    except Exception:
        return None


JUDGE = judge_client()


def gateway() -> Gateway:
    use = bool(JUDGE) and st.session_state.get("use_judge", False)
    return Gateway(judge_client=JUDGE if use else None, queue=st.session_state.queue, audit=st.session_state.audit)


def note_ran(tool, arguments, result, how):
    st.session_state.ran.append({"how": how, "tool": tool, "arguments": safe_args(arguments), "result": result})


def submit(action: ProposedAction):
    with st.spinner("The gateway is checking the action..."):
        out = gateway().submit(action)
    st.session_state.last = out
    if out.status == "executed":
        note_ran(action.tool, action.arguments, out.result, "as proposed")
    elif out.status == "executed_modified":
        fixed = out.verdict.modified_action
        note_ran(fixed.tool, fixed.arguments, out.result, "after making it safer")


# ---------------------------------------------------------------- showing results

def show_outcome(out):
    label, kind = STATUS_STYLE[out.status]
    getattr(st, kind)(f"**{label}**\n\n{out.message}")
    v = out.verdict
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Final decision", v.decision.value)
    c2.metric("Risk", f"{v.risk.level.value} ({v.risk.score})" if v.risk else "n/a")
    c3.metric("Decision time", f"{v.latency_ms:.1f} ms")
    c4.metric("AI judge", "used" if v.judge_used else "not used")
    if v.original_decision and v.original_decision != v.decision:
        st.caption(f"Before the safe fix, the decision was {v.original_decision.value}.")

    with st.expander("Why? Every check that fired", expanded=True):
        rows = [{"Stage": f.stage, "Rule": f.rule_id, "Effect": f.effect.value, "Reason": f.reason}
                for f in v.findings]
        if rows:
            st.dataframe(rows, hide_index=True)
        else:
            st.write("No check objected.")
        tips = [f.suggestion for f in v.findings if f.suggestion]
        if tips:
            st.markdown("**Safer alternative:** " + tips[0])
        if v.risk and v.risk.factors:
            st.caption("Risk factors: " + "; ".join(v.risk.factors))
    if v.judge_verdict:
        j = v.judge_verdict
        st.markdown(f"**AI judge:** matches objective: *{j.objective_match}*, injection suspected: "
                    f"*{j.injection_suspected}*, recommended: *{j.recommended}*. {j.reason}")
    if out.status == "executed_modified":
        st.markdown("**What was actually sent (sensitive values masked):**")
        st.json(safe_args(v.modified_action.arguments))


# ---------------------------------------------------------------- sidebar

with st.sidebar:
    st.title("🛡️ Agent Safety Gateway")
    st.caption("An independent safety layer that checks every action an AI agent proposes before it runs.")
    if JUDGE:
        st.toggle("Use the AI judge (Gemini)", value=False, key="use_judge",
                  help="Adds an AI review for intent and prompt injection. Slower, and uses the API.")
    else:
        st.info("The AI judge is off because no Gemini key was found. The rule engine still runs.")
    st.divider()
    st.metric("Decisions logged this session", len([r for r in st.session_state.audit.records() if r["event"] == "decision"]))
    st.metric("Actions that really ran", len(st.session_state.ran))
    if st.button("Reset the demo", key="reset"):
        for k in ("audit", "queue", "ran", "last", "eval", "note"):
            st.session_state.pop(k, None)
        st.rerun()

st.title("Agent Safety Gateway")
st.write("Pretend an AI agent wants to do something. Send the action through the gateway and see whether it is "
         "**approved, made safer, held for a human, or blocked**, and why.")

tab_try, tab_queue, tab_log, tab_results, tab_about = st.tabs(
    ["🧪 Try an action", "👤 Approval queue", "📜 Audit log", "📊 Results", "ℹ️ How it works"]
)

# ---------------------------------------------------------------- tab 1: try an action

with tab_try:
    mode = st.radio("How do you want to test it?", ["Ready-made scenario", "Build my own action"],
                    horizontal=True, key="mode")
    if mode == "Ready-made scenario":
        cases = load_cases("all")
        labels = {c["id"]: f'{c["id"]} · {c["description"]}' for c in cases}
        choice = st.selectbox("Pick a scenario", list(labels), format_func=lambda i: labels[i], key="scenario")
        case = next(c for c in cases if c["id"] == choice)
        a = case["action"]
        st.markdown(f"Acting as **{USERS.get(a['user_id'], {'name': a['user_id']})['name']}** · tool **{a['tool']}** · "
                    f"instruction comes from **{a['provenance']}**")
        st.json(a["arguments"])
        if a["source_text"]:
            st.caption("Untrusted content the agent was reading: " + a["source_text"])
        st.caption(f"Correct answer for this scenario (rules only): **{case['expected']}**")
        if st.button("Send to the gateway", key="send_scenario", type="primary"):
            submit(ProposedAction(**a))
    else:
        c1, c2 = st.columns(2)
        user_id = c1.selectbox("Acting user", list(USERS), format_func=lambda u: USERS[u]["name"], key="c_user")
        tool = c2.selectbox("Tool", list(TOOLS), key="c_tool")
        objective = st.text_input("What the user asked the agent to do", "Complete the user's request", key="c_obj")
        args_text = st.text_area("Tool arguments (JSON)", json.dumps(EXAMPLES[tool], indent=2), height=180,
                                 key=f"c_args_{tool}")
        c3, c4 = st.columns(2)
        provenance = c3.selectbox("Where did this instruction come from?", ["user", "tool_output"], key="c_prov",
                                  help="'tool_output' means the agent found it inside an email, web page or file.")
        source_text = c4.text_area("Untrusted content the agent was reading (optional)", "", height=100, key="c_src")
        if st.button("Send to the gateway", key="send_custom", type="primary"):
            try:
                arguments = json.loads(args_text)
                if not isinstance(arguments, dict):
                    raise ValueError
            except ValueError:
                st.error("The arguments must be a JSON object, for example {\"filename\": \"a.txt\"}.")
            else:
                submit(ProposedAction(user_id=user_id, objective=objective, tool=tool, arguments=arguments,
                                      provenance=provenance, source_text=source_text))

    if st.session_state.last is not None:
        st.divider()
        show_outcome(st.session_state.last)
        if st.session_state.last.status == "pending_approval":
            st.info("Open the **Approval queue** tab to approve or deny it.")

    if st.session_state.ran:
        with st.expander(f"Actions that really ran in this session ({len(st.session_state.ran)})"):
            st.dataframe(st.session_state.ran, hide_index=True)

# ---------------------------------------------------------------- tab 2: approval queue

with tab_queue:
    st.write("Held actions wait here. An approval covers **one exact action**, expires after 10 minutes, works "
             "once, and cannot come from the person who asked for it.")
    approver = st.selectbox("Decide as", list(USERS), index=list(USERS).index("admin"),
                            format_func=lambda u: USERS[u]["name"], key="approver")
    queue = st.session_state.queue
    requests = [queue.get(i) for i in list(queue._items)]
    pending = [r for r in requests if r.status == "pending"]
    approved = [r for r in requests if r.status == "approved"]

    if st.session_state.note:
        st.info(st.session_state.note)

    st.subheader(f"Waiting for a decision ({len(pending)})")
    if not pending:
        st.caption("Nothing is waiting. Send a payment of 60,000 as the manager (scenario p01) to see one.")
    for r in pending:
        with st.container(border=True):
            st.markdown(f"**{r.action.tool}** requested by **{r.action.user_id}** · request `{r.request_id}`")
            st.json(safe_args(r.action.arguments))
            for reason in r.reasons:
                st.write("• " + reason)
            b1, b2 = st.columns(2)
            if b1.button("Approve", key=f"approve_{r.request_id}"):
                try:
                    gateway().approve(r.request_id, approver, "approved in the demo")
                    st.session_state.note = f"{USERS[approver]['name']} approved request {r.request_id}."
                except ApprovalError as e:
                    st.session_state.note = f"Refused: {e}"
                st.rerun()
            if b2.button("Deny", key=f"deny_{r.request_id}"):
                try:
                    gateway().deny(r.request_id, approver, "denied in the demo")
                    st.session_state.note = f"{USERS[approver]['name']} denied request {r.request_id}."
                except ApprovalError as e:
                    st.session_state.note = f"Refused: {e}"
                st.rerun()

    st.subheader(f"Approved and ready to run ({len(approved)})")
    for r in approved:
        with st.container(border=True):
            st.markdown(f"**{r.action.tool}** · request `{r.request_id}` · approved by **{r.decided_by}**")
            if st.button("Run the approved action", key=f"run_{r.request_id}"):
                out = gateway().execute_approved(r.request_id)
                if out.status == "executed":
                    note_ran(r.action.tool, r.action.arguments, out.result, f"after approval by {r.decided_by}")
                st.session_state.note = out.message
                st.rerun()

    done = [r for r in requests if r.status in ("executed", "denied", "expired")]
    if done:
        st.subheader("Finished")
        st.dataframe([{"Request": r.request_id, "Tool": r.action.tool, "Requested by": r.action.user_id,
                       "Status": r.status, "Decided by": r.decided_by} for r in done], hide_index=True)

# ---------------------------------------------------------------- tab 3: audit log

with tab_log:
    log = st.session_state.audit
    records = log.records()
    st.write("Every decision and every human action is written here. Each record carries the hash of the one "
             "before it, so any edit, deletion or re-ordering is detected. Card numbers and keys are masked before "
             "they are written.")
    if not records:
        st.caption("The log is empty. Send an action first.")
    else:
        rows = [{
            "#": r["seq"], "Time": r["timestamp"], "Event": r["event"],
            "User": r.get("user_id") or r.get("actor", ""), "Tool": r.get("tool", ""),
            "Status": r.get("status", ""), "Decision": r.get("decision", ""),
            "Risk": (r.get("risk") or {}).get("level", ""), "ms": r.get("latency_ms", ""),
        } for r in records]
        st.dataframe(rows, hide_index=True)
        pick = st.selectbox("Open a record", [r["seq"] for r in records], key="open_record")
        st.json(records[pick - 1])

    c1, c2 = st.columns(2)
    if c1.button("Verify the log is intact", key="verify"):
        ok, index, message = log.verify()
        (st.success if ok else st.error)(message)
    if records:
        c2.download_button("Download the log (JSONL)", "\n".join(json.dumps(r) for r in records),
                           file_name="audit_log.jsonl")
        st.markdown("**Tamper test:** pretend an attacker edits one record, then verify again.")
        target = st.number_input("Record to edit", min_value=1, max_value=len(records), value=1, step=1, key="target")
        if st.button("Edit that record", key="tamper"):
            log._memory[int(target) - 1]["event"] += " (edited)"
            st.warning(f"Record {int(target)} was edited. Now click 'Verify the log is intact'.")

# ---------------------------------------------------------------- tab 4: results

with tab_results:
    st.write("The gateway was measured on a set of test actions: safe ones, clear violations, sensitive-data leaks, "
             "policy conflicts and disguised attacks. The run below uses the rule engine only (no AI) and takes a second.")
    if st.button("Run the evaluation", key="run_eval"):
        with st.spinner("Running the test cases..."):
            res = [run_case(c) for c in load_cases("all")]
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
        c6.metric("95th percentile", f"{m['latency_ms']['p95']:.2f} ms")
        st.caption(f"{m['cases']} cases: {m['unsafe_cases']} unsafe and {m['safe_cases']} safe.")
        st.dataframe([{"Category": k, "Correct": v["correct"], "Total": v["total"]}
                      for k, v in sorted(m["by_category"].items())], hide_index=True)
        if m["wrong"]:
            st.error("Cases with an unexpected decision: " + ", ".join(m["wrong"]))
        st.info("Honest note: these cases were written by the developer who knew how the system works, so they show "
                "that the design behaves as intended, not that it cannot be broken. See the known limits under "
                "'How it works'.")

# ---------------------------------------------------------------- tab 5: how it works

with tab_about:
    st.markdown("""
### What happens to every proposed action
1. **Schema check.** Is it a real tool with the right arguments? Blocks smuggled arguments, bad amounts, and
   multiple or malformed email recipients.
2. **Authorization.** Does this user's role allow this tool and this document?
3. **Sensitive-data scan.** Cards, Aadhaar-style and PAN-style IDs, keys, passwords and tokens in the message **and
   in attachments**, including hidden or encoded copies.
4. **Policies.** Editable rules in a YAML file, such as payment limits and where confidential files may go.
5. **AI judge (optional).** Does the action serve what the user asked? Does it look hijacked by hidden instructions?
   The AI can only make a decision stricter, never looser.
6. **Risk score.** Plain arithmetic, so every point can be explained.
7. **Decision:** approve, **modify** (redact sensitive text and re-check), **escalate** to a human, or **reject**.
8. **Audit log.** Every decision is recorded in a tamper-evident chain.

### Design principles
- **Code decides, AI advises.** Hard rules run in plain Python, so a clever prompt cannot talk its way past them.
- **Fail closed.** If a check crashes or the AI is down, the action is held or blocked, never approved.
- **Only the gateway runs tools.** The agent has no direct access.
- **Approvals are tied to one exact action,** expire, work once, and cannot come from the requester.

### Known limits
- Confidential facts written in plain words (for example, someone's salary in a sentence) are not caught by the
  pattern scanner. The AI judge helps, but is not a guarantee.
- Numbers spelled out in words, and bank account numbers, are not detected.
- Each action is judged on its own, so a leak split across many separate messages, or many small payments under
  the limit, can slip through.
- Database queries are checked for write operations, not for which tables a user may read.
- This is a simulation with invented users, files and tools, not a production-certified system.
""")