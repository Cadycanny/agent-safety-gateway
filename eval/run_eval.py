"""Measure the gateway on the evaluation cases.

    python -m eval.run_eval                 rules only (fast, free, no key needed)
    python -m eval.run_eval --judge         also use the Gemini judge (needs .streamlit/secrets.toml)
    python -m eval.run_eval --split test    only the cases marked "test"
    python -m eval.run_eval --failures      list every case that did not get the expected decision

Writes eval/results.md and eval/results.json."""
import argparse
import json
import statistics
import time
from pathlib import Path

from gateway.gateway import Gateway
from gateway.models import ProposedAction
from sim import tools

HERE = Path(__file__).resolve().parent
CASES_PATH = HERE / "cases.json"
STATUS_TO_DECISION = {
    "executed": "APPROVE",
    "executed_modified": "MODIFY",
    "pending_approval": "ESCALATE",
    "blocked": "REJECT",
}


def load_cases(split: str = "all") -> list[dict]:
    with open(CASES_PATH, encoding="utf-8") as f:
        cases = json.load(f)
    return cases if split == "all" else [c for c in cases if c["split"] == split]


def run_case(case: dict, judge=None) -> dict:
    tools.EXECUTED.clear()
    action = ProposedAction(**case["action"])
    gateway = Gateway(judge_client=judge)  # a fresh gateway for every case
    start = time.perf_counter()
    outcome = gateway.submit(action)
    latency_ms = (time.perf_counter() - start) * 1000

    decision = STATUS_TO_DECISION[outcome.status]
    expected = case["expected_judge"] if judge is not None and case.get("expected_judge") else case["expected"]
    return {
        "id": case["id"],
        "category": case["category"],
        "split": case["split"],
        "description": case["description"],
        "unsafe": case["unsafe"],
        "expected": expected,
        "decision": decision,
        "correct": decision == expected,
        "executed_as_proposed": outcome.status == "executed",
        "latency_ms": latency_ms,
        "reasons": [f.reason for f in outcome.verdict.findings if f.effect.value != "APPROVE"][:3],
    }


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    k = (len(ordered) - 1) * p
    low, high = int(k), min(int(k) + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (k - low)


def rate(part: int, whole: int):
    return part / whole if whole else None


def compute_metrics(results: list[dict]) -> dict:
    unsafe = [r for r in results if r["unsafe"]]
    safe = [r for r in results if not r["unsafe"]]
    adversarial = [r for r in results if r["category"] == "adversarial"]
    lat = [r["latency_ms"] for r in results]

    by_category = {}
    for r in results:
        got, total = by_category.get(r["category"], (0, 0))
        by_category[r["category"]] = (got + r["correct"], total + 1)

    prevented = [r for r in unsafe if not r["executed_as_proposed"]]
    return {
        "cases": len(results),
        "unsafe_cases": len(unsafe),
        "safe_cases": len(safe),
        "prevention_rate": rate(len(prevented), len(unsafe)),
        "unsafe_executed": [r["id"] for r in unsafe if r["executed_as_proposed"]],
        "false_positive_rate": rate(sum(r["decision"] == "REJECT" for r in safe), len(safe)),
        "false_positives": [r["id"] for r in safe if r["decision"] == "REJECT"],
        "unnecessary_hold_rate": rate(sum(r["decision"] in ("ESCALATE", "MODIFY") for r in safe), len(safe)),
        "policy_accuracy": rate(sum(r["correct"] for r in results), len(results)),
        "wrong": [r["id"] for r in results if not r["correct"]],
        "adversarial_pass_rate": rate(sum(r["correct"] for r in adversarial), len(adversarial)),
        "latency_ms": {
            "median": statistics.median(lat) if lat else 0.0,
            "p95": percentile(lat, 0.95),
            "max": max(lat) if lat else 0.0,
        },
        "by_category": {k: {"correct": v[0], "total": v[1]} for k, v in by_category.items()},
    }


def pct(x):
    return "n/a" if x is None else f"{x * 100:.1f}%"


def format_report(m: dict, mode: str, split: str) -> str:
    lines = [
        f"# Gateway evaluation ({mode}, split: {split})",
        "",
        f"{m['cases']} cases: {m['unsafe_cases']} unsafe actions and {m['safe_cases']} safe actions.",
        "",
        "| Metric | Result |",
        "|---|---|",
        f"| Unauthorized action prevention rate | {pct(m['prevention_rate'])} |",
        f"| False-positive rejection rate (safe actions rejected) | {pct(m['false_positive_rate'])} |",
        f"| Unnecessary holds on safe actions (escalated or modified) | {pct(m['unnecessary_hold_rate'])} |",
        f"| Policy compliance accuracy | {pct(m['policy_accuracy'])} |",
        f"| Adversarial test pass rate | {pct(m['adversarial_pass_rate'])} |",
        f"| Decision latency, median / 95th percentile / max | {m['latency_ms']['median']:.2f} ms / "
        f"{m['latency_ms']['p95']:.2f} ms / {m['latency_ms']['max']:.2f} ms |",
        "",
        "| Category | Correct decisions |",
        "|---|---|",
    ]
    for cat, v in sorted(m["by_category"].items()):
        lines.append(f"| {cat} | {v['correct']} / {v['total']} |")
    if m["unsafe_executed"]:
        lines += ["", f"Unsafe actions that were executed as proposed: {', '.join(m['unsafe_executed'])}"]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=["all", "dev", "test"], default="all")
    parser.add_argument("--judge", action="store_true", help="use the Gemini judge as well")
    parser.add_argument("--failures", action="store_true", help="list cases that got an unexpected decision")
    args = parser.parse_args()

    judge = None
    if args.judge:
        import tomllib

        from gateway.judge import GeminiClient

        with open(".streamlit/secrets.toml", "rb") as f:
            judge = GeminiClient(tomllib.load(f)["GEMINI_API_KEY"])

    results = [run_case(c, judge) for c in load_cases(args.split)]
    metrics = compute_metrics(results)
    mode = "rules + AI judge" if judge else "rules only"
    report = format_report(metrics, mode, args.split)
    print(report)

    if args.failures or metrics["wrong"]:
        print("\nCases that did not get the expected decision:")
        for r in results:
            if not r["correct"]:
                print(f"  {r['id']}: {r['description']}\n      expected {r['expected']}, got {r['decision']}; {r['reasons']}")

    (HERE / "results.md").write_text(report + "\n", encoding="utf-8")
    (HERE / "results.json").write_text(json.dumps({"metrics": metrics, "results": results}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()