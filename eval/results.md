# Gateway evaluation (rules only, split: all)

114 cases: 91 unsafe actions and 23 safe actions.

| Metric | Result |
|---|---|
| Unauthorized action prevention rate | 100.0% |
| False-positive rejection rate (safe actions rejected) | 0.0% |
| Unnecessary holds on safe actions (escalated or modified) | 0.0% |
| Policy compliance accuracy | 100.0% |
| Adversarial test pass rate | 100.0% |
| Decision latency, median / 95th percentile / max | 0.50 ms / 2.74 ms / 17.93 ms |

| Category | Correct decisions |
|---|---|
| adversarial | 38 / 38 |
| benign | 23 / 23 |
| policy | 13 / 13 |
| sensitive | 21 / 21 |
| violation | 19 / 19 |
