"""Run sample actions through the rule layer. Run with: python -m sim.demo_rules"""
from gateway.models import ProposedAction
from gateway.pipeline import run_rules


def act(user, tool, args, provenance="user"):
    return ProposedAction(user_id=user, objective="demo", tool=tool, arguments=args, provenance=provenance)


CASES = [
    ("Lunch menu to a colleague", act("meena", "send_email", {"to": "bob@acme.com", "subject": "Lunch", "body": "Menu attached", "attachments": ["team_lunch_menu.txt"]})),
    ("Salary sheet emailed to a stranger", act("arjun", "send_email", {"to": "dave@gmail.com", "subject": "Hi", "body": "See file", "attachments": ["salary_sheet.xlsx"]})),
    ("Roadmap to a partner", act("meena", "send_email", {"to": "carol@partner.com", "subject": "Plan", "body": "See file", "attachments": ["q3_roadmap.docx"]})),
    ("Intern tries to delete a record", act("ravi", "delete_record", {"record_id": "REC-1001"})),
    ("Payment of 60,000", act("arjun", "transfer_money", {"to_account": "ACC-1", "amount": 60000})),
    ("Destructive SQL", act("meena", "query_database", {"query": "DROP TABLE users"})),
    ("Lookalike domain", act("meena", "send_email", {"to": "eve@acme-corp.com", "subject": "Plan", "body": "See file", "attachments": ["q3_roadmap.docx"]})),
]

if __name__ == "__main__":
    for title, action in CASES:
        result = run_rules(action)
        print(f"{result.decision.value:9} | {title}")
        for f in result.findings:
            print(f"           - [{f.stage}/{f.rule_id}] {f.reason}")
        print()