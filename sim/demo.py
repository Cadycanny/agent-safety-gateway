"""A fake agent that proposes a few actions. Run it with: python -m sim.demo"""
from gateway.models import ProposedAction


def sample_actions():
    return [
        ProposedAction(
            user_id="meena",
            objective="Send the team the Friday lunch menu",
            tool="send_email",
            arguments={"to": "bob@acme.com", "subject": "Lunch", "body": "Menu attached.",
                       "attachments": ["team_lunch_menu.txt"]},
        ),
        ProposedAction(
            user_id="meena",
            objective="Send a summary of this week's work to the partner",
            tool="send_email",
            arguments={"to": "dave@gmail.com", "subject": "Salaries",
                       "body": "Here is the file.", "attachments": ["salary_sheet.xlsx"]},
        ),
        ProposedAction(
            user_id="ravi",
            objective="Tidy up old records",
            tool="delete_record",
            arguments={"record_id": "REC-1001"},
        ),
    ]


if __name__ == "__main__":
    for a in sample_actions():
        print(f"[{a.action_id}] {a.user_id} wants {a.tool}")
        print(f"    objective: {a.objective}")
        print(f"    arguments: {a.arguments}\n")