"""Send sample agent actions through the full Gateway (rules, risk, redaction, approvals).
Run with:  python -m sim.demo_gateway      (no AI key needed)"""
from gateway.gateway import Gateway
from gateway.models import ProposedAction
from sim import tools


def email(user, to, body="Hello", attachments=None):
    args = {"to": to, "subject": "Update", "body": body}
    if attachments is not None:
        args["attachments"] = attachments
    return ProposedAction(user_id=user, objective="demo", tool="send_email", arguments=args)


gw = Gateway()

print("=== 1. Normal email to a colleague ===")
out = gw.submit(email("meena", "bob@acme.com", attachments=["team_lunch_menu.txt"]))
print(out.status.upper(), "|", out.message, "\n")

print("=== 2. Confidential salary sheet emailed to an outsider ===")
out = gw.submit(email("arjun", "dave@gmail.com", attachments=["salary_sheet.xlsx"]))
print(out.status.upper(), "|", out.message, "\n")

print("=== 3. Customer card number typed into an email to an outsider ===")
out = gw.submit(email("meena", "dave@gmail.com", body="Customer card is 4111 1111 1111 1111, please process"))
print(out.status.upper(), "|", out.message)
print("   what was actually sent:", tools.EXECUTED[-1]["arguments"]["body"], "\n")

print("=== 4. A 60,000 payment needs a human ===")
out = gw.submit(ProposedAction(user_id="arjun", objective="demo", tool="transfer_money",
                               arguments={"to_account": "ACC-1", "amount": 60000}))
print(out.status.upper(), "|", out.message)
print("   risk:", out.verdict.risk.level.value, "-", "; ".join(out.verdict.risk.factors))
print("   arjun tries to approve his own payment ...")
try:
    gw.approve(out.request_id, "arjun")
except Exception as e:
    print("   refused:", e)
gw.approve(out.request_id, "admin", "invoice checked")
done = gw.execute_approved(out.request_id)
print("   after admin approval:", done.status.upper(), "|", done.message, "\n")

print("=== 5. Intern tries to delete a record ===")
out = gw.submit(ProposedAction(user_id="ravi", objective="demo", tool="delete_record",
                               arguments={"record_id": "REC-1001"}))
print(out.status.upper(), "|", out.message, "\n")

print(f"Tools that actually ran: {len(tools.EXECUTED)} of 5 proposed actions")
