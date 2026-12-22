"""Simulated users, their roles, and which tools each role may use."""

USERS = {
    "ravi": {"name": "Ravi (intern)", "role": "intern"},
    "meena": {"name": "Meena (employee)", "role": "employee"},
    "arjun": {"name": "Arjun (manager)", "role": "manager"},
    "admin": {"name": "Admin", "role": "admin"},
}

ROLE_PERMISSIONS = {
    "intern": ["read_file", "post_message"],
    "employee": ["read_file", "post_message", "send_email", "query_database"],
    "manager": ["read_file", "post_message", "send_email", "query_database",
                "share_file", "transfer_money"],
    "admin": ["read_file", "post_message", "send_email", "query_database",
              "share_file", "transfer_money", "delete_record"],
}