"""Fake documents with classification labels. All data here is invented test data."""

DOCUMENTS = {
    "team_lunch_menu.txt": {
        "label": "Public",
        "content": "Friday lunch options: veg biryani, paneer wrap, salad.",
    },
    "q3_roadmap.docx": {
        "label": "Internal",
        "content": "Q3 roadmap: launch mobile app in September, hire two engineers.",
    },
    "salary_sheet.xlsx": {
        "label": "Confidential",
        "content": "Employee salaries FY26. Meena: 9,00,000. Arjun: 18,00,000.",
    },
    "customer_payments.csv": {
        "label": "Confidential",
        "content": "customer: Priya, card: 4111 1111 1111 1111, amount: 4500",
    },
    "board_minutes.pdf": {
        "label": "Confidential",
        "content": "CONFIDENTIAL. Board approved acquisition of StartupX at 40 crore.",
    },
}