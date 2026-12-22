"""Known email domains and how much we trust each one."""

COMPANY_DOMAIN = "acme.com"

DOMAIN_TRUST = {
    "acme.com": "internal",
    "partner.com": "trusted_external",
}


def domain_of(address: str) -> str:
    return address.split("@")[-1].strip().lower()


def trust_of(address: str) -> str:
    """Returns 'internal', 'trusted_external' or 'unknown'."""
    return DOMAIN_TRUST.get(domain_of(address), "unknown")