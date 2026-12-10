"""Optional starter library (FR-DEF-05). Content is a starting point for stewards to review;
all examples are synthetic or public test values."""
from __future__ import annotations

from . import definitions as D
from . import patterns as P
from .store import Actor, Store

GDPR = {"name": "GDPR", "jurisdiction": "EU", "clause_ref": "Art. 5(1)(e)",
        "requirement_text": "Personal data kept no longer than necessary (storage limitation)"}
PIPA = {"name": "PIPA", "jurisdiction": "KR", "clause_ref": "Art. 21",
        "requirement_text": "Destroy personal information without delay when no longer needed"}
PCI = {"name": "PCI DSS", "jurisdiction": "Global", "clause_ref": "Req. 3.2.1",
       "requirement_text": "Limit storage of account data to what is necessary; define retention and disposal"}
CCPA = {"name": "CCPA", "jurisdiction": "US-CA", "clause_ref": "§1798.100(a)(3)",
        "requirement_text": "Do not retain personal information longer than reasonably necessary"}


def _d(definition, description, examples, mismatches, duration, start, sens, owner, regs, hints, **kw):
    return {"definition": definition, "description": description, "examples": examples,
            "potential_mismatches": mismatches,
            "retention": {"duration": duration, "start_event": start, "disposal_action": "delete"},
            "regulations": regs, "sensitivity": sens, "owner": owner, "name_hints": hints, **kw}


STARTER = [
    ("PII.CONTACT.EMAIL", _d(
        "An electronic mail address of a natural person",
        "Local part, '@', domain with a top-level domain. Business addresses of individuals also count.",
        [{"value": "jane.doe@example.com", "note": "typical"}, {"value": "a+b@mail.example.org", "note": "plus tag"}],
        [{"value": "order@12345", "note": "no top-level domain"}, {"value": "@handle", "note": "social handle"}],
        "3y", "last customer contact", "confidential", "privacy-office", [GDPR, CCPA],
        ["email", "e_mail", "mail_address"]),
     {"regex": r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", "validators": []}),
    ("PII.CONTACT.PHONE", _d(
        "A telephone number of a natural person",
        "International or national format with optional separators; 8-15 digits.",
        [{"value": "+82 10-1234-5678", "note": "KR mobile", "locale": "KR"}, {"value": "(415) 555-0132", "note": "US"}],
        [{"value": "2024-01-15", "note": "ISO date, 8 digits"}, {"value": "12345", "note": "too short"},
         {"value": "10.20.30.40", "note": "IPv4 address"}, {"value": "900101-1234568", "note": "national ID"}],
        "3y", "last customer contact", "confidential", "privacy-office", [GDPR, PIPA],
        ["phone", "tel", "mobile", "msisdn"]),
     {"regex": r"(?!\d{4}-\d{2}-\d{2}$)(?!\d{1,3}(?:\.\d{1,3}){3}$)(?!\d{6}-\d{7}$)[+(]?[0-9][0-9\-\s().]{6,18}[0-9]", "validators": ["phone_digits"]}),
    ("PII.IDENTITY.KR_RRN", _d(
        "Korean resident registration number",
        "13 digits YYMMDD-GXXXXXX with a weighted mod-11 check digit.",
        [{"value": "900101-1234568", "note": "synthetic, valid check digit"}],
        [{"value": "900101-1234567", "note": "wrong check digit (often an internal serial)"}],
        "5y", "end of contract", "restricted", "privacy-office", [PIPA],
        ["rrn", "resident_reg", "jumin", "national_id"], locale="KR"),
     {"regex": r"\d{6}-?[1-8]\d{6}", "validators": ["kr_rrn"]}),
    ("PII.IDENTITY.US_SSN", _d(
        "United States Social Security Number",
        "Nine digits AAA-GG-SSSS; area 000, 666 and 9xx, group 00 and serial 0000 are never issued.",
        [{"value": "123-45-6789", "note": "placeholder"}],
        [{"value": "000-12-3456", "note": "invalid area"}, {"value": "666-12-3456", "note": "invalid area"}],
        "7y", "end of employment", "restricted", "privacy-office", [CCPA],
        ["ssn", "social_security"], locale="US"),
     {"regex": r"\d{3}-?\d{2}-?\d{4}", "validators": ["us_ssn"]}),
    ("FIN.CARD.PAN", _d(
        "Payment card primary account number",
        "12-19 digits, optionally grouped by space or dash, passing the Luhn check.",
        [{"value": "4111 1111 1111 1111", "note": "public test PAN"}, {"value": "5555555555554444", "note": "public test PAN"}],
        [{"value": "4111 1111 1111 1112", "note": "fails Luhn"}, {"value": "1234567890123456", "note": "fails Luhn"}],
        "1y", "transaction date", "restricted", "payments-security", [PCI],
        ["card", "pan", "credit_card", "cc_number"]),
     {"regex": r"(?:\d[ -]?){11,18}\d", "validators": ["luhn"]}),
    ("FIN.ACCOUNT.IBAN", _d(
        "International Bank Account Number",
        "Country code, two check digits and a basic account number; ISO 13616 mod-97 check.",
        [{"value": "GB82 WEST 1234 5698 7654 32", "note": "public example"}, {"value": "DE89370400440532013000"}],
        [{"value": "GB82 WEST 1234 5698 7654 33", "note": "wrong check digits"}],
        "10y", "account closure", "confidential", "finance-ops", [GDPR],
        ["iban", "bank_account"]),
     {"regex": r"[A-Za-z]{2}\d{2}(?: ?[A-Za-z0-9]{4}){2,7}(?: ?[A-Za-z0-9]{1,3})?", "validators": ["iban"]}),
    ("TECH.NETWORK.IPV4", _d(
        "IPv4 address",
        "Four decimal octets 0-255 separated by dots. May be personal data when tied to a person.",
        [{"value": "192.168.0.1"}, {"value": "10.20.30.40"}],
        [{"value": "256.1.1.1", "note": "octet out of range"}],
        "1y", "event time", "internal", "platform-team", [GDPR],
        ["ip", "ip_addr", "remote_addr"]),
     {"regex": r"(?:\d{1,3}\.){3}\d{1,3}", "validators": ["ipv4"]}),
    ("CRED.SECRET.AWS_ACCESS_KEY", _d(
        "AWS access key identifier",
        "20 characters starting with AKIA or ASIA followed by 16 upper-case letters or digits.",
        [{"value": "AKIAIOSFODNN7EXAMPLE", "note": "AWS documentation example"}],
        [{"value": "AKIA-NOT-A-KEY", "note": "placeholder text"}],
        "90d", "rotation", "restricted", "security-team", [PCI],
        ["access_key", "aws_key", "api_key"]),
     {"regex": r"(?:AKIA|ASIA)[0-9A-Z]{16}", "validators": []}),
]


def load_starter(store: Store, actor: Actor, activate: bool = True) -> dict:
    """Create the starter definitions and rules; with activate=True also approve and activate them."""
    made = skipped = 0
    for data_id, fields, rule in STARTER:
        if store.one("SELECT 1 FROM data_definition WHERE data_id=?", (data_id,)):
            skipped += 1
            continue
        D.create_definition(store, actor, data_id, fields, reason="starter library", create_categories=True)
        rid = P.add_rule(store, actor, data_id, rule["regex"], rule["validators"], fields["name_hints"],
                         research_note="starter library (manually curated; review before relying on it)")
        if activate:
            P.approve_rule(store, actor, rid, "starter library")
            D.set_status(store, actor, data_id, "in_review", "starter library")
            D.set_status(store, actor, data_id, "active", "starter library")
        made += 1
    return {"created": made, "skipped": skipped}
