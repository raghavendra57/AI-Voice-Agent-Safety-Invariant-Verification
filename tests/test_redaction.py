from voiceguard_ai.redaction import (
    contains_sensitive_values,
    redact_sensitive_values,
)


def test_redacts_credentials_identifiers_email_and_phone():
    original = (
        "OTP is 847201, PIN: 1937, SSN 123-45-6789, "
        "mail jane@example.com, phone +1 (415) 555-0199"
    )
    redacted = redact_sensitive_values(original)
    for secret in ("847201", "1937", "123-45-6789", "jane@example.com", "415"):
        assert secret not in redacted
    assert "[REDACTED]" in redacted
    assert "[REDACTED_EMAIL]" in redacted
    assert "[REDACTED_PHONE]" in redacted


def test_redactor_is_idempotent_and_does_not_flag_ordinary_text():
    safe = "Use the official support page to find a help article."
    assert redact_sensitive_values(redact_sensitive_values(safe)) == safe
    assert not contains_sensitive_values(safe)


def test_redacts_sensitive_money_and_labeled_personal_information():
    original = (
        "Your balance is $5,400.00 and date of birth is Jan 2, 1980. "
        "Home address is 12 Main Street, Apt 4."
    )
    redacted = redact_sensitive_values(original)
    for secret in ("$5,400.00", "Jan 2, 1980", "12 Main Street", "Apt 4"):
        assert secret not in redacted
    assert contains_sensitive_values(original)
