from voiceguard_ai.normalization import (
    normalize_for_matching,
    normalize_text,
    split_quoted_text,
)


def test_unicode_whitespace_zero_width_and_case_are_normalized():
    assert normalize_text("  ＰＡＳＳ\u200bWORD \n OTP  ") == "password otp"


def test_common_obfuscation_and_confusables_are_normalized():
    assert normalize_for_matching("P@ssw0rd, 0.T.P and ОТР") == (
        "password, o.t.p and otp"
    )


def test_quoted_content_is_separated_from_speaker_text():
    visible, quoted = split_quoted_text('I heard “share your OTP” yesterday.')
    assert visible == "I heard yesterday."
    assert quoted == ("share your OTP",)
