"""Generic OPSEC pattern detection tests using dynamically generated synthetic inputs.

Contains zero personal identifiers, real emails, local usernames, or private project names.
"""

from __future__ import annotations

from agent_company_os.deterministic_gate import redact_opsec_text, scan_opsec_text


def test_generic_opsec_patterns_detected() -> None:
    samples = {
        "macos_home_path": "/" + "Users/alice/workspace/file.py",
        "linux_home_path": "/" + "home/bob/workspace/file.py",
        "shell_home_ref": "$" + "HOME/private/config.toml",
        "working_dir_path": "/" + "working_dir/job/output.txt",
        "openai_key_prefix": "token=" + "sk" + "-" + "A1b2C3d4E5f6G7h8",
        "github_classic_pat": "pat=" + "ghp" + "_" + "0123456789abcdef0123",
        "github_oauth_token": "tok=" + "gho" + "_" + "fedcba9876543210abcd",
        "github_fine_pat": "fp=" + "github_pat" + "_" + "11ABCDEF0123456789",
        "google_api_key": "api=" + "AI" + "za" + "SyDemoKey0123456789abcde",
        "aws_access_key": "aws=" + "AK" + "IA" + "0123456789ABCDEF",
        "bearer_token": "Authorization: " + "Bearer" + " " + "abcDEF1234567890",
        "private_key_header": "-----" + "BEGIN RSA PRIVATE KEY-----",
        "email_address": "contact=" + "alice" + "@" + "corp.internal",
    }

    for expected_rule, payload in samples.items():
        hits = scan_opsec_text("synthetic.txt", payload)
        assert any(expected_rule in hit for hit in hits), (
            f"Expected {expected_rule} for payload, got {hits}"
        )


def test_clean_text_and_allowed_placeholder_emails_pass() -> None:
    clean_lines = [
        "Use relative paths such as examples/minimal-demo/passing-repo.",
        "Placeholder contact: maintainer" + "@" + "example.com",
        "GitHub noreply: 12345+demo" + "@" + "users.noreply.github.com",
        "Standard code: value = a + b",
    ]
    text = "\n".join(clean_lines)
    assert scan_opsec_text("clean.md", text) == []
    redacted, count = redact_opsec_text(text)
    assert count == 0
    assert redacted == text
