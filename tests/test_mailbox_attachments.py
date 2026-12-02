import base64

import pytest

from conftest import SECOND_KEY, STATIC_KEY, base_config, call, error_text, payload


@pytest.fixture
def mailbox(make):
    _, client = make(config=base_config(version=2, blocks={"mcp": {}}))
    return client


def send_mail(mailbox, tool, text, **extra):
    if tool == "reply":
        original = payload(call(mailbox, SECOND_KEY, "send", {"to": "agent:capy", "task": "Send the files"}))
        args = {"conversation": original["conversation"], "text": text}
    elif tool == "agent_send":
        args = {"to": "second", "text": text}
    else:
        args = {"to": "agent:second", "task": text}
    return call(mailbox, STATIC_KEY, tool, {**args, **extra})


def read_mail(mailbox):
    return payload(call(mailbox, SECOND_KEY, "inbox", {"since_cursor": 0, "peek": True}))["items"]


@pytest.mark.parametrize("tool", ["send", "agent_send", "reply"])
def test_mailbox_attachments_round_trip(mailbox, tool):
    text = "第一行\r\n\n  café e\u0301 🐈\t\n末尾  \n"
    binary = bytes(range(256)) + b"\x00\xff"
    encoded = base64.b64encode(binary).decode("ascii")
    files = [
        {"name": "notes.txt", "text": text, "media_type": "text/plain"},
        {"name": "sample.bin", "base64": encoded, "media_type": "application/octet-stream"},
    ]
    sent = payload(send_mail(mailbox, tool, "Here are the files", files=files))
    assert sent["delivered"] is True
    assert sent["attachments"] == ["notes.txt", "sample.bin"]

    (message,) = read_mail(mailbox)
    assert message["handle"] == sent["handle"]
    stored_text, stored_binary = message["attachments"]
    assert stored_text == {**files[0], "size": len(text.encode("utf-8"))}
    assert stored_binary == {**files[1], "size": len(binary)}
    assert base64.b64decode(stored_binary["base64"], validate=True) == binary


@pytest.mark.parametrize("contents, expected", [
    pytest.param([(2_000_001, "文")], "attachment 'file-1.txt' is too large (max 2000000 characters of content)", id="per-file"),
    pytest.param([(1, "a")] * 11, "too many attachments: 11 (max 10)", id="file-count"),
    pytest.param([(2_000_000, "a")] * 3 + [(1, "a")], "attachments total too large (max 6000000 characters of content)", id="total"),
])
def test_mailbox_attachment_limits_report_errors_without_delivering(mailbox, contents, expected):
    files = [{"name": f"file-{i}.txt", "text": char * length} for i, (length, char) in enumerate(contents, 1)]
    result = call(mailbox, STATIC_KEY, "send", {"to": "agent:second", "task": "Check the attachment caps", "files": files})

    assert expected in error_text(result)
    assert read_mail(mailbox) == []


@pytest.mark.parametrize("tool", ["send", "agent_send", "reply"])
def test_long_mailbox_body_round_trip_preserves_original(mailbox, tool):
    head, tail = "  \r\n第一行 e\u0301 🐈\n", "\t\r\n  "
    text = head + ("甲乙\n" * 10_000)[:30_000 - len(head) - len(tail)] + tail
    assert len(text) == 30_000

    sent = payload(send_mail(mailbox, tool, text))
    assert sent["attachments"] == ["body-full.md"]
    (message,) = read_mail(mailbox)
    assert message["handle"] == sent["handle"]
    assert message["text"] == f"{text.strip()[:500]}\n\n[Full message is in body-full.md.]"
    assert message["attachments"] == [
        {"name": "body-full.md", "media_type": "text/markdown", "text": text, "size": len(text.encode("utf-8"))},
    ]


def test_mailbox_body_at_20_000_characters_stays_inline(mailbox):
    text = "文" * 20_000
    sent = payload(send_mail(mailbox, "send", text))
    assert "attachments" not in sent
    (message,) = read_mail(mailbox)
    assert message["text"] == text
    assert "attachments" not in message


def test_long_mailbox_body_does_not_replace_user_attachments(mailbox):
    files = [
        {"name": "folder/BODY-FULL.MD", "text": "first"},
        {"name": "body-full-2.md", "text": "second"},
    ]
    text = "文" * 20_001
    sent = payload(send_mail(mailbox, "send", text, files=files))
    assert sent["attachments"] == ["BODY-FULL.MD", "body-full-2.md", "body-full-3.md"]
    (message,) = read_mail(mailbox)
    assert message["text"] == f"{text[:500]}\n\n[Full message is in body-full-3.md.]"
    assert [item["text"] for item in message["attachments"]] == ["first", "second", text]


@pytest.mark.parametrize("lengths, expected", [
    pytest.param([1] * 10, "too many attachments: 11 (max 10)", id="file-count"),
    pytest.param([2_000_000] * 3, "attachments total too large (max 6000000 characters of content)", id="total"),
])
def test_long_mailbox_body_counts_toward_attachment_limits(mailbox, lengths, expected):
    files = [{"name": f"file-{i}.txt", "text": "a" * length} for i, length in enumerate(lengths)]
    result = send_mail(mailbox, "send", "文" * 20_001, files=files)
    assert expected in error_text(result)
    assert read_mail(mailbox) == []
