import base64

import pytest

from conftest import SECOND_KEY, STATIC_KEY, base_config, call, error_text, payload


@pytest.fixture
def mailbox(make):
    _, client = make(config=base_config(version=2, blocks={"mcp": {}}))
    return client


@pytest.mark.parametrize("tool", ["send", "agent_send", "reply"])
def test_mailbox_attachments_round_trip(mailbox, tool):
    text = "第一行\r\n\n  café e\u0301 🐈\t\n末尾  \n"
    binary = bytes(range(256)) + b"\x00\xff"
    encoded = base64.b64encode(binary).decode("ascii")
    files = [
        {"name": "notes.txt", "text": text, "media_type": "text/plain"},
        {"name": "sample.bin", "base64": encoded, "media_type": "application/octet-stream"},
    ]
    sender, recipient = STATIC_KEY, SECOND_KEY
    if tool == "reply":
        original = payload(call(mailbox, recipient, "send", {"to": "agent:capy", "task": "Send the files"}))
        args = {"conversation": original["conversation"], "text": "Here are the files"}
    elif tool == "agent_send":
        args = {"to": "second", "text": "Here are the files"}
    else:
        args = {"to": "agent:second", "task": "Here are the files"}

    sent = payload(call(mailbox, sender, tool, {**args, "files": files}))
    assert sent["delivered"] is True
    assert sent["attachments"] == ["notes.txt", "sample.bin"]

    (message,) = payload(call(mailbox, recipient, "inbox", {"since_cursor": 0, "peek": True}))["items"]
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
    assert payload(call(mailbox, SECOND_KEY, "inbox", {"since_cursor": 0, "peek": True}))["items"] == []
