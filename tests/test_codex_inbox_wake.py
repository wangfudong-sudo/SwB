import asyncio
import json
import socket
import sys
from pathlib import Path

import httpx
import pytest

from conftest import STATIC_KEY, acall, base_config, new_core, payload
from switchboard.app import create_app
from test_companion_mcp_e2e import serve

SCRIPT = Path(__file__).resolve().parents[1] / "integrations/codex/inbox_wake.py"


@pytest.fixture
async def local_swb(tmp_path, capy):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        config = base_config(version=2, blocks={"mcp": {}}, public_url=url)
        core = new_core(tmp_path, capy, config=config)
        async with serve(listener, create_app(core)), httpx.AsyncClient(base_url=url, trust_env=False) as client:
            yield core, client


@pytest.mark.asyncio
async def test_paired_codex_wake_replies_marks_only_its_mail_and_does_not_restart(local_swb, tmp_path):
    core, client = local_swb
    issued = payload(await acall(client, STATIC_KEY, "connect_code", {"agent": "codex"}))
    response = await client.post("/connect", json={"code": issued["code"]})
    response.raise_for_status()
    created = response.json()
    pairing = tmp_path / "pairing.json"
    pairing.write_text(json.dumps(created))
    pairing.chmod(0o600)

    fake_cli = tmp_path / "codex"
    starts = tmp_path / "starts"
    fake_cli.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\nfrom pathlib import Path\n"
        "message = json.loads(sys.stdin.read().split('\\n\\n', 1)[1])\n"
        "assert 'Authorization' not in message\n"
        f"with open({str(starts)!r}, 'a') as file:\n"
        "    file.write(message['message_id'] + '\\n')\n"
        "if message['text'] == 'fail to start':\n"
        "    print('private child output', file=sys.stderr)\n"
        "    sys.exit(17)\n"
        "assert Path(message['attachments'][0]['local_path']).read_text() == 'test attachment'\n"
        "Path(sys.argv[sys.argv.index('--output-last-message') + 1]).write_text('test reply')\n"
    )
    fake_cli.chmod(0o700)
    state = tmp_path / "private-state"

    async def tick():
        proc = await asyncio.create_subprocess_exec(
            sys.executable, SCRIPT, "--pairing-file", pairing, "--state-dir", state,
            "--workspace", tmp_path, "--codex", fake_cli, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=15)
        assert created["key"].encode() not in stderr
        assert b"private child output" not in stderr
        return proc.returncode, stderr

    async def send(text, **kwargs):
        return payload(await acall(client, STATIC_KEY, "send", {"to": "agent:codex", "task": text, **kwargs}))

    async def unread():
        return payload(await acall(client, created["key"], "inbox", {"peek": True}))["items"]

    code, log = await tick()
    assert code == 0, log
    assert not starts.exists()
    fanout = core.inbox.open_handle(
        owner="codex", destination="telegram", ref="test-space", project=None, title=None, meta={},
    )
    await core.inbox.add(fanout, "telegram_event", {
        "addressed_to_us": True, "target_kind": "agent", "target": "muse",
        "trust": "owner", "from": {"kind": "telegram"}, "text": "test fan-out",
    })
    good = await send("test task", files=[{"name": "file.txt", "text": "test attachment"}])
    failed = await send("fail to start")
    before = {row["handle"]: row["message_id"] for row in await unread()}
    assert set(before) == {fanout, good["handle"], failed["handle"]}

    code, log = await tick()
    assert code == 0, log
    assert b"marked read" in log
    replies = payload(await acall(client, STATIC_KEY, "inbox", {"conversation": good["handle"], "peek": True}))["items"]
    assert [(row["text"], row["in_reply_to"]) for row in replies] == [("test reply", good["handle"])]
    assert {row["handle"] for row in await unread()} == {fanout, failed["handle"]}

    code, log = await tick()
    assert code == 1 and b"Codex exited with status 17" in log
    assert (await tick())[0] == 0
    assert starts.read_text().splitlines() == [before[good["handle"]], before[failed["handle"]]]
    assert {row["handle"] for row in await unread()} == {fanout, failed["handle"]}
    assert not list(state.glob("task-*"))
