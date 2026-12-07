"""Exercise poll orchestration against the isolated real MCP tool endpoints."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import STATIC_KEY, acall, payload
from test_codex_inbox_wake import local_swb  # noqa: F401


@pytest.mark.parametrize('mode', ['done', 'cli_failure', 'reply_failure', 'cancel_during_run', 'receipt_failure', 'ack_failure'])
async def test_poll_receipts(local_swb, tmp_path, monkeypatch, mode):  # noqa: F811
    core, client = local_swb
    core.projects.create(slug='swb-fork', name='SwB fork')
    issued = payload(await acall(client, STATIC_KEY, 'connect_code', {'agent': 'codex'}))
    key = (await client.post('/connect', json={'code': issued['code']})).json()['key']
    path = Path(__file__).parents[1] / 'integrations/codex/inbox_wake.py'
    spec = importlib.util.spec_from_file_location('wake', path)
    wake = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wake)
    checkpoint = tmp_path / 'checkpoint'
    checkpoint.write_text('0')
    sent = payload(await acall(client, STATIC_KEY, 'send', {'to': 'agent:codex', 'task': mode, 'project': 'swb-fork'}))
    args = {'conversation': sent['handle']}

    async def invoke(session, tool, **kw):
        if tool == 'reply' and mode == 'reply_failure':
            raise wake.WakeError('reply failed')
        if tool == 'reply' and mode == 'cancel_during_run':
            payload(await acall(client, STATIC_KEY, 'cancel', args))
        if tool == 'task_update' and kw['action'] == 'done' and mode == 'receipt_failure':
            raise wake.WakeError('receipt failed')
        return payload(await acall(client, key, tool, kw))

    def worker(args, item):
        if mode == 'cli_failure':
            raise wake.WakeError('CLI failed')
        return 'isolated verifiable result'

    async def ack(*args):
        raise wake.WakeError('ack failed')

    monkeypatch.setattr(wake, 'call', invoke)
    monkeypatch.setattr(wake, 'run_codex', worker)
    if mode == 'ack_failure':
        monkeypatch.setattr(wake, 'ack_message', ack)
    code = await wake.poll(None, SimpleNamespace(), checkpoint)
    assert code == (0 if mode == 'done' else 1)
    task = payload(await acall(client, STATIC_KEY, 'task_get', args))['task']
    assert task['state'] == {'done': 'done', 'cli_failure': 'failed', 'reply_failure': 'blocked',
                             'cancel_during_run': 'cancelled', 'receipt_failure': 'blocked', 'ack_failure': 'done'}[mode]
    if task['state'] == 'done':
        assert task['receipt']['terminal']['result_handle']
        assert bool(task['receipt']['read_evidence']) == (mode == 'done')
    elif mode == 'receipt_failure':
        assert task['receipt']['reply_evidence']
        assert task['receipt']['terminal'] is None
    assert await wake.poll(None, SimpleNamespace(), checkpoint) == 0
