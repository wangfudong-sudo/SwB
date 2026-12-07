"""Twenty isolated dispatch scenarios; no production connection or real Codex worker."""

import pytest

from conftest import OWNER, STATIC_KEY, base_config, call, error_text, payload
from switchboard.inbox import Inbox

CASES = [
    'queued', 'claimed', 'blocked', 'resumed', 'done', 'read_only', 'reply_only',
    'failed', 'cancel_queued', 'cancel_working', 'cancel_blocked', 'reply_failed',
    'missing_result', 'wrong_result', 'interim_result', 'other_sender', 'blank_reason',
    'terminal_immutable', 'observer_readonly', 'restart',
]


@pytest.mark.parametrize('case', CASES)
def test_pilot_receipt(make, case):
    core, client = make(base_config(version=2, blocks={'mcp': {}}))
    core.projects.create(slug='swb-fork', name='SwB fork')
    issued = payload(call(client, STATIC_KEY, 'connect_code', {'agent': 'codex'}))
    key = client.post('/connect', json={'code': issued['code']}).json()['key']
    sent = payload(call(client, STATIC_KEY, 'send', {'to': 'agent:codex', 'project': 'swb-fork', 'task': case}))
    args = {'conversation': sent['handle']}

    def get():
        return payload(call(client, STATIC_KEY, 'task_get', args))['task']

    def update(action, **kw):
        return call(client, key, 'task_update', {**args, 'action': action, **kw})

    def reply(final=True):
        return payload(call(client, key, 'reply', {**args, 'text': 'Verifiable isolated result', 'final': final}))['handle']

    initial = get()
    assert initial['agent'] == 'codex' and initial['state'] == 'queued'
    assert initial['receipt']['assigned_to'] == 'codex'
    if case == 'queued':
        assert not initial['receipt']['claims']
    elif case == 'read_only':
        payload(call(client, key, 'inbox', args))
        assert get()['receipt']['read_evidence']
        assert get()['state'] == 'queued'
    elif case == 'reply_only':
        reply()
        assert get()['receipt']['reply_evidence']
        assert get()['state'] == 'queued'
    elif case == 'cancel_queued':
        payload(call(client, STATIC_KEY, 'cancel', args))
    else:
        claimed = payload(call(client, key, 'task_claim', args))['task']
        assert claimed['receipt']['claims'][0]['by'] == 'codex'
        assert claimed['receipt']['claims'][0]['at']
        if case in {'blocked', 'resumed', 'cancel_blocked', 'reply_failed'}:
            payload(update('blocked', progress='Reply delivery unconfirmed' if case == 'reply_failed' else 'Needs input'))
            assert get()['receipt']['blocks'][-1]['reason']
            if case == 'resumed':
                payload(call(client, key, 'task_claim', args))
                assert len(get()['receipt']['claims']) == 2
        if case in {'cancel_working', 'cancel_blocked'}:
            payload(call(client, STATIC_KEY, 'cancel', args))
            assert 'cancelled' in error_text(update('done'))
        elif case == 'failed':
            payload(update('failed', progress='CLI exited 17'))
        elif case in {'done', 'terminal_immutable'}:
            result = reply()
            payload(update('done', result_handle=result))
            assert get()['receipt']['terminal']['result_handle'] == result
            verified = payload(call(client, STATIC_KEY, 'result', args))
            assert verified['final']['text']
            if case == 'terminal_immutable':
                assert 'done' in error_text(update('failed', progress='late failure'))
        elif case in {'missing_result', 'wrong_result', 'interim_result', 'other_sender'}:
            result = None
            if case == 'wrong_result':
                result = sent['handle']
            elif case == 'interim_result':
                result = reply(False)
            elif case == 'other_sender':
                result = payload(call(client, STATIC_KEY, 'send', {'to': 'agent:codex', 'project': 'swb-fork', 'task': 'Not a worker result'}))['handle']
            assert 'verifiable' in error_text(update('done', result_handle=result))
        elif case == 'blank_reason':
            assert 'reason' in error_text(update('blocked', progress=' '))
            assert 'reason' in error_text(update('failed'))
        elif case == 'observer_readonly':
            before = ([tuple(r) for r in core.store.q('SELECT * FROM inbox_cursors')], dict(core.inbox._last_read), get())
            for _ in range(2):
                assert client.get('/api/tasks', headers=OWNER).status_code == 200
                payload(call(client, STATIC_KEY, 'task_list'))
            assert before == ([tuple(r) for r in core.store.q('SELECT * FROM inbox_cursors')], dict(core.inbox._last_read), get())
            assert 'no conversation assigned' in error_text(call(client, STATIC_KEY, 'task_update', {**args, 'action': 'done'}))
        elif case == 'restart':
            saved = get()
            Inbox(core.store)
            assert get() == saved
    task = get()
    assert task['id'] == initial['id'] and task['agent'] == 'codex'
    expected = ('cancelled' if case.startswith('cancel_') else 'done' if case in {'done', 'terminal_immutable'}
                else 'failed' if case == 'failed' else 'blocked' if case in {'blocked', 'cancel_blocked', 'reply_failed'}
                else 'queued' if case in {'queued', 'read_only', 'reply_only'} else 'working')
    assert task['state'] == expected
    if expected in {'done', 'failed', 'cancelled'}:
        assert task['receipt']['terminal']['state'] == expected
        assert task['receipt']['terminal']['at']
    if expected != 'done':
        assert not task['receipt']['terminal'] or task['receipt']['terminal']['result_handle'] is None


def test_receipt_column_upgrade_preserves_legacy_rows(tmp_path):
    from conftest import Clock
    from switchboard.store import Store
    from contextlib import closing
    with closing(Store(tmp_path / 'upgrade.sqlite', clock=Clock())) as store:
        inbox = Inbox(store)
        store.x('ALTER TABLE conversation_tasks DROP COLUMN receipt')
        Inbox(store)
        assert 'receipt' in {r['name'] for r in store.q('PRAGMA table_info(conversation_tasks)')}
        assert not inbox.tasks.owner_recent(state=None, limit=20)
