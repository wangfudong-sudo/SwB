"""Summarize explicitly observed manual follow-ups, without connecting to SwB.

Input JSON: one row per task, with phase (before/after), task_id, followups
(nonnegative integer or null for unknown), and source (reviewable evidence pointer).
"""
import argparse
import json
from pathlib import Path


def summarize(rows):
    result = {}
    seen = set()
    for row in rows:
        key = (row['phase'], row['task_id'])
        if key in seen or row['phase'] not in {'before', 'after'}:
            raise ValueError('duplicate task or invalid phase')
        seen.add(key)
        count = row['followups']
        if count is not None and (type(count) is not int or count < 0 or not row.get('source')):
            raise ValueError('observed counts require a nonnegative integer and evidence source')
    for phase in ('before', 'after'):
        tasks = [r for r in rows if r['phase'] == phase]
        observed = [r for r in tasks if r['followups'] is not None]
        count = sum(r['followups'] for r in observed)
        result[phase] = {'tasks': len(tasks), 'observed_tasks': len(observed),
                         'unknown_tasks': len(tasks) - len(observed), 'manual_followups': count,
                         'per_ten': count * 10 / len(observed) if observed else None}
    # No effectiveness claim from incomplete observation or zero denominator.
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    args = parser.parse_args()
    print(json.dumps(summarize(json.loads(args.input.read_text())), ensure_ascii=False, indent=2))
