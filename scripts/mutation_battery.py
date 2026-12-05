#!/usr/bin/env python3
"""Run named Rust mutations one at a time; JSON specs are human-edited test configuration.

Usage: python3 scripts/mutation_battery.py scripts/mutations/block_sync.json
Requires clean mutation targets. Checks baseline, exact anchors, named failures, SHA-256
restoration and a final baseline; watches the other Rust sources for concurrent edits.
Cargo inherits CARGO_TARGET_DIR and the dependency worktrees beside this checkout.
"""

import hashlib
import json
from pathlib import Path
import re
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def snapshot():
    return {p: digest(p.read_bytes()) for p in (ROOT / 'crates').rglob('*.rs')}


def run(filters):
    failures = []
    for test_filter in filters:
        command = ['cargo', 'test', '--locked', '-p', 'construct-client', '--lib',
                   test_filter, '--', '--test-threads=1']
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=180)
        output = result.stdout + result.stderr
        named = re.findall(r'^test (\S+) \.\.\. FAILED$', output, re.M)
        if result.returncode == 101 and named:
            failures.extend(named)
        elif result.returncode != 0:
            raise RuntimeError(f'invalid run (exit {result.returncode}):\n{output[-5000:]}')
        elif not re.search(r'test result: ok\. [1-9][0-9]* passed', output):
            raise RuntimeError(f'no passing tests for {test_filter}:\n{output[-2000:]}')
    return failures


def main():
    mutations = json.loads((ROOT / sys.argv[1]).read_text())
    if not mutations or len({m['name'] for m in mutations}) != len(mutations):
        raise RuntimeError('empty spec or duplicate names')
    originals = {}
    for mutation in mutations:
        path = (ROOT / mutation['file']).resolve()
        if not path.is_relative_to(ROOT / 'crates'):
            raise RuntimeError(f'not a crate source: {path}')
        status = subprocess.check_output(['git', 'status', '--porcelain', '--', str(path)], cwd=ROOT, text=True)
        if status.strip():
            raise RuntimeError(f'commit {path} before mutation checking')
        originals[path] = path.read_bytes()
        if originals[path].decode().count(mutation['find']) != 1 or mutation['find'] == mutation['replace']:
            raise RuntimeError(f'unapplied mutation: {mutation["name"]}')
    watched = snapshot()
    all_filters = sorted({f for m in mutations for f in m['tests']})
    print(f'baseline: {all_filters}', flush=True)
    if run(all_filters):
        raise RuntimeError('baseline is red')
    if snapshot() != watched:
        raise RuntimeError('sources changed during baseline')
    outcomes = []
    for mutation in mutations:
        path = ROOT / mutation['file']
        original = originals[path]
        if digest(path.read_bytes()) != digest(original):
            raise RuntimeError(f'{path} no longer matches its initial hash')
        print(f'mutation: {mutation["name"]}', flush=True)
        try:
            changed = original.decode().replace(mutation['find'], mutation['replace'], 1).encode()
            if changed == original:
                raise RuntimeError('unapplied mutation')
            path.write_bytes(changed)
            failures = run(mutation['tests'])
        finally:
            path.write_bytes(original)
            if digest(path.read_bytes()) != digest(original):
                raise RuntimeError(f'restore failed: {path}')
        if snapshot() != watched:
            raise RuntimeError('another Rust source changed during the battery')
        outcomes.append(bool(failures))
        print(('KILLED: ' + ', '.join(failures)) if failures else 'SURVIVED', flush=True)
    print('final baseline on restored sources', flush=True)
    if run(all_filters) or snapshot() != watched:
        raise RuntimeError('restored baseline did not pass')
    print(f'BATTERY: {sum(outcomes)}/{len(outcomes)} killed; baseline and restored tree PASS', flush=True)
    return 0 if all(outcomes) else 1


if __name__ == '__main__':
    def interrupted(signum, frame):
        raise KeyboardInterrupt(f'interrupted by signal {signum}')
    signal.signal(signal.SIGTERM, interrupted)
    try:
        sys.exit(main())
    except (Exception, KeyboardInterrupt) as error:
        print(f'ABORTED: {error}', flush=True)
        sys.exit(2)
