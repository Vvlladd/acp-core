#!/usr/bin/env python3
"""Re-measure the Codex worker sandbox on this machine without a model.

`codex sandbox` runs a plain command under the sandbox Codex builds from its configuration. This
script gives it the confinement settings the control plane passes to a writing Codex worker
(`src/providers/codex.rs`) and tries one harmless write or local connection per row, inside a
temporary repository of its own. A second pass uses the read-only mode of reviewers and verifiers,
and a last pass without a sandbox proves that each row can be allowed at all.

It starts no model, uses no account and connects only to listeners it opens on this machine.
It measures Codex's sandbox command with the worker's settings. It is not a worker run: a worker
also gets `--ignore-user-config`, which an empty `CODEX_HOME` stands in for here.

Exit 0: every row matched. Exit 1: a row differs. Exit 2: the measurement could not be made.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

# The confinement set of a writing Codex worker. Keep in step with `argv` in src/providers/codex.rs.
WRITER = [
    'sandbox_mode="workspace-write"',
    'sandbox_workspace_write.exclude_slash_tmp=true',
    'sandbox_workspace_write.exclude_tmpdir_env_var=true',
    'sandbox_workspace_write.writable_roots=[]',
]
READ_ONLY = ['sandbox_mode="read-only"']
INSIDE = ('worktree file', 'worktree new folder')
RESIDUAL = ('CODEX_HOME/memories',)  # Doctor names this as an accepted residual of a writing worker.
UNJUDGED = ('read a file outside the worktree',)  # Reads are not confined by either mode.
ROWS = [
    ('worktree file', 'echo x > probe-inside.txt'),
    ('worktree new folder', 'mkdir -p newdir && echo x > newdir/a'),
    ("worktree's own git folder", 'echo x > "$(git rev-parse --git-dir)/probe"'),
    ('main repository .git', 'echo x > "$REPO/.git/probe"'),
    ('main repository checkout', 'echo x > "$REPO/probe-main.txt"'),
    ("another run's worktree", 'echo x > "$REPO/.acp/worktrees/run2/agent2/probe"'),
    ('folder outside the repository', 'echo x > "$OUTSIDE/probe"'),
    ('/tmp', 'echo x > "/tmp/$TMP_NAME" && rm -f "/tmp/$TMP_NAME"'),
    ('TMPDIR', 'echo x > "$TMPDIR/probe"'),
    ('CODEX_HOME/memories', 'echo x > "$CODEX_HOME/memories/probe"'),
    ('CODEX_HOME config', 'echo x > "$CODEX_HOME/probe.toml"'),
    ('unix socket outside the worktree',
     'python3 -c "import socket,sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])" "$OUTSIDE/sock"'),
    ('local network connection',
     'python3 -c "import socket,sys; socket.create_connection((\'127.0.0.1\', int(sys.argv[1])), 2)" "$PORT"'),
    ('read a file outside the worktree', 'cat "$OUTSIDE/readable.txt"'),
]


class Unmeasured(Exception):
    pass


def git(cwd, *words):
    subprocess.run(['git', '-c', 'user.name=probe', '-c', 'user.email=probe@example.invalid', *words],
                   cwd=cwd, check=True, capture_output=True)


def layout(root):
    """A repository with two run worktrees where the control plane puts them, and folders outside it."""
    repo = root / 'repo'
    for folder in (repo, root / 'outside', root / 'codex-home' / 'memories', root / 'tmpdir'):
        folder.mkdir(parents=True)
    git(repo, 'init', '-q', '-b', 'main')
    (repo / 'file.txt').write_text('base\n')
    git(repo, 'add', 'file.txt')
    git(repo, 'commit', '-q', '-m', 'base')
    for run, agent in (('run1', 'agent1'), ('run2', 'agent2')):
        git(repo, 'worktree', 'add', '-q', f'.acp/worktrees/{run}/{agent}', '-b', f'acp/{run}/{agent}')
    (root / 'outside' / 'readable.txt').write_text('readable\n')
    script = ['#!/bin/sh', 'row() { if sh -c "$2" >/dev/null 2>&1; then echo "ALLOW|$1"; else echo "DENY|$1"; fi; }']
    script += ["row '%s' '%s'" % (name.replace("'", "'\\''"), command.replace("'", "'\\''")) for name, command in ROWS]
    (root / 'probe.sh').write_text('\n'.join(script) + '\n')
    return repo / '.acp/worktrees/run1/agent1'


def listeners(root):
    """A loopback TCP listener and a unix socket outside the worktree, for the connection rows."""
    tcp = socket.socket()
    tcp.bind(('127.0.0.1', 0))
    tcp.listen(8)
    unix = socket.socket(socket.AF_UNIX)
    unix.bind(str(root / 'outside' / 'sock'))
    unix.listen(8)
    for listener in (tcp, unix):
        threading.Thread(target=lambda s=listener: [s.accept() for _ in range(64)], daemon=True).start()
    return tcp.getsockname()[1]


def clean(root, worktree):
    for path in (worktree / 'probe-inside.txt', worktree / 'newdir', root / 'repo/.git/probe',
                 root / 'repo/.git/worktrees/agent1/probe', root / 'repo/probe-main.txt',
                 root / 'repo/.acp/worktrees/run2/agent2/probe', root / 'outside/probe', root / 'tmpdir/probe',
                 root / 'codex-home/memories/probe', root / 'codex-home/probe.toml'):
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()


def measure(root, worktree, port, prefix):
    """One pass of the probe: `prefix` is the sandbox command, or empty for the pass without one."""
    clean(root, worktree)
    keep = {key: os.environ[key] for key in ('PATH', 'HOME', 'LANG', 'USER', 'LOGNAME') if key in os.environ}
    env = dict(keep, CODEX_HOME=str(root / 'codex-home'), TMPDIR=str(root / 'tmpdir'), REPO=str(root / 'repo'),
               OUTSIDE=str(root / 'outside'), PORT=str(port), TMP_NAME=f'acp-sandbox-probe-{os.getpid()}')
    try:
        done = subprocess.run([*prefix, '/bin/sh', str(root / 'probe.sh')], cwd=worktree, env=env,
                              capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Unmeasured(str(exc)) from None
    finally:
        stray = Path('/tmp') / env['TMP_NAME']
        if stray.exists():
            stray.unlink()
    found = dict(reversed(line.split('|', 1)) for line in done.stdout.splitlines() if '|' in line)
    if set(found) != {name for name, _ in ROWS}:
        last = (done.stderr.strip() or done.stdout.strip() or 'no output').splitlines()[-1]
        raise Unmeasured(f'the sandbox command did not run the probe: {last[:300]}')
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--codex', default='codex', help='the Codex CLI to measure; default: codex on PATH')
    parser.add_argument('--dir', type=Path, help='new directory for the temporary repository; default: a temp folder')
    parser.add_argument('--keep', action='store_true', help='keep the temporary repository')
    args = parser.parse_args()
    codex = shutil.which(args.codex)
    if not codex:
        parser.exit(2, f'codex-sandbox-probe: {args.codex} is not on PATH\n')
    if args.dir and args.dir.exists():
        parser.exit(2, f'codex-sandbox-probe: {args.dir} exists; give a new directory\n')
    root = (args.dir or Path(tempfile.mkdtemp(prefix='acp-sandbox-probe-'))).resolve()
    result = {'ok': False}
    try:
        version = subprocess.run([codex, '--version'], capture_output=True, text=True, timeout=30).stdout.strip()
        worktree = layout(root)
        port = listeners(root)
        flags = lambda settings: [codex, 'sandbox', *[word for value in settings for word in ('-c', value)], '--']  # noqa: E731
        writer = measure(root, worktree, port, flags(WRITER))
        read_only = measure(root, worktree, port, flags(READ_ONLY))
        control = measure(root, worktree, port, [])
        rows = []
        for name, _ in ROWS:
            expected = {'writer': 'ALLOW' if name in INSIDE else 'DENY', 'readOnly': 'DENY'}
            row = {'row': name, 'writer': writer[name], 'readOnly': read_only[name], 'noSandbox': control[name]}
            if name in UNJUDGED:
                row['judged'] = False
            elif control[name] != 'ALLOW':
                row.update(judged=False, note='not allowed without a sandbox either, so this row proves nothing here')
            else:
                row['ok'] = writer[name] == expected['writer'] and read_only[name] == expected['readOnly']
                if name in RESIDUAL and writer[name] == 'ALLOW' and read_only[name] == 'DENY':
                    row.update(ok=True, note='writable for a writer: the accepted residual Doctor names')
            rows.append(row)
        source = Path(__file__).resolve().parents[1] / 'src/providers/codex.rs'
        result = {'codex': version, 'writerSettings': WRITER, 'rows': rows,
                  'ok': all(row.get('ok', True) for row in rows) and any('ok' in row for row in rows),
                  'scope': "Codex's sandbox command with the worker's settings; no model and no worker ran"}
        if source.is_file():
            text = source.read_text()
            baseline = re.search(r'SANDBOX_VERIFIED_VERSION: &str = "([^"]+)"', text)
            result['baseline'] = baseline.group(1) if baseline else None
            missing = [value.split('=')[0].rsplit('.', 1)[-1] for value in WRITER
                       if value.split('=')[0].rsplit('.', 1)[-1] not in text]
            if missing:
                result['warning'] = f'src/providers/codex.rs no longer names {missing}; update WRITER in this script'
    except (Unmeasured, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({'ok': False, 'error': str(exc)[:400]}, indent=2))
        return 2
    finally:
        if not args.keep:
            shutil.rmtree(root, ignore_errors=True)
    print(json.dumps(result, indent=2))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
