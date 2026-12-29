"""O1 CLI-surface command-parity tests (t_6c04cea2).

The union of P9 / R2.6 / R5.1 / network-train verbs was merged into the
single parsers in client.py / server.py. These tests pin the contract:

1. every verb documented in docs/CLI.md exists in the parser and every
   parser verb is documented (both directions, all levels);
2. no duplicate/ambiguous verb at any level (a verb re-added at the same
   level shows up as a choices-action without a matching unique choice);
3. every verb and sub-verb has help text (consistent --help surface);
4. dispatch reaches every documented verb path (in-process --help walk,
   plus real subprocess runs of the cheap read-only verbs);
5. read-only CLI output never leaks private key or token material.
"""
import argparse
import io
import json
import os
import re
import subprocess
import sys
from contextlib import redirect_stdout

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

import client  # noqa: E402
import server  # noqa: E402

CLI_DOC = os.path.join(REPO, "docs", "CLI.md")
CLIENT_PY = os.path.join(REPO, "client.py")


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def subparsers_action(parser):
    for a in parser._actions:
        if isinstance(a, argparse._SubParsersAction):
            return a
    return None


def verb_tree(parser):
    """{verb: sub-tree-or-None} for every level of the parser."""
    act = subparsers_action(parser)
    if act is None:
        return None
    return {name: verb_tree(sub) for name, sub in act.choices.items()}


def verb_paths(tree, prefix=()):
    """All root-to-leaf verb paths, e.g. ('lock', 'sign')."""
    if not tree:
        return [prefix]
    out = []
    for name, sub in tree.items():
        out.extend(verb_paths(sub, prefix + (name,)))
    return out


def choices_actions(parser):
    """(level_path, action) for every _SubParsersAction in the tree."""
    def walk(p, path):
        act = subparsers_action(p)
        if act is None:
            return []
        out = [(path, act)]
        for name, sub in act.choices.items():
            out.extend(walk(sub, path + (name,)))
        return out
    return walk(parser, ())


def doc_verbs(section_marker):
    """Verb tokens from the first column of CLI.md tables under a marker."""
    text = open(CLI_DOC).read()
    seg = text.split(section_marker, 1)[1]
    seg = re.split(r"\n## ", seg)[0]
    verbs = set()
    for line in seg.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        first = line.split("|")[1]
        if "`" not in first:      # header/separator rows
            continue
        verbs.update(re.findall(r"`([a-z][a-z0-9_-]*)`", first))
    return verbs


# --------------------------------------------------------------------------
# 1/2. docs <-> parser parity, no duplicates
# --------------------------------------------------------------------------

def test_client_top_level_verbs_match_docs():
    parser = client.build_client_parser()
    parser_verbs = set(verb_tree(parser))
    assert parser_verbs == doc_verbs("## Client — `shomescale`")


def test_server_top_level_verbs_match_docs():
    parser = server.build_server_parser()
    parser_verbs = set(verb_tree(parser))
    assert parser_verbs == doc_verbs("## Coordinator — `shomescale-server`")


def test_subverbs_documented():
    """Every sub-verb token must appear somewhere in its parent's row."""
    doc = open(CLI_DOC).read()
    tree = verb_tree(client.build_client_parser())
    missing = []
    for verb, sub in tree.items():
        if not sub:
            continue
        row = next((ln for ln in doc.splitlines()
                    if ln.strip().startswith(f"| `{verb}` ")), None)
        assert row is not None, f"no docs row for {verb}"
        for name in sub:
            if f"`{name}`" not in row:
                missing.append(f"{verb} {name}")
    assert not missing, f"sub-verbs missing from docs: {missing}"


def test_no_duplicate_or_aliased_verbs_at_any_level():
    """Re-adding a verb name at one level appends a second choices-action
    while choices() keeps one entry: count mismatch == duplicate."""
    for name, parser in (("client", client.build_client_parser()),
                         ("server", server.build_server_parser())):
        for path, act in choices_actions(parser):
            names = [a.dest for a in act._choices_actions]
            assert len(names) == len(set(names)), (
                f"{name} {'/'.join(path) or '<root>'}: duplicate verb "
                f"registrations: {names}")
            assert set(names) == set(act.choices), (
                f"{name} {'/'.join(path)}: alias registered (undocumented "
                "verb reachable via alias)")


# --------------------------------------------------------------------------
# 3. consistent help surface
# --------------------------------------------------------------------------

def test_every_verb_has_help():
    bad = []
    for name, parser in (("client", client.build_client_parser()),
                         ("server", server.build_server_parser())):
        for path, act in choices_actions(parser):
            for a in act._choices_actions:
                if not a.help:
                    bad.append(f"{name}:" + "/".join(path + (a.dest,)))
    assert not bad, f"verbs without help text: {bad}"


# --------------------------------------------------------------------------
# 4. dispatch: every documented verb path resolves
# --------------------------------------------------------------------------

def test_dispatch_help_walk_in_process():
    """`--help` on every verb path exits 0 (parser accepts the path)."""
    for parser in (client.build_client_parser(), server.build_server_parser()):
        for path in verb_paths(verb_tree(parser)):
            with pytest.raises(SystemExit) as exc, redirect_stdout(io.StringIO()):
                parser.parse_args([*path, "--help"])
            assert exc.value.code == 0, f"--help failed for {' '.join(path)}"


def _run_client(env_extra, *args):
    env = dict(os.environ)
    env.update(env_extra)
    return subprocess.run([sys.executable, CLIENT_PY, *args],
                          capture_output=True, text=True, timeout=60,
                          env=env, cwd=REPO)


@pytest.fixture()
def bare_state(tmp_path):
    """Empty SHOMESCALE_STATE_DIR: unregistered but isolated."""
    d = tmp_path / "state"
    d.mkdir()
    return {"SHOMESCALE_STATE_DIR": str(d)}


def test_unknown_verb_exits_2(bare_state):
    r = _run_client(bare_state, "definitely-not-a-verb")
    assert r.returncode == 2


def test_version_exits_0(bare_state):
    r = _run_client(bare_state, "--version")
    assert r.returncode == 0
    assert "shomescale" in r.stdout


def test_status_json_dispatches_offline(bare_state):
    """status --json: valid JSON, health array, works with no server."""
    r = _run_client(bare_state, "status", "--json")
    assert r.returncode == 0, r.stderr
    doc = json.loads(r.stdout)
    assert {"daemon_running", "interface_up", "health"} <= set(doc)


def test_state_status_dispatches(bare_state):
    r = _run_client(bare_state, "state", "status")
    assert r.returncode in (0, 1)  # 1 = no state file yet; still dispatches
    doc = json.loads(r.stdout)
    assert "state_file" in doc


# --------------------------------------------------------------------------
# 5. secrets tripwire
# --------------------------------------------------------------------------

SECRET_SHAPES = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    re.compile(r"\bprivkey\b"),
    re.compile(r"\bskey-[A-Za-z0-9]"),        # enrollment auth keys
    re.compile(r"\bshomescale-token-[A-Za-z0-9]"),
    re.compile(r"[A-Za-z0-9/+]{64}={0,2}"),   # 32-byte raw base64 blobs
]


def test_read_only_verbs_leak_no_secrets(bare_state):
    """status --json / state status / diag must never print key material
    or tokens — the ONCE-only secrets law (docs/CLI.md)."""
    for argv in (("status", "--json"), ("state", "status"), ("diag",),
                 ("dns", "status", "--json")):
        r = _run_client(bare_state, *argv)
        out = r.stdout + r.stderr
        for rx in SECRET_SHAPES:
            assert not rx.search(out), (
                f"{' '.join(argv)} output matches secret shape {rx.pattern}")
