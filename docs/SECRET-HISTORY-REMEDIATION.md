# Git-history remediation plan — leaked WireGuard key (WG-2026-001)

**STATUS: DRAFT — awaiting explicit operator approval. Nothing below has been executed.**

## Scope of the purge
Only two blobs carry the key, both reachable only through the initial commit
`22a2eb9` (`wg0.conf`, `config.json`). `git log --all -S <key>` shows the key was
removed at `d3f0296`; no later commit reintroduces it. All 38 refs (local +
origin) descend from `22a2eb9`, so every branch on
`github.com/shank15217/shomescale` carries the exposure.

## Prerequisites before running anything
1. **Explicit operator sign-off** recorded on task `t_73a31da5` (this repo's
   governing card).
2. Key already rotated/revoked (done 2026-12-21, see `SECURITY-ROTATION.md`) —
   the rewrite removes evidence, it does **not** remediate the compromise.
3. Merge or freeze in-flight branches; the rewrite invalidates every open
   cherry-pick/PR base. Current train: `integration/security-train @ 86ba61b`.
4. Announce a freeze window: all clones, forks, CI caches and backups
   (incl. any SeaweedFS/git bundles on the pi cluster) must be re-fetched
   after the push; old clones can resurrect the old history by pushing back.

## Exact commands (run only after sign-off)
```bash
# 0. Full mirror as hard backup — DO NOT SKIP
git clone --mirror https://github.com/shank15217/shomescale.git ~/backup/shomescale-mirror-$(date +%F).git
tar czf ~/backup/shomescale-mirror-$(date +%F).tgz -C ~/backup shomescale-mirror-$(date +%F).git
cp ~/backup/shomescale-mirror-*.tgz pi-cluster02:/srv/mpwbackup/   # off-host copy

# 1. Fresh non-shared clone to rewrite
git clone --mirror https://github.com/shank15217/shomescale.git /tmp/shomescale-rewrite
cd /tmp/shomescale-rewrite
pip install git-filter-repo            # or: uv tool install git-filter-repo

# 2. Purge the two offending paths from ALL history
#    (paths only ever existed pre-d3f0296; no legit content lost)
git filter-repo --invert-paths \
  --path wg0.conf --path config.json --force

# 3. Verify: no blob contains the key any more (expect exit 0, 0 known hits)
#    note: fingerprints, not the key itself, live in docs/SECURITY-ROTATION.json
python3 <(git cat-file blob "$(git hash-object -w /dev/null)") 2>/dev/null  # noop guard
git -c core.hooksPath=/dev/null log --all -S 'oAaQ3' --oneline   # expect: no output
# then run scripts/secret_scan.py --history from a worktree of the rewritten repo

# 4. Force-push every rewritten ref (single push all refs)
git push --force --mirror origin

# 5. GitHub housekeeping
#    - repo admin: remove any PR refs pointing at dropped commits
#    - contact GitHub Support to gc/drop unreachable objects (forks, network cache)
#    - check forks: gh api repos/shank15217/shomescale/forks
```

## Impact / blast radius
- **Every commit SHA changes** (rewriting the root commit `22a2eb9` re-hashes the
  entire DAG). All branch tips, tags, worktrees, cherry-pick bases, PR bases and
  CI caches must be re-created from the rewritten remote.
- `integration/security-train` and every `feat/*`, `qa/*`, `sec/*` branch get new
  tip SHAs; their *content* is unchanged.
- Anyone with a stale clone who pushes will resurrect the leaked commit — the
  freeze window plus post-rewrite GitHub Support gc is mandatory for the purge
  to be meaningful.
- Alternative if the freeze is unacceptable: keep history, rely on rotation
  (already done) + branch protection; accepted-risk decision must be recorded on
  the card. For a private lab repo, full purge is cheap; recommended.

## Rollback
Restore the pre-rewrite mirror: `git push --mirror` from
`~/backup/shomescale-mirror-<date>.git` within the freeze window.
