# Secret-file read-deny: one policy, a hook and static Claude rules (2026-11-04; Codex template 2026-11-09)

Issue #284 item 2. Agents should not read `.env` files, private keys or cloud credentials into a transcript. One
policy file says which paths are secret; a renderer turns it into what each TUI enforces. Claude Code is wired in
`agents/claude/settings.json.tmpl`; Codex is wired in `agents/codex/config.toml.tmpl` as of 2026-11-09 (the hook already
accepted a Codex `PreToolUse` payload). OpenCode is skipped (archived/retired transport; no plugin). Applying the Codex
template into live `~/.codex/config.toml` still needs the operator's yes (order 11).

| piece | what |
| --- | --- |
| [`config/secret-deny.toml`](../config/secret-deny.toml) | the policy, the one copy: `deny`, `allow`, and `[claude] static` |
| [`bin/render-secret-deny`](../bin/render-secret-deny) | renders the policy; `--check` reports drift |
| [`config/secret_deny_policy.json`](../config/secret_deny_policy.json) | generated, committed: the deny and allow lists the hook reads (it runs under Python 3.9, which has no TOML reader) |
| [`claude/hooks/secret_read_gate.py`](../claude/hooks/secret_read_gate.py) | the `PreToolUse` hook (Claude and Codex) |
| `agents/claude/settings.json.tmpl`, `permissions.deny` | the generated `Read(...)` and `Edit(...)` entries |
| `agents/claude/settings.json.tmpl`, `sandbox.filesystem.denyRead` | the same `[claude] static` paths in sandbox form (2026-11-09); render owns the array; does not set `sandbox.enabled` |
| `agents/codex/config.toml.tmpl`, `[permissions.ade-secret-deny]` | Codex deny-read profile from `[codex] static` (inactive; no `default_permissions`) |

## A. The policy (2026-11-04)

- **A1. Denied:** `.env`, `.env.*`, `*.key`, `*.p12`, `*.pfx`, `*-key.pem`, `*.key.pem`, `privkey*.pem`, and `id_rsa`,
  `id_ecdsa`, `id_ed25519` in any directory; `~/.ssh/**` (the directory too), `~/.aws/credentials`, `~/.netrc`,
  `~/.config/gh/hosts.yml`, `~/.docker/config.json`, `~/.kube/config`.
- **A2. Allowed (wins over a deny for the same path):** `.env.example`, `.env.sample`, `.env.template`, `*.pub`,
  `~/.ssh/known_hosts`, `~/.ssh/config`.
- **A3. Not every `*.pem`.** CA bundles (`/etc/ssl/certs/*.pem`, `cacert.pem`, certifi's bundle) are public and read
  all the time, so only the usual private-key names are denied: `*-key.pem` (mkcert, cfssl), `*.key.pem`,
  `privkey*.pem` (Let's Encrypt). A private key saved as `server.pem` is not covered.
- **A4. Pattern forms.** A name or glob with no `/` matches that file name in any directory; `**/a/b` any depth; `~/a/b`
  under home; `/a/b` absolute. `*` and `?` stop at `/`, `**` crosses it. Render refuses `[...]`, `{...}`, `!`,
  parentheses, backslashes and whitespace.

## B. What is enforced where

- **B1. The hook (Claude and Codex templates).** `claude/hooks/secret_read_gate.py` checks:
  - **B1a.** `Read`, `Edit`, `MultiEdit`, `Write`, `NotebookEdit`: `file_path` / `notebook_path`.
  - **B1b.** `Grep` (corrected 2026-11-04): Claude's Grep runs ripgrep with `--hidden`, which excludes only VCS
    directories, so it reads `.env` and descends into `~/.ssh`. The hook blocks a Grep whose root (`path`, else the
    session directory) is a denied file or inside a denied `dir/**`, and otherwise walks the root breadth-first (at most 6
    levels, 20000 entries and 4 s; `.git`, `.svn`, `.hg`, `.bzr`, `.jj`, `.sl` and `node_modules` skipped; symlinks not
    followed, as ripgrep does not) looking for a denied, not-allowed file that the `glob` and the `type` let through. A
    hit blocks, and the message names the file and asks for a narrower `path` or a `glob` that leaves it out (`*.py`,
    `!.env`). The root is taken in every form B1f gives a file (2026-11-06, Codex review on PR 289): with `link ->
    ~/.config/gh/subdir`, `path: "link/.."` makes ripgrep search `~/.config/gh` (the kernel resolves the link before
    `..`; checked with `/usr/bin/rg --hidden`, which lists `link/../hosts.yml`), while the hook used to normalize the
    text first and walk the project. Now each distinct directory among the realpath of the unnormalized join, the
    normalized path and its realpath is walked, the 4 s shared between them, and a denied file under any one blocks.
    When the walk hits a bound it allows (fail open), except for a root at or above a home-level deny (`~`,
    `~/.aws`, `/home`, `/`), which blocks: those trees are big, and they hold `~/.ssh`. The `glob` is matched as ripgrep
    does (no `/`: a name at any depth; with `/`: from the root; `!` excludes, and a `!` glob with a trailing `/`
    excludes directories only; a matched directory covers its files), counting every way the string may be split
    (whole, on whitespace, on commas outside braces). Within one split the globs combine as ripgrep's overrides do
    (corrected 2026-11-04, adversary round 3, checked against `/usr/bin/rg` 14.1.0): the last glob that matches a path
    decides it, so `!.env *` reads `.env` and `* !.env` does not; a directory a `!` glob decides is not entered. The
    `type` (2026-11-04) narrows the walk to the file names ripgrep gives it for `py`, `js`, `ts`, `go`, `rust`, `java`,
    `c`, `cpp`, `sh`, `md`, `json`, `yaml`, `toml`, `ruby`, `php`, `swift`, `kotlin`, `html` and `css` (so `type: "py"`
    passes beside a `.env` and blocks beside a `.env.py`), but only for files no positive glob decides: ripgrep reads a
    file a positive glob matches whatever the `type` (`rg --hidden -t ts -g 'src/**'` reads `src/.env`), and skips a file
    no positive glob matches when there is one. So `{"type": "ts", "glob": "src/**"}`, `{"type": "py", "glob": "*"}` and
    `{"type": "py", "glob": ".env"}` block beside a `src/.env`, while `!` globs alone (`{"type": "py", "glob":
    "!.env"}`) still combine with the type. Any other type (Ruby's is `ruby`; `rb` is not a ripgrep type) narrows
    nothing, and the block message then suggests a `glob` naming the files. A type's file names depend on the ripgrep
    version (2026-11-06, Codex security review on PR 289: ripgrep 15.2's `sh` reads `.env` and `*.env`, so `type: sh`
    beside a `.env` passed the hook while rg read the file): the hook's `sh` now lists `.env` and `*.env`, and when an
    `rg` is on PATH the hook runs `rg --type-list` once per Grep call that names a mapped type (an argv list, at most
    1 s inside the 8 s budget, any failure ignored) and adds that rg's names for the type to its own, so a newer rg can
    only widen the filter; a type the hook's map does not know still walks unfiltered whatever that rg says. An answer
    over 64 KiB, or naming more than 200 globs for one type, is ignored whole (adversary, 2026-11-06: a planted `rg`
    printing 60,000 globs used to push the regex compile past the budget and fail the call open). The
    `glob`'s text is checked as a pattern (B3) only when the walk could not see the whole tree: the root does not exist,
    or the walk was cut short by a bound (2026-11-04: after a complete walk the files themselves have answered, so
    `glob: ".env*"` passes in a project with no `.env`-named file and blocks beside one).
  - **B1c.** `Bash` (and Codex shell tools): `command` and Codex `cmd` (string or list; 2026-12-18, issue #1347), split with `shlex` into words; also the part after `=` (`--config=.env`) and each
    `:`-separated part (`-v ~/.aws/credentials:/c`; every part, all-wildcard ones too: git pathspec `:*`, an `IFS=:`
    split and zsh `${=~v}` expand a part on its own, adversary 2026-11-28), with `~`, `~user`, `$HOME` and `${HOME}` expanded. Every literal
    word is checked first; then the words with glob characters are expanded against the disk by the hook's own walk,
    one path segment at a time (corrected 2026-11-04: the earlier `glob.iglob` checked its time only per match, so `ls
    /*/*/*/*/*/*/*/zzqq*`, which matches nothing and loops through `/proc/*/root`, ran past 60 s). The walk follows the
    shell: a wildcard never matches a leading `.`; a `**` path segment is zero or more non-hidden directory levels
    (2026-11-04, adversary round 3: zsh's default and bash's `globstar`, so `grep -n TODO **/*` blocks beside
    `a/b/server.key`; it was walked as `*` before); a directory a wildcard or `**` reaches is entered only when it is not
    a symlink (so symlink loops end), and that symlink is itself checked as a path (B1f: `cat */id_*` where `d ->
    ~/.ssh` blocks on `~/.ssh`); a final match may be a symlink and is checked through its realpath. It reads at most
    20000 directory entries and 2 s per call, all glob words together, and checks at most 500 matches per word. When
    nothing matches, or the walk was cut short (a bound, the match cap, or a symlinked directory left unentered), the
    pattern itself is checked (B3), so every word gets at least that check and a bound never lets one through
    unchecked. Measured 2026-11-04: that repro takes 0.07 s through the hook. The order is cheapest first (2026-11-04):
    every literal word, then the glob words without `**`, then those with it; each glob word gets 1 s on its first try
    within a shared 2 s first-pass cap (2026-11-09), and one that runs longer is set aside (cached) and retried after
    every other word: pattern-only first, then a real walk with remaining budget when the pattern cannot decide
    (broad globs such as `id_*` / `*` need the walk to catch `id_rsa` / `server.key` on disk; never allow those after
    set-aside on pattern-only alone). A word that times out twice, an overall-budget timeout while glob words remain,
    a set-aside word that still needs a walk with no budget left, a deferred walk truncated by the shared 2 s
    glob-walk clock / entry bound, or a first-pass glob truncated the same way — relative/cwd or
    absolute/tilde-expanded (completing slow dummies can start and exhaust that clock under the per-word
    budget while the first-pass cap equals it, or burn the entry bound while a later secret glob still has
    rem; absolute deep globs keep the pattern fallback only when that shared budget did not truncate),
    fails closed (C7). Quoted-delimiter heredoc bodies (`<<'EOF'`, `<<"EOF"`, `<<-'EOF'`, `<<\EOF`,
    `<<E'O'F`) belonging to simple top-level pipelines whose every stage command is in a tight data-sink
    allowlist (`SAFE_HEREDOC_SINKS`: `cat`, `tee`, `gh`, `clip`, `pbcopy`, `xclip`, `xsel`, `wl-copy`,
    `jq`, `yq`, `python3`, `python`, `head`, `tail`, `wc`, `sort`, `uniq`, `tr`, `cut`, `base64`,
    `shasum`, `sha256sum`, `md5`, `md5sum`, `git`, `diff`) and whose outside commands are all in a tight
    outside allowlist (`SAFE_OUTSIDE_CMDS = SAFE_HEREDOC_SINKS | {echo, printf, true, false, cd, mkdir,
    pwd, ls, stat, test, [, touch, rm}`, plus the `set` builtin with option-only arguments: `-e`/`-u`/`-o` flags
    and the names `errexit`, `nounset`, `pipefail`, so `set -euo pipefail` but never bare `set`, `set --`, zsh
    `set -A`, or `set -x`/`xtrace`, since a bash trace expands `PS4`; 2026-11-28) — bare names or direct paths in
    `/bin`, `/usr/bin`,
    `/opt/homebrew/bin`, or `/usr/local/bin` only (blocking `./cat` and `/tmp/cat` spoofing), excluding
    `python`/`python3` `-c`/`-m`/script-file operands, `git -c*`/`--config-env`/`--exec-path`,
    `sort --compress-program*`, and sensitive inline env assignments (`GIT_*`, `PATH`, `LD_*`, `DYLD_*`,
    `BASH_ENV`, `ENV`, `IFS`, `PYTHON*`; 2026-11-23; `PS0`-`PS4`, `PROMPT_COMMAND`; 2026-11-28) — still
    have every literal (non-glob) word checked against the policy **and** every glob word checked with
    the pattern-only engine (`glob_pattern_only`, zero filesystem scans, so `~/.ssh/id_*`, `*.key`, and
    `.env*` still block even inside `python3 - <<'EOF'`), skipping only the filesystem glob walk so
    markdown `**bold**` / `*italic*` or Python `**kwargs` prose does not exhaust the glob budget
    (2026-11-22). Everything else fails closed to full literal + filesystem glob walk + pattern analysis:
    any command outside those allowlists (shells, wrappers, `install`, `ln`, `cp`, `mv`, `osascript`,
    `rbash`, `exec`, `alias`, `mkfifo`, `make`, arbitrary scripts), any command substitution (`$(` or
    backticks, including inside double quotes or `${...}`), arithmetic (`((` / `$((`), process
    substitution (`<(`/ `>(`), subshell or brace group (`(`, `)`, `{`, `}`), compound keyword, nested
    `<<`, non-stdout/stderr fd duplication (`>&3`), dynamic command name, execution of a file written by
    a heredoc, unquoted heredocs (`<<EOF`, `<<-EOF`), unterminated or unparseable heredocs, unclosed
    quotes/expansions at EOF, redirection headers, commands after the terminator, or a heredoc scanner
    timeout (`OutOfTime` raises `GlobBudgetExceeded`, fail closed). Python 3.9 compatible
    (`ast.parse(..., feature_version=(3, 9))`).
  - **B1d.** Codex `apply_patch` headers (`*** Add File:`, `*** Update File:`, `*** Delete File:`, `*** Move to:`) inside a
    `*** Begin Patch` block, in the command or any other string of a non-file tool. Only a genuine patch payload leaves the
    patch body out of the shell words, so a patch whose code mentions `.env` passes there: the `apply_patch` tool, or a
    tool that is not a shell whose text is patch blocks and nothing else. A shell tool's command (`Bash`, and Codex's
    `shell`, `local_shell`, `exec_command`, `unified_exec`, `shell_command`, `container.exec`) is analyzed whole, patch
    lines included, with the headers checked as well (corrected 2026-11-06, Cursor review on PR 289: the hook dropped
    the lines between `*** Begin Patch` and `*** End Patch` from a Bash command, but Bash runs them, so `*** Begin
    Patch`, `cat ~/.ssh/id_rsa`, `*** End Patch` passed). So under Bash an `apply_patch <<'EOF'` heredoc whose body
    holds a bare `.env` word now blocks (C5).
  - **B1e.** Not `Glob`: it returns names, not contents.
  - **B1f.** Each path is checked three ways, separately: as given, absolute against the payload's `cwd`, and its
    realpath. Any of them denied, with no allow matching that same form, blocks. So a symlink `notes.txt -> .env`, or
    `/tmp/a.pub -> ~/.ssh/id_ed25519`, is blocked although its own name looks harmless.
  - **B1g.** A block is exit 2 with one line on stderr naming the deny rule and this doc; Claude shows it to the model.
- **B2. Static Claude rules.** `Read(...)` and `Edit(...)` entries in `permissions.deny`, for the `[claude] static`
  patterns: `.env`, the key extensions and names, `~/.ssh/id_rsa|id_ecdsa|id_ed25519`, and the five home credential files.
  Claude applies them to its file tools even if the hook is missing. Each static pattern must lie inside the deny list and
  share no path with an allow pattern; render refuses one that does not. That is why `.env.*` and `~/.ssh/**` are
  hook-only: Claude's `!` negation is unverified here, works only relative to the session directory (so it cannot reopen
  a `~/` rule) and cannot reopen a file inside a directory that is denied whole. A name with no `/` is written
  `**/name`, which Claude reads relative to the session directory, so the three key names are also listed under `~/.ssh/`.
  Render owns every `Read(`/`Edit(` entry in that list: one added by hand is removed on the next render.
- **B3. A glob that matches nothing on disk** (or that a walk could not finish: B1b, B1c) blocks only when some path could match it, a deny pattern and no allow
  pattern, with two rules against false alarms from code and regexes. The word must spell the deny pattern's literal text
  itself (pinning: `echo *`, `grep 'a.*'`, `x * y` in a heredoc and Grep `glob: "*.py"` pass, while `.env*` and `*.key`
  block). Pinning also makes the check cheap: a rule whose literal text the word cannot spell, reading each `**/` as ""
  or `/`, is skipped before the automaton runs (2026-11-04, adversary round 3: a `**/node_modules/**` word took 0.1 to
  0.7 s, so a 60-line `.gitignore` heredoc followed by `cat ~/.ssh/id_*` ran past 8 s and failed open; it now takes
  about 0.07 s and blocks). For a Bash word, a wildcard also never consumes a leading `.` (the shell's hidden-file rule). Grep gets no such
  rule (2026-11-04: ripgrep runs with `--hidden`, so its `*` does reach `.env.py`); a Grep glob that pinning lets pass
  but that does reach a secret on disk, such as `.e*` beside a `.env`, is caught by the walk (B1b), not here. A deny
  wildcard still lets a word reach into a denied directory: `cat ~/.ssh/id_*` blocks with no key on disk, `find . -name
  '*.key'` blocks, and `find ~ -name 'id_*'` passes.

## C. The honest limits

- **C1. Bash coverage is a speed bump, not a wall.** Words are matched, programs are not run. Known routes through it
  (2026-11-04):
  - **C1a.** Interpreters reading files: `python -c "open('.e'+'nv')"`, `node -e`, `awk` scripts, `sqlite3 .read`.
  - **C1b.** Command substitution and quoting tricks: `cat $(printf .env)`, `` cat `echo .env` ``, `cat .e''nv`.
  - **C1c.** Variables other than `HOME`: `f=.env; cat $f`, `cat $XDG_CONFIG_HOME/gh/hosts.yml`, `$OLDPWD`.
  - **C1d.** Encoded or computed paths: base64, hex, `printf '\x2eenv'`, `rev`, brace ranges built at run time.
  - **C1e.** Glob matches beyond the bounds: a word whose expansion has more than 500 matches, or that the walk cuts
    short (20000 entries or 2 s per call), is checked on the matches found and then only as a pattern (B3), so a secret
    the walk did not reach passes when the word does not spell its name (`cat */*/*` over a tree of more than 20000
    entries passes when `a/b/server.key` lies past the bound; `cat */*/*.key` blocks). A symlinked directory a wildcard
    or `**` matches is not entered; the link itself is checked (corrected 2026-11-04: it was skipped unchecked), so a
    link into a denied directory blocks (`d -> ~/.ssh`), but a link to a harmless directory that holds a secret below
    it (`d -> /srv/app`, with `/srv/app/.env`) is checked only as a pattern: `cat */.env` blocks, `cat */*` passes.
  - **C1f.** `shopt -s dotglob` (or zsh `GLOB_DOTS`) followed by `cat *`: the hook applies the default hidden-file rule,
    so `*` is not taken to reach `.env`.
  - **C1g.** `cd` followed by a relative name that is not itself denied; `~user` for a user other than the policy's home.
  One published tester needed five rounds to stop an agent finding routes. The hook makes accidental and casual reads
  fail loudly; it does not stop a determined agent.
- **C2. `bypassPermissions`.** The Claude template's `defaultMode` is `bypassPermissions`. `PreToolUse` hooks run in
  every mode; whether the static `permissions.deny` rules (B2) still hold under `bypassPermissions` has not been tested
  here (2026-11-04), so treat the hook as the enforcement and the static rules as a backstop to verify.
- **C3. The real wall is the Claude sandbox**: `sandbox.filesystem.denyRead` enforces the same paths at the OS level on
  Bash and its children. As of 2026-11-09 `bin/render-secret-deny` writes that array into
  `agents/claude/settings.json.tmpl` from `[claude] static` (bare / `**/…` names become `~/**/…` so Linux has a fixed
  folder before the wildcard; exact `~/…` credential paths stay). Render owns the whole `denyRead` list and leaves
  other `sandbox` / `filesystem` keys alone; it does **not** set `sandbox.enabled` (default false — without that the
  OS wall stays off). Applying the template's `denyRead` (and enabling the sandbox for the trial) into live
  `~/.claude/settings.json` needs the operator's yes (order 11); this repo does not mutate installed settings.
  Docs note: Claude claims `denyRead` also merges from `Read(...)` deny rules, but Bash has been observed to honour
  only the explicit `filesystem.denyRead` list (anthropics/claude-code#55288), which is why the paths are rendered
  here too.
  Codex's analogous wall is the inactive `ade-secret-deny` permissions profile; live apply and a re-probe of
  deny-glob enforcement (openai/codex#22179) remain open.
- **C4. Grep: what the walk trades (2026-11-04; corrects the earlier claim that ripgrep skips hidden files, which is
  false for Claude's Grep).** A Grep whose root holds a `.env` is blocked even when `.gitignore` lists it and ripgrep
  would skip it: the hook does not parse ignore files, so a whole-project Grep in a project with a `.env` needs a `glob`
  (`*.py`, `!.env`) or a narrower `path`. The walk stops at 6 levels, 20000 entries or 4 s and then allows, so a secret
  deeper or later than that in a big non-home tree is not seen; a root at or above a home-level deny (`~`, `/home`,
  `/`) blocks instead whenever the walk is cut short, so a whole-home Grep is refused in practice. `node_modules` is not
  walked, though ripgrep reads it when it is not gitignored. The `type` map (B1b) is the hook's copy of ripgrep's, for
  19 common types, copied from `rg --type-list` of ripgrep 14.1.0 (2026-11-04) plus `.env` and `*.env` in `sh` from
  ripgrep 15.2 (2026-11-06), unioned at run time with the `rg` on PATH (B1b; the suite checks, where `rg` is installed,
  that each is a ripgrep type and that the union lists every name that rg gives it, and prints where the static copy
  lags). The rg on PATH is a proxy: Claude Code's Grep may run its own bundled ripgrep, so a bundled ripgrep newer
  than both the copy and the PATH rg that reads more names for a type could still reach a denied file the walk thinks
  it skips. Measured 2026-11-04: a Grep of this repository's root (about 1200 entries) adds about 45 ms; 2026-11-06, a
  `type: py` Grep of the root (about 1300 entries), with the `rg --type-list` run, 58 ms through the hook (44 ms
  before); a
  20000-entry walk of `/usr` about 100 ms; a long brace glob (`**/*.{ts,tsx,...}`, 22 extensions) 0.05 s, down from 5.7 s
  when its text was also run through the pattern check after a complete walk.
- **C5. False positives.** A word that is itself a denied name is blocked wherever it appears: `echo .env`, `grep -n .env
  README.md`, a heredoc whose code holds a bare `.env` word (since 2026-11-06 also an `apply_patch` heredoc's patch body
  under Bash, B1d; Codex's own `apply_patch` tool is not affected). Escape the pattern (`grep -n '\.env' README.md`), write
  files with the Write tool rather than a heredoc, or have the operator set `SECRET_DENY_OFF=1` in the environment Claude
  Code starts from. `ls ~/.ssh` is blocked too (the directory rule).
  - **C5a. Using an ssh key is not reading it (issue #1305, operator ruling 2026-12-05).** `ssh -i ~/.ssh/KEY host`
    hands the key to ssh and never shows it to the agent, so two routes are supported. **(a) A `Host` entry** in
    `~/.ssh/config` (allowed) with `HostName`, `User` and `IdentityFile ~/.ssh/KEY` (and `IdentitiesOnly yes`), then
    `ssh <alias>`; this covers `scp`, `sftp` and `rsync -e ssh` as well. Write the entry with the Write tool, not a
    heredoc. **(b) The direct exception**, added to the Bash check on 2026-12-05 (`ssh_key_use_scrub` in
    `claude/hooks/secret_read_gate.py`), whose limits are exact: a path under `~/.ssh` passes only as the key argument
    of `-i KEY`, `-iKEY`, `-o IdentityFile=KEY` or `-oIdentityFile=KEY` (also `-o 'IdentityFile KEY'`, any case) of
    `ssh`, `scp`, `sftp` or `rsync`; for `rsync` the key must sit inside one `-e` / `--rsh` value whose program is
    `ssh`. All of these must hold, or the ordinary block (with its usual message plus a pointer to this paragraph)
    stands:
    - The key is one file: absolute, `~/…`, `$HOME/…` or `${HOME}/…`, with no glob, brace, other variable, `%` token,
      quote, backslash or trailing `/`, not a directory, not `config`, `known_hosts*`, `authorized_keys*`, and it hits
      only key deny rules (`~/.ssh/**`, `id_rsa`, `id_ecdsa`, `id_ed25519`, `*.key`, `*-key.pem`, `*.key.pem`,
      `privkey*.pem`). The path as typed, with `..` collapsed, and the realpath of each must all lie under the home's
      `.ssh`: `-i ~/.ssh/../.ssh/k` passes, `-i ~/.ssh/k/../../.aws/credentials` and a link out of `~/.ssh` do not.
    - Every other word of the command is checked by the ordinary gate with the key replaced by `/dev/null`, so a second
      `~/.ssh` word anywhere (`scp ~/.ssh/k h:` copying the key out, `rsync … ~/.ssh/ h:`, `-E`/`-S` paths, a remote
      command or `-o` value that spells one: quoted words are also checked piece by piece) blocks the command.
    - The options are a closed table: ssh flags `46aCfgKkNnqTtXxYy` and value options `BbcDeiJLlmopRW`; scp `346BCpqrT`
      and `ciJloP`; sftp `46aCpq` and `ciJloP`; rsync a short list of archive-style flags and long options plus `-e` /
      `--rsh`. Anything else (`-F` in any form, `-G`, `-v`, `-E`, `-S`, `-I`, `-O`, `-s`, `--`, an unknown `-o` keyword
      such as `ProxyCommand`, `LocalCommand`, `PermitLocalCommand`, `KnownHostsCommand`, `Match`, `Include`,
      `PKCS11Provider`, `SecurityKeyProvider`, `RemoteCommand`) refuses it, and `proxycommand`, `localcommand`,
      `knownhostscommand`, `pkcs11` and `securitykey` anywhere in the text refuse it case-insensitively. `-J` and
      `ProxyJump` accept only `user@host:port` lists, and `-o Hostname=` / `-o User=` only plain names. Agent options
      (`-A`, `AddKeysToAgent`, `ForwardAgent`) are not accepted. An option after the first positional word belongs to
      the remote command and refuses it.
    - The command is one simple command: no pipe, `;`, `&&`, `||`, `&`, subshell, brace group, backtick, `$(…)`, glob,
      `!`, `#`, backslash, newline, heredoc, `eval`, `xargs`, `env`, `sudo`, `sh -c`, `bash -c`, leading `VAR=value`,
      or `$VAR` other than a plain `$HOME`/`${HOME}` (not `$HOME:a` or `$HOME[1,-1]`, which zsh treats as modifiers);
      the only redirections allowed are the bare `>/dev/null`, `2>/dev/null`,
      `2>&1` and `&>/dev/null`. The program is `ssh`, `scp`, `sftp` or `rsync` (bare or under `/bin`, `/usr/bin`,
      `/opt/homebrew/bin`, `/usr/local/bin`). A command the parser cannot read, or reads in two ways, is refused.
    Only a lone `command` that is one string has the exception: a list `command` (Codex `shell` / `exec_command`) is checked
    element by element and never gets it, because an element can be data for a program in another element
    (`["sh","-c","eval cat -- $1","x","ssh -i ~/.ssh/k h"]` read a key; adversary, 2026-12-05), and a Codex `cmd` field
    (inspected alongside `command`, 2026-12-18, issue #1347) fails closed without the exception for both string and list
    values (and disables the exception when paired with `command` in the same payload; use a `Host` entry in
    `~/.ssh/config` instead). Read, Edit, Write and Grep on a key path stay blocked. The route is a speed
    bump like the rest of C1: ssh runs as the operator and can still do whatever its allowed options permit, and the
    exception inherits C1's gaps (for example `scp -i KEY localhost:.ssh/k /tmp/copy` reads a key through a remote path
    that names no `~/.ssh` word; the adversary review of 2026-12-05 found this and the zsh forms above, and reported them
    as gaps that existed without `-i` too).
- **C6. Case.** Paths are matched case-sensitively except on macOS, where `.ENV` opens `.env`.
- **C7. Fail open / glob fail closed.** Bad hook input, a missing or corrupt policy JSON, an internal error, or
  non-glob analysis longer than 8 s exits 0 with a one-line `secret-read-gate: ... allowing (fail open)` notice on
  stderr. The Bash glob walk (B1c) does not reach that budget: it stops at its own bounds (20000 entries, 2 s, leaving
  at least 3 s of the 8 s) and falls back to the pattern check, with no notice (2026-11-04). A glob word whose check
  runs past its own 1 s is set aside (cached) and retried after every other word (B1c): pattern-only first, then a
  real walk when the pattern cannot decide, under a shared 2 s first-pass cap so about eight crafted slow words cannot
  spend 8×1 s before a later read (closed 2026-11-09; was a known limit from adversary round 4, 2026-11-04). A residual
  closed 2026-11-09: when the first-pass cap was burned by *completing* (not timed-out) slow globs, remaining words
  were set aside and pattern-only-retried, so walk-dependent secrets (`cat id_*` / `cat *` beside `id_rsa` /
  `server.key`) were allowed — the deferred retry now walks with remaining budget or fails closed. A further residual
  closed 2026-11-10: those completing dummies also start the shared 2 s glob-walk clock (`GLOB_S`); with
  `FIRST_PASS_S == GLOB_S` the deferred walk is already truncated, `expand` used not to `tick` on truncate, and an
  inconclusive pattern check ALLOWed — truncated deferred walks now fail closed. A further residual the same day:
  `_glob_budget_hit` was only checked on deferred retry, so a first-pass relative word that still had
  `FIRST_PASS_S` rem after the shared clock / entry bound was already exhausted truncated, fell back to an
  inconclusive pattern check, cached allow, and never entered deferred — first-pass truncated relative/cwd
  walks now fail closed too. A further residual the same day: that first-pass refuse skipped tokens whose raw
  text started with `/` or `~`, so an absolute dummy burn then `$ABS/id_*` (or `/tmp/.../id_*`) truncated,
  fell back to an inconclusive pattern, cached miss, and ALLOWed while relative `id_*` correctly refused —
  first-pass and deferred truncated absolute/tilde walks now fail closed the same way (absolute deep globs
  keep the pattern fallback only when the shared budget did not truncate). A further residual the same day:
  `_glob_one` cleared `_glob_budget_hit` at the start of every brace alternative, so after `MAX_GLOB_SCAN`
  was burned an earlier alt truncated and a later empty/cheap alt (`{,id_*}`, `{,*}`, `{,*,id_*}`) reset the
  flag and ALLOWed — budget-hit is now sticky across brace alts. Another the same day: hitting `MAX_GLOB_HITS`
  marked the walk incomplete but did not set `_glob_budget_hit`, so 500 non-deny matches before `id_rsa`
  under `*` left the deny unchecked and an inconclusive pattern ALLOWed — `MAX_GLOB_HITS` truncation now
  fail-closes like `GLOB_S`. A word that times out twice, an overall-budget timeout while Bash glob words
  remain unchecked, a set-aside word that still needs a walk with no budget left, a deferred walk truncated
  by `GLOB_S` / the entry bound / `MAX_GLOB_HITS`, or a first-pass relative/cwd or absolute/tilde walk
  truncated the same way, exits 2 with `glob analysis budget exceeded (fail closed)`: secret paths prefer
  deny over allow. A later literal path (`cat ~/.ssh/id_rsa`) is still checked first and blocks on the deny
  rule. A directory that opens but cannot be read to the end (`/proc/1/map_files`) is skipped by both walks,
  as the shell and ripgrep skip it; before 2026-11-04 it raised and failed the hook open. A Grep walk that
  hits its own bound allows silently, unless its glob's text blocks (B1b) or the root is above a home-level
  deny (C4). The hook is registered without `onFailure: block`, so a broken hook never blocks every Read;
  the static rules (B2) still hold then.

## D. Changing the policy

- **D1.** Edit `config/secret-deny.toml`.
- **D2.** Run `bin/render-secret-deny` (Python 3.11 or later). It rewrites `config/secret_deny_policy.json`, the
  `Read(...)`/`Edit(...)` entries of `permissions.deny` and `sandbox.filesystem.denyRead` in
  `agents/claude/settings.json.tmpl`, and the managed `ade-secret-deny` block in `agents/codex/config.toml.tmpl`,
  by text splices that keep every other line and every `{{ ... }}` tag, then checks that each template still
  parses with the tags masked and differs only in the owned region.
- **D3.** Commit the TOML, the JSON and both templates together. `bin/render-secret-deny --check` exits 1 with a diff when
  any output is stale, 0 when clean, 2 on a usage error, an invalid policy or a template whose owned region cannot be
  found. Options: `--policy`, `--policy-json`, `--claude-template`, `--codex-template`.
- **D4.** The live settings come from the templates through the normal install path; the hook reaches
  `~/.claude/hooks/secret_read_gate.py` as a symlink into this checkout (`bin/ade-update` reports a missing link), and
  finds the policy JSON from its own realpath (`../../config/`; `SECRET_DENY_POLICY` overrides it). Merging the
  template's `sandbox.filesystem.denyRead` into live `~/.claude/settings.json`, and setting `sandbox.enabled` for the
  trial, is an operator step (order 11). Applying the Codex profile into live `~/.codex/config.toml`
  (setting `default_permissions = "ade-secret-deny"`) likewise needs the operator's yes (order 11); this repo does
  not write `~/.codex` or rewrite live Claude settings from this change alone.
- **D5.** Tests: `tests/test_secret_read_gate.py` (the matrix, symlinks, Grep's walk, a Grep root `link/..`, glob
  readings, how `glob` and `type` combine, the `type` map and its live union against the installed `rg --type-list` and
  a fake `rg` on PATH (widening, a narrower list, a failing and a hanging one), Bash, the lines of a patch block under
  Bash, `**` recursion, symlinked directories, Codex patches, fail-open, the glob walk's bounds on a synthetic endless tree and a symlink loop, heredoc speed including a
  60-line `.gitignore`, the per-word budget, Python 3.9 syntax), `tests/test_render_secret_deny.py` (render into copies of the templates: idempotent, `--check`, tags and
  other entries kept, `sandbox.filesystem.denyRead` paths and preservation of other sandbox keys, Codex profile shape and inactivity, the committed JSON equals a fresh render),
  `tests/test_codex_denyread_profile.py` (committed Codex template pins), and `tests/test_secret_deny_repo.py` (committed templates `--check` clean; denyRead present; sandbox not enabled; Codex inactive).
