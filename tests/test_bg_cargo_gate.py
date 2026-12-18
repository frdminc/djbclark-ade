"""Cargo admission regression: real hook, unchanged resources, no compiler/model."""
from pathlib import Path
import shutil
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def test_cargo_permission_gate():
    node = shutil.which("node")
    assert node, "Node is required for the native OpenCode plugin regression"
    source = ROOT / "opencode-plugins/bg-cargo-gate.js"
    script = r'''
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
const text = readFileSync(process.argv[1], "utf8");
const {default: plugin, requiresBg} = await import("data:text/javascript;base64," + Buffer.from(text).toString("base64"));
const deny = [
  "cd ~/src/sudo-secretspec && cargo build -p sudo-secretspec-cli --release 2>&1",
  "cargo build", "cargo test -q", "cargo check", "cargo clippy", "cargo bench",
  "cargo +stable build --release", "/Users/me/.cargo/bin/cargo build --release",
  "'/path with spaces/cargo' build --release", "CARGO_BUILD_JOBS=1 cargo build",
  "env CARGO_BUILD_JOBS=1 cargo build", "nice -n 10 cargo build",
  "command cargo build", "rtk cargo build", "nohup cargo build &",
  "cargo --manifest-path Cargo.toml build", "cargo --config build.jobs=1 build",
  "cargo run -- --help", "bg cargo build", "bgb cargo build",
  "echo --help; cargo build", "bash -lc 'cargo build --release'",
  "~/ops/site-private/bin/bgrun cargo check; cargo build",
  "timeout 1800 cargo build --release", "gtimeout -k 5 600 cargo test",
  "sudo cargo build", "sudo -k -n cargo build", "sudo -u root cargo build",
  "caffeinate -i cargo build --release", "rustup run stable cargo build", "rustup run stable -- cargo build",
  "env -S 'cargo build --release'",
  "xargs cargo build", "cargo install ripgrep --version 14.1.0",
  "cargo install --version 0.1.0 sudo-secretspec-cli",
  "CARGO_TARGET_DIR=/tmp/t \\\n  cargo build --release", "cargo \\\n  build --release",
  "nice -n 10 \\\n  cargo build", "cargo nextest run", "cargo fix --allow-dirty", "cargo d",
  "cargo miri test", "cargo llvm-cov", "cargo package", "cargo publish",
  "grep -q x <<< y\ncargo build --release", 'echo "see <<EOF"\ncargo build',
  "echo $((1<<4))\ncargo build", "/tmp/bg cargo build",
  "if cargo build --release; then echo ok; fi", "if ! cargo test; then exit 1; fi",
  "while cargo test; do sleep 1; done", "until cargo build; do sleep 5; done",
  "if true; then :; elif cargo build; then :; fi",
  "rtk test cargo test", "rtk err cargo build --release", "rtk run cargo build", "rtk proxy cargo build",
  "xargs -d '\\n' cargo build", "xargs -a list cargo build", "xargs -J % cargo build %",
  "/usr/bin/time -o t.log cargo build", "exec -a x cargo build", "env -P /usr/bin cargo build",
  "(( n << shift ))\ncargo build", 'git commit -m "a\nsee <<EOF x"\ncargo build',
  "rtk bypass cargo build --release", "rtk summary cargo test",
  "rtk run -c 'cargo build --release'", "rtk run --command 'cargo test'",
  "rtk run --shell bash -c 'cargo build'", "rtk run --command='cargo build'",
  "rtk summary --shell bash 'cargo build'", "rtk err --shell bash 'cargo check'",
  "rtk test --shell bash 'cargo test'",
];
const allow = [
  "~/ops/site-private/bin/bgrun cargo build -p sudo-secretspec-cli --release",
  "/Users/me/ops/site-private/bin/bgrun cargo build --release",
  "cd repo && /Users/me/ops/site-private/bin/bgrun cargo test",
  "cargo --version", "cargo build --help", "cargo metadata", "cargo fmt",
  "cargo install --list", "echo 'cargo build --release'", 'printf "%s" "cargo build"',
  "cat <<'EOF'\ncargo build\nEOF", "# cargo build\necho done",
  "ssh builder cargo build --release", "command -v cargo",
  "$HOME/ops/site-private/bin/bgrun cargo build --release",
  '"$HOME/ops/site-private/bin/bgrun" cargo test', "${HOME}/ops/site-private/bin/bgrun cargo build",
  "timeout 600 ~/ops/site-private/bin/bgrun cargo build", "cat <<EOF\ncargo build\nEOF",
  "rtk cargo --version", "rtk test ~/ops/site-private/bin/bgrun cargo test",
  "cargo clippy --version", "cargo nextest --version", "cargo llvm-cov --version",
  "rtk run -c '~/ops/site-private/bin/bgrun cargo build'", "cat <<\\EOF\ncargo build\nEOF",
  "rtk summary --shell bash '~/ops/site-private/bin/bgrun cargo check'",
];
for (const name of ["bg", "bgrun"]) {
  for (const site of ["site-private", "site-private-djbclark", "site-public-djbclark", "site-djbclark"]) {
    allow.push(`~/ops/${site}/bin/${name} cargo test`);
    deny.push(`~/ops/${site}/bin/${name} cargo test; cargo build`);
  }
  allow.push(`~/.local/bin/${name} cargo test`);
  allow.push(`$HOME/.local/bin/${name} cargo test`);
  allow.push("${HOME}/.local/bin/" + name + " cargo test");
  allow.push(`/Users/me/.local/bin/${name} cargo test`);
  for (const kind of ["public", "private"]) {
    for (const slug of ["djbclark", "djbclark-lab"]) {
      allow.push(`~/tendcf-ops/tendcf-${kind}-${slug}/bin/${name} cargo test`);
      allow.push(`/Users/me/tendcf-ops/tendcf-${kind}-${slug}/bin/${name} cargo test`);
      deny.push(`~/tendcf-ops/tendcf-${kind}-${slug}/bin/${name} cargo test; cargo build`);
    }
  }
}
deny.push(
  "bgrun cargo build",
  "/tmp/bgrun cargo build",
  "~/ops/site-private/bin/bgrunner cargo build",
  "~/.local/bin/bgrunner cargo build",
  "~/tendcf-ops/tendcf-public-foo-wt/bin/bgrun cargo build",
  "~/tendcf-ops/tendcf-private-foo-wt/bin/bgrun cargo build",
  "~/tendcf-ops/tendcf-private/bin/bgrun cargo build",
  "~/tendcf-ops/tendcf-public-Foo/bin/bgrun cargo build",
  "~/tendcf-ops/site-private/bin/bgrun cargo build",
  "~/tendcf-ops/tendcf-public-a/../tendcf-public-b/bin/bgrun cargo build",
  `~/tendcf-ops/tendcf-public-${"a".repeat(65)}/bin/bgrun cargo build`,
  "/tmp/evil/.local/bin/bgrun cargo build",
  "/tmp/evil/ops/site-private/bin/bgrun cargo build",
  "/tmp/evil/tendcf-ops/tendcf-public-djbclark/bin/bgrun cargo build",
  "/Users/someone-else/.local/bin/bgrun cargo build",
  "/Users/someone-else/ops/site-private/bin/bgrun cargo build",
  "/Users/someone-else/tendcf-ops/tendcf-public-djbclark/bin/bgrun cargo build",
);
for (const cmd of deny) assert.equal(requiresBg(cmd), true, cmd);
for (const cmd of allow) assert.equal(requiresBg(cmd), false, cmd);
const hooks = []; let disposed = 0;
const context = {permission: {
  async hook(name, fn) {
    hooks.push([name, fn]);
    return {dispose() {disposed++;}};
  }
}};
const dispose = await plugin.setup(context);
  assert.equal(hooks[0][0], "evaluate");
  for (const effect of ["allow", "ask"]) {
    for (const cmd of deny) {
      const event={action:"shell",resources:[cmd],effect};
      hooks[0][1](event);
      assert.equal(event.effect,"deny",cmd);
      assert.deepEqual(event.resources,[cmd]);
      assert.match(event.message,/--release is not an exemption/);
    }
    for (const cmd of allow) {
      const event={action:"shell",resources:[cmd],effect};hooks[0][1](event);
      assert.equal(event.effect,effect,cmd);assert.deepEqual(event.resources,[cmd]);
    }
  }
  const read={action:"read",resources:["cargo build"],effect:"allow"};hooks[0][1](read);assert.equal(read.effect,"allow");
await dispose();assert.equal(disposed,1);
'''
    env = {k: v for k, v in __import__("os").environ.items() if k not in ("TENDCF_OPS_ROOT", "OPS_ROOT")}
    env["HOME"] = "/Users/me"
    result = subprocess.run(
        [node, "--input-type=module", "-e", script, str(source)],
        capture_output=True, text=True, timeout=20, env=env,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_cargo_gate_canonicalizes_symlinked_ops_roots(tmp_path):
    """Round 3 LOW #3: bg-cargo-gate.js accepts both lexical symlink root and its canonical realpath."""
    node = shutil.which("node")
    assert node, "Node is required for the native OpenCode plugin regression"
    source = ROOT / "opencode-plugins/bg-cargo-gate.js"

    real_tendcf = tmp_path / "real-tendcf-ops"
    (real_tendcf / "tendcf-public-acme" / "bin").mkdir(parents=True)
    link_tendcf = tmp_path / "link-tendcf-ops"
    link_tendcf.symlink_to(real_tendcf)

    real_legacy = tmp_path / "real-legacy-ops"
    (real_legacy / "site-private" / "bin").mkdir(parents=True)
    link_legacy = tmp_path / "link-legacy-ops"
    link_legacy.symlink_to(real_legacy)

    unrelated = tmp_path / "unrelated-ops"
    (unrelated / "tendcf-public-acme" / "bin").mkdir(parents=True)

    script = r'''
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
const text = readFileSync(process.argv[1], "utf8");
const {requiresBg} = await import("data:text/javascript;base64," + Buffer.from(text).toString("base64"));
const [lexT, realT, lexL, realL, bad] = process.argv.slice(2);
for (const ok of [
  `${lexT}/tendcf-public-acme/bin/bgrun cargo test`,
  `${realT}/tendcf-public-acme/bin/bgrun cargo test`,
  `${lexL}/site-private/bin/bgrun cargo test`,
  `${realL}/site-private/bin/bgrun cargo test`,
]) {
  assert.equal(requiresBg(ok), false, ok);
}
assert.equal(requiresBg(`${bad}/tendcf-public-acme/bin/bgrun cargo test`), true);
'''
    env = {
        **__import__("os").environ,
        "HOME": str(tmp_path / "home"),
        "TENDCF_OPS_ROOT": str(link_tendcf),
        "OPS_ROOT": str(link_legacy),
    }
    result = subprocess.run(
        [
            node, "--input-type=module", "-e", script, str(source),
            str(link_tendcf), str(real_tendcf.resolve()),
            str(link_legacy), str(real_legacy.resolve()),
            str(unrelated.resolve()),
        ],
        capture_output=True, text=True, timeout=20, env=env,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_cargo_gate_message_names_only_the_stable_bgrun_entry_point():
    """The denial text tells agents to run ~/.local/bin/bgrun, never a legacy site-private path."""
    text = (ROOT / "opencode-plugins/bg-cargo-gate.js").read_text()
    reason = next(line for line in text.splitlines() if line.startswith("const reason = "))
    assert "~/.local/bin/bgrun" in reason
    assert "site-private" not in reason
    assert "legacy" not in reason
    assert "site-private" not in (ROOT / "opencode-plugins/bg-cargo-gate.md").read_text()
