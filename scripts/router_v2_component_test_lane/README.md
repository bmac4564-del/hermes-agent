# Router v2 isolated component-test lane

This directory is a portable, provider-free test harness for the repository's
Router v2 metadata-selection component. It is intended for forks, clones, and
CI jobs that need to exercise Router behavior without joining the Hermes
gateway loop or installing user configuration.

The lane is deliberately narrow:

- imports `agent.skill_router` from the checked-out repository;
- listens only on a permission-`0600` Unix socket;
- uses no model provider, asserts `provider_calls == 0`, rejects Python
  `AF_INET`/`AF_INET6` sockets, and denies child-process commands other than the
  exact local Git/signature verification shapes needed by the verifier;
- starts under an eight-variable sanitized environment;
- holds an exclusive runtime lock, applies a one-second accepted-client
  deadline, and refuses split-brain `serve` processes;
- signs each launch manifest with a disposable Ed25519 test key;
- deletes the disposable private and public key files before verification or
  process launch;
- binds source-file, source-commit, source-tree, executable, config, script,
  signer-registry, and skill-catalog hashes into the signed manifest;
- refuses tracked or untracked source-checkout changes outside this harness
  directory and checks every loaded first-party module against the committed
  Git blob;
- automatically stops after expiry or on protected-input drift;
- never edits repository source, user configuration, or service state.

It is a standalone component process, not a second Hermes instance and not a
gateway integration.

## Directory map

| Path | Purpose |
| --- | --- |
| `build_lane.py` | Builds a locked runtime directory, creates/signs with a disposable test key, deletes key files, and verifies the result. |
| `lane.py` | Implements `verify`, `start`, `serve`, `health`, `query`, and `stop`. |
| `launch_manifest.template.json` | Exact launch-manifest field denominator and fixed constraints. |
| `run_tests.py` | One-command unit and end-to-end test runner. |
| `run_integration_test.py` | Exercises build/start/health/query/stop plus hostile negative controls. |
| `tests/test_lane_unit.py` | Deterministic unit tests for manifest, environment, time, and catalog rules. |
| `fixtures/skills/` | Three small metadata-only skill fixtures used by the tests and default build. |
| `Makefile` | Short local command aliases. |

Generated runtime state is written outside this source directory.

## Requirements

- Linux or WSL with Unix-domain sockets and `/proc`.
- Python 3.10 or newer using the repository's installed dependencies.
- `git` and an OpenSSH `ssh-keygen` with `-Y sign`/`-Y verify` support,
  discoverable on the builder's `PATH`. Their absolute paths and file hashes
  are bound into the manifest.
- A Git checkout containing the Router v2 source files listed in the manifest
  template.

No additional Python package is introduced by this lane.

## Run the complete test suite

From the repository root:

    python scripts/router_v2_component_test_lane/run_tests.py

Expected terminal status:

    PASS_ROUTER_V2_COMPONENT_TEST_LANE_ALL_TESTS

The end-to-end runner creates all state under a temporary directory, starts the
component with the exact sanitized environment, runs three representative
queries, refuses an empty task, bounds a partial-client stop, and proves that a
second `serve` process cannot steal the socket. Separate lanes prove automatic
stop on bound skill-catalog drift and signed expiry. The suite also proves that
these hostile conditions fail closed:

1. skill-catalog drift;
2. launch-manifest signature tampering;
3. a correctly re-signed constraint change;
4. runtime-script drift;
5. a skill-catalog symlink;
6. a special file in the skill catalog;
7. an overlong Unix-socket path;
8. a builder failure after key generation, with both key files absent afterward.

Unit tests also exercise the exact environment denominator, the Python network
guard, the child-process allowlist, source-worktree cleanliness, source-manifest
denominator, UTC parsing, and catalog hashing.

## Build a reusable runtime directory

Choose a new path that does not already exist:

    RUNTIME_ROOT=/tmp/router-v2-component-test-$USER-$(date -u +%Y%m%dT%H%M%SZ)
    python scripts/router_v2_component_test_lane/build_lane.py --root "$RUNTIME_ROOT" --hours 4 --mode advisory

`build_lane.py` defaults to the included fixture catalog. To route against a
different catalog, pass its root explicitly:

    python scripts/router_v2_component_test_lane/build_lane.py --root "$RUNTIME_ROOT" --skills-dir /absolute/path/to/skills --hours 4 --mode advisory

The builder writes these locked runtime artifacts:

- `home/config.yaml`
- `lane.py`
- `allowed_signers.test`
- `LAUNCH_MANIFEST.json`
- `LAUNCH_MANIFEST.json.sig`
- `BUILD_RECEIPT.json`

The runtime root and files are owner-only. The disposable key files named in
the manifest must be absent when the build finishes.

## Runtime commands

Set the runtime root once:

    RUNTIME_ROOT=/absolute/path/used-at-build

Verify before launch:

    python "$RUNTIME_ROOT/lane.py" verify --root "$RUNTIME_ROOT"

Start under the built-in sanitized environment and wait for readiness:

    python "$RUNTIME_ROOT/lane.py" start --root "$RUNTIME_ROOT"

Read health:

    python "$RUNTIME_ROOT/lane.py" health --root "$RUNTIME_ROOT"

Run a query:

    python "$RUNTIME_ROOT/lane.py" query --root "$RUNTIME_ROOT" --task "Manage Docker containers images volumes networks and Compose" --tools "skills_list,skill_view,terminal" --toolsets "skills,terminal"

Stop with PID/start-time and command-identity checks:

    python "$RUNTIME_ROOT/lane.py" stop --root "$RUNTIME_ROOT"

The public `start` command is preferred over calling `serve` directly. `serve`
refuses to run unless its environment exactly matches the model below.

## Sanitized environment model

The component process receives only these names:

| Name | Value |
| --- | --- |
| `HOME` | Lane-local `home/` directory |
| `HERMES_HOME` | Same lane-local `home/` directory |
| `PATH` | `/usr/bin:/bin` |
| `LANG` | `C.UTF-8` |
| `LC_ALL` | `C.UTF-8` |
| `PYTHONDONTWRITEBYTECODE` | `1` |
| `PYTHONHASHSEED` | `0` |
| `PYTHONNOUSERSITE` | `1` |

`PYTHONPATH` and ambient provider credentials are not inherited. The source
checkout is inserted into `sys.path` by the verified runtime script after the
environment check. The socket and process guards cover standard Python socket,
`subprocess`, and `os` launch entry points used by this component; this harness
is not a kernel sandbox for arbitrary native code.

## Disposable test-signing sequence

The builder performs this sequence inside the owner-only runtime directory:

1. generate a fresh Ed25519 keypair with `ssh-keygen`;
2. write the public key to the lane-local `allowed_signers.test` registry;
3. record the public fingerprint and registry hash in the manifest;
4. sign the canonical compact JSON manifest under
   `router-v2-component-test-launch-v1`;
5. verify the signature;
6. delete both private and `.pub` key files;
7. run the runtime verifier, which refuses if either key file still exists.

The surviving public registry and signature provide lane-local integrity evidence
for the component-test launch manifest. They are intentionally self-contained
and are not an external trust anchor.

## Launch manifest

`launch_manifest.template.json` is the exact top-level field denominator. The
builder fills every placeholder and emits canonical compact JSON. The runtime
rejects missing or extra fields.

Fixed constraints are all `false`:

- `config_install`
- `gateway_integration`
- `provider_calls`
- `service_control`
- `tcp_listener`

The manifest also binds:

- lane class and standalone integration level;
- creation and expiry times;
- owner-only runtime, home, and socket paths;
- Router mode (`shadow` or `advisory`);
- Git HEAD and tree plus a clean-worktree gate outside this harness directory;
- exact Router hot-set source-file hashes and committed blobs for every loaded
  first-party module;
- exact Python, Git, and `ssh-keygen` executable paths and hashes;
- exact lane script and lane-local config hashes;
- exact skill-catalog digest;
- exact test signer registry hash and public fingerprint;
- drift-check interval.

## Fork/clone use

The directory contains no machine-specific paths. Paths are resolved at build
time from the current checkout and the selected skill catalog. A fork can modify
Router source, commit it, and build a manifest that binds that fork's current
HEAD, tree, and required source bytes.

Recommended contributor flow:

1. create a feature branch in a fork or clone;
2. commit this directory without generated runtime state;
3. install the repository dependencies;
4. run `python scripts/router_v2_component_test_lane/run_tests.py`;
5. review the source diff and test receipt before opening a pull request.

## Rollback

No installation step exists. Stop any running component with the `stop` command,
verify the Unix socket is gone, then delete its runtime directory. Removing this
source directory from a branch removes the harness without changing Router core.
