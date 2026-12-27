# compute-protocol

Lispy **CLOS** sandboxed compute API for [cl-stack](https://github.com/egao1980/cl-stack) — `run-sandboxed` / `with-sandbox`, wall-clock limits, network/mount policy.

| System | Role | Repo |
|--------|------|------|
| `compute-protocol` (`stack-compute`) | Protocol / API + colocated `native-process-backend` | this repo |
| `compute-protocol/capability` | `:compute` / `run-command` adapter | this repo |
| `compute-backend-podman` | Rootless podman (`podman run` argv) | [`egao1980/compute-backend-podman`](https://github.com/egao1980/compute-backend-podman) |

There is **no in-process CL sandbox**. Untrusted Lisp runs in a container image (`compute-backend-podman`). The colocated `native-process-backend` is **trusted-only**: it does not isolate (no network jail, no packet filter, no mount namespace, no cgroups). Isolation is a **backend property**. It still enforces wall-clock → `sandbox-timeout` (`extend-limit` / `abort-execution` / `abort`).

`sandbox-spec` `:network` is `:none` (default), `:allow`, or a `sandbox-network-policy` (`make-sandbox-network-policy` with `egress-rule` host+port list and optional `dns`). Native `:allow` and a policy object stay trusted-only — packets are not filtered. `native-deny-network-p` signals `sandbox-denied` for both `:allow` and a policy.

`:code` on the native backend signals `sandbox-denied` unless the spec sets `:allow-lisp t` (then `sbcl --script` or `ros --`).

**0.4.0** (agent-eval E0): `:directory` is the command's working directory (host path for native, container path for container backends; NIL keeps the default) and `:input` is a string (UTF-8) or octet vector fed to stdin, then closed (NIL: no stdin). Mounts are designators — `path`, `(src dst)`, `(src . dst)` or `(src dst :ro|:rw)`; `parse-mount` → `(values src dst mode)`, mode `:ro` unless `:rw` (`+mount-modes+`). `sandbox-copy-to session host-path sandbox-path` / `sandbox-copy-from session sandbox-path host-path` copy files for warm sessions; their default methods signal `sandbox-unsupported` (`sandbox-unsupported-operation` `:copy-to` / `:copy-from`), so backends without copy keep working. Native: no copy.

```lisp
(asdf:load-system "compute-protocol")

(let ((backend (stack-compute:make-native-process-backend)))
  (stack-compute:run-sandboxed
   backend
   (stack-compute:make-sandbox-spec :command '("echo" "hi"))))

;; Capability projection
(asdf:load-system "compute-protocol/capability")
(let ((cap (stack-compute:make-compute-adapter
            :backend (stack-compute:make-native-process-backend))))
  (capability-protocol:run-command cap '("echo" "hi")))
```

**0.5.0:** the native backend runs every command through `process-protocol:run`: the bound `*process-backend*`, else a `process-backend-uiop` backend.
- The child leads its own process group (a job object on Windows) where the backend supports it, so a wall-clock timeout kills the whole tree; grandchildren do not outlive the run (#12).
- stdout / stderr are read while the child runs: 1 MiB of output under a timeout no longer stalls.
- Output is capped: `:output-limit` on the spec or `run-confined` (default `*default-output-limit*`, 16 MiB per stream). At the cap the pipe closes and `sandbox-result-truncated` lists the cut streams (compute-protocol#15).
- `:env` is added to the inherited environment (`:env-mode :merge`, the default). `:env-mode :replace` gives the child `:env` only. A `NIL` value unsets. Confining backends build the environment from the confinement's `:env-mode`.
- `make-private-tmp` / `delete-private-tmp` are exported for confining backends (#11).
- Model backend: a dangling symlink is decided on its target (SBCL; other Lisps keep the missing tail as written), and paths compare ignoring case on a case-insensitive volume (#3).
- Confinement suite 0.4.0: laws `:dangling-symlink-escape`, `:secret-read-other-case` and `:stdout-captured` (#7).

## Confinement (0.3.0, R4d)

A `confinement` says what one command may touch: `:writable` directories (the area), `:readable` paths, `:read :all` (minus `:deny-read`, default the credential dirs in `+default-deny-read+`) or `:read :system`, `:network :none` (default) / `:allow` / a policy, an environment scrub (`:env-mode :scrub`, `+default-env-allow+`), a private `TMPDIR`, limits. A `confining-backend` (`compute-backend-seatbelt`, `compute-backend-landlock`) reports `confinement-features` and turns it into a launch: `confine-command` → `confined-launch` (argv + complete env + directory) that any launcher runs — `run-confined`, the supervisor's `compute-executor`, a pty. Unsupported features fail closed (`confinement-unsupported`). `model-confinement-backend` is the reference model (`confinement-decide`), **not a sandbox**. Every backend runs `compute-protocol/confinement-suite` (`run-confinement-suite`). Brief: [cl-stack confinement.md](https://github.com/egao1980/cl-stack/blob/main/docs/capabilities/confinement.md).

- `run-confined` has a default wall clock, `*default-wall-clock*` (1 h), when neither the call nor the confinement sets one (#15).
- Terminals are closed by default: no `/dev/tty`, no pty slave. A launcher that gives the child its own pty passes the slave as `:terminal` (`/dev/ttysN`, `/dev/pts/N`), in the confinement or, when it learns the name later, to `confine-command` (0.7.0), and starts the command in a new session on it, since `/dev/tty` is then open too; backends that can do this list the `:terminal` feature (#16).
- `run-sandboxed` on a confining backend runs in the spec's `:directory` with its `:input`, and refuses spec fields the confinement does not carry (`:cpu-limit` / `:memory-limit` above the confinement's, `:mounts`, a different `:network`) with `compute-error` (#16)..

Offline demo (policy object + native `sandbox-denied`; no packet filter):

```bash
sbcl --load examples/egress.lisp
```

## License

MIT
