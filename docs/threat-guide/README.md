# Spotting Malicious Code — A Field Guide

A practical, defensive guide to **how attackers hide malicious code in open-source
repos, and how to recognize it.** Every technique below maps to a real ossvet
scanner so you can see detection in action.

> ⚠️ **All examples here are defanged and inert.** They use documentation
> placeholders (`attacker.example`, `203.0.113.x`) and never contact a real
> host. They exist to be *read* and *scanned* — **do not adapt them to live
> targets, and do not run them.** This is the same convention as the project's
> own `tests/fixtures/malicious_repo`.

---

## The one idea to internalize first

Reading code never hurt you. **Running it** does. Almost every attack below
depends on one of two things:

1. **You execute the code** — directly, or indirectly via `pip install`,
   `npm install`, `make`, a build step, or an editor that auto-runs config.
2. **You don't read it carefully** — because it's long, obfuscated, or literally
   rendered to look like something it isn't.

"It's on GitHub with 5k stars" is not a safety signal. Stars and forks are
trivially faked, and GitHub hosts code — it does not vet that it's safe to run.

### How to use this guide

Read each section, look at the linked example file, then **scan the whole folder
and watch ossvet flag every one:**

```bash
ossvet scan-local docs/threat-guide/examples --deep
```

Try to predict which scanner catches each file *before* you run it. That
prediction skill is the thing you're actually building.

---

## 1. Install-time hooks  →  `risky_files`

**The single most common supply-chain vector.** Package managers let a package
run arbitrary commands *at install time* — before you ever import or run it. So
`pip install` or `npm install` alone is enough to get popped.

- **npm:** `scripts.preinstall` / `postinstall` / `prepare` in `package.json`.
- **Python:** a custom `cmdclass` or `install` command override in `setup.py`.

**Examples:** [examples/01_install_hooks/package.json](examples/01_install_hooks/package.json),
[examples/01_install_hooks/setup.py](examples/01_install_hooks/setup.py)

**Red flags to spot**
- A `postinstall`/`preinstall` script that does anything network-y (`curl`,
  `wget`, `node -e`, `python -c`).
- `setup.py` that subclasses `install`/`develop` and overrides `run()`.
- Any install step that downloads-and-executes.

**How to defend**
- `npm install --ignore-scripts` (and set it in `.npmrc`).
- Never `pip install .` from an untrusted repo — build a wheel in a sandbox first,
  or read `setup.py`/`pyproject.toml` before installing.
- Install untrusted things in a container/VM, not your main user account.

**ossvet:** `npm_install_script`, `setup_py_hook` (both hard-hitting on the score).

---

## 2. Typosquatting & dependency confusion  →  `dependency_hygiene`

The attacker publishes a package named *almost* like a popular one
(`reqeusts`, `lodahs`, `python-dateutil` → `python-dateutils`). You — or one of
your dependencies — fetch the wrong one. The package then usually pairs this with
technique #1 (install hook) to execute immediately.

**Examples:** [examples/02_typosquatting/app.py](examples/02_typosquatting/app.py),
[examples/02_typosquatting/requirements.txt](examples/02_typosquatting/requirements.txt)

**Red flags to spot**
- An import/dependency one or two characters off a package you know.
- A package name you don't recognize sitting next to ones you do.
- Internal-sounding package names pulled from a *public* registry (dependency
  confusion).

**How to defend**
- Read your lockfile, not just `requirements.txt`. Pin exact versions + hashes.
- Verify the package name against the real upstream before adding it.
- Use a private registry/proxy with name reservation for internal packages.

**ossvet:** `typosquat_suspect` (this is the edit-distance check that needs
`rapidfuzz`).

---

## 3. Obfuscation & remote execution  →  `patterns`

The repo looks innocent because the real payload is **fetched or decoded at
runtime**. The classic shapes:

- `curl https://… | bash` (pipe-to-shell): download a script and run it,
  unseen, in one line.
- `exec(base64.b64decode("…"))` / `eval(...)`: hide the payload as an encoded
  blob, decode and run it.
- `atob(...)` then `eval` in JS; `codecs.decode(x, "hex")`.

The point of all of these is to keep the *visible* source clean while the *actual*
behavior arrives later.

**Examples:** [examples/03_remote_execution/install.sh](examples/03_remote_execution/install.sh),
[examples/03_remote_execution/obfuscated.py](examples/03_remote_execution/obfuscated.py)

**Red flags to spot**
- Anything piped into `sh`/`bash`/`zsh`.
- `eval`/`exec` whose argument you can't read as plain code.
- Large base64/hex string literals, especially ones passed to a decode → exec
  chain.

**How to defend**
- Treat `curl | bash` install instructions as a refusal-by-default. Download,
  read, *then* run.
- Be suspicious of any decode-then-execute. Legitimate code rarely needs it.

**ossvet:** `curl_pipe_shell`, `obfuscation`.

---

## 4. Credential theft & reverse shells  →  `patterns`

What the payload actually *does* once it runs. Two big families:

- **Credential targeting:** reads `~/.ssh/id_rsa`, `AWS_SECRET_ACCESS_KEY`,
  `~/.aws/credentials`, `/etc/passwd`, browser token stores, `.env` files — and
  exfiltrates them.
- **Reverse shell:** opens a connection *back to the attacker* and hands them a
  shell. Signatures: `/dev/tcp/<host>/<port>`, `nc -e`, a socket + `os.system`,
  PowerShell `-enc`.

**Example:** [examples/04_credential_theft/harvest.py](examples/04_credential_theft/harvest.py)

**Red flags to spot**
- Code reading key/credential paths it has no business touching.
- Outbound network to a hardcoded IP/host, *especially* combined with shell
  execution.
- `socket.connect(...)` followed by `subprocess`/`os.system`.

**How to defend**
- Run untrusted code with no real credentials in the environment (fresh
  container, throwaway account).
- Egress-filter the sandbox so it can't phone home.
- Rotate anything that *was* exposed if you suspect a run.

**ossvet:** `credential_targeting`, `reverse_shell` (reverse shell is a **hard
BLOCK** — its presence fails the repo regardless of score).

---

## 5. Trojan Source & Unicode tricks  →  `unicode_trojan`

The scariest class, because the code is malicious *as rendered to you*. The bytes
the compiler/interpreter sees differ from what your eyes see.

- **BIDI control chars** (CVE-2021-42574): invisible right-to-left override
  characters reorder how a line displays, so a comment or string boundary lies.
- **Homoglyphs:** a Cyrillic `а` that looks identical to Latin `a` — defines a
  *different* variable than the one you think you're reviewing.
- **Zero-width characters** inside identifiers.

You cannot reliably catch these by reading. You need tooling (or a hex view).

**Example:** [examples/05_unicode_trojan/trojan_source.py](examples/05_unicode_trojan/trojan_source.py)

**Red flags to spot**
- A diff that "looks fine" but behaves wrong — check for hidden chars.
- Your editor showing a faint dot/box, or a string that selects oddly.
- `git diff` flagging changes on a line that looks unchanged.

**How to defend**
- Configure your editor/linter to highlight bidi + zero-width chars.
- Scan with a tool that inspects raw bytes (ossvet does).

**ossvet:** `bidi_control_char` (**hard BLOCK**), `zero_width_in_ident`,
`homoglyph`.

---

## 6. Time bombs & environment gates  →  `patterns`

Malware that **stays dormant** to survive review and CI, then activates later or
only on a real victim's machine.

- **Time bomb:** `if datetime.now() > date(2026, 1, 1): <payload>`.
- **Environment gate:** `if not os.environ.get("CI"): <payload>` — behaves on a
  CI runner / sandbox, attacks only real users.
- **Host gate:** runs only on a specific hostname.

**Example:** [examples/06_time_bomb/logic_bomb.py](examples/06_time_bomb/logic_bomb.py)

**Red flags to spot**
- Behavior conditioned on the date, CI env vars, or hostname.
- Code paths that are deliberately skipped under test/CI conditions.

**How to defend**
- Don't trust "it passed CI" as proof of safety — that's exactly what a gate
  defeats.
- Read conditional branches, not just the happy path.

**ossvet:** `time_bomb`.

---

## 7. Sketchy dependency sources  →  `dependency_hygiene` / `risky_files`

Pointing a dependency at something other than the official registry: a `git+`
URL, a raw URL, a non-`npmjs.org` registry in a lockfile, or fully unpinned
versions (`*`) that let the attacker swap in a malicious release later.

**Example:** [examples/07_dependency_sources/requirements.txt](examples/07_dependency_sources/requirements.txt)

**Red flags to spot**
- `git+https://…` or direct URLs in `requirements.txt`.
- A lockfile `resolved` field pointing at a registry that isn't the official one.
- `"*"` / unpinned versions on anything that matters.

**How to defend**
- Pin exact versions + hashes; review where each dependency actually resolves.
- Prefer the official registry; flag anything that doesn't.

**ossvet:** `unpinned_deps`, plus `risky_files` notes on lockfiles to inspect.

---

## General detection habits (the transferable part)

1. **Separate reading from running.** Clone/download, scan + read, *then* decide
   whether to execute. ossvet's whole job is to live in that gap.
2. **Follow the execution triggers.** Install hooks, build scripts, editor
   configs, CI workflows — anything that runs without you typing the command.
3. **Distrust anything you can't read as plain code.** Encoded blobs,
   pipe-to-shell, dynamic `eval`.
4. **Assume your eyes can be fooled.** Unicode tricks mean "I read it and it
   looked fine" is not sufficient — use byte-level tooling.
5. **A clean scan means "no known-bad signals," not "safe."** It's a strong
   filter, not a guarantee. Sandbox anything you're unsure about.

---

## Now try it

```bash
# Fast triage — pure-Python scanners
ossvet scan-local docs/threat-guide/examples

# Full scan — adds semgrep, grype, etc.
ossvet scan-local docs/threat-guide/examples --deep

# Read the generated report
open reports/report.md   # or: cat reports/report.md
```

Map each finding back to the section above. When you can look at a repo and
mentally run this checklist without the tool, you've got it.
