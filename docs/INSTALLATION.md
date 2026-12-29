# Installation

[Back to README](../README.md)

Install the core SDK, provider extras, or the self-hosted server. For a first run, start with the [quickstart](../README.md#quickstart).

## Install

This repository publishes two Python distributions from one codebase:

- **`bespokelabs-sandbox`** (root `pyproject.toml`) — lean Python SDK for callers running sandboxes directly or talking to a remote control plane / jobs API. Requires Python **3.10+** and only depends on Pydantic; provider SDKs are optional.
- **`bespokelabs-sandbox-server`** (`packages/server/pyproject.toml`) — self-hosted control plane and jobs service distribution. Requires Python **3.11+**, depends on `bespokelabs-sandbox`, `fastapi`, `uvicorn`, `PyJWT[crypto]`, `psycopg[binary]`, and `psycopg-pool`, and exposes the `bespokelabs-sandbox-api` and `bespokelabs-sandbox-jobs-seed` CLIs.

### SDK callers

```bash
pip install bespokelabs-sandbox
```

### Self-hosted control plane & jobs operators

Install the standalone server distribution (from a local checkout or package index):

```bash
pip install ./packages/server
# or, with a provider extra on the core SDK:
pip install 'bespokelabs-sandbox[e2b]' ./packages/server
```

Existing root installs with extras remain fully supported for backward compatibility (`[server]` installs `fastapi`, `uvicorn`, and `PyJWT[crypto]`):

```bash
pip install 'bespokelabs-sandbox[server,e2b]'
# Local development checkout:
pip install -e '.[dev,server]'
```

<details>
<summary>Using Sandbox alongside Curator or other Bespoke packages</summary>

Sandbox can share an environment with Curator:

```bash
python -m pip install bespokelabs-curator bespokelabs-sandbox
```

```python
from bespokelabs import curator, sandbox
```

Each distribution owns its own subpackage. Sandbox installs only
`bespokelabs/sandbox`; it does not install `bespokelabs/__init__.py`.
The separate `bespokelabs` distribution is not needed for these imports.
The Nimble SDK uses the `bespokelabs-nimble` distribution.

For upgrades from older releases that shared the root file, use a fresh virtual
environment with namespace-compatible versions of all installed Bespoke packages.
Use `python -m pip` with the interpreter used by your app or notebook, and check
for old editable checkouts or a local `bespokelabs.py` if imports fail.

</details>

<details>
<summary>Provider installation options</summary>

```bash
pip install 'bespokelabs-sandbox[docker]'
pip install 'bespokelabs-sandbox[monty]'       # local Python subset, no shell
pip install 'bespokelabs-sandbox[daytona]'
pip install 'bespokelabs-sandbox[tensorlake]'
pip install 'bespokelabs-sandbox[modal]'
pip install 'bespokelabs-sandbox[e2b]'
pip install 'bespokelabs-sandbox[novita]'      # Novita Code Interpreter
pip install 'bespokelabs-sandbox[phron]'       # Python 3.11+
pip install 'bespokelabs-sandbox[ray]'
pip install 'bespokelabs-sandbox[boxd]'
pip install 'bespokelabs-sandbox[gcp-batch]'   # detached jobs on Google Cloud Batch
pip install 'bespokelabs-sandbox[kubernetes]'  # pods on your own Kubernetes cluster
pip install 'bespokelabs-sandbox[all]'
```

Maritime needs no extra package: set `MARITIME_API_KEY` and use
`Sandbox("maritime")`. `MARITIME_API_URL` optionally selects another API root.

`[all]` installs all optional provider SDKs, but does not include `[server]`
or `[dev]`. Install `'bespokelabs-sandbox[server,e2b]'`, for example, to run
the API with E2B support. The remote HTTP client needs only the core package.

The Tensorlake extra installs `tensorlake>=0.5.1`, the first SDK release whose
sandbox creation methods accept `disk_mb`.

The Novita extra installs `novita-sandbox>=2.1.3,<2.2`, the inspected SDK baseline
for the Code Interpreter adapter. Set `NOVITA_API_KEY`; optionally select an
endpoint with `NOVITA_DOMAIN`. See [Novita setup and limitations](BACKENDS.md#novita-code-interpreter),
including native SDK connect lifecycle effects and verified protected-service access.

The Phron extra installs `e2b>=2.68.1`, the tested SDK release for Phron's
E2B-compatible API. That release needs Python 3.11 or newer; on Python 3.10 the
extra installs nothing. See [Phron setup](BACKENDS.md#phron-standard-and-vm-sandboxes).

The RunPod backend has no Python extra; it uses the system OpenSSH client.
The Safehouse backend also has no Python extra. Install its CLI separately on
macOS:

```bash
brew install eugene1g/safehouse/agent-safehouse
```

</details>
