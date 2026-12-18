# TaintGate Launch Playbook

Step-by-step publishing checklist for **TaintGate** across GitHub, PyPI, MCP registries, and developer communities.

---

## 1. Pre-Flight Verification

```bash
pyright
pytest -v
PYTHONPATH=src python3 examples/quickstart_demo.py
python3 -m build && twine check dist/*
```

---

## 2. PyPI Trusted Publishing (OIDC)

Configure a **Pending Publisher** (first release) or **Publisher** on `pypi.org/manage/account/publishing/` matching `.github/workflows/publish.yml`:

- **PyPI Project Name**: `taintgate-mcp`
- **Owner**: `Sigmoid1723`
- **Repository name**: `TaintGate`
- **Workflow name**: `publish.yml`
- **Environment name**: `pypi` (or `testpypi` for TestPyPI via manual `workflow_dispatch`)

Once configured, publishing a GitHub Release (`v0.2.0`+) automatically builds, runs `pyright` + `pytest`, and publishes to PyPI.

---

## 3. Official MCP Registry, Smithery & Glama

`README.md` already includes the required PyPI ownership verification marker (`<!-- mcp-name: io.github.Sigmoid1723/taintgate -->`). Publish `taintgate-mcp` `0.2.0` to PyPI **before** running `mcp-publisher publish`:

```bash
mcp-publisher login github
mcp-publisher validate server.json
mcp-publisher publish
```

Submit `https://github.com/Sigmoid1723/TaintGate` and `server.json` (`io.github.Sigmoid1723/taintgate`, `uvx taintgate-mcp proxy --policy ...`) to Smithery and Glama.

---

## 4. Developer Community Launch

- **Core hook**: *"TaintGate (MIT, zero runtime deps): deterministic Information-Flow Control & taint-tracking proxy for MCP, OpenAI, and Anthropic — blocks raw, Base64/Hex/ROT13/URL-encoded, and cross-turn drip exfiltration plus Lethal Trifecta attacks (`0/240` escaped, `0/30` false refusals, `p50 = 4.56 ms`)."*
- **Reproduce benchmark**: `bash benchmarks/v0.1.0/reproduce.sh`
