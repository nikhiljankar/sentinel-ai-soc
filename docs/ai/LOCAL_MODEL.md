# AI Analyst with a local model (Ollama) — no data leaves the host

SENTINEL AI's AI gateway (`backend/ai/`) sends only the evidence shown in the dashboard to a
tenant-approved model, requires a structured answer that cites evidence IDs, rejects unknown
citations, rate-limits per user, audits every request (`ai.analysis`), and has no tools: the AI
gives advice only. The `ollama` provider (`backend/ai/providers.py: OllamaChatProvider`) accepts
**loopback URLs only** (`backend/ai/config.py: ollama_endpoint`).

## 1. Install Ollama for your user (no sudo)

```bash
mkdir -p ~/.local/ollama && curl -fsSL https://ollama.com/download/ollama-linux-amd64.tgz | tar -xz -C ~/.local/ollama
~/.local/ollama/bin/ollama --version
```
If that download fails (Ollama renames release files occasionally), download the `linux-amd64` archive
from https://github.com/ollama/ollama/releases/latest and extract it into `~/.local/ollama` the same way.

## 2. Run it as a user service, bound to 127.0.0.1 only

```bash
mkdir -p ~/.config/systemd/user && cat > ~/.config/systemd/user/ollama.service <<'UNIT'
[Unit]
Description=Ollama local model server (loopback only)
[Service]
Environment=OLLAMA_HOST=127.0.0.1:11434
ExecStart=%h/.local/ollama/bin/ollama serve
Restart=on-failure
[Install]
WantedBy=default.target
UNIT
systemctl --user daemon-reload && systemctl --user enable --now ollama
curl -s http://127.0.0.1:11434/api/version
```

## 3. Pull a small model (about 2 GB; fits a 7 GB VM)

```bash
~/.local/ollama/bin/ollama pull qwen2.5:3b
```
If answers are too slow, use `qwen2.5:1.5b` instead (about 1 GB, faster, less accurate).

## 4. Enable it for the tenant (service settings)

Append to `~/sentinel-ai/.env` (no secrets involved):

```
SENTINEL_AI_MODEL_ROUTES='[{"model_id":"local-analyst","provider":"ollama","provider_model":"qwen2.5:3b","capabilities":["security_analysis"],"timeout_seconds":240,"max_output_tokens":700}]'
SENTINEL_AI_TENANT_MODELS='{"tenant_default":["local-analyst"]}'
```

Then `systemctl --user restart sentinel-ai`. The dashboard's AI panels show "Model: local-analyst (ollama)".

## Notes

- CPU inference is slow: expect 30–180 seconds per answer on 4 vCPUs. `timeout_seconds` allows up to 300.
- Small models sometimes return output that fails validation; the gateway then refuses the answer
  (`model_output_invalid`) instead of showing unverified text. Retry, or use a larger model on better hardware.
- To switch to another provider later (e.g. NVIDIA), only the route settings change; no code change.
