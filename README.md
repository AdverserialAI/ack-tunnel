# ACK Tunnel · by Adverserial AI

**ACK Tunnel** is an open-source, cross-platform (macOS, Windows, Linux) desktop UI & local confidential proxy by **Adverserial AI**.

Download and run a single native binary — ACK Tunnel verifies your Adverserial AI API key, independently checks Intel TDX + NVIDIA Confidential Computing attestation and the 24/7 Rekor Watchdog ledger, opens a loopback proxy (`127.0.0.1:8787`), and auto-configures your installed coding harnesses with one click (and reversible config backup journals).

## Supported Text-Only Confidential Models

ACK Tunnel exposes **only** Adverserial AI's three hardware-verified text models with audited confidential inference pricing:

| Model | Canonical ID | Confidential Enclave | Context / Output | Input / 1M | Output / 1M | Cache Read / 1M |
| --- | --- | --- | --- | --- | --- | --- |
| **CyberGLM** *(Default)* | `adverserial/cyberglm` | Intel TDX + 4× NVIDIA CC GPUs | 1M / 64K | `$2.10` | `$6.60` | `$0.39` |
| **CyberKimi** *(Frontier)* | `adverserial/cyberkimi` | Intel TDX + 8× NVIDIA CC GPUs | 1M / 64K | `$3.00` | `$15.00` | `$0.30` |
| **CyberSeek** *(Low-cost)* | `adverserial/cyberseek` | Intel TDX + 2× NVIDIA CC GPUs | 1M / 64K | `$0.45` | `$1.80` | `$0.015` |

## What ACK Tunnel Does

- **End-to-End Confidential Transport:** Exchanges your Adverserial AI API key at `billing.adverserial.ai` for short-lived Ed25519 entitlements (never forwarding your raw API key to inference), enforces **TLS SPKI pinning**, encrypts request/response bodies with **RFC 9180 HPKE / EHBP (`X25519` + `AES-256-GCM`)**, and verifies **ES256 per-inference signed receipts**.
- **6 Live Protection Checks:** Hardware attestation (Intel TDX + NVIDIA CC), fresh nonce session binding, enclave key custody, pinned compose & policy verification, TLS SPKI channel pinning, and the live 24/7 Sigstore/Rekor Watchdog ledger (`https://verify.adverserial.ai/audit/latest.json`).
- **One-Click Auto-Configuration for 9 Harnesses (macOS, Windows, Linux):**
  - Claude Code (`modelPicker` + gateway model discovery), Codex CLI (`model_catalog_json`), OpenCode, Pi, Oh My Pi, DeepSeek Harness (`dsh`), Hermes, Kimi Code, and ZCode.
  - Every connection writes a reversible backup journal so **Disconnect** cleanly restores your exact prior config.
- **Usage & Signed Receipt Inspector:** Live session & per-model USD cost tracking plus an interactive inspector for every ES256 signed receipt.

## Quick Start

```sh
# Build from source (Go 1.26+, zero CGO)
go build -o ack-tunnel ./cmd/ack-tunnel

# Start tunnel and open the ACK Tunnel UI (macOS, Windows, Linux)
./ack-tunnel

# Or use CLI commands directly
./ack-tunnel verify
./ack-tunnel key set sk-...
./ack-tunnel agents list
./ack-tunnel agents connect claude adverserial/cyberglm
./ack-tunnel serve --no-ui
```

## Cross-Platform Builds

```sh
GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/ack-tunnel-darwin-arm64 ./cmd/ack-tunnel
GOOS=darwin  GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/ack-tunnel-darwin-amd64 ./cmd/ack-tunnel
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/ack-tunnel-windows-amd64.exe ./cmd/ack-tunnel
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/ack-tunnel-windows-arm64.exe ./cmd/ack-tunnel
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/ack-tunnel-linux-amd64 ./cmd/ack-tunnel
GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/ack-tunnel-linux-arm64 ./cmd/ack-tunnel
```

## License

Licensed under the **Apache License, Version 2.0** (`LICENSE`). See `NOTICE` for Adverserial AI LLC copyright and trademark terms.
