# Deployment Guide

## Local/lab (supported today)
Single Python process + SQLite (see INSTALLATION A). Bind to localhost or a
private interface; put TLS termination in front if exposed beyond loopback.
Persist `data/` on backed-up storage.

## Windows desktop deployment (target)
1. Build via GitHub Actions `windows-release.yml` (or local `dotnet publish`).
2. Distribute `CyberSentinel-Ultimate-Windows-x64.zip` (portable) or the
   Inno Setup `CyberSentinel-Installer.exe` when produced.
3. Verify `SHA256SUMS.txt` before running. The shell points at an API base URL
   (Settings page): Python core `http://127.0.0.1:8000` locally, or the .NET
   API URL in server mode. The .NET API is a localhost scaffold until its auth
   port lands — do not expose it publicly yet.

## Server mode (roadmap topology)
API gateway → services → PostgreSQL (schema in `sql/`), Redis cache/queues,
Redpanda/Kafka event bus, ClickHouse analytics, Neo4j attack-graph, vector
store for RAG, agent fleets (Windows/Linux), isolated lab segment for dynamic
analysis. `docker-compose.yml` provisions the data services only (untested on
the original build host; validate on your Docker host with real secrets via
`.env`, never committed).

## Operations
Backups: DB + uploads + `.secret` together; test restore + evidence
re-verification. Upgrades: pull, run tests, restart; new tables auto-create
in SQLite mode. Monitor `/health` and `/api/dashboard` tool status.
