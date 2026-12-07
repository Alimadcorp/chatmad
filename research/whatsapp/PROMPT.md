# AI Agent Context & Repository Architecture

## Objective
This workspace is a stripped-down, high-signal reference and development repository for the **WhatsApp Web API (Baileys)** and its underlying **Signal Protocol** encryption layers. All auto-generated API docs, localized translations, binary media assets, and heavy migration fixtures have been purged to maximize LLM context window efficiency.

---

## Directory Structure

```text
.
├── PROMPT.md                     # Primary AI system prompt, architecture map, and rules (this file)
├── package.json                  # Root monorepo workspace configuration
├── pnpm-workspace.yaml           # PNPM workspace package definitions
├── agent-context/                # Consolidated sub-package AI guidelines (AGENTS.md / CLAUDE.md)
├── docs/                         # Core conceptual & implementation guides (.mdx)
│   ├── advanced/                 # Calls, history sync, usync, custom functionality, troubleshooting
│   ├── authentication/           # QR code, pairing code, session management
│   ├── concepts/                 # Data store, events, JIDs, socket config
│   ├── features/                 # Groups, presence, privacy, broadcasts/stories
│   ├── messaging/                # Sending, media, message actions, chat management
│   └── migration/                # v7 breaking changes and migration guides
└── packages/
    ├── baileys/                  # Main WhatsApp Web Socket client (TypeScript)
    │   ├── src/
    │   │   ├── Defaults/         # Default socket configs and WA Web version definitions
    │   │   ├── Signal/           # High-level Signal/Group cipher integration & LID mapping
    │   │   ├── Socket/           # WebSocket client, frame handling, chats, groups, messages, newsletter
    │   │   ├── Types/            # Core TypeScript interfaces (Auth, Chat, Events, Message, Socket)
    │   │   ├── Utils/            # Crypto, Noise handler, app-state sync, media, retry & auth state
    │   │   ├── WABinary/         # Binary XML node encoding/decoding & JID utilities
    │   │   ├── WAM/              # WhatsApp Metrics encoding
    │   │   └── WAUSync/          # User sync protocols (devices, contacts, LIDs, disappearing mode)
    │   └── WAProto/              # Compiled Protobuf definitions & static JS/TS bindings
    ├── core/                     # Rust/WASM performance-critical primitives (Noise, Curve, AppState, Media)
    ├── libsignal/                # Modern TypeScript Signal Protocol implementation (v7+ architecture)
    ├── proto/                    # Protobuf schema extraction & generation source
    └── libsignal-node/           # Legacy Node.js Signal Protocol reference implementation
