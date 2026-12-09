# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/) once it reaches 1.0.

## [Unreleased]

### Added

- A one-command install, `curl -fsSL <pinned URL> | bash` (`scripts/install.sh`): it installs the latest release binary to `~/.local/bin` after checking its SHA-256 checksum and, when the GitHub CLI is installed, its build attestation.
- README: an installation guide for the release binary, with Claude Code and Claude Desktop setup, updating and removing, a copy-paste command that adds the server to Claude Desktop's configuration, and a guide to creating your own Google client (Personal mode first; the classic Testing setup as a fallback).

## [0.1.0] - 2026-12-09

### Added

- Repository scaffold: stub crate, CI (fmt, clippy, tests, MSRV, docs, cargo-deny, zizmor,
  dependency review), CodeQL, OpenSSF Scorecard, release workflow with build-provenance
  attestation, Dependabot, security policy, contribution guide, agent instructions
  (`AGENTS.md`, imported by `CLAUDE.md`) and decision records in `docs/decisions/`.
- Pipeline jobs that need a public repository (dependency review, CodeQL, Scorecard, release attestation) are skipped while the repository is private.
- Policy core (phase 1 of the build). There is still no server: `serve` refuses to run until the next phases land.
  - The server only reads mail. It requests one OAuth scope, `gmail.readonly`, and has no tool, route or dependency that composes, drafts or sends anything. Replies are suggested by the assistant in a Markdown file that you copy into your mail client yourself (decision record 0014).
  - `policy`: the one scope, the egress route table (the Gmail host has no route but `GET`; only listed query parameters and values pass), identifier validation and every size and time limit.
  - `http`: the egress guard. HTTPS only, no redirects, no proxy (also not from the environment), response, request and time limits, a header allowlist, and no body on a `GET`.
  - `text`: sanitising and wrapping of email content as untrusted data (per-call nonce delimiters, invisible Unicode stripped, line breaks normalised, one output budget that counts delimiters, `[truncated]` markers) and a hand-written, single-pass HTML-to-text converter that cannot panic and whose cost follows the input length only (decision record 0013).
  - `log`: stderr logging with static messages only.
  - Tests: an allowlist table with hostile requests and query parameters, source scans (forbidden endpoints, methods, scopes, hosts, network and process APIs, mail composition, loggers, printing), a direct-dependency allowlist, transport tests against a local server, a proxy-environment test, and property tests on untrusted input.
  - Dependencies: `ureq` and `oauth2`, plus `proptest` for tests, all pinned exactly (82 crates in the normal tree). `cargo-deny` now also fails a second `ureq` version and bans `lettre`.
- Sign-in (phase 2 of the build). `gmail-mcp auth [--credentials <client_secret.json>]` runs the OAuth authorization-code flow with PKCE for a Desktop-app client that you created, and stores the read-only credentials in the macOS Keychain. There is still no server: `serve` refuses to run until the next phase.
  - It asks Google for `gmail.readonly` only, and refuses to store a grant that holds any other scope, one that Google does not describe, or one without a refresh token. A stored item that holds more than the read-only scope is refused when it is read.
  - You open the consent address yourself: the program starts no browser and no other process. A listener on 127.0.0.1 receives Google's redirect, serves connections side by side so that silent ones cannot hold it up, acts only on a request that carries the `state` of this sign-in, and closes as soon as the code arrives. The code exchange goes through the egress guard (decision record 0015).
  - The credentials are one Keychain item (client id, client secret, refresh token, scopes). Other platforms fail closed and never fall back to a file. `scripts/verify-no-plaintext-secrets.sh` lists leftovers: files that look like Google OAuth secrets, by name or by text, printing paths and never contents.
  - A narrow macOS CI job (lints, the Keychain tests on a throwaway keychain, docs) runs when a pull request touches the store, the manifests or the workflow.
  - Dependencies: `serde_json` (already in the tree) and, on macOS only, `security-framework`. The Linux tree stays at 82 crates; the macOS build adds 5.
  - Tests: the listener on real loopback sockets (stray, silent, slow, oversized and repeated requests), the whole sign-in against a fake Google and a fake store, the scope rule with look-alike scopes and doctored store records, the binary's exit codes, the script on synthetic files, a check that Cargo's own list of direct dependencies equals the allowlist, and a check that the CI workflow loads and that `ci-success` lists every job.
- The MCP server (phase 3 of the build; beta). `gmail-mcp serve`, the default, speaks MCP over stdin and stdout and offers exactly four read tools: `list_labels`, `search_threads` (Gmail search syntax, 1 to 25 results, 10 by default), `get_thread` and `get_message`. Nothing else is offered, and each tool is marked read-only and not destructive.
  - Gmail is read with `GET` only, through the egress guard: labels, a thread search with one metadata read per hit, and whole threads and messages. Bodies are plain text (HTML-only mail is converted); attachments are listed by name, type and size and never downloaded. MIME nesting, part counts and text size are capped.
  - Every field that comes from a mail, label names included, is sanitised and wrapped as untrusted data, after a notice that says so. This reduces prompt-injection risk; it does not remove it.
  - The stored credentials are read on the first tool call, not at start. Access tokens are refreshed through the egress guard, kept in memory only, and every token response must still grant `gmail.readonly` alone. After a refused token the server refreshes once and retries once.
  - Errors are fixed messages chosen by the HTTP status (for example "run `gmail-mcp auth` again", or "is the Gmail API enabled?"); no Google answer, argument or mail text appears in an error or a log.
  - Beta limits: no pagination, no retry or backoff, one call at a time, one account, and a very long thread can exceed the size limit (read its messages one by one instead).
  - Dependencies: `rmcp` (the official MCP SDK; `server` and `transport-io` only, no macros, no network transport) and `tokio` (one current-thread runtime), pinned exactly; `base64` (already in the tree). The normal tree grows from 82 to 128 crates on Linux and from 87 to 133 on macOS.
  - Tests: the Gmail client, the token refresh and the tools against fakes with hostile synthetic mail; a smoke test that runs the binary over stdio (handshake, exactly four read-only tools, a failing call that stays a tool error, a clean end); and a source scan that keeps tokio and `rmcp` inside `src/server.rs`.
