# GMail-MCP

[![CI](https://github.com/BorntraegerMarc/GMail-MCP/actions/workflows/ci.yml/badge.svg)](https://github.com/BorntraegerMarc/GMail-MCP/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A secure, minimal Gmail MCP server in Rust for personal Gmail accounts, while Google's official one is gated.**
Search and read your mail from Claude, and nothing else: no send, no drafts, no delete, no settings, no telemetry. Credentials stay in your operating system's credential store (the macOS Keychain today).

> **Status: beta.** The sign-in (`gmail-mcp auth`) and the MCP server with its four read tools (`gmail-mcp serve`) work, macOS only, as a release binary or built from source. It is usable, not finished: see the beta limits below. Progress is in [CHANGELOG.md](CHANGELOG.md) and what comes next in [docs/ROADMAP.md](docs/ROADMAP.md).
>
> **Unofficial.** Not affiliated with, endorsed by, or sponsored by Google or Anthropic. "Gmail" is a trademark of Google LLC.

## Why this exists

Google's official Gmail MCP server (`gmailmcp.googleapis.com`) is [available as part of the Google Workspace Developer Preview Program](https://developers.google.com/workspace/gmail/api/guides/configure-mcp-server). Per Google's [program page](https://developers.google.com/workspace/preview), applicants need a Google Workspace account, and the application form states that Gmail addresses, service accounts and Google Groups are not accepted. As of November 2026 that means a personal `@gmail.com` account cannot enroll.

This project is a small stand-in for that gap. It also takes the opposite stance on power: the official server's documented scopes include the broad `gmail.modify`; this one requests `gmail.readonly` and nothing else.

## What it does

Four tools, exactly these, and no others:

| Tool | What it does |
|---|---|
| `list_labels` | List your Gmail labels |
| `search_threads` | Gmail search syntax; returns id, subject, sender, date, snippet (max 25) |
| `get_thread` | Messages with headers and a plain-text body (capped, with a visible truncation marker) |
| `get_message` | One message; attachments are metadata only, never downloaded |

**Deliberately not implemented, and never will be:** send (reply-send included), forward, create or change drafts, delete, trash, untrash, spam, label changes, filters, settings.

### Replying to a mail

The server does not compose mail. To answer an email, ask Claude for a suggested reply: it writes the text into a Markdown file (in a folder you choose, with its own file tools), and you copy it into your mail client and send it yourself.

### One permission, enforced by Google

`gmail-mcp auth` requests only `gmail.readonly`, and refuses to store a grant that holds any other scope. With that scope Google refuses every write, whatever this code does: the server cannot send, draft, change or delete mail. Inside the process, the egress guard says the same thing a second time (the Gmail host has no route but `GET`) and does what the scope cannot: it keeps the server from talking to any other host.

## Create your Google client (once, about five minutes)

Every program that reads Gmail needs an OAuth client registered with Google. This project ships none: a shared client for the public would need Google's verification, because `gmail.readonly` is a restricted scope, and a secret built into the code could be copied by anyone ([ADR 0006](docs/decisions/0006-credentials-in-os-credential-store.md)). So you create your own, free, in your own Google Cloud project, and only you use it. No billing account is needed.

**Recommended: Personal mode.** A Personal mode client works only for the Google account that creates it. Google requires no app verification for it, shows no "unverified app" warning, and does not expire the sign-in after 7 days ([Google Cloud help: Audience](https://support.google.com/cloud/answer/15549945)). Sign in to the Google Cloud console with the Gmail account you want to read, then:

1. Open [Personal mode setup for a Desktop app](https://console.cloud.google.com/auth/overview/personal?clientType=desktop).
2. Under **Select Project**, click **Create a new project** and give it any name, for example `gmail-mcp`.
3. Keep **Application type** at **Desktop app**, and enter a **Name** for the client, for example `gmail-mcp`. A "Web application" client does not work: `gmail-mcp auth` refuses it.
4. Read the Google API Services User Data Policy, tick that you agree, and click **Continue**.
5. Download the client's JSON file. If the page shows only the client ID and secret, open [Clients](https://console.cloud.google.com/auth/clients), click the client, and use **Download JSON**. The file is named `client_secret_` plus the client ID and lands in your Downloads folder.
6. Turn on the Gmail API in that project: open [Enable the Gmail API](https://console.cloud.google.com/apis/enableflow;apiid=gmail.googleapis.com), check that your new project is selected at the top, and click **Enable**. If it says the API is already enabled, you are done.

Keep the JSON file until the sign-in below, then delete it. It holds the client secret; `gmail-mcp auth` copies it into the Keychain.

<details>
<summary>If Personal mode is not offered to you (for example a work account whose admin blocks it)</summary>

This is Google's classic setup. Its drawback: while the app is in "Testing", Google ends the sign-in after 7 days, so you run `gmail-mcp auth` again each week ([Google: refresh token expiration](https://developers.google.com/identity/protocols/oauth2#expiration)).

1. [Create a project](https://console.cloud.google.com/projectcreate) and [enable the Gmail API](https://console.cloud.google.com/apis/enableflow;apiid=gmail.googleapis.com) in it.
2. Open [Google Auth Platform, Branding](https://console.cloud.google.com/auth/branding) and click **Get Started**. Enter an app name and your email as the support email, choose **External** as the audience (or **Internal** if your work account offers it), enter your email as the contact, agree to the policy, and click **Create**.
3. With **External**: open [Audience](https://console.cloud.google.com/auth/audience), and under **Test users** add the Gmail address you want to read. Without this, Google never finishes the sign-in and `gmail-mcp auth` times out.
4. Open [Clients](https://console.cloud.google.com/auth/clients), click **Create Client**, choose **Desktop app**, enter a name, click **Create**, and download the JSON.

</details>

## Installation (macOS, release binary)

You need the client JSON file from [Create your Google client](#create-your-google-client-once-about-five-minutes).

1. Install the latest release with one command:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/BorntraegerMarc/GMail-MCP/2f0cb74eeb997a7a6ddc6699a3e350f9f03a15ad/scripts/install.sh | bash
   ```

   It puts the binary at `~/.local/bin/gmail-mcp`, and installs nothing if a check fails. The URL names a fixed commit, so the script cannot change after you have read it: [scripts/install.sh at that commit](https://github.com/BorntraegerMarc/GMail-MCP/blob/2f0cb74eeb997a7a6ddc6699a3e350f9f03a15ad/scripts/install.sh). It does not touch your Google account or the Keychain.

   What it checks: the SHA-256 checksum proves that the file arrived intact. If the [GitHub CLI](https://cli.github.com/) is installed, it also checks GitHub's build attestation, which proves that this repository's release workflow built the file. Without `gh` only the checksum runs, and the checksum comes from the same release as the file, so it cannot tell you who built it. The binary is not notarized; the script clears the download flag that would make macOS block it. To build from source instead, see the [quick start](#quick-start-macos-from-source).

2. Sign in once, with the client JSON file from [Create your Google client](#create-your-google-client-once-about-five-minutes). Open the address it prints, approve read-only access, and wait until it says you are signed in. Then delete the JSON file and empty the Trash.

   ```bash
   ~/.local/bin/gmail-mcp auth --credentials ~/Downloads/client_secret_*.json
   ```

3. Add the server to your client.

   Claude Code:

   ```bash
   claude mcp add --scope user gmail -- ~/.local/bin/gmail-mcp serve
   ```

   Claude Desktop: this adds the `gmail` entry to Claude Desktop's configuration file, keeps every other entry, and saves the old file as `claude_desktop_config.json.bak`. If the file is not valid JSON, it changes nothing and prints an error. Then quit and reopen Claude Desktop.

   ```bash
   CFG="$HOME/Library/Application Support/Claude/claude_desktop_config.json"; mkdir -p "$(dirname "$CFG")"; [ -f "$CFG" ] && cp "$CFG" "$CFG.bak"; osascript -l JavaScript -e 'function run(a){var fm=$.NSFileManager.defaultManager,p=a[0],c={};if(fm.fileExistsAtPath(p)){var t=$.NSString.stringWithContentsOfFileEncodingError(p,4,null).js;if(t.trim())c=JSON.parse(t)}c.mcpServers=c.mcpServers||{};c.mcpServers.gmail={command:a[1],args:["serve"]};$(JSON.stringify(c,null,2)+"\n").writeToFileAtomicallyEncodingError(p,true,4,null);return "Added gmail to "+p}' "$CFG" "$HOME/.local/bin/gmail-mcp"
   ```

   <details>
   <summary>Prefer to edit the file yourself?</summary>

   This prints the entry with the full path of your binary. Add it to the `mcpServers` of the configuration file (Settings, Developer, Edit Config):

   ```bash
   printf '{\n  "mcpServers": {\n    "gmail": {\n      "command": "%s",\n      "args": ["serve"]\n    }\n  }\n}\n' "$HOME/.local/bin/gmail-mcp"
   ```

   </details>

   Running `gmail-mcp` by hand with no arguments starts the server, which then waits silently for a client; press Ctrl-C to stop it. To check the install, run `~/.local/bin/gmail-mcp --version`.

   Then ask Claude to list your Gmail labels.

**Updating.** There is no automatic update, on purpose: a server that can read your mail should only change when you decide. To update, run step 1 again, and read the [CHANGELOG](CHANGELOG.md) first. macOS may ask for Keychain access again after an update. **Removing.** Run `claude mcp remove gmail`, delete `~/.local/bin/gmail-mcp`, and delete the Keychain item (see "Honest limits").

## Quick start (macOS, from source)

You need Rust (through `rustup`), and the client JSON file from [Create your Google client](#create-your-google-client-once-about-five-minutes).

1. Build, from the repository root:

   ```bash
   cargo build --release --locked
   ```

2. Sign in once, with the client secret JSON you downloaded from Google Cloud. Open the address it prints, approve read-only access, and wait until it says you are signed in. Then delete the JSON file and empty the Trash.

   ```bash
   target/release/gmail-mcp auth --credentials ~/Downloads/client_secret_*.json
   ```

   Google names the file `client_secret_` plus the client id. If several files match, or yours is in another folder, give the one path instead.

3. Check the server without Claude. This prints the four tool names:

   ```bash
   printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"check","version":"0"}}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | target/release/gmail-mcp serve | grep -o '"name":"[a-z_]*"'
   ```

4. Print the Claude Desktop configuration, with the absolute path of the binary you built (run it in the repository root):

   ```bash
   printf '{\n  "mcpServers": {\n    "gmail": {\n      "command": "%s",\n      "args": ["serve"]\n    }\n  }\n}\n' "$(pwd)/target/release/gmail-mcp"
   ```

   Add the `gmail` entry to the `mcpServers` of Claude Desktop's configuration file (Settings, Developer, Edit Config), then restart Claude Desktop. Ask it to list your Gmail labels.

## Security design at a glance

| Threat | Mitigation |
|---|---|
| Supply chain | A short list of direct dependencies (seven, one of them macOS only), all official or very widely used, though the full tree is larger (128 crates on Linux and 133 on macOS, see [ADR 0004](docs/decisions/0004-dependency-policy-and-libraries.md)); exact pins, `Cargo.lock` committed, `cargo-deny` policy, Dependabot with cooldown, every GitHub Action pinned to a commit SHA, build-provenance attestation on releases |
| Credential theft | Tokens and client secret only in the OS credential store (the macOS Keychain today); no token or secret files (`scripts/verify-no-plaintext-secrets.sh` checks for leftovers); never logged; fails closed if the store is unavailable |
| Prompt injection via email | The server can only read: Google's read-only scope refuses every write, so even a fully steered server cannot send, draft or change anything. Email content is wrapped in per-call random delimiters, sanitised, and labelled as data |
| Silent exfiltration by the server | One audited egress function allows only `oauth2.googleapis.com` and `gmail.googleapis.com`, with a fixed method and path allowlist; static tests fail on anything else; no telemetry |

## Honest limits

Beta limits first:

- A search returns at most 25 threads, with no further pages, and reads them one after another. There is no retry or backoff: if Gmail limits requests, wait and ask again.
- A very long thread can exceed the size limit; the server says so, and you read its messages one by one with `get_message`.
- One Google account, and one tool call at a time.
- Text in a charset other than UTF-8 may show replacement characters.
- Tested against synthetic mail only before the beta; the first runs against real mail are the beta test.

And the limits that stay:


- The server can still read all of your mail: `gmail.readonly` covers every message, and it is the narrowest scope that returns message bodies. Grant it only to an app you trust, and revoke it in your Google account when you stop using the server.
- Wrapping email content as untrusted data **reduces** prompt-injection risk; it does **not** eliminate it. An assistant that reads a hostile email while also holding other tools (file writing, web fetch, other MCP servers) can still be manipulated into misusing them: writing a misleading suggested reply, or leaking what it read through a URL. This server cannot prevent that. Read a suggested reply before you paste it.
- The client secret JSON that you download from Google Cloud stays on disk, in plaintext, until you delete it: `gmail-mcp auth` copies it into the Keychain, tells you to delete the file, and never deletes your files itself. Deleting it in Finder only moves it to the Trash, so empty the Trash too. `scripts/verify-no-plaintext-secrets.sh` lists what is left (it reads the project, `~/.config`, the temporary folder and `~/Downloads`; it does not read the Trash).
- To remove the stored credentials, delete the item named `gmail-mcp` (account `oauth-credentials`) in Keychain Access, or run `security delete-generic-password -s gmail-mcp -a oauth-credentials`, and remove this app's access in your Google account.
- While `gmail-mcp auth` runs, a listener on `127.0.0.1` waits for Google's redirect for up to five minutes. Other programs on your machine can connect to it, but cannot complete the sign-in or end it early without the one-time `state` of that sign-in; one that floods the port can make it time out, and you run it again. The program prints the consent address and you open it yourself; it starts no browser.
- A locally built binary is ad-hoc signed, so macOS may ask for Keychain access again after a rebuild.
- With the classic setup, an OAuth app in "Testing" mode has refresh tokens that expire after 7 days. A Personal mode client avoids that (see [Create your Google client](#create-your-google-client-once-about-five-minutes)); so does publishing the classic app "In production", at the cost of Google's unverified-app warning and a 100-user cap.
- **Platforms:** secret storage is implemented for macOS only (the Keychain). Linux and Windows are TODO: until a secure store exists there, the server starts and lists its tools, but every tool call fails closed with an error, and it never falls back to a file.

## Development

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-deps
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the dependency policy and the rules about what may never be added, [SECURITY.md](SECURITY.md) to report a vulnerability privately, [docs/decisions/](docs/decisions/) for why the design is the way it is, and [docs/maintainers/releasing.md](docs/maintainers/releasing.md) for the release process.

## License

[MIT](LICENSE)
