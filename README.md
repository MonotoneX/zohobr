# zohobr

A self-contained local **IMAP/SMTP bridge for Zoho Mail** written in Rust.

Zoho paywalls IMAP/SMTP on free accounts, but its official **Zoho Mail REST API** works over OAuth 2.0. `zohobr` runs locally on `127.0.0.1`, caches folders/messages in SQLite with stable UIDs, syncs flags/moves/deletes bidirectionally, and supports **multiple Zoho accounts** on a single pair of IMAP/SMTP ports (routed by login username).

Secrets (`client_secret`, `refresh_token`, local bridge password) are stored in your **OS keyring** (Secret Service / GNOME Keyring / KWallet) by default, with optional `*_file` fallbacks in `config.toml`.

## Quick Start

### 1. One-time Zoho OAuth App Setup

You only need to create **one** OAuth app in the Zoho API Console (`https://api-console.zoho.com`, or `.eu`/`.in`/etc.) and can reuse it for all your Zoho accounts:

1. Create a **Server-based Application**.
2. Set the **Authorized Redirect URI** to `http://127.0.0.1:8765/callback`.
3. Note your **Client ID** and **Client Secret**.

### 2. Add Your Zoho Accounts

```bash
zohobr account add --dc com
```

`zohobr` will:
1. Open your browser to Zoho's OAuth consent screen.
2. Catch the redirect on `http://127.0.0.1:8765/callback` automatically.
3. Exchange the code for a `refresh_token` and auto-discover your email address and `account_id`.
4. Generate a local bridge password (or pass `--bridge-password ...`), store all secrets in your OS keyring, and save the account to `~/.config/zohobr/config.toml`.

Repeat `zohobr account add` for each additional Zoho account.

> Prefer Zoho's Self Client tab? Run `zohobr account add --self-client --dc com`.

### 3. Run the Bridge

```bash
zohobr serve
```

Check sync status at any time:

```bash
zohobr status
```

### 4. Configure Penguin Mail (or any IMAP/SMTP client)

Add each Zoho account with:

| Setting | Value |
|---|---|
| **IMAP Host** | `127.0.0.1` |
| **IMAP Port** | `1143` (STARTTLS or plaintext on loopback) |
| **SMTP Host** | `127.0.0.1` |
| **SMTP Port** | `1025` (STARTTLS or plaintext on loopback) |
| **Username** | Your Zoho email address |
| **Password** | The local bridge password printed by `zohobr account add` |

## NixOS Installation (Flake + niri / Wayland)

Add `zohobr` to your `flake.nix` inputs and import `zohobr.nixosModules.default`:

```nix
{
  inputs.zohobr.url = "path:/path/to/zoho-mail-bridge"; # or github:...

  outputs = { self, nixpkgs, zohobr, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        zohobr.nixosModules.default
        {
          services.zohobr.enable = true;
        }
      ];
    };
  };
}
```

`services.zohobr.enable = true;` installs the `zohobr` CLI and registers a **`systemd.user` service** bound to `graphical-session.target`, so it starts automatically when **niri** starts your session and has access to your unlocked desktop keyring.

Check logs with:

```bash
journalctl --user -u zohobr -f
```
