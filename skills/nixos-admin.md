---
name: nixos-admin
description: NixOS admin playbook — rebuild, generations, gc, immutable-store gotchas
---

# NixOS admin

## Config layout
- System config lives in /etc/nixos/configuration.nix (or a flake). Home-manager
  owns per-user dotfiles and user packages — pick ONE owner per package, never both.
- Enable flakes once in nix.conf: `nix.settings.experimental-features =
  ["nix-command" "flakes"]`.
- Declarative-or-it-was-never-happened: an imperative tweak outside the config
  survives until the next rebuild that touches it.

## Rebuild commands
- `nixos-rebuild switch` — build + activate + set as boot default. The workhorse.
- `nixos-rebuild test` — activate now, boot config untouched (safe first try).
- `nixos-rebuild boot` — set next boot default without activating now.
- Remote hosts: `nixos-rebuild switch --target-host user@host
  --build-host user@host` builds and activates over SSH.

## Generations + GC
- Every switch creates a generation (system profile symlink under
  /nix/var/nix/profiles/system). List: `nix-env --list-generations -p
  /nix/var/nix/profiles/system`.
- Rollback: `nixos-rebuild switch --rollback`, or boot the old generation from
  the bootloader menu when a bad config bricks boot.
- GC: `nix-collect-garbage -d` reclaims store space; schedule it:
  `nix.gc = { automatic = true; options = "--delete-older-than 14d"; }`.
- Caution: GC deletes store paths an old generation still wants — after GC, an
  old generation rolls back only partially.

## Read-only store gotchas
- /nix/store is immutable and content-addressed: change an expression, rebuild —
  never write inside a store path.
- Packages are wrapped binaries (PATH, LD_LIBRARY_PATH, flags baked in). A
  runtime "missing library/tool" is usually the wrapper, not the install.
- `nix why-depends nixpkgs#foo nixpkgs#bar` answers "who pulls this in / why
  isn't it in my closure".
- Non-Nix ELF binaries need `programs.nix-ld` enabled.
- Move closures between machines with `nix copy --to`.

## One-offs (no install, no config)
- `nix search nixpkgs <term>` — find packages.
- `nix run nixpkgs#<tool> -- <args>` — run without installing.
- `nix shell nixpkgs#<tool>` — ephemeral shell with the tool on PATH.
- `nix profile install nixpkgs#<tool>` — user-scoped package, no root.

## Common failures
- Daemon lock: "waiting for lock on /nix/var/nix/daemon-socket/..." — another
  nix holds it; check `ps aux | grep nix`, kill the stale process, retry.
- Channels vs flakes: `nix-channel`/`nix-env -iA` is the old world; flakes use
  inputs and the flake in CWD unless you pass `--flake .#host`. Don't mix.
- PATH pollution: system packages + home-manager both prepending PATH — when
  two versions conflict, the first owner wins; move one package to the other
  config file.
- Post-upgrade breakage: pick the previous generation in the bootloader menu,
  `nixos-rebuild switch` back, then GC deliberately.