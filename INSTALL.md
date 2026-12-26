# Installing TFPS

One line, on the machine that runs your SIP service:

```sh
curl -fsSL https://raw.githubusercontent.com/connexcs/tfps/master/docs/install.sh | sh
```

It asks for `sudo` if you are not root. Two minutes later `tfps` is running as a systemd
service, watching port 5060, and `tfps_ctl status` tells you what it has seen. Run the
same line again to upgrade. It never touches an existing `/etc/tfps/config.json`.

## What it needs

| requirement | why |
|---|---|
| Linux, x86_64 | the prebuilt binaries are static musl x86_64; other architectures build from source |
| kernel **5.15 or newer with BTF** (`/sys/kernel/btf/vmlinux` exists) | the XDP program is compiled against the running kernel |
| systemd | TFPS ships as a unit |
| root | it installs into `/usr/local`, `/etc/tfps` and `/etc/systemd/system` |
| `curl` | to fetch the release |
| `clang`, `bpftool` and the libbpf headers (`libbpf-dev` / `libbpf-devel`) | to compile the XDP program; **installed for you** on Debian, Ubuntu and Fedora when missing |

Tested on Debian 12, Debian 13 and Ubuntu 24.04. Anything else with the kernel and systemd above
should work; the installer says exactly what is missing when it is not.

The daemon does not bind a UDP port, so your softswitch keeps its socket on 5060 and never
notices. Nothing in the installer changes your SIP service, your firewall or your routes.

## What the one line does

1. **Checks the host**: Linux, x86_64, root, systemd, kernel and BTF. It stops with a plain
   message when one is missing, before changing anything.
2. **Installs `clang`, `bpftool` and the libbpf headers** when they are not there, through `apt-get` or `dnf`.
3. **Gets the binaries**, from the first of these that applies:
   - `TFPS_TARBALL` — a release tarball you already have (see below);
   - the repository, when you run `packaging/install.sh` from a checkout (the one-liner
     never does this, whatever directory you run it in);
   - the **latest GitHub release**, checked against its published SHA-256;
   - the **source** (the tip of `master`), built on the spot — only when there is no release,
     you set `TFPS_ALLOW_SOURCE=1`, and the host has memory to spare, because a Rust build
     on a small box can starve the SIP service the tool exists to protect.

   If the release cannot be downloaded for any reason other than not existing, the
   installer stops; it does not fall back to another source.
4. **Compiles the XDP program** against this kernel's BTF, into
   `/usr/local/lib/tfps/tfps_xdp.o`.
5. **Installs** `tfps` and `tfps_ctl` into `/usr/local/bin`, the unit into
   `/etc/systemd/system/tfps.service`, and a starting `/etc/tfps/config.json` **only if
   there is none**.
6. **Starts** the service (a restart on upgrade, so the new binary is the one running) and
   prints where it came from.

The whole script is [`packaging/install.sh`](packaging/install.sh). The URL above serves a
short bootstrap that fetches it and runs it as root, so that reading one file tells you
everything the one-liner does.

**What the checksum covers.** It detects a corrupted or truncated download. It is published
in the same release as the tarball, so it does not protect against a tampered release:
whoever can replace one can replace the other. Releases are not signed. If you need more,
obtain the SHA-256 through a channel you trust and pass it as `TFPS_SHA256`; the installer
then refuses a release or tarball that does not match it.

## Right after installing

```sh
journalctl -u tfps -f      # watch it decide, live
tfps_ctl status            # what it has learned, what is blocked
```

The first lines in the journal are the startup report: the interface it chose, the ports it
watches, the exemptions it applied (your host's own addresses are always among them) and
whether enforcement is **ACTIVE**. If the report says enforcement is INACTIVE, the unit's
capabilities did not suffice on this kernel; `packaging/tfps.service` explains which ones
and why.

To **observe without blocking** for the first days, give the daemon `--no-enforce` through a
systemd drop-in rather than editing the unit the installer will overwrite on upgrade:

```sh
systemctl edit tfps
```

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/tfps --no-enforce
```

Every verdict is still printed, as `WOULD BLOCK`, so you can read what it would have done.
Remove the drop-in to enforce.

Configuration lives in `/etc/tfps/config.json`; every field is optional and the README's
"Configuration" section describes each one. Restart after editing: `systemctl restart tfps`.
A file that cannot be parsed (a trailing comma, a misspelt key) stops the daemon from starting,
so check `systemctl status tfps` after the restart: nothing is blocked until it is fixed.

The **optional JSON API** (blocks and their reasons over HTTP, plus Prometheus metrics) is
installed as `tfps-api.service` but not enabled. Set `"http": {"enabled": true}` in the
configuration, then `systemctl enable --now tfps-api`; it listens on `127.0.0.1:9060`. It
reads the `http` section only when it starts, so after editing that section (including to
turn the API off) run `systemctl restart tfps-api`: restarting `tfps` does not restart it.
It reads blocks from the map the running daemon publishes in `/run/tfps/state.json`, so
after upgrading from a version without that file, restart `tfps` too. For machine clients,
set `token_file` (owner-readable only); to listen beyond loopback, set `allow_remote`, and
`token_file` as well if `allow_unban` is on.

**Webhooks** (`"hooks": ["https://…"]`, README "Webhooks") are sent by the same
`tfps-api.service`, which runs for them even with the API off: set them, then
`systemctl enable --now tfps-api` (or `systemctl restart tfps-api` after editing them).
Read the README's "JSON API" section, its security model in particular, before exposing it.

**HEP input** (SIP over TLS and WebSocket mirrored from OpenSIPS on the same host, README
"TLS and WebSocket via HEP") is read by the daemon itself: set `"hep": {"enabled": true}`,
add the TLS / WSS ports (for example `5061`, `443`) to `ports`, then `systemctl restart tfps`.
It listens on `127.0.0.1:9061` and accepts only `127.0.0.1` unless `allow_from` says otherwise.

## Pinning a version

```sh
curl -fsSL https://raw.githubusercontent.com/connexcs/tfps/<tag>/docs/install.sh | TFPS_VERSION=<tag> sh
```

`TFPS_VERSION` is a tag from the [releases page](https://github.com/connexcs/tfps/releases).
The default is `latest`. A tag pins the installer script as well as the binaries; `latest`
runs the script from `master`.

Put the tag in the URL as well, as above. The script at that URL is the first thing that
runs, and it is what reads `TFPS_VERSION`: taken from `master` it is whatever `master` holds
that day, taken from the tag it cannot change. Tags up to v0.3.5 have no such script; for
those see the message the installer prints.

Tags up to v0.3.5 cannot be pinned this way: the installer in them downloads from the
upstream project, so the one-liner refuses it. Install those by URL instead:

```sh
curl -fsSL https://raw.githubusercontent.com/connexcs/tfps/master/docs/install.sh | TFPS_TARBALL=https://github.com/connexcs/tfps/releases/download/v0.3.5/tfps-x86_64-linux-musl.tar.gz sh
```

## Installing from a tarball you already have

For hosts without Internet access, or when you build on one machine and install on many:

```sh
curl -fsSL https://raw.githubusercontent.com/connexcs/tfps/master/docs/install.sh | TFPS_TARBALL=/root/tfps-x86_64-linux-musl.tar.gz sh
```

`TFPS_TARBALL` may also be an `https://` URL (`http://` is refused). A URL needs a checksum:
set `TFPS_SHA256` to the tarball's SHA-256, or the installer fetches `<URL>.sha256` and
stops if there is none. For a local file, `TFPS_SHA256` is optional and checked when set.
The tarball is the release artefact,
`tfps-x86_64-linux-musl.tar.gz`, with this layout:

```
tfps-x86_64-linux-musl/
  tfps  tfps_ctl
  ebpf/tfps_xdp.c
  packaging/tfps.service  config.example.json  install.sh
```

To build one yourself, see "Building" in the README, then package the same layout. The
release workflow in [`.github/workflows/release.yml`](.github/workflows/release.yml) does
exactly that and is the reference.

## From a checkout

```sh
git clone https://github.com/connexcs/tfps.git
cd tfps
sudo ./packaging/install.sh
```

If the static binaries are already built (`cargo build --release --target
x86_64-unknown-linux-musl`), they are installed as they are; otherwise the script builds
them first, which needs `musl-tools` (or the zig alternative in the README) and a Rust
toolchain. When no toolchain is installed it fetches a temporary one into the script's own
temp directory and removes it afterwards.

The checkout must belong to root or to the user running `sudo`, and must not be writable by
its group or by everyone, or the script refuses it. Where the default umask is `002`, a
fresh clone is group-writable: run `chmod -R go-w .` in it first.

## Upgrading

Run the one line again. Binaries, XDP object and units are replaced (a running `tfps-api` is restarted too); the configuration and
the database in `/var/lib/tfps` are kept. The service is restarted, so the new binary is the
one running, and the learned state and audit log survive the restart. Learned state is only
discarded on an incompatible schema change, which the daemon announces at startup; the audit
log survives even that.

## Uninstalling

```sh
systemctl disable --now tfps tfps-api
rm -f /etc/systemd/system/tfps.service /etc/systemd/system/tfps-api.service
rm -f /usr/local/bin/tfps /usr/local/bin/tfps_ctl
rm -rf /usr/local/lib/tfps
systemctl daemon-reload
```

Keep or remove the state and configuration as you prefer:

```sh
rm -rf /var/lib/tfps /etc/tfps
```

Stopping the service removes the XDP program from the interface, so no block outlives it. The
exception is a server set to enforce through another product's map (`drop_map` in the
configuration): blocks already written there stay in that map, and that product keeps dropping
them, until each one's expiry (for ever for one with none). Lift them first, while the service
is still running, with `tfps_ctl unban <ip>...`; `--all` would also lift that product's own.

## When something is off

- **`no /sys/kernel/btf/vmlinux`** — the kernel was built without BTF or is older than
  5.15. Distribution kernels from Debian 11, Ubuntu 22.04 and later have it.
- **`bpftool` cannot be installed on Ubuntu** — it lives in `linux-tools-$(uname -r)`; the
  installer asks for that package, which exists for every Ubuntu kernel but may lag a few
  days behind a brand-new one. `apt update` and retry, or install `bpftool` from the
  nearest kernel version.
- **enforcement INACTIVE in the startup report** — the daemon is running and observing but
  could not attach XDP. On some kernels `CAP_SYS_ADMIN` is required to load BPF; the unit
  grants it and says why. Check `journalctl -u tfps -b` for the exact error.
- **the service restarts every few seconds with `invalid configuration, not starting`**: the
  line in `journalctl -u tfps` names the file, the line and the column. Fix it and the next
  restart succeeds. Earlier versions started with the defaults instead, without your
  `ignoreip`.
- **`only N MB of memory is available`** — a source build was asked for (a checkout without
  binaries, or `TFPS_ALLOW_SOURCE=1`) and there is not enough memory for it. Build on
  another machine and use `TFPS_TARBALL`, or set `TFPS_FORCE_BUILD=1` if you accept the risk
  to whatever else runs there. `TFPS_FORCE_BUILD` only skips this memory check; it does not
  allow the source fallback by itself.
- **Checksum mismatch** — the download did not match the SHA-256 published with the
  release, or the `TFPS_SHA256` you gave. Nothing was installed. Run again; if it repeats,
  the download is being corrupted or altered on the way, or the expected value is wrong.

## Disclaimer

TFPS cannot catch every possible type of fraud; it sees SIP on the wire only. Behavioural
detection is experimental and report-only by default (source-level XDP blocking is opt-in
with `--enforce-behavioural`). Use it at your own risk, validate it on
your traffic, and do not treat it as a substitute for a security audit or financial
controls. The software is provided **AS IS**, under Apache-2.0, without warranty.
