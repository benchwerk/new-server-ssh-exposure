# Replay (measurement R1)

Recorded SSH traffic from one VM-day is run offline through each defence, on identical input. Replay measures what a
defence **would have refused**. It cannot show how bots react to being refused; the live rounds measure that.

## Machine and pinned tools

`x86-laptop`, WSL2 Ubuntu 26.04 (x86_64). Workspace `/opt/bw-replay` (outside the repository).

| Tool | Source | sha256 |
| :-- | :-- | :-- |
| fail2ban 1.1.1 | `github.com/fail2ban/fail2ban/archive/refs/tags/1.1.1.tar.gz` | `4be0ea0488e32de260058462a44a040f0542cd26a9fb6fa6d2514f9dd8ec1609` |
| CrowdSec v1.8.1 (build 909b5157) | `github.com/crowdsecurity/crowdsec/releases/download/v1.8.1/crowdsec-release.tgz` | `ae64cdab8ee49534d6c36eab4ce40b5478842a4b4abfe83f7796aace569821eb` |
| CrowdSec hub | installed by CrowdSec's `test_env.sh`: collection `crowdsecurity/linux` 0.4, `sshd` 0.9; parser `sshd-logs` 3.1, `syslog-logs` 1.0; scenarios `ssh-bf` 0.3, `ssh-slow-bf` 0.4, `ssh-time-based-bf` 0.3, `ssh-refused-conn` 0.1, `ssh-cve-2024-6387` 0.2 | recorded by `cscli hub list -o json` per run |
| OpenSSH 10.2p1 source, read for the penalties simulator | `raw.githubusercontent.com/openssh/openssh-portable/V_10_2_P1/<file>` | `srclimit.c` `33d849f1f7af…`, `sshd.c` `0e2a003b7d8a…`, `monitor.c` `e25daaef4a4d…`, `sshd-session.c` `e5ceaf63494…`, `servconf.c` `e47fa4c2ed75…` |

## Files

| File | Does |
| :-- | :-- |
| `synth.py` | rebuilds OpenSSH 10.2 log lines from recorded events. Stand-in IPs are from 100.64.0.0/10, one table in sorted hash order (collision-free, deterministic); CrowdSec whitelists private ranges by default, so these are not private. Stand-in pids per session |
| `pseudo_raw.py` | runs briefly on a VM and exports its real sshd journal for a window: IPs replaced by the recorder's hash, usernames bucketed, own sessions dropped. Used only for the fidelity check |
| `replay.py compare` | the same tool on rebuilt and on real lines: banned sources and refused sessions must agree |
| `replay.py scoreboard` | one VM-day through every defence: no defence, fail2ban `normal` and `aggressive` on defaults, fail2ban with a 4 h ban (like-for-like with CrowdSec), CrowdSec defaults, and the penalties simulator |
| `penalties.py` | **simulator** of OpenSSH 10.2p1 `PerSourcePenalties` (specification in its docstring, from the source above); `validate` compares it with sshd's own decisions in the live round L1 |
| `test_penalties.py` | seven cases worked out by hand from `srclimit.c` |

## How each defence is replayed

- **fail2ban**: its own `Filter` with `filter.d/sshd.conf` (read as in fail2ban's own sample tests), its own
  FailManager, and the log time injected with `MyTime.setTime`. It processes one line at a time, so a ban takes effect
  exactly when fail2ban raises it. While a source is banned its lines are withheld (a real ban blocks them) and its new
  sessions count as refused.
- **CrowdSec**: its own replay mode (`-dsn file://… -type syslog -no-api`), with alerts dated by log time and the
  default 4 h ban from `profiles.yaml`. Bans are enforced sequentially: confirm the earliest new alert, withhold that
  source for 4 h, replay again. Each ban depends only on earlier traffic, as it would live. A fixed-point iteration was
  tried first and oscillates; see `editorial_log.md`.
- **PerSourcePenalties**: simulator, whole-second timeline. A penalty is added when a session ends; a new connection is
  refused while the source's entry is active and unexpired.

## Checks

- Fidelity: `compare` on the full day 2026-10-01 for both VMs. A defence is published only where rebuilt and real
  lines agree.
- Determinism: every scoreboard is run 5 times and must be byte-identical (sha256 recorded).
- Simulator: `test_penalties.py`, then `penalties.validate` on L1 (sshd's own `drop connection … penalty` decisions).
