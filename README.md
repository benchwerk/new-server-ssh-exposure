# What reaches a new server's SSH port, and what each defence changes

How long until strangers knock on a new server's SSH port, and which of the usual defences makes a difference? Two small
cloud VMs with key-only SSH recorded connections over twelve weeks while one defence at a time was switched on. This
repository holds the recorder, the setup scripts, the recorded events of every round with source addresses hashed, the
analysis, the prediction written before the first run, and a dated log of every problem and correction.

**Video:** on the benchwerk YouTube channel, [@benchwerkdev](https://www.youtube.com/@benchwerkdev).

## Findings

| Question | Measured |
| :-- | :-- |
| How long until the first packet hits port 22? | median **52.5 s** on 31 fresh addresses; first login attempt after 24.5 min |
| How much arrives without any defence? | median **1,079 SSH sessions** per server and day |
| What does fail2ban refuse on its defaults? | **17.6%** of sessions (`aggressive` mode 44.6%); 95.6% of sources never reach its limit |
| And CrowdSec, without its shared blocklist? | **27.1%**; fail2ban with the same 4-hour ban: 30.5% |
| And sshd's built-in `PerSourcePenalties`? | **0%** in the same week (simulator checked against sshd); up to 15% on days with large bursts in the next round |
| What do the ban tools cost? | fail2ban 23 MiB of memory, CrowdSec with its firewall bouncer 193 MiB |
| Does moving SSH to a high port help? | sessions a day: 1,194 → **0** on all 8 VM-days (4 per VM); a scan found the port in the following round |
| Does a tarpit on port 22 hold bots? | median **15.0 s** |
| Do modern-only algorithms shut bots out? | hardly: **1.7%** of sessions fail, 0.8% with the defaults |
| What passes a cloud firewall allowlist? | **0** sessions in 3 days, 1,946 on the open VM |
| Does auditd notice a change? | **30 of 30** test events, within 0.174 s |
| How long does a rebuild take? | median **5.8 min** from terminating the VM to a hardened new one (5 of 6 rebuilds; 1 failed) |

- **No bot could log in by guessing**, because password login was off all the time. The defences change noise and
  exposure, not whether a password guess works.
- **These are two servers at one provider in one region.** With identical settings one VM already got 37% more sessions
  than the other on the median day in the first week, and 161% more at the end. [`NUANCES.md`](NUANCES.md) says what
  each number does not show.
- **Several predictions were wrong.** They were written before the first run and are published with the outcome:
  [`prediction.md`](prediction.md). 1 of 152,612 automated logins from an exempt address failed, with no defence added.
  The cloud allowlist locked out the study's own laptop when its home address changed.

## What is here

| Path | Contents |
| :-- | :-- |
| [`methodology.md`](methodology.md) | rounds, setup, metrics, rules for counting a difference, privacy |
| [`prediction.md`](prediction.md) | written before the first run; outcome added afterwards |
| [`NUANCES.md`](NUANCES.md) | the limits of every result, each value traced to its findings file |
| [`editorial_log.md`](editorial_log.md) | dated record of every round, defect and correction |
| [`bench/`](bench/) | the recorder `exposure.py`, server scripts (`server/`), replay (`replay/`), controller jobs (`controller/`), rebuild timing |
| [`analysis/`](analysis/) | one script per round; Python standard library only |
| [`results/`](results/) | one folder per VM and round: `events.jsonl`, `stats.jsonl` (one line per minute), `env/` (configuration snapshots), `run.json` (window and hashes of the recorded files), `SHA256SUMS` for added files; and one `findings_*.json` per round |

The files in `bench/` are published as they ran. Their comments mention working notes (`*_plan.md`) and a
`results/_live/` staging folder that are not part of this repository.

## Check the numbers

Python 3.10 or later, no packages. The scripts write into `results/`, so run them on a copy. From the repository root:

```bash
git checkout-index -a --prefix=/tmp/check/ && cd /tmp/check
for s in m1_first_contact r1_scoreboard l1_penalties l2_ban_tools l3_port_change l4_tarpit l5_algorithms \
         l6_allowlist l0p_drift logins d_detection x_rebuild; do python3 analysis/$s.py . > /dev/null; done
```

Every `findings_*.json` comes out byte for byte the same. `r1_scoreboard.py` must run before `l1_penalties.py`.
`analysis/l2_replay_live.py` repeats the replay itself and needs the tools listed in
[`bench/replay/README.md`](bench/replay/README.md).

## Measure your own server

`bench/exposure.py` needs Python 3 and an Ubuntu 26.04 server with key-only SSH access. **It changes the server's sshd
and firewall configuration**, with an automatic rollback after three minutes unless a new login confirms it. Use a
server you can afford to lose, and read `bench/server/setup.sh` first: its outbound allowlist contains Oracle Cloud's
Frankfurt ranges. Run `python3 bench/exposure.py --help` for the commands. Your numbers will differ: they measure your
address.

## Licence

Code (`bench/`, `analysis/`): [MIT](LICENSE). Data and documents: [CC BY 4.0](LICENSE-DATA). Please link back to this
repository if you use the numbers.
