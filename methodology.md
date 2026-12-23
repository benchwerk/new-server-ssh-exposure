# Methodology: what reaches a new server's SSH port

## The question

How long does it take until strangers contact a new server's SSH port, how much arrives, and what does each common
defence change?

## Setup

| Machine | Role |
| :-- | :-- |
| `oci-micro-a`, `oci-micro-b` | the measured servers: Oracle Cloud VM.Standard.E2.1.Micro (1 GB), Frankfurt, IPv4, Ubuntu 26.04, OpenSSH 10.2p1 |
| `arm-vps` | controller: one real key login per VM and minute, daily copy of the data |
| `x86-laptop` | control and analysis; replay under WSL2 |

**sshd in every round, unless the round changes it:** the distribution's defaults plus key-only login, no root login,
`LogLevel VERBOSE` and **`PerSourcePenalties no`**. The last one departs from the OpenSSH default on purpose: otherwise
a defence would shape the recorded traffic. Round L1 measures it.

**Network:** port 22 open to everyone. Outbound traffic is limited to a short allowlist, so that a compromised VM could
not attack others. No attack traffic was generated; the study only recorded what arrived.

**Recorder:** `bench/exposure.py` reads the system journal (sshd and a firewall log of new connections) and writes one
event per line. It refuses to run if a safety or configuration check fails. Its version is in every `run.json`.

## Rounds

"Swap" means the two VMs exchanged roles halfway, so that each setting ran on each address. The day of a change is
excluded.

| Id | Question | Analysed days (UTC, 2026) | Settings compared | Findings |
| :-- | :-- | :-- | :-- | :-- |
| M1 | time to first contact on fresh public addresses | 09-29 to 09-30 | – | `findings_m1.json` |
| L0 | traffic without a defence, both VMs identical | 10-01 to 10-07 | none (A/A) | `findings_r1.json` |
| R1 | replay of the L0 traffic through each ban tool | L0 days | fail2ban (3 configurations), CrowdSec, penalties simulator | `findings_r1.json` |
| L1 | sshd's `PerSourcePenalties` | 10-09 to 10-12, 10-14 to 10-17 | default / off, swap | `findings_l1.json` |
| L2 | ban tools running live | 10-22 to 10-25, 10-27 to 10-30 | fail2ban / CrowdSec, swap | `findings_l2.json` |
| L3 | another port | 11-02 to 11-05, 11-07 to 11-10 | port 47613 / port 22, swap | `findings_l3.json` |
| L4 | tarpit on port 22 | 11-12 to 11-15, 11-18 to 11-21 | tarpit / closed port 22, sshd on 47613 in both, swap | `findings_l4.json` |
| L5 | modern-only algorithms | 11-30 to 12-03, 12-06 to 12-09 | modern-only / defaults, swap | `findings_l5.json` |
| L6 | cloud firewall allowlist | 12-14 to 12-16 | allowlist / open, no swap | `findings_l6.json` |
| D | time to detect a change | 12-17 to 12-18 | auditd, AIDE | `findings_d.json` |
| L0′ | repeat of L0: did the traffic change? | 12-19 to 12-21 | none | `findings_l0p.json` |
| X | terminate a VM and rebuild it | 12-23 | – | `findings_x.json` |

Rounds L4 and L5 ran one day longer in their first phase; those days are listed separately and not used in the medians.
The published recordings cover each round with its setup days. The days between rounds were not analysed and are not
published; each `run.json` gives the exact window.

## What is counted

- **SYN**: a new TCP connection attempt to a measured port, seen by the firewall before sshd.
- **Session**: a connection sshd accepted ("Connection from ..."). A refused connection opens no session.
- **Login attempt**: a session that named a user or tried to authenticate.
- **Source**: a distinct source address, stored as a keyed hash.
- **Own traffic** is excluded: the study's addresses, and every source that logged in successfully.

## When a difference counts

Medians over days are reported with minimum and maximum. In live rounds the two settings are compared **on the same
day**. A difference counts as an effect only if it is larger than the same-day differences between the two identical VMs
in L0. The two VMs drifted further apart by the end of the study (L0′), so this yardstick may be too small for later
rounds. Rounds are not compared with each other, because the traffic changes over time (L0′).

**Ban tools are compared by replay**, because two servers never get the same traffic. The recorded sessions of each
VM-day were turned back into log lines and fed to the real fail2ban 1.1.1 and CrowdSec v1.8.1; sessions from a source
that would have been banned count as refused. Each replay ran five times with byte-identical output. It was checked
twice: against the real log lines on six VM-days (same banned sources every time; fail2ban's refused sessions differed
slightly on one day), and against the live bans in L2. CrowdSec alerts count as bans only if CrowdSec's default profile
would ban on them. Only `PerSourcePenalties` is a simulator, written from the OpenSSH 10.2p1 source and checked against
sshd's own decisions in L1. Details: [`bench/replay/README.md`](bench/replay/README.md), written early in the study;
where it differs, this file is current.

## What the setup favours

- **No password login:** the study says nothing about servers that allow passwords, where a guess can succeed.
- **CrowdSec without its shared blocklist**, which would send attacker addresses to a third party.
- **Default settings:** every tool runs as it installs, plus one fail2ban configuration with CrowdSec's 4-hour ban.
- **One high port, one tarpit configuration, one set of audit rules.** Others may behave differently.

## Privacy

Source addresses are replaced with a keyed hash (HMAC-SHA256) before the recorder writes anything. The VMs' own system
logs held raw addresses for a few days; they are not published and were deleted with the VMs. The key is not published.
User names outside a short list of generic names are stored as "other". Passwords were never offered or logged. Some
scanners repeat the address they are contacting in their greeting; in the published files it was replaced by `<vm-ip>`
after the runs.

## Not measured

IPv6, other providers and regions, password logins, WireGuard, CrowdSec's shared blocklist, osquery, packets dropped by
the cloud firewall, and exploits against sshd.
