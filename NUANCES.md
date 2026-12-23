# Nuances: what the numbers show, and what they do not

Two small cloud VMs (Oracle Cloud E2.1.Micro, 1 GB, Frankfurt, IPv4) with key-only SSH recorded connections from
strangers, round by round, from 2026-09-29 to 2026-12-23. Values come from the `results/findings_*.json` file named in
the section, a few details of the runs from [`editorial_log.md`](editorial_log.md); "median day" means the median over
VM-days, with the range in brackets. "Session" = a connection sshd accepted and logged. "Login attempt" = a session that
named a user or tried to authenticate. The study's own logins are excluded everywhere.

## 0. Three limits that apply to every section

1. **Two addresses, one provider, one region, one autumn.** The results describe these servers. They are not internet
   averages, and other providers' address ranges may be scanned more or less.
2. **The two VMs are not equal.** With identical settings, `oci-micro-b` got 37% more sessions than `oci-micro-a` on the
   median day (range −9% to +69%, 7 days). A live difference smaller than that says nothing about a defence. The live
   rounds therefore swap the VMs halfway. **At the end of the study the gap was much larger**: 161% on the median of
   three days, up to 227%. The rule for counting a difference uses the first week only, so results that just pass it are
   uncertain.
3. **Nobody got in, and nobody could have by guessing.** Password login was off all the time. The defences change how
   much noise and unauthenticated contact a server carries, not whether a password guess succeeds.

## 1. Time to first contact (`findings_m1.json`)

31 fresh public addresses, each watched until all three contacts had happened:

| First … from a stranger | Median | Fastest | Slowest |
| :-- | --: | --: | --: |
| packet to port 22 | **52.5 s** (95% CI 25–129 s) | 0.3 s | 8.7 min |
| SSH session | 7.4 min | 0.5 s | 48.3 min |
| login attempt | **24.5 min** (95% CI 12–51 min) | 5.1 s | 133 min |

- **"New" means new to the VM, not to the internet.** Cloud addresses are reused. A first packet after 0.3 s is probably
  meant for an earlier holder. Without the 3 addresses contacted within 10 s the median is 61.6 s, so the conclusion
  holds.
- All 31 addresses were tried within 18 hours, in one region. The confidence intervals cover at least 95%.

## 2. Ban tools on identical traffic (`findings_r1.json`)

One week of traffic (2 VMs × 7 days, median 1,079 sessions from 121.5 sources per VM-day) replayed through each tool:

| Tool | Sessions refused, median day | Range | Pre-login time refused | Sources never banned | Bans per day |
| :-- | --: | --: | --: | --: | --: |
| fail2ban, defaults | **17.6%** | 2.8%–36.4% | 14.0% | 95.6% | 14.5 |
| fail2ban, `aggressive` mode | **44.6%** | 13.0%–64.9% | 39.6% | 90.9% | 105.5 |
| fail2ban, 4 h ban like CrowdSec | **30.5%** | 5.2%–52.6% | 19.0% | 95.6% | 6.0 |
| CrowdSec, defaults, not enrolled | **27.1%** | 1.3%–55.3% | 27.0% | 95.9% | 5.0 |
| sshd `PerSourcePenalties`, defaults (simulator) | **0.0%** | 0.0%–0.0% | 0.0% | 100.0% | – |

- **Most sources stay under the limit.** On the median day 95.6% of sources never trigger fail2ban's defaults.
- **Ban length explains the gap to CrowdSec.** Defaults compare a 10-minute ban with a 4-hour ban. With 4 hours,
  fail2ban refuses 30.5%, CrowdSec 27.1%. "CrowdSec blocks more than fail2ban" holds only for the defaults.
- **CrowdSec ran without its shared blocklist**, its main selling point, because enrolment sends attacker addresses to a
  third party. The result covers its local detection only.
- **A replay cannot show how bots react.** It counts what would have been refused if the bots had behaved the same.
- The day-to-day range is wide, so a single day proves little.

### How far the replay can be trusted (`findings_r1.json`, `findings_l2.json`)

On six VM-days the real log lines were replayed next to the rebuilt ones. The same sources were banned every time.
CrowdSec refused the same sessions on all six; fail2ban on five, with a gap of 0.8% on the sixth.

The replay was checked against the bans of the running tools, 4 days per row:

| VM and phase | Tool | Bans live | Bans replayed | Same ban (±60 s) | Same sources |
| :-- | :-- | --: | --: | --: | --: |
| `oci-micro-a`, 1 | fail2ban | 122 | 125 | 76 | 62 of 73 |
| `oci-micro-b`, 2 | fail2ban | 120 | 120 | 120 | 69 of 69 |
| `oci-micro-b`, 1 | crowdsec | 39 | 35 | 35 | 33 of 33 |
| `oci-micro-a`, 2 | crowdsec | 25 | 20 | 20 | 19 of 19 |

**One mismatch is unexplained:** fail2ban on `oci-micro-a` in phase 1. The total is close, but many bans fall at other
times. The original log had expired before the mismatch was found.

## 3. sshd's own penalties (`findings_l1.json`)

- **They did nothing in the replayed week, and that is not a bug.** A source is refused only after more than 15 s of
  penalties, and most bot sessions earn 1 s. On the unprotected VM in the following round, the simulator would have
  refused sessions on 4 of 8 days, when single sources sent large bursts.
- **The simulator matches sshd**: on the 6 days on which sshd logged every refusal, all 17 refusals agree. That is a
  small number of events.
- **Live effect not shown.** Pre-login time was −28% on the median day with penalties on (range −53% to +62%), but two
  VMs with the same settings already differed by up to 172%.
- The baseline of all other rounds has penalties **off**, unlike the OpenSSH default, so that no defence shapes the
  recorded traffic.

## 4. What the ban tools cost (`findings_l2.json`)

| | fail2ban 1.1.1 | CrowdSec 1.8.1 + firewall bouncer |
| :-- | --: | --: |
| Memory, median day | **23 MB** | **193 MB** (×8.3) |
| CPU per day | 71 s | 89 s |
| Bans per day | 30.5 | 7.0 |

- MB here means MiB. Memory is the service's cgroup value and includes file cache, so it is an upper bound.
- **Fewer bans is not worse:** CrowdSec bans last 24 times as long.

## 5. Moving SSH to another port (`findings_l3.json`, `findings_l4.json`)

- **Sessions from strangers fell from 1,194 a day to 0** on all 8 VM-days (4 per VM).
- **It hides, it does not protect.** Nobody touched port 47613 in about 115 h per VM. In the next round a sweep found it
  on both VMs on the same day (2026-11-14), 13 days after it first opened on `oci-micro-a`. After that, a handful of
  sessions reached sshd.
- **Port 22 keeps being scanned** while closed: 1,238 packets on the median day, −33% against the open VM on the same
  day (range −61% to +62%). That does not count as an effect: the two identical VMs differed by up to 43% in the first
  week.
- One port number was tested. A popular alternative such as 2222 may be found sooner; this was not measured.

## 6. Tarpit on port 22 (`findings_l4.json`)

- endlessh-go held 6,709 connections for a **median of 15.0 s**; 94% were gone within a minute, 3.7% stayed longer than
  5 minutes (longest 66 min).
- **It probably attracts traffic.** Packets to port 22 were +56% on the median day against a closed port 22 (range 0% to
  +174%). 7 of 8 days point the same way with the VMs swapped halfway. The median is above the largest same-day
  difference between the two identical VMs in the first week (43%), although one single day showed no difference. At the
  end of the study the same two VMs differed by up to 144%, so the size of the effect is uncertain; what supports it is
  that the direction held after the swap.
- **Whether it protects the real sshd could not be tested.** With sshd on another port only 8 (tarpit) and 7 (no tarpit)
  sessions reached it in 8 days each.
- Cost: 11 MiB and 14 CPU seconds a day.

## 7. Modern-only algorithms (`findings_l5.json`)

- **Bots support modern crypto.** On the median day 1.7% of sessions failed the key exchange, against 0.8% with the
  defaults.
- **The pooled value (3.5%) is dominated by one source.** Its bursts of 64 failed sessions on each of two days are 128
  of the 253 failures and explain the highest day (14.1%).
- The OpenSSH 10.2 defaults are already modern. On an older system the difference may be larger; this was not measured.
- Session counts are not compared: port 22 on one VM had been closed for the 12 days before.

## 8. Cloud firewall allowlist (`findings_l6.json`)

- **0 sessions and 0 packets from strangers in 3 days**; the open VM got 1,946 sessions, 1,461 of them with a login
  attempt.
- **Zero is what the rule guarantees.** The result confirms that the rule works; it is not a statistical finding.
- **It locked out one of its two allowed users.** The laptop's home address changed during the round and the laptop
  could no longer reach the VM. The minute-by-minute logins from the second allowed address were not affected. With an
  allowlist, a fixed address or a second way in is needed.
- Packets dropped by the cloud firewall could not be counted (flow logs are not available on the free tier).

## 9. Did any defence lock out a legitimate user? (`findings_logins.json`)

- An automated login ran every minute on both VMs. **1 of 152,612 failed**, in the first week, before any defence was
  added: sshd's own limit for unauthenticated connections was used up by one source.
- **The cloud allowlist did lock one out**: the study's laptop, after its home address changed (§8).
- **This does not show that the ban tools never ban real users.** The address of these logins was exempt in every tool.

## 10. Detection (`findings_d.json`)

- **auditd reported 30 of 30 planned events**, median 22 ms, slowest 174 ms (adding a user). The rules were written for
  exactly these six event types; other changes would not be reported.
- The time ends when the line is in the local log. Sending an alert to a person is not included, and an attacker with
  root can delete the local log.
- **AIDE is a scheduled check, so its delay is mostly the schedule** (hourly here). A check took 12 min on this small
  VM. In the 3 cases marked `null` a path was already in an earlier report, so no detection time can be given. Reading a
  file and a blocked outgoing connection are invisible to it by design.
- Four test changes stayed in place about 4 h longer than planned because of a bug in the test script. This does not
  affect the auditd times.

## 11. Rebuild instead of repair (`findings_x.json`)

- **Median 5.8 min** from "terminate" to a hardened, recording VM (5.1–6.8 min, 5 rebuilds). One further rebuild
  **failed** because of a bug in the setup script; it is counted as failed, not averaged in.
- **124 s of that is the web form** (74–178 s), filled in by an AI agent through a browser, including form trouble in
  three of the five. Without the form the median is 3.8 min (3.7–3.9 min). The hardening itself takes 27 s.
- The method changed before the first rebuild: the script is pushed over SSH as soon as SSH answers instead of running
  from cloud-init. **For about 27 s the VM is reachable with the image's own settings.**
- Only a bare server is rebuilt. Restoring data or an application is not included.
- The new VMs used a newer Ubuntu 26.04 image (2026.11.05) than the study (2026.08.17).

## 12. The traffic changed during the study (`findings_l0p.json`)

The first week's setup, repeated for 3 days at the end:

| VM | Per day | Start, 7 days | End, 3 days | Change | Outside the start range |
| :-- | :-- | --: | --: | --: | :-- |
| `oci-micro-a` | sessions | 1,007 (763–1,266) | 644 (591–1,042) | ×0.64 | yes |
| `oci-micro-a` | sources | 120 (105–130) | 125 (94–138) | ×1.04 | no |
| `oci-micro-a` | login attempts | 853 (592–1,101) | 518 (455–887) | ×0.61 | yes |
| `oci-micro-b` | sessions | 1,286 (934–1,700) | 1,684 (717–1,935) | ×1.31 | no |
| `oci-micro-b` | sources | 122 (113–136) | 345 (342–377) | ×2.83 | yes |
| `oci-micro-b` | login attempts | 1,139 (786–1,534) | 1,518 (563–1,684) | ×1.33 | no |

- **The gap between the VMs grew**: `oci-micro-b` got 161% more sessions on the median day (range −31% to +227%), after
  37% in the first week.
- **The VMs moved in opposite directions.** Numbers from different rounds must not be compared with each other; every
  comparison above uses the same days.
- The cause was not measured. Three days are few.

## 13. Not measured

IPv6 · other providers and regions · password logins · WireGuard (planned as an option with the allowlist) · CrowdSec
with its shared blocklist · osquery (planned only if it fitted in 1 GB) · an independent packet count from flow logs ·
exploits against sshd itself. An allowlist is the only tested measure that removes contact with sshd completely.
