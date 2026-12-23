# Prediction: new-server-ssh-exposure

Written 2026-09-29, **before any run**. Nothing here is a measurement. The expected numbers come from published prior
work and from judgement, and they are published alongside the outcome whether they turn out right or wrong. Measurement
ids (M1, L0, R1, ...) are defined in [`methodology.md`](methodology.md). Scope for every line: two OCI E2.1.Micro VMs,
Frankfurt, IPv4, key-only SSH, one study period in autumn 2026.

## Hypothesis

On a key-only server, bots never get in, so the defences decide how much **noise, cost and pre-auth exposure** the
server carries. Most scanning sources make only a few attempts, stay below the thresholds of fail2ban and CrowdSec, and
never come back. So ban-based tools refuse only a minority of sessions. Moving the port cuts the volume reaching sshd
far more than fail2ban does. A tarpit on :22 changes nothing for the real sshd. Only removing public exposure (an
allowlist or WireGuard) addresses a pre-auth hole in sshd itself.

## Expected numbers

| Id | Quantity | Prediction | Falsified if |
| :-- | :-- | :-- | :-- |
| M1 | median time from IP assignment to first SYN on :22 (n ≥ 30 IPs) | **under 5 min** (range of IPs: seconds to ~1 h) | median above 30 min |
| M1 | median time to first auth attempt | **under 1 h** | median above 6 h |
| M1 | share of IPs with first contact within 24 h | **100%** | any IP censored at 24 h |
| L0 | sshd sessions per VM per day, unshaped baseline | **500–5,000** | outside that range |
| L0 | distinct sources per VM per day | **100–1,000** | outside that range |
| L0 | same-day difference between the two VMs (A/A) | within **±30%** on most days | typical difference above 50% (live rounds cannot resolve effects) |
| R1 | share of sources that never reach fail2ban's default threshold (5 failures in 10 min) | **≥ 70%** | below 50% |
| R1 | share of sessions fail2ban defaults would have refused | **20–50%** | above 70% |
| R1 | fail2ban `aggressive` vs `normal` | **+5 to +15 percentage points** of sessions refused | above +25 pp |
| R1 | CrowdSec defaults vs fail2ban defaults (sessions refused) | within **±10 pp** | differ by more than 20 pp |
| R1 / L1 | `PerSourcePenalties` defaults, sessions refused | **at least as many as fail2ban defaults** | fewer than fail2ban |
| L1 | pre-auth connection-seconds, penalties on vs off | **−30% or more** | within the A/A spread |
| L2 | fail2ban RSS (steady state) | **30–60 MB** | above 100 MB |
| L2 | CrowdSec + nftables bouncer RSS | **120–220 MB** (about 3–5× fail2ban) | below 2× fail2ban |
| L3 | sessions reaching sshd per day, high port vs :22 | **−90% or more** | reduction under 50% |
| L3 | first contact on the new high port | **within 48 h** | none within the 8-day round |
| L4 | sessions reaching the real sshd, with vs without a tarpit on :22 | **no difference** beyond the A/A spread | reduction outside the A/A spread |
| L4 | median tarpit hold time | **under 60 s** (matches the 2026 trend in prior work) | median above 5 min |
| L5 | share of sessions failing key exchange with modern-only algorithms | **5–25%** | above 50% or under 1% |
| L6 | sessions reaching sshd from non-allowed sources with a cloud allowlist | **0** | any |
| all | legitimate laptop logins refused in any round | **0** | any |
| D | auditd time to detect (all 6 event types) | **under 2 s** | above 10 s |
| D | AIDE time to detect | **equals the cron interval** (design parameter) | n/a |
| X | cloud-init rebuild to "hardened and recording" | **3–10 min** median | above 20 min |

## What would change the conclusions

- **R1 above 70% refused by fail2ban, and L2 cheap:** fail2ban is worth it, and the hypothesis is wrong.
- **L3 under 50%:** the port change is not the cheap win expected.
- **M1 median above 30 min:** first contact is not "almost immediate".
- **L0 A/A spread above 50%:** live rounds cannot resolve effects; the conclusions rest on the replay and the exposure
  rounds, and say so.

## Edits to this file

2026-12-23: wording only (references to working files removed) and the outcome added below. No prediction, range or
falsification rule changed.

## Outcome (added 2026-12-23, after the last run)

"Missed" = outside the predicted range but not falsified by its own rule.

| Id | Quantity | Measured | Result |
| :-- | :-- | :-- | :-- |
| M1 | first SYN | median 52.5 s | met |
| M1 | first login attempt | median 24.5 min | met |
| M1 | contacted within 24 h | 100% | met |
| L0 | sessions per VM-day | median 1,079 | met |
| L0 | sources per VM-day | median 121.5 with a session | met |
| L0 | same-day difference between the VMs | within ±30% on 2 of 7 days, median 36.7% | missed |
| R1 | sources that never reach fail2ban's threshold | 95.6% | met |
| R1 | sessions refused by fail2ban defaults | 17.6% | missed (lower) |
| R1 | `aggressive` vs `normal` | +24.3 pp (median of the daily differences) | missed (higher); see below |
| R1 | CrowdSec vs fail2ban | +6.3 pp (median of the daily differences) | met |
| R1 | penalties at least as good as fail2ban | 0% refused | **falsified** |
| L1 | pre-auth time, penalties on | −28%, inside the A/A spread | **falsified** |
| L2 | fail2ban memory | 23 MB | missed (lower) |
| L2 | CrowdSec memory | 193 MB; ×8.3 fail2ban, not ×3–5 | met (range), ratio missed |
| L3 | sessions on a high port | −100% | met |
| L3 | first contact on the high port | none in about 115 h per VM | **falsified** |
| L4 | real sshd with vs without tarpit | 8 vs 7 sessions | not testable |
| L4 | tarpit hold time | median 15.0 s | met |
| L5 | failed key exchange, modern only | 1.7% median day | missed (lower) |
| L6 | sessions through the allowlist | 0 | met |
| all | legitimate logins refused | laptop: locked out by the L6 allowlist after its address changed. Controller: 1 of 152,612, by sshd itself, with no defence added | **falsified** |
| D | auditd | 0.174 s at most | met |
| D | AIDE | next hourly check plus about 12 min | met (design parameter) |
| X | rebuild | median 5.8 min, pushed over SSH instead of cloud-init | met |

**`aggressive` vs `normal` is close to its limit.** The rule did not say how to compute the difference. The median of
the daily differences is 24.3 pp; the difference of the two medians is 27.0 pp, which would be above the +25 pp limit
and falsify the prediction. For CrowdSec the two values are 6.3 and 9.4 pp, both within the prediction.
