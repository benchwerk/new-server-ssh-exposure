#!/usr/bin/env python3
"""penalties: a SIMULATOR of OpenSSH 10.2p1's PerSourcePenalties, for replay (R1). Labelled as a simulator everywhere;
checked against sshd's own decisions in the live round L1 (`validate`).

Specification, from the OpenSSH 10.2p1 source (tag V_10_2_P1; files and sha256 in bench/replay/README.md):
  * sshd.c child_reap(): when a connection's session process exits, the source is penalised by its exit type:
      exit 0 (authenticated)         -> none
      EXIT_LOGIN_GRACE               -> grace-exceeded   ("Timeout before authentication ...")
      EXIT_AUTH_ATTEMPTED            -> authfail         (monitor.c: only after a request flagged MON_AUTH, i.e. a
                                                          password/keyboard check or a verified key signature)
      EXIT_CONFIG_REFUSED            -> refuseconnection (not used: no RefuseConnection in our config)
      signal / abnormal / child crash-> crash
      any other exit                 -> noauth
  * srclimit.c srclimit_penalise(): per source masked to PerSourceNetBlockSize (32 for IPv4):
      new entry:      expiry = now + secs; active if secs > min
      existing entry: expiry += secs; capped at now + max; becomes active when expiry - now > min
      entries are removed once expiry < now
  * srclimit_penalty_check_allow(): a new connection is refused if its source has an active, unexpired entry;
    refused connections are dropped at accept and add no penalty.
  * Times are whole seconds (monotime(); fractional penalties arrive in 10.3).
  * max-sources (65536) and overflow modes are not reached at this study's scale and are not simulated.

Mapping recorded events to exit types (key-only server, password authentication off):
  login-ok -> none; grace-timeout -> grace-exceeded; auth-fail -> authfail; everything else that ends a
  non-own session -> noauth. The penalty time is the session's close time (the process exit).
"""

import math

DEFAULTS = {"crash": 90, "authfail": 5, "noauth": 1, "grace-exceeded": 10, "refuseconnection": 10,
            "max": 600, "min": 15}
CLOSING = {"preauth-close", "kex-fail", "banner-fail", "grace-timeout", "session-close", "read-error", "fatal",
           "ident-closed", "conn-reset", "maxauth-close"}


def sessions_from_events(events):
    """Connection attempts in time order: (t_open, src, sport, t_close, exit_type). Own traffic excluded.
    Attempts that sshd itself refused for a penalty (penalty-drop; only in rounds with penalties on) are included
    as attempts with exit_type 'refused-live' so the simulator can be compared with sshd's own decisions.
    MaxStartups drops are attempts with exit_type 'maxstartups': no session, no penalty, and not a penalty refusal
    (sshd checks penalties first, so a MaxStartups drop means the source was not blocked by a penalty then)."""
    open_, out = {}, []
    state = {}
    for e in sorted(events, key=lambda x: x["t"]):
        if e.get("own") or "src" not in e:
            continue
        k = (e["src"], e.get("sport"))
        ev = e["ev"]
        if ev == "session-open":
            if k in open_:                          # source port reused before the earlier session closed
                out.append((open_.pop(k), k[0], k[1], None, "unclosed"))
            open_[k] = e["t"]
            state[k] = "noauth"
        elif ev == "penalty-drop":
            out.append((e["t"], e["src"], e.get("sport"), e["t"], "refused-live"))
        elif ev == "maxstartups-drop":
            out.append((e["t"], e["src"], e.get("sport"), None, "maxstartups"))
        elif k in open_:
            if ev == "login-ok":
                state[k] = "none"
            elif ev == "auth-fail" and state[k] != "none":
                state[k] = "authfail"
            elif ev == "grace-timeout":
                state[k] = "grace-exceeded"
            if ev in CLOSING:                           # the session process exits here
                out.append((open_.pop(k), e["src"], e.get("sport"), e["t"], state.pop(k)))
    for k, t0 in open_.items():                       # never closed within the data: no penalty known
        out.append((t0, k[0], k[1], None, "unclosed"))
    return sorted(out, key=lambda x: x[0])


def simulate(attempts, cfg=DEFAULTS):
    """Returns per-attempt decisions and summary. attempts from sessions_from_events()."""
    table = {}                                  # src -> [expiry (int s), active]
    # process opens and closes in one timeline: a penalty applies at close; a refusal is decided at open
    timeline = []
    for i, (t0, src, sport, t1, kind) in enumerate(attempts):
        timeline.append((t0, 1, i))             # at equal times, closes (0) apply before opens (1)
        if t1 is not None and kind not in ("refused-live", "maxstartups"):
            timeline.append((t1, 0, i))
    refused = set()
    for t, is_open, i in sorted(timeline):
        now = math.floor(t)
        for s in [s for s, (exp, _) in table.items() if exp < now]:      # expire_penalties()
            del table[s]
        t0, src, sport, t1, kind = attempts[i]
        if is_open:
            ent = table.get(src)
            if ent and ent[1] and ent[0] >= now:
                refused.add(i)
            continue
        if i in refused or kind in ("none", "unclosed", "maxstartups"):
            continue
        secs = cfg[kind]
        ent = table.get(src)
        if ent is None:
            table[src] = [now + secs, secs > cfg["min"]]
        else:
            ent[0] = min(ent[0] + secs, now + cfg["max"])
            if ent[0] - now > cfg["min"]:
                ent[1] = True
    return refused


def summary(attempts, refused):
    n = len(attempts)
    ref = [attempts[i] for i in refused]
    return {"attempts": n, "refused": len(ref),
            "refused_share": round(len(ref) / n, 4) if n else None,
            "sources_ever_refused": len({a[1] for a in ref}),
            "sources": len({a[1] for a in attempts}),
            "exit_types": {k: sum(1 for a in attempts if a[4] == k) for k in sorted({a[4] for a in attempts})}}


def validate(events, cfg=DEFAULTS):
    """Round L1 (penalties on, live): does the simulator refuse the same attempts sshd refused?
    sshd's refusals are the penalty-drop events; the simulator sees every attempt (opens + drops) and decides."""
    attempts = sessions_from_events(events)
    live = {i for i, a in enumerate(attempts) if a[4] == "refused-live"}
    sim_input = [(a[0], a[1], a[2], a[3], "noauth" if a[4] == "refused-live" else a[4]) for a in attempts]
    # a live-refused attempt never had a session: it must not add a penalty in the simulation either
    sim_input = [(a[0], a[1], a[2], None if i in live else a[3], a[4]) for i, a in enumerate(sim_input)]
    sim = simulate(sim_input, cfg)
    # sshd logs only a burst of drops per minute; the rest appear as one count without addresses (v0.2.4
    # "drops-unlogged"). Those refusals cannot be matched per attempt, so they are reported next to the comparison.
    unlogged = sum(e.get("n", 0) for e in events
                   if e["ev"] == "drops-unlogged" and e.get("what") == "PerSourcePenalties")
    return {"attempts": len(attempts), "refused_live": len(live), "refused_sim": len(sim),
            "both": len(live & sim), "only_live": len(live - sim), "only_sim": len(sim - live),
            "refused_live_unlogged": unlogged}
