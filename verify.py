#!/usr/bin/env python3
"""Independent fairness check for Meme Jam raffles and the Season Pass prize draw. Standard library only.

A draw is fully determined by two inputs nobody controls alone:
  * a secret server seed, whose sha256 (the commitment) is public from the
    moment the raffle is created — so the seed can't be swapped later;
  * a drand quicknet round (https://drand.love) that is published only after
    ticket sales close — so nobody, the operator included, knows the outcome
    while tickets can still be bought.

Algorithm:
  1. sha256(seed) == drawSeedHash
  2. drand round: randomness == sha256(signature); round time >= endAt + 30 s
     (the round is pinned as the first one >= 30 s after sales close)
  3. drawKey = HMAC-SHA256(key=seed, msg=drandRandomness)       (hex strings as UTF-8)
     draws without a drand round (older raffles): drawKey = seed
  4. ticketList = [[userId, tickets], ...] sorted by userId
     ticketListHash = sha256(JSON.stringify(ticketList))        (no spaces)
  5. for prize i = 0, 1, ...  (awarded prizes by position ASC, id ASC):
       h = HMAC-SHA256(drawKey, "{contestId}:{i}:{ticketListHash}")
       target = uint32_be(h[0:4]) / 2^32 * (sum of remaining tickets)
       winner = first entry whose running ticket sum exceeds target
       the winner burns one ticket

This script checks the beacon's randomness against its signature but not the
BLS signature itself (no stdlib BLS). The browser verifier (index.html) does
the full BLS check, as does the drand CLI.

The Season Pass prize draw has no secret at all:
  1. tickets freeze when the season ends: 1 for the Pass + 1 per tier reached
  2. block = the first TON masterchain block with gen_utime >= season end
  3. seed = sha256("season:{season number}:draw:{userId:tickets,...}:block:{root hash hex}")
     (pairs sorted by userId)
  4. rng = sfc32 seeded with cyrb128(seed), 12 warm-up steps; for each place
       r = floor(rng() * tickets left); the entry covering position r wins
       and leaves the list with all of their tickets
  5. the fund is split 50% / 15% / 15%, the rest equally among places 4-10

Usage:
    python3 verify.py 12                 # fetch raffle #12 (the number shown in the game)
    python3 verify.py <seed hash>        # or find the raffle by its seed commitment
    python3 verify.py draw.json          # or verify a saved /fairness response (raffle or season)
    python3 verify.py season 1           # the Season Pass prize draw of season 1
    python3 verify.py 12 --api https://api.meme-jam.com
"""

import base64
import hashlib
import hmac
import json
import math
import re
import sys
import time
import urllib.request
from datetime import datetime

DEFAULT_API = "https://api.meme-jam.com"
DRAND_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
DRAND_GENESIS = 1692803367
DRAND_PERIOD = 3
DRAND_RELAYS = ["https://api.drand.sh", "https://api2.drand.sh", "https://drand.cloudflare.com"]
CLOSE_MARGIN_SEC = 30


def get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "meme-jam-raffle-verifier"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)


def fetch_drand(round_no):
    last = None
    for relay in DRAND_RELAYS:
        try:
            return get_json(f"{relay}/{DRAND_CHAIN_HASH}/public/{round_no}")
        except Exception as e:  # noqa: BLE001 — try the next relay
            last = e
    raise RuntimeError(f"drand round {round_no} unavailable: {last}")


def parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


# ── Season Pass prize draw ──────────────────────────────────────────────
M32 = 0xFFFFFFFF


def _imul(a, b):
    return (a * b) & M32


def cyrb128(text):
    h1, h2, h3, h4 = 1779033703, 3144134277, 1013904242, 2773480762
    for ch in text:
        k = ord(ch)
        h1 = h2 ^ _imul(h1 ^ k, 597399067)
        h2 = h3 ^ _imul(h2 ^ k, 2869860233)
        h3 = h4 ^ _imul(h3 ^ k, 951274213)
        h4 = h1 ^ _imul(h4 ^ k, 2716044179)
    h1 = _imul(h3 ^ (h1 >> 18), 597399067)
    h2 = _imul(h4 ^ (h2 >> 22), 2869860233)
    h3 = _imul(h1 ^ (h3 >> 17), 951274213)
    h4 = _imul(h2 ^ (h4 >> 19), 2716044179)
    return [h1 ^ h2 ^ h3 ^ h4, h2 ^ h1, h3 ^ h1, h4 ^ h1]


def sfc32(state):
    """One step: a float in [0, 1) and the next state."""
    a, b, c, d = state
    t = (a + b) & M32
    a = b ^ (b >> 9)
    b = (c + (c << 3)) & M32
    c = ((c << 21) | (c >> 11)) & M32
    d = (d + 1) & M32
    t = (t + d) & M32
    c = (c + t) & M32
    return t / 4294967296, [a, b, c, d]


def pick_season_winners(seed, entries, winners):
    state = cyrb128(seed)
    for _ in range(12):
        _, state = sfc32(state)
    pool = sorted(([u, c] for u, c in entries if c > 0), key=lambda e: e[0])
    out = []
    while len(out) < winners and pool:
        total = sum(c for _, c in pool)
        value, state = sfc32(state)
        r = math.floor(value * total)
        idx = len(pool) - 1
        for i, (_, c) in enumerate(pool):
            if r < c:
                idx = i
                break
            r -= c
        out.append(pool.pop(idx)[0])
    return out


def season_shares(fund, winners, bps):
    """Fund split by place in base units; mirrors the server's integer arithmetic."""
    if fund <= 0 or winners <= 0:
        return [0] * max(0, winners)
    out, fixed = [], 0
    for place in range(1, winners + 1):
        if str(place) in bps:
            v = fund * int(bps[str(place)]) // 10000
            out.append(v)
            fixed += v
        else:
            out.append(None)
    rest = [i for i, v in enumerate(out) if v is None]
    if not rest:
        out[-1] += fund - fixed
        return out
    each = (fund - fixed) // len(rest)
    for i in rest:
        out[i] = each
    out[rest[-1]] += fund - fixed - each * len(rest)
    return out


def ton_header(seqno):
    """Masterchain block header from public TON APIs (not from the game): (gen_utime, root hash hex)."""
    try:
        j = get_json(f"https://toncenter.com/api/v2/getBlockHeader?workchain=-1&shard=-9223372036854775808&seqno={seqno}")
        return int(j["result"]["gen_utime"]), base64.b64decode(j["result"]["id"]["root_hash"]).hex()
    except Exception:  # noqa: BLE001 — try the other API
        j = get_json(f"https://tonapi.io/v2/blockchain/blocks/(-1,8000000000000000,{seqno})")
        return int(j["gen_utime"]), j["root_hash"].lower()


def verify_season(data) -> int:
    idx = data.get("idx")
    # the number inside the seed formula: the season number (seedKey differs only for seasons drawn by the old formula)
    season_key = int(data.get("seedKey", data.get("seasonId", idx)))
    if data.get("status") != "drawn" or not data.get("seed"):
        print(f"Season {idx} is not drawn yet (status={data.get('status')}).")
        print(f"  season ends {data.get('endAt')}; {data.get('entrantsCount')} Pass holders, {data.get('ticketsTotal')} tickets so far")
        return 0

    ok = True

    def check(cond, msg):
        nonlocal ok
        ok &= bool(cond)
        print(f"{'✓' if cond else '✗'} {msg}")

    print(f"Season {idx}: {data.get('name', '')} — Season Pass prize draw\n")
    entries = sorted(([int(u), int(c)] for u, c in data["entrants"] if int(c) > 0), key=lambda e: e[0])
    tickets = sum(c for _, c in entries)
    check(len(entries) == int(data["entrantsCount"]) and tickets == int(data["ticketsTotal"]),
          f"ticket list matches the totals recorded at the draw  ({len(entries)} players, {tickets} tickets)")

    block_hash = (data.get("blockHash") or "").lower()
    if data.get("blockSeqno"):
        seqno = int(data["blockSeqno"])
        end = math.ceil(parse_ts(data["endAt"]))
        try:
            utime, chain_hash = ton_header(seqno)
            time.sleep(1.1)  # the keyless API allows about one request a second
            prev_utime, _ = ton_header(seqno - 1)
            check(chain_hash == block_hash, f"TON block {seqno}: root hash matches the blockchain  {chain_hash}")
            check(utime >= end and prev_utime < end,
                  f"it is the first masterchain block after the season ended (+{utime - end} s; the block before it is earlier)")
            if data.get("drawAt"):
                check(parse_ts(data["drawAt"]) >= utime, f"draw ran {parse_ts(data['drawAt']) - utime:.0f} s after the block came out")
        except Exception as e:  # noqa: BLE001
            print(f"! TON block check skipped ({e}); compare the root hash of block {seqno} in an explorer yourself")
    else:
        print("· no TON block — this season was drawn before the block was added to the seed")

    canon = ",".join(f"{u}:{c}" for u, c in entries)
    seed = hashlib.sha256(f"season:{season_key}:draw:{canon}{':block:' + block_hash if block_hash else ''}".encode()).hexdigest()
    check(seed == (data.get("seed") or "").lower(), f"sha256(season number + ticket list + block hash) == published seed  {seed}")

    print()
    picked = pick_season_winners(seed, entries, int(data["winnersCount"]))
    announced = sorted(data["winners"], key=lambda w: int(w["place"]))
    check(len(picked) == len(announced), f"{len(picked)} winners recomputed, {len(announced)} announced")
    for uid, w in zip(picked, announced):
        prize = " + ".join(p for p in (f"{int(w['usdtMicro']) / 1e6:.2f} USDT" if int(w["usdtMicro"]) else "",
                                       f"{int(w['tonNano']) / 1e9:.2f} GRAM" if int(w["tonNano"]) else "") if p)
        check(uid == int(w["userId"]), f"place {w['place']} ({prize or '—'}): recomputed #{uid}, announced #{w['userId']}")

    if announced and len(announced) == int(data["winnersCount"]):
        # with a full set of winners the whole fund is paid out, so the fund is the sum of the prizes
        for field in ("usdtMicro", "tonNano"):
            paid = [int(w[field]) for w in announced]
            check(paid == season_shares(sum(paid), len(paid), data.get("sharesBps") or {}), f"{field}: prizes follow the published split of the fund")

    print("\nALL CHECKS PASSED — the draw is reproducible" if ok else "\nMISMATCH — see ✗ above")
    return 0 if ok else 1


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    api = DEFAULT_API
    if "--api" in sys.argv:
        api = sys.argv[sys.argv.index("--api") + 1].rstrip("/")
        args = [a for a in args if a != api]
    if len(args) == 2 and args[0] == "season" and args[1].isdigit():
        return verify_season(get_json(f"{api}/game/season/fairness/{int(args[1])}"))
    if len(args) != 1:
        print(__doc__)
        return 2

    src = args[0]
    if src.isdigit():
        # the raffle number players see in the game; the response carries the technical
        # contestId, which is what the pick formula uses
        data = get_json(f"{api}/contests/fairness/by-no/{int(src)}")
    elif re.fullmatch(r"[0-9a-fA-F]{64}", src):
        data = get_json(f"{api}/contests/fairness/by-hash/{src.lower()}")
    else:
        data = json.load(open(src))
    if data.get("kind") == "season_draw":
        return verify_season(data)

    if data.get("status") != "completed" or not data.get("drawSeed"):
        print(f"Raffle #{data.get('no') or data.get('contestId')} (contestId {data.get('contestId')}) is not drawn yet (status={data.get('status')}).")
        print(f"  commitment sha256(seed) = {data.get('drawSeedHash')}")
        if data.get("drandRound"):
            print(f"  drand round pinned: {data['drandRound']}")
        return 0

    contest_id = int(data["contestId"])
    seed = data["drawSeed"]
    ok = True

    def check(cond, msg):
        nonlocal ok
        ok &= bool(cond)
        print(f"{'✓' if cond else '✗'} {msg}")

    print(f"Raffle #{data.get('no') or contest_id} (contestId {contest_id}): {data.get('title', '')}\n")

    # 1. seed matches the commitment published before the start
    seed_hash = hashlib.sha256(seed.encode()).hexdigest()
    check(seed_hash == (data.get("drawSeedHash") or "").lower(), f"sha256(seed) == commitment  {seed_hash}")

    # 2-3. external randomness
    round_no = data.get("drandRound")
    if round_no:
        beacon = fetch_drand(round_no)
        sig_hash = hashlib.sha256(bytes.fromhex(beacon["signature"])).hexdigest()
        check(int(beacon["round"]) == int(round_no) and sig_hash == beacon["randomness"],
              f"drand round {round_no}: randomness == sha256(signature)  (fetched from drand, not from us)")
        check(beacon["randomness"] == data.get("drandRandomness"),
              "drand randomness matches the one used in the draw")
        round_time = DRAND_GENESIS + (int(round_no) - 1) * DRAND_PERIOD
        close = parse_ts(data["endAt"])
        check(round_time >= close + CLOSE_MARGIN_SEC,
              f"drand round came out {round_time - close:.0f} s after sales closed (must be >= {CLOSE_MARGIN_SEC})")
        if data.get("drawnAt"):
            check(parse_ts(data["drawnAt"]) >= round_time,
                  f"draw ran {parse_ts(data['drawnAt']) - round_time:.0f} s after the round came out")
        draw_key = hmac.new(seed.encode(), beacon["randomness"].encode(), hashlib.sha256).hexdigest()
    else:
        print("· no drand round — older raffle, seed-only commit-reveal (key = seed)")
        draw_key = seed

    # 4. ticket list hash (exactly like JSON.stringify — no spaces)
    entries = sorted(([int(u), int(c)] for u, c in data["participants"] if int(c) > 0), key=lambda e: e[0])
    ticket_hash = hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()
    check(ticket_hash == (data.get("ticketListHash") or "").lower(),
          f"sha256(ticket list) == ticketListHash  ({len(entries)} players, {sum(c for _, c in entries)} tickets)")

    # 5. recompute every winner
    print()
    for w in data["winners"]:
        i = int(w["drawIndex"])
        if not entries:
            check(False, f"prize {i}: ran out of tickets before prizes")
            break
        digest = hmac.new(draw_key.encode(), f"{contest_id}:{i}:{ticket_hash}".encode(), hashlib.sha256).digest()
        target = (int.from_bytes(digest[:4], "big") / 0x100000000) * sum(c for _, c in entries)
        acc, idx = 0, 0
        for j, (_, c) in enumerate(entries):
            acc += c
            if target < acc:
                idx = j
                break
        uid = entries[idx][0]
        check(uid == int(w["userId"]), f"prize {i} «{w.get('label') or w.get('displayName') or w['prizeId']}»: recomputed #{uid}, announced #{w['userId']}")
        entries[idx][1] -= 1
        if entries[idx][1] <= 0:
            entries.pop(idx)

    print("\nALL CHECKS PASSED — the draw is reproducible" if ok else "\nMISMATCH — see ✗ above")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
