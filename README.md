# Meme Jam Raffle Verifier

Recompute any [Meme Jam](https://t.me/meme_jam_bot/meme_jam_app) raffle draw yourself and check that the announced winners are exactly the ones the rules produce. The same page checks the **Season Pass prize draw**: see [Season Pass prize draw](#season-pass-prize-draw) below.

**Open in the browser:** https://redeyeddev.github.io/meme-jam-raffle-verifier/?no=12 — the raffle number shown in the game — or by the seed hash shown in the raffle: `?hash=<64 hex chars>`. The number is a running count for players; the pick formula uses the raffle's technical id (`contestId`), which the page shows next to the number and the API returns in every response (`?contest=<contestId>` opens a raffle by that id). The page is in English by default; `?lang=ru` or `?lang=ua` switches the language, `?theme=light|dark` forces the theme, `?me=<your id>` highlights your tickets and wins.

**Or run locally** (Python 3, standard library only):

```bash
python3 verify.py 12            # raffle #12: fetches https://api.meme-jam.com/contests/fairness/by-no/12
python3 verify.py <seed hash>   # finds the raffle by its seed commitment
python3 verify.py saved.json    # verifies a saved response offline
python3 verify.py season 1      # the Season Pass prize draw of season 1
```

## Why you can trust the draw

The winners depend on two inputs, and neither side controls both:

| Input | Fixed when | Who controls it |
|---|---|---|
| Secret server `seed` | Before sales open. `sha256(seed)` is shown in the raffle from the start | The game, but it can't change the seed later without the hash giving it away |
| [drand](https://drand.love) quicknet round | Pinned when sales close as the first round ≥ 30 s after closing. It doesn't exist until then | The League of Entropy, a threshold network of independent organisations. Nobody can predict it or forge it |

Without the beacon, the game would know its own seed in advance and could compute the outcome before the draw. With the beacon, nobody knows the outcome while tickets can still be bought, the game included.

## Algorithm

```
1. sha256(seed) == drawSeedHash
2. drand round R: valid BLS signature (quicknet public key); randomness = sha256(signature)
   time(R) >= endAt + 30 s; the draw ran after time(R)
3. drawKey = HMAC-SHA256(key = seed, msg = drandRandomness)      // hex strings as UTF-8
4. ticketList = [[userId, tickets], …] sorted by userId
   ticketListHash = sha256(JSON.stringify(ticketList))            // no spaces
5. for prize i = 0, 1, … (awarded prizes by position ASC, id ASC):
     h      = HMAC-SHA256(drawKey, `${contestId}:${i}:${ticketListHash}`)
     target = uint32_be(h[0..4]) / 2^32 * (sum of remaining tickets)
     winner = first entry whose running ticket sum exceeds target
     winner burns one ticket (drops out at zero)
```

Raffles drawn before the beacon shipped have `drandRound = null`. They use `drawKey = seed` (commit-reveal only).

## Data

`GET https://api.meme-jam.com/contests/:id/fairness` needs no auth, and neither do `GET /contests/fairness/by-no/:number` and `GET /contests/fairness/by-hash/:seedHash`. The seed, the ticket list and the winners appear once the raffle is completed. Participants are identified only by numeric user id. The game shows you your own id in the raffle's "Fairness" block, so you can find your tickets in the list.

drand beacons are fetched directly from the drand relays (`api.drand.sh`, `api2.drand.sh`, `drand.cloudflare.com`), not through the game.

## Season Pass prize draw

**Open in the browser:** https://redeyeddev.github.io/meme-jam-raffle-verifier/?season=1 (the season number), or switch the page to "Season Pass draw". `?me=<your id>` highlights your tickets and your place.

At the end of every season the season fund (70% of every Pass; 30% in season 1; since December 22, 2026, a Pass paid in Stars adds GRAM at the current rate, minus the Stars withdrawal fee) is split among ten Pass holders. This draw has no secret seed at all. Its inputs are public, and the one that decides the outcome doesn't exist until the season is over:

| Input | Fixed when | Who controls it |
|---|---|---|
| Ticket list: 1 ticket for the Pass + 1 for every tier reached | Frozen the moment the season ends; points and Passes after that belong to the next season | The players |
| Hash of the first TON masterchain block generated at or after the season end | Doesn't exist until the season is over | The TON validators. Nobody can predict it, the game included |

```
1. list  = "userId:tickets" pairs sorted by userId, joined with ","
2. block = first masterchain block with gen_utime >= ceil(endAt), i.e. the block before it is earlier than endAt
3. seed  = sha256("season:" + seasonNumber + ":draw:" + list + ":block:" + rootHashHex)   // lowercase hex
4. rng   = sfc32 seeded with cyrb128(seed), 12 warm-up steps
   for place = 1, 2, … 10:
     r      = floor(rng() * (sum of remaining tickets))
     winner = the entry covering position r in the list
     the winner leaves the list with all of their tickets (nobody wins twice)
5. prizes: 50% / 15% / 15% of the fund for places 1–3, the remaining 20% equally among places 4–10
   (integer division in base units, the rounding tail goes to the last place)
```

`GET https://api.meme-jam.com/game/season/fairness/:seasonNumber` needs no auth. The ticket list appears when the season ends, the block, the seed and the winners appear once the draw has run (a couple of minutes later). The game team's own accounts take no part in the draw and aren't on the list. The page asks the block from `toncenter.com` (falling back to `tonapi.io`) directly, not through the game, and checks both its root hash and that it really is the first block after the season end. If a season ends with fewer than ten Pass holders, the unclaimed places roll over to the next season's fund; the prize split check then doesn't apply and the page skips it.

## Files

- `index.html`: the browser verifier. Plain ES module, no build step, uses WebCrypto for SHA-256/HMAC.
- `assets/`: logo, favicon and the display font. Presentation only; nothing in there takes part in the checks.
- `vendor/noble-bls12-381.js`: [`@noble/curves`](https://github.com/paulmillr/noble-curves) 1.9.1 (with `@noble/hashes` 1.8.0), bundled with esbuild so the page doesn't depend on a CDN. It's used only for the BLS check. To rebuild it and compare:
  ```bash
  npm i @noble/curves@1.9.1 esbuild
  echo "export { bls12_381 } from '@noble/curves/bls12-381';" > e.mjs
  npx esbuild e.mjs --bundle --format=esm --minify --legal-comments=inline --outfile=noble-bls12-381.js
  ```
  sha256 `620155c9b147f1a06763272b90c0bfa2b922d938b84ddba6262386d3a7ee05bf`. The exact bytes can vary with the esbuild version.
- `verify.py`: the same checks in Python, for raffles and for the season draw. It checks `randomness == sha256(signature)` but not the BLS signature itself, since there's no BLS in the standard library. For that, use the browser page or the drand CLI.

If you open `index.html` from disk (`file://`), Chrome blocks module imports, so the BLS check is skipped and says so. Every other check still runs.

License: MIT.
