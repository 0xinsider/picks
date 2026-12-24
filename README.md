<!-- CHART:BEGIN -->
<a href="https://0xinsider.com/pick-of-the-day"><img src="record.svg" alt="Cumulative profit before fees at 1,000 USD per unit through Dec 22, 2026: +25,445.10 USD on 1,758,000 USD staked. 1666 decided picks, 916W 750L 13V, 55.0% hit rate, +1.4% ROI." width="100%"></a>
<!-- CHART:END -->

# 0xinsider picks

Every [0xinsider Pick of the Day](https://0xinsider.com/pick-of-the-day), up to
25 a day, appears in this public ledger once the source publishes it. Some have
a hash in this repository from before kickoff; older and late entries do not.
The chart and the table below are recomputed
from the files in `ledger/` on every run, and `verify.py` checks all of it.

Unresolved entries can withhold kickoff as well as game identity. Their hashes
and first observation stay public; kickoff-based timing checks wait for the
canonical payload after settlement. A pending hidden clock is not pregame proof.

A pick is one Polymarket market, one side, and the price we backed it at. The
backend hashes those fields with a 32-byte nonce when the pick publishes, between
4 hours and 30 minutes before kickoff, and the hash lands here in a git commit. Its author date is controlled by the writer;
a workflow run's start time alone does not timestamp the hash. New Seal commits
also get a signed receipt for their exact commit SHA when the push succeeds.
Only a receipt independently witnessed before kickoff strengthens the timing
claim; an independently retained pregame copy does too. After the market
settles the nonce and the fields are appended, and the hash reopens for anyone
with `sha256sum`.

## Check it yourself

```
git clone https://github.com/0xinsider/picks && cd picks && python3 verify.py

# Or verify a single season on its own (Season I = 2026, Season II = 2027):
python3 verify.py --season 1
python3 verify.py --season 2
```

Standard library only. No network, no credentials, no dependencies. Exit 0 means
every hash reopened, each late hash is disclosed and reviewed or covered by a
prior outage record, and the record below matches the raw data. The script's
timing comparison uses git author dates, which alone are not independent proof.
Exit 1 names the pick that failed and why.

Clone the full history. `--depth 1` disables the two checks that read git
history, and those are the ones that catch a backdated record.

## The record

<!-- RECORD:BEGIN -->
Record through 2026-12-22.

| | |
| --- | --- |
| Decided picks | 1666 |
| Record | 916W 750L 13V |
| Hit rate | 55.0% |
| Profit at $1,000 per unit, before fees | +25,445.10 USD (+25.45u) on 1,758,000 staked |
| ROI before fees | +1.4% |
| Withdrawn by the site, left out of the record | 4 |
| Sealed, not yet settled | 12 |
| Git-dated before kickoff | 1277 |
| No pre-game proof (pre-commitment) | 250 |
| No pre-game proof (mirror outage) | 145 |
| No pre-game proof (late public hash) | 11 |
| Git-dated cohort record | 669W 595L |
| Git-dated cohort ROI before fees | -2.5% |

| Season | Record | Hit rate | Units | Profit before fees | ROI |
| --- | --- | --- | --- | --- | --- |
| Season I (2026) | 916W 750L 13V | 55.0% | +25.45u | +25,445.10 USD | +1.4% |

Recomputed from `ledger/` by `.github/scripts/mirror.py`, not typed in.
A pick the site withdrew is left out of the record and the money, as on the site;
it stays in `ledger/` and is verified like any other.
Profit and ROI count $1,000 per unit (1u Sharp, 1.5u Epic, 3.5u Legendary, 10u Mythic on Rarer Picks since Dec 13, 2026 UTC; earlier Season I picks flat 1u) at the frozen price on each win and loss, before fees.
A void is left out of the money.
These figures do not establish fills, actual wagers, or subscriber profit.
`python3 verify.py` (or `python3 verify.py --season 1` / `--season 2`) checks the same data and public git history.
<!-- RECORD:END -->

One pick each day is free without an account (`is_free_selection: true`, always
`sharp` at `1u`). Pro opens 5 daily picks in total, including the free pick. Max
opens every available pick, up to 25 a day. Resolved picks are public.

All seasons stay in this repository (`ledger/2026/...`, `ledger/2027/...`, and
so on) and can be verified together (`python3 verify.py`) or season by season
(`python3 verify.py --season 1`, `python3 verify.py --season 2`). One unit (`1u`)
is $1,000, with Rarer Picks tier stakes of `1u` ($1,000) for Sharp, `1.5u`
($1,500) for Epic, `3.5u` ($3,500) for Legendary, and `10u` ($10,000) for
Mythic:
- **Season I (2026, through December 31, 2026):** picks sealed before December
  13, 2026 (`2026-12-13T00:02:07Z`) keep their original flat `1u` ($1,000)
  stake and commitment hashes; picks sealed from `2026-12-13T00:02:07Z` onward
  stake by the 4-tier card rarity (`1u` / `1.5u` / `3.5u` / `10u`).
- **Season II (from January 1, 2027):** restarts its own season record at zero
  while keeping the all-time ledger continuous here, staking every pick by the
  4-tier card rarity sealed before kickoff (`1u` Sharp, `1.5u` Epic, `3.5u`
  Legendary, `10u` Mythic).

For every staked pick (`stake_usd = $1,000 * stake_units`), a win returns
`stake_usd` divided by the backed price, a loss forfeits `stake_usd`, and a void
is left out of the money as no bet (`VERIFY.md`).
A pick the site withdrew because Polymarket cancelled its game or because it
published at or after kickoff stays in the
ledger with its real outcome and is left out of the money
(`VERIFY.md`, "Withdrawn picks"). The unit value was $100 until September 22, 2026;
the figures above and in `index.json` are recomputed at $1,000 per unit across
every pick, including the ones published before that date, and the units, ROI and
hit rate are the same under either dollar unit.

Sealing started on September 21, 2026. Every pick before that is in the record
with no pre-game proof and is marked `"pre_commitment": true`. The table reports
those separately from the proven set and never folds them together.

## Why a pick can lack pre-game evidence

A pick either has a public pre-game commitment in this repository or it does
not. When it does not, the data states the available evidence:

- **`"pre_commitment": true`, there was no proof to make.** The pick predates
  sealing, or it reached kickoff unsealed, or its game started before this
  repository recorded its first sealed commitment. It carries no hash, because
  none ever existed in public before the game.
- **`"outage": "<window>"`, the mirror existed and was down.** The backend
  sealed the pick on time, this repository could not read the ledger before
  kickoff, and the hash landed after the game. The pick keeps its hash and
  names the window under `outages/` that was open when its game started.
- **`"late_unproven": true`, the public hash arrived after kickoff.** Eleven
  commitments (nine from the September 22-24 ledger API outage and two from a
  delayed November 25 scheduled mirror run) are retained
  with their original hashes, outcomes and first-commit identities. Their timing
  is checked against the reviewed incident list in `verify.py`. A new late
  commitment still turns verification red until it is investigated.

The git-dated pregame cohort in the table is far too small to establish a
repeatable edge. Its timing classification relies on git author dates, not an
independent timestamp anchor. The new signed receipts do not retroactively
upgrade it. The full record also includes unproven history. See
[VERIFY.md](VERIFY.md#independent-timing-receipts-for-new-seals) for the receipt
check and its limits.

An outage window is a checked-in record of when the mirror was down, why, and
where the incident is written up. It upgrades nothing. A pick covered by one is
still not proven here, is still subtracted from the proven count, and
`verify.py` prints it as `OUTAGE` on every run, counted separately from both a
pass and a failure.

What keeps that from being an excuse is ordering, and git checks it without
taking anyone's word: the window's own commit must predate the commit that
first introduced the hash it covers. A window written after the hash landed is
ignored, and the pick goes back to being a `PRE-GAME` failure that says so.
Moving a window's `start` earlier later on fails the same way, because the new
bound carries its own, later, first commit.

The mirror writes these windows itself, which is the only way that ordering
holds without anyone remembering to make it hold. The run that first fails to
read the ledger commits an open window -- `end: null`, with the failing run's
URL -- before it exits, and the first run that reads the ledger again sets `end`
and commits that before it appends a single hash. A window is dated by the
commit that OPENED it, not by the one that closed it, because that is when the
claim was made: the mirror could not read the ledger, and it said so while it
still could not. Waiting for a person to write one by hand, mid-incident and
before the fix serves, is what cost eight picks their proof on September 22 and
23, 2026.

The first one is `outages/2026-09-22-mirror-401.json`: on September 22, 2026 a
routine key rotation revoked the API key this repository read the ledger with,
and every run answered 401 for nearly four hours. Two picks reached kickoff in
that window. The fix was to stop sending a credential at all, because the
endpoint is public and a public record should not depend on one key surviving a
rotation.

## How a pick gets here

1. **Publish, 4 hours to 30 minutes before kickoff.** A pick publishes when it
   qualifies, never more than 4 hours before its kickoff (since October 29,
   2026; earlier picks could publish up to 19 hours ahead) and never less than
   30 minutes. The pick goes live on the site and the backend computes
   `sha256(canonical_json(payload) || nonce)` in the same pass.
2. **Seal, within minutes.** The backend dispatches `seal.yml`, which fetches the
   ledger endpoint and appends the hash, the seal instant and an available kickoff to
   `ledger/<YYYY>/<MM>/<date>.json`. No nonce, no payload, no side.
3. **Open, after settlement.** `reveal.yml` appends the nonce, the payload and
   the outcome. A later correction appends to `revisions` and never overwrites.

A pick that reaches kickoff unsealed stays unsealed forever. It shows up as a
settled pick with no proof, never as a proof written after the fact.

## What this does not prove

- That the picks are good. A fully verified record can be a losing one.
- That every pick we made is in here. A pick that is never published leaves no
  trace, in this repository or in any commit-and-reveal scheme. Each successful
  mirror read checks the source identities it is eligible to publish against
  this repository; offline verification cannot inspect omitted source rows.
- That history was never rewritten. `main` blocks force-pushes, every write
  comes from a workflow whose source is in this repository, and your own clone
  disagrees with any rewrite. Take one.

[VERIFY.md](VERIFY.md) states each of these in full, with the canonical form, a
pinned test vector, and the checks in the order they run.

## Stable pick identities

New entries carry a decimal-string `pick_id` and an explicit
`commitment_version`. Version 1 preserves the original slot-based proof bytes.
Version 2 commits the stable ID and integer `version: 2` instead of `pick_rank`.
The independent verifier dispatches on that declaration and refuses an unknown
version. Existing day files and historical proofs stay unchanged.

## Layout

```
record.svg                             the chart above, generated from ledger/
ledger/<YYYY>/<MM>/<YYYY-MM-DD>.json   one file per product day
outages/<YYYY-MM-DD>-<slug>.json       one file per mirror outage window
index.json                             every entry, flat, plus the record
verify.py                              the verifier
VERIFY.md                              the protocol
.github/workflows/seal.yml             appends new commitments
.github/workflows/reveal.yml           opens settled ones
.github/workflows/verify.yml           re-verifies all history, daily
.github/scripts/mirror.py              what those workflows run
```

The workflows fetch, diff, append and commit. They compute no hashes: every hash
here is produced by the backend at seal time and copied byte for byte. A mirror
that derived its own would prove only that it can run sha256.

MIT licensed. See [LICENSE](LICENSE).
