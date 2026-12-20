#!/usr/bin/env python3
"""Verify the 0xinsider Pick of the Day commitment ledger.

Run it yourself. It talks to nothing, needs no credentials, and imports only the
Python standard library, so there is no dependency tree between you and the
answer:

    git clone https://github.com/0xinsider/picks && cd picks && python3 verify.py

Exit 0 means every check below passed. Exit 1 means at least one failed, and the
output names which pick and why. A check that cannot be evaluated is reported as
SKIP and never silently counted as a pass.

What is being checked
---------------------
Picks eligible for pre-game evidence are committed as

    sha256(canonical_json(payload) || nonce)

which is appended here if the mirror reaches it before kickoff and reveals nothing: the nonce is 256 bits
of CSPRNG output, so the low-entropy payload behind it cannot be recovered by
brute force. After the game settles, the payload and the nonce are appended, and
the hash can be reopened by anyone.

  1. HASH        recompute sha256(canonical_json(payload)||nonce) == committed hash
  2. PRE-GAME    the first hash-bearing commit's git author date predates kickoff,
                 or a late entry has a checked outage or reviewed incident marker
  3. IMMUTABLE   the payload never changed across the file's history
  4. GAPS        no sealed pick stays unopened long past its public kickoff;
                 withheld clocks are reported as pending until canonical opening
  5. RECORD      wins, losses, hit rate and $1,000/unit P&L recomputed from raw data;
                 a pick the site withdrew is verified but left out of the record
  6. CORRECTIONS every outcome and every withdrawal this pick has held across
                 the file's history appears in its `revisions`, in the same
                 order; `revisions` only ever grew; `commitment_hash` is the
                 same at every point

Check 2 catches a late hash under the repository's current git history. Git
author dates are writer-controlled; it cannot alone prove when GitHub received
the commit. A repository of settled picks with no pre-game commitment would
pass 1, 3 and 5 while proving nothing about publication time.

Check 6 is the one that catches an outcome edited in place. Nothing else here
looks at `outcome` at all: the commitment is taken over the pick and never over
the result, so changing a settled `"loss"` to `"win"` leaves checks 1, 2 and 3
green. An outcome CAN legitimately change, because the backend reconciles
settlements in both directions and a corrected market re-maps an already-settled
pick. What is not legitimate is changing it silently, so check 6 does not ask
whether the outcome moved. It asks whether the move was disclosed.

What this does NOT prove
------------------------
That the picks are good. A verified record can still be a losing one.

That picks published before this ledger existed were made when they claim.
Those carry `"pre_commitment": true` and are excluded from checks 1 and 2 by
construction -- they are counted in the record and reported separately, never
mixed into the proven set.

That a reviewed late commitment was public before kickoff. Those retain their
hashes and outcomes with `late_unproven: true`; each known first hash commit is
pinned in this script, and an unreviewed new late commitment still fails.

That a pick whose game started while this mirror was down was sealed on time.
A pick can be in one of three states with respect to proof, and the data says
which: `pre_commitment`, there was no mirror to be late (or the pick was never
sealed at all); `outage`, the mirror existed and could not read the ledger, in
a window committed to this repository BEFORE the hash landed; and neither, in
which case a newly late hash is a PRE-GAME failure. An `outage`
pick is reported as OUTAGE, counted, and subtracted from the proven set. The
window explains the gap. It does not close it, and it is believed only because
git can show it was written before the thing it explains.

That history was never rewritten. Check 2 reads git history, so a force-push
that replaced the seal commits would defeat it. `main` is branch-protected
against force-push and every commit here is authored by a workflow whose source
is in this repository, but the honest statement is that this design's remaining
attack is a rewritten history, and your clone's reflog plus any third-party
mirror is what makes that visible. See VERIFY.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

LEDGER_DIR = Path("ledger")

# Committed mirror-outage windows, one file per outage. See `load_outages`.
OUTAGE_DIR = Path("outages")

# The end of an outage window that has not closed yet. A window is opened by the
# mirror at its first failed fetch, when nobody knows when the ledger will come
# back, so `end` is null until a run reads the ledger again. Only the "did this
# kickoff fall inside the window" test reads this value; every other check on a
# window is the same whether it is open or closed.
FOREVER = datetime.max.replace(tzinfo=timezone.utc)

# The eight fields the commitment is taken over, and nothing else. An extra or
# missing key is a failure, not something to tolerate: the hash is only
# meaningful if both sides agree on exactly what went into it.
PAYLOAD_KEYS = frozenset(
    {
        "pick_date",
        "pick_rank",
        "condition_id",
        "platform",
        "pick_outcome_index",
        "pick_outcome_label",
        "backed_price",
        "kickoff",
    }
)
V2_PAYLOAD_KEYS = (PAYLOAD_KEYS - {"pick_rank"}) | {"pick_id", "version"}

COMMITMENT_ALGO = "sha256(canonical_json(payload)||nonce)"

# Pinned against the source endpoint's canonical form. If this vector
# stops matching, this script and the sealer have diverged and every result
# below is suspect -- so it is checked before anything else and is fatal.
VECTOR_CANONICAL = (
    '{"backed_price":"0.545000","condition_id":"0xabc",'
    '"kickoff":"2026-09-20T23:05:00Z","pick_date":"2026-09-20",'
    '"pick_outcome_index":1,"pick_outcome_label":"Lakers","pick_rank":1,'
    '"platform":"polymarket"}'
)
VECTOR_PAYLOAD = {
    "pick_date": "2026-09-20",
    "pick_rank": 1,
    "condition_id": "0xabc",
    "platform": "polymarket",
    "pick_outcome_index": 1,
    "pick_outcome_label": "Lakers",
    "backed_price": "0.545000",
    "kickoff": "2026-09-20T23:05:00Z",
}
VECTOR_NONCE = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
VECTOR_HASH = "44d18fa5e2aa3a2bf3c971dcc9317c8ccbdfd5480a4773b6d8ffd5fbeeea84dc"

# How long after kickoff a sealed pick may stay unopened before it is reported.
# Generous on purpose: a market can settle slowly, and this check exists to
# catch picks that quietly never resolve, not to flag slow ones.
SETTLEMENT_GRACE = timedelta(hours=72)

# Public commitments first written after kickoff during the 2026-09-22 to
# 2026-09-24 ledger API outage. These are disclosures, never proofs. Pin the
# first hash-bearing commit so adding a marker to another late pick cannot
# quietly turn a new verification failure green. See 0xinsider/picks#9.
KNOWN_LATE_COMMITS = {
    ("2026-09-22", rank): "67c9070d9347d6cfb8f8efeaf0e503b4c4a935fc"
    for rank in (1, 4, 5, 6)
} | {
    ("2026-09-23", rank): "67c9070d9347d6cfb8f8efeaf0e503b4c4a935fc"
    for rank in (1, 2, 3, 5)
} | {
    ("2026-09-23", 4): "110a506ebd36e1388b64d710a5d423c045022d2f",
    # 2026-11-24 ids 2449 (win) and 2450 (loss): sealed 2026-11-25T01:00:10Z
    # before 03:00:00Z kickoff; scheduled seal.yml run 45544671427 observed and
    # pushed them at 04:08:19Z (while both games were still in play; settled
    # 05:52:29Z and 05:42:00Z). Marked late_unproven and excluded from proven.
    ("2026-11-24", "2449"): "d96970e2b83846018e042665c3c4e58745b0da76",
    ("2026-11-24", "2450"): "d96970e2b83846018e042665c3c4e58745b0da76",
}

# The dollar value of one unit (`1u`): $100 until 2026-09-22 and $1,000 since.
# Prior to 2026-12-13T00:02:07Z (0xinsider/0xinsider#38127), Season I picks
# staked a flat 1u ($1,000). Since 2026-12-13T00:02:07Z (and across Season II
# starting 2027-01-01), stakes follow the 4-tier card rarity sealed before
# kickoff: 1u Sharp ($1,000), 1.5u Epic ($1,500), 3.5u Legendary ($3,500), and
# 10u Mythic ($10,000), with the daily free selection (`is_free_selection`)
# pinned to Sharp (1u) (0xinsider/0xinsider#38002, #38007, #38127). Historical
# 2026 picks without stored tier/season fields resolve deterministically to
# Season I (`season = 1`, `stake_units = 1`).
STAKE_USD = Decimal(1000)
SEASON_II_START = "2027-01-01"
RARITY_SYSTEM_LIVE_AT = "2026-12-13T00:02:07Z"
RARITY_SYSTEM_LIVE_DATE = "2026-12-13"
RARITIES = ("sharp", "epic", "legendary", "mythic")
TIER_UNITS = {
    "sharp": Decimal("1"),
    "epic": Decimal("1.5"),
    "legendary": Decimal("3.5"),
    "mythic": Decimal("10"),
}
SEASON_II_TIER_UNITS = TIER_UNITS

# 0xinsider/0xinsider#38002 (2026-12-07T19:18:52Z) split the bottom "epic" tier
# into "sharp" (1u) and "epic" (1.5u) without altering committed hashes,
# payloads, or the flat 1u stake on Season I picks. These 7 picks had already
# been written here as "epic" after 0xinsider/picks#29 (2026-12-06T14:51:48Z).
# Their committed "epic" value is preserved untouched in ledger/ (2638 is also
# the daily free selection), while the endpoint now reports "sharp" at 1u.
KNOWN_PRE_SHARP_RARITY_RENAMES = {
    ("2026-12-06", "2630"): ("epic", "sharp"),
    ("2026-12-06", "2631"): ("epic", "sharp"),
    ("2026-12-06", "2632"): ("epic", "sharp"),
    ("2026-12-07", "2638"): ("epic", "sharp"),
    ("2026-12-07", "2639"): ("epic", "sharp"),
    ("2026-12-07", "2640"): ("epic", "sharp"),
    ("2026-12-07", "2641"): ("epic", "sharp"),
}
_ROMAN_NUMERALS = (
    (1000, "M"), (900, "CM"), (500, "D"), (400, "CD"),
    (100, "C"), (90, "XC"), (50, "L"), (40, "XL"),
    (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I"),
)


def season_for_date(pick_date: str) -> int:
    """Season index for an America/New_York product day (`1` = 2026, `2` = 2027, ...)."""
    if pick_date < SEASON_II_START:
        return 1
    return int(pick_date[:4]) - 2025


def season_year(season: int) -> int:
    return 2025 + season


def season_label(season: int) -> str:
    n = max(1, season)
    parts: list[str] = []
    for value, glyph in _ROMAN_NUMERALS:
        while n >= value:
            parts.append(glyph)
            n -= value
    return f"Season {''.join(parts)}"


def tiered_stakes_active(pick_date: str, sealed_at: str | None = None) -> bool:
    """True once live 4-tier stakes launched (2026-12-13T00:02:07Z, #38127)."""
    if isinstance(sealed_at, str) and sealed_at:
        return parse_ts(sealed_at, "sealed_at") >= parse_ts(
            RARITY_SYSTEM_LIVE_AT, "RARITY_SYSTEM_LIVE_AT"
        )
    return pick_date >= RARITY_SYSTEM_LIVE_DATE


def expected_stake_units(
    pick_date: str, rarity: str | None, sealed_at: str | None = None
) -> Decimal:
    """Exact unit stake the rules allow for `(pick_date, rarity, sealed_at)`."""
    if not tiered_stakes_active(pick_date, sealed_at):
        return Decimal("1")
    if rarity not in TIER_UNITS:
        raise Failure(f"tiered pick requires rarity in {RARITIES}, got {rarity!r}")
    return TIER_UNITS[rarity]


def fmt_stake_units(units: Decimal) -> str:
    text = format(units, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return f"{text}u"


def validate_season_and_stake(pick: dict, pick_date: str) -> None:
    """Check optional pre-tier metadata or required tiered/Season II+ metadata."""
    expected_season = season_for_date(pick_date)
    sealed_at = pick.get("sealed_at")
    tiered = tiered_stakes_active(pick_date, sealed_at)
    rarity = pick.get("rarity")
    if rarity is not None:
        if rarity not in RARITIES:
            raise Failure(f"invalid rarity {rarity!r}")
        if pick.get("is_free_selection") is True:
            rename_key = (pick_date, str(pick.get("pick_id", "")))
            allowed_free = {"sharp"}
            if rename_key in KNOWN_PRE_SHARP_RARITY_RENAMES:
                allowed_free.add(KNOWN_PRE_SHARP_RARITY_RENAMES[rename_key][0])
            if rarity not in allowed_free:
                raise Failure(f"free selection must have rarity 'sharp', got {rarity!r}")
    elif expected_season >= 2 or tiered:
        raise Failure("tiered/Season II+ pick is missing rarity")

    raw_units = pick.get("stake_units")
    if raw_units is not None:
        if isinstance(raw_units, bool) or not isinstance(raw_units, (int, float)):
            raise Failure(f"stake_units must be a JSON number, got {raw_units!r}")
        try:
            units = Decimal(str(raw_units))
        except InvalidOperation as exc:
            raise Failure(f"invalid stake_units {raw_units!r}") from exc
        want_units = expected_stake_units(pick_date, rarity, sealed_at)
        if units != want_units:
            raise Failure(
                f"stake_units {units} disagrees with expected {want_units} "
                f"for {pick_date} rarity={rarity!r}"
            )
        display = pick.get("stake_units_display")
        if display is not None and display != fmt_stake_units(want_units):
            raise Failure(
                f"stake_units_display {display!r} disagrees with {fmt_stake_units(want_units)!r}"
            )
    elif expected_season >= 2 or tiered:
        raise Failure("tiered/Season II+ pick is missing stake_units")

    if "season" in pick and (type(pick["season"]) is not int or pick["season"] != expected_season):
        raise Failure(f"season {pick.get('season')!r} disagrees with {expected_season} for {pick_date}")
    if "season_year" in pick and (
        type(pick["season_year"]) is not int or pick["season_year"] != season_year(expected_season)
    ):
        raise Failure(
            f"season_year {pick.get('season_year')!r} disagrees with {season_year(expected_season)}"
        )
    if "season_label" in pick and pick["season_label"] != season_label(expected_season):
        raise Failure(
            f"season_label {pick.get('season_label')!r} disagrees with {season_label(expected_season)!r}"
        )
    if "season_number" in pick and (
        type(pick["season_number"]) is not int or pick["season_number"] < 1
    ):
        raise Failure(f"invalid season_number {pick.get('season_number')!r}")


def pick_stake_units(pick: dict, pick_date: str) -> Decimal:
    """Unit stake (`1`, `1.5`, `3.5`, or `10`) for a verified pick."""
    raw_units = pick.get("stake_units")
    if raw_units is None:
        return expected_stake_units(pick_date, pick.get("rarity"), pick.get("sealed_at"))
    return Decimal(str(raw_units))


def pick_stake_usd(pick: dict, pick_date: str) -> Decimal:
    """Dollar stake (`STAKE_USD * stake_units`) for a verified pick."""
    return STAKE_USD * pick_stake_units(pick, pick_date)

# The highest rank, and so the highest `publication_order`, a product day can
# use: ranks run 1 to this. It is NOT the daily pick count. A day carries at most
# twenty-five live picks (twenty until 0xinsider/0xinsider#29429, when this bound
# moved from 25 to 30), but a pick the site withdrew or finally declined to release
# keeps its rank, and each one moves the day's rank space up by one, to this
# physical bound. Mirrors `MAX_PICK_RANK` in the site's backend and its
# `pick_of_the_day_pick_rank_chk` constraint. 2026-10-20 declined ranks 3 and 4
# and published ranks 21 and 22 as its 19th and 20th picks; a bound of twenty
# here stopped every Seal and Reveal run from 2026-10-20T23:31:18Z
# (0xinsider/0xinsider#27770). Historical ranks and proof bytes are unchanged.
# Private trading has a separate ten-rank contract.
MAX_PICK_RANK = 30

# Why the site withdrew a published pick from its record, as the ledger
# endpoint names it on a settled entry (`withdrawal_reason`, 0xinsider/0xinsider
# #25792). A withdrawn pick stays here with its commitment and its real
# outcome; it sits outside the hashed payload, so no hash moves when an entry
# gains it.
#
# - provider_game_cancelled: Polymarket's canonical sports status read
#   Cancelled. The site writes it automatically, only while the pick is pending.
# - published_after_kickoff (0xinsider/0xinsider#25838): the pick was published
#   at or after its game started, so it was never a pre-game pick. That includes
#   a suspended match that resumed later, where the provider moved its start
#   time to the resumption. Only an approved correction writes it, and it can
#   reach a pick that has already settled and opened here.
WITHDRAWAL_REASONS = ("provider_game_cancelled", "published_after_kickoff")

# Site pick IDs (the ledger's `pick_id`) withdrawn after they opened here. Each
# opened with no field and gains it once, with a disclosed revision (check 6),
# and is out of the record from the pin (withdrawn, known_late_withdrawal). A
# cancellation arrives with the pick's first opening, so only a reviewed
# correction adds an ID, with its evidence:
#
# - 514 (2026-10-06): withdrawn 07:10:49Z for provider_game_cancelled and
#   settled void at 08:10:02Z, before the ledger endpoint served the field
#   (0xinsider/0xinsider#25792).
# - 1 (2026-06-23, Portugal vs. Uzbekistan): published 2026-06-24 00:33:17Z;
#   its game kicked off 2026-06-23 17:00Z. published_after_kickoff.
# - 227 (2026-09-02, atp-bergs-taberne): first seen live 2026-09-01 21:20Z and
#   published 2026-09-02 18:15Z. published_after_kickoff.
# - 450 (2026-10-01, atp-shimizu-tomic): first seen live 2026-10-01 07:09Z and
#   published 2026-10-02 02:00Z. published_after_kickoff.
#
# The withdrawals of 1, 227 and 450 were approved 2026-10-17
# (0xinsider/0xinsider#25838).
KNOWN_LATE_WITHDRAWALS = frozenset({"1", "227", "450", "514"})

# Records stored before the ledger served `pick_id` keep a legacy slot identity,
# (pick_date, pick_rank), and carry no pick_id. This maps each such slot of a
# pinned pick to its site ID, so the pin reaches it. The slots come from the
# site's own rows (0xinsider/0xinsider#25838, read 2026-10-17).
LEGACY_LATE_WITHDRAWAL_SLOTS = {
    ("2026-06-23", 1): "1",
    ("2026-09-02", 6): "227",
}


def known_late_withdrawal(pick_date: str | None, pick: dict) -> bool:
    """Whether this record is a pinned late withdrawal (KNOWN_LATE_WITHDRAWALS).

    A record with a stable `pick_id` matches by it; a legacy record, which has
    none, matches by its (pick_date, pick_rank) slot.
    """
    pick_id = pick.get("pick_id")
    if pick_id is None:
        pick_id = LEGACY_LATE_WITHDRAWAL_SLOTS.get((pick_date, pick.get("pick_rank")))
    return pick_id in KNOWN_LATE_WITHDRAWALS


class Failure(Exception):
    """A check that did not pass, with the reason a reader needs."""


def valid_pick_id(value: object) -> bool:
    """The API's positive bigint identity, without numeric JSON rounding."""
    return (
        isinstance(value, str)
        and value.isascii()
        and value.isdecimal()
        and not value.startswith("0")
        and len(value) <= 19
        and int(value) <= 9_223_372_036_854_775_807
    )


def commitment_version(pick: dict) -> int:
    """Use explicit proof provenance; only legacy rows may omit it."""
    version = pick.get("commitment_version")
    if version is None:
        if pick.get("pre_commitment") or pick.get("state") == "uncommitted":
            if pick.get("commitment_hash") or pick.get("commitment_nonce"):
                raise Failure("uncommitted disclosure cannot carry a hash or nonce")
            return 1  # Unhashed disclosures retain the eight-field shape.
        if "pick_id" not in pick:
            return 1  # Existing records before stable identity are v1.
        raise Failure("committed stable pick has no commitment_version")
    if type(version) is not int or version not in (1, 2):
        raise Failure(f"unknown commitment_version {version!r}")
    if version == 2 and not valid_pick_id(pick.get("pick_id")):
        raise Failure("commitment_version 2 requires a stable pick_id")
    return version


def pick_identity(pick: dict) -> tuple[str, str | int]:
    """Stable ID for new records; the unchanged date file scopes legacy slots."""
    if "pick_id" in pick:
        if not valid_pick_id(pick["pick_id"]):
            raise Failure("pick_id must be a positive bigint decimal string")
        return "id", pick["pick_id"]
    if any(field in pick for field in (
        "publication_order", "is_free_selection", "supersedes_pick_id", "commitment_version"
    )):
        raise Failure("stable identity metadata is missing pick_id")
    rank = pick.get("pick_rank")
    if type(rank) is not int or not 1 <= rank <= MAX_PICK_RANK:
        raise Failure(f"invalid legacy pick_rank {rank!r}")
    return "rank", rank


def canonical_json(payload: dict, version: int = 1) -> str:
    """Reproduce the backend's canonical form byte for byte.

    Sorted keys, no insignificant whitespace, non-ASCII left raw. `backed_price`
    arrives as a STRING and stays one: rendering it as a float here would round
    it, and the hash would miss for exactly the picks whose price does not sit
    on a binary fraction. V1 keeps `pick_rank`; v2 replaces it with the stable
    string `pick_id` and adds integer `version: 2`.
    """
    if type(version) is not int or version not in (1, 2):
        raise Failure(f"unknown commitment_version {version!r}")
    keys = PAYLOAD_KEYS if version == 1 else V2_PAYLOAD_KEYS
    missing = keys - payload.keys()
    extra = payload.keys() - keys
    if missing or extra:
        raise Failure(
            f"payload key mismatch (missing={sorted(missing)}, unexpected={sorted(extra)})"
        )
    if not isinstance(payload["backed_price"], str):
        raise Failure("backed_price must be a JSON string to survive round-tripping")
    if version == 2:
        if type(payload["version"]) is not int or payload["version"] != 2:
            raise Failure("v2 payload must declare integer version 2")
        if not valid_pick_id(payload["pick_id"]):
            raise Failure("v2 payload pick_id must be a positive bigint decimal string")
        if type(payload["pick_outcome_index"]) is not int or payload["pick_outcome_index"] not in (0, 1):
            raise Failure("v2 payload pick_outcome_index must be integer 0 or 1")
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def seal(payload: dict, nonce_hex: str, version: int = 1) -> str:
    try:
        nonce = bytes.fromhex(nonce_hex)
    except ValueError as exc:
        raise Failure(f"nonce is not hex: {exc}") from None
    if len(nonce) != 32:
        raise Failure(f"nonce must be 32 bytes, got {len(nonce)}")
    return hashlib.sha256(canonical_json(payload, version).encode("utf-8") + nonce).hexdigest()


def self_test() -> None:
    """Fail loudly if this script and the sealer have drifted apart."""
    if canonical_json(VECTOR_PAYLOAD) != VECTOR_CANONICAL:
        raise SystemExit(
            "FATAL: canonical_json does not reproduce the pinned vector.\n"
            "  This script no longer matches the sealer. Every result below "
            "would be meaningless, so nothing was checked."
        )
    if seal(VECTOR_PAYLOAD, VECTOR_NONCE) != VECTOR_HASH:
        raise SystemExit("FATAL: seal() does not reproduce the pinned vector hash.")


def git(*args: str) -> str:
    result = subprocess.run(
        ["git", *args], capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        raise Failure(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def utc(moment: datetime) -> str:
    """One instant, in one form, so two of them can be compared by eye.

    A commit date carries the committer's own offset, and every timestamp in
    the ledger is written as UTC with a literal Z. A message that prints a
    `+03:00` commit date beside a `Z` kickoff invites a reader to conclude the
    opposite of what it says, so everything printed here is moved to UTC first.
    """
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_ts(value: str, what: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise Failure(f"{what} is not a valid timestamp: {value!r}") from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def first_commit_introducing(path: Path, needle: str) -> tuple[str, datetime]:
    """The oldest commit whose version of `path` contains `needle`.

    Walked oldest-first and returns on the first hit, so a hash that was
    reintroduced later cannot masquerade as an earlier commitment. `--follow`
    is deliberately NOT used: a rename would let an unrelated file's history
    supply an earlier date.
    """
    log = git("log", "--reverse", "--format=%H %aI", "--", str(path)).strip()
    if not log:
        raise Failure(f"no git history for {path}")
    for line in log.splitlines():
        sha, _, iso = line.partition(" ")
        blob = subprocess.run(
            ["git", "show", f"{sha}:{path}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if blob.returncode == 0 and needle in blob.stdout:
            return sha, parse_ts(iso, "commit date")
    raise Failure(f"{needle[:16]}... never appears in the history of {path}")


def load_outages() -> list[dict]:
    """Every committed mirror-outage window, one JSON file each under outages/.

    A window records a period in which this repository could not copy a hash out
    of the ledger endpoint: the mirror existed and was down. It carries an `id`
    matching its filename, a `start` and `end` in the same RFC 3339 whole-second
    form as a kickoff, a `cause`, and a `reference` to where the incident is
    written up.

    `end` is null while the window is OPEN. The mirror writes the window itself,
    in the run that first fails to read the ledger, and at that moment the end of
    the outage is not a fact anyone has: it is set by the first run that reads
    the ledger again. An open window is treated as running to FOREVER for the one
    test that reads its end -- whether a kickoff fell inside it -- and is
    otherwise an ordinary window.

    A window is not a proof and it upgrades nothing. A pick whose kickoff falls
    inside one still has no pre-game commitment in this repository; it is
    reported as OUTAGE and subtracted from the proven set, exactly as
    `pre_commitment` is. All the window does is name which gap a late hash
    belongs to, so a reader can tell a broken proof from a broken mirror.

    What makes it believable is ordering, which git checks without trusting
    anyone: the window's own commit must predate the commit that first
    introduced the hash it covers (`window_commit`). A window written afterwards
    is an excuse composed once the problem was known, which is the backdated
    record this whole repository exists to rule out. Writing the window at the
    moment of failure, rather than remembering to write one later, is what makes
    that ordering hold by construction instead of by anyone's diligence.

    A malformed file stops the run. A window is a claim about history, and one
    nobody can parse is not a claim worth reading past.
    """
    windows: list[dict] = []
    if not OUTAGE_DIR.is_dir():
        return windows
    for path in sorted(OUTAGE_DIR.glob("*.json")):
        text = path.read_text()
        try:
            window = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path}: not valid JSON: {exc}")
        if not isinstance(window, dict):
            raise SystemExit(f"{path}: an outage window must be a JSON object")
        missing = sorted({"id", "start", "end", "cause", "reference"} - window.keys())
        if missing:
            raise SystemExit(f"{path}: outage window is missing {missing}")
        if window["id"] != path.stem:
            raise SystemExit(
                f"{path}: id is {window['id']!r} but the file is named {path.stem!r}. "
                f"A pick names a window by id, so the two must be the same string."
            )
        for field in ("start", "end"):
            value = window[field]
            if field == "end" and value is None:
                # Open: the outage has not ended yet. `start` is never null --
                # a window with no beginning names no period at all.
                continue
            if not (isinstance(value, str) and len(value) == 20 and value.endswith("Z")):
                allowed = " (or null, while the window is open)" if field == "end" else ""
                raise SystemExit(
                    f"{path}: {field} must be RFC 3339 whole seconds with a literal Z"
                    f"{allowed}, got {value!r}"
                )
            # `window_commit` dates this window by searching the file's history
            # for its exact quoted `start`. A value that also appears elsewhere
            # in the file could match a line nobody meant to pin, and the window
            # would be dated by that line instead of by its own bound.
            occurrences = text.count(f'"{value}"')
            if occurrences != 1:
                raise SystemExit(
                    f"{path}: {value} appears {occurrences} times in quotes in this file. "
                    f"A window's start and end must each appear exactly once, so the "
                    f"commit that set them can be found. Reword the other mention."
                )
        try:
            window["start_at"] = parse_ts(window["start"], f"{path} start")
            window["end_at"] = (
                FOREVER
                if window["end"] is None
                else parse_ts(window["end"], f"{path} end")
            )
        except Failure as exc:
            raise SystemExit(f"{path}: {exc}")
        # An open window passes this by construction: nothing is after FOREVER.
        if window["start_at"] >= window["end_at"]:
            raise SystemExit(
                f"{path}: start {window['start']} is not before end {window['end']}"
            )
        window["open"] = window["end"] is None
        window["path"] = path
        windows.append(window)
    return windows


def window_covering(kickoff: datetime, windows: list[dict]) -> dict | None:
    """The committed outage window a kickoff falls inside, if any."""
    for window in windows:
        if window["start_at"] <= kickoff <= window["end_at"]:
            return window
    return None


def window_bounds(window: dict) -> str:
    """The window's span, in the form a message prints it."""
    if window["end"] is None:
        return f"{window['start']} to still open"
    return f"{window['start']} to {window['end']}"


def window_commit(window: dict) -> tuple[str, datetime]:
    """When this window was FIRST written here, and in which commit.

    The commit that introduced the window's `start`, which is the commit that
    created the file: the mirror writes `start` when it opens the window and
    never rewrites it. That instant is the window's claim -- "the mirror could
    not read the ledger from here" -- and it is what has to predate the hashes
    the window covers.

    Deliberately NOT the later of `start` and `end`. A window is opened with
    `end: null` at the first failed fetch and closed by the first successful
    one, and closing it is bookkeeping about a gap that was already recorded,
    not a new claim. Dating the window by its close would move its timestamp
    forward to the same run -- often the same SECOND, since the close and the
    backlog commit follow each other by milliseconds -- and the record the
    mirror made in real time would read as an excuse written afterwards.

    What this gives up is narrow, and the rest of check 2 covers it. Moving
    `start` earlier after the fact still carries its own late first commit and
    still fails here. Pushing `end` out later no longer does, but a wider `end`
    only reaches kickoffs the mirror was up for, and a pick marked `outage`
    whose hash landed before its kickoff is already reported as a marker
    claiming a gap that did not happen to it.
    """
    return first_commit_introducing(window["path"], f'"{window["start"]}"')


def pre_game_check(
    who: str, path: Path, pick: dict, payload: dict, windows: dict[str, dict]
) -> tuple[list[str], str | None, str | None]:
    """Check 2 for one pick. Returns (failures, notice, unproven class).

    The commit that FIRST introduced this pick's hash must predate its kickoff.
    When it does not, there is exactly one thing that turns the failure into a
    reported gap instead, and every part of it is checked here:

      * the pick names an `outage` window that is committed under outages/;
      * this pick's kickoff falls inside that window;
      * the window's own commit predates the commit that introduced the hash.

    The last one is the one with teeth. It is why a window cannot be written to
    excuse a hash that has already landed, and when it fails the pick stays a
    PRE-GAME failure and the output says why the window did not apply.

    A notice is never a pass. The caller counts it and takes the pick OUT of the
    proven set; it means "this pick has no pre-game proof here, and this is the
    committed outage that is why".
    """
    failures: list[str] = []
    kickoff = parse_ts(payload["kickoff"], "kickoff")
    sha, when = first_commit_introducing(path, pick["commitment_hash"])
    marker = pick.get("outage")
    late_marker = pick.get("late_unproven")

    if late_marker is not None and late_marker is not True:
        return [f"PRE-GAME {who}: late_unproven must be true"], None, None
    if marker is not None and late_marker:
        return [f"PRE-GAME {who}: outage and late_unproven cannot coexist"], None, None

    if when < kickoff:
        if late_marker:
            failures.append(
                f"PRE-GAME {who}: late_unproven marker on a hash first committed "
                f"{utc(when)}, before kickoff {utc(kickoff)}"
            )
        if marker is not None:
            failures.append(
                f"OUTAGE   {who}: carries an outage marker ({marker}) but its hash was "
                f"first committed {utc(when)}, BEFORE kickoff {utc(kickoff)}. "
                f"This pick is proven; the marker claims a gap that did not happen to it."
            )
        return failures, None, None

    late = (
        f"PRE-GAME {who}: hash first committed {utc(when)} in {sha[:10]}, "
        f"at or AFTER kickoff {utc(kickoff)}. "
        f"This pick is not proven to predate its game."
    )
    if marker is None:
        if late_marker:
            late_key = pick.get("pick_id") if "pick_id" in pick else payload.get("pick_rank")
            expected = KNOWN_LATE_COMMITS.get((payload["pick_date"], late_key))
            if expected is None and payload.get("pick_rank") is not None:
                expected = KNOWN_LATE_COMMITS.get((payload["pick_date"], payload.get("pick_rank")))
            if sha == expected:
                return [], (
                    f"UNPROVEN {who}: hash first appeared {utc(when)} in {sha[:10]}, "
                    f"after kickoff {utc(kickoff)}. This historical incident is "
                    "disclosed, not counted as pre-game proof."
                ), "late"
            return [late, f"PRE-GAME {who}: late_unproven is not a reviewed incident "
                    f"at this first commit ({sha[:10]})"], None, None
        return [late], None, None

    window = windows.get(marker)
    if window is None:
        return [
            late,
            f"OUTAGE   {who}: names outage window {marker!r}, which is not committed "
            f"under {OUTAGE_DIR}/. A window that is not in this repository explains "
            f"nothing and was ignored.",
        ], None, None

    if not (window["start_at"] <= kickoff <= window["end_at"]):
        return [
            late,
            f"OUTAGE   {who}: kickoff {utc(kickoff)} is outside window {marker} "
            f"({window_bounds(window)}). A window covers the games that "
            f"started while the mirror was down, and no others. Ignored.",
        ], None, None

    window_sha, window_when = window_commit(window)
    if window_when >= when:
        return [
            late,
            f"OUTAGE   {who}: window {marker} was itself committed {utc(window_when)} "
            f"in {window_sha[:10]}, at or AFTER the hash it covers ({utc(when)} in "
            f"{sha[:10]}). A window written once the hash had landed is an excuse, not a "
            f"record, and was ignored.",
        ], None, None

    return failures, (
        f"OUTAGE   {who}: kickoff {utc(kickoff)} fell inside {marker} "
        f"({window_bounds(window)}, committed {utc(window_when)} in "
        f"{window_sha[:10]}). The hash first reached this repository {utc(when)}, "
        f"after the game, because the mirror could not read the ledger before it. "
        f"NOT proven, and not counted as proven. See {window['path']}."
    ), "outage"


def pick_history(path: Path, current: dict) -> list[dict]:
    """Every committed version of one pick in this file, oldest first.

    One `git show` per commit that touched the file. Checks 3 and 6 both read
    this, so the history is walked once per pick rather than once per check.
    A commit whose version of the file does not parse, or does not contain this
    identity, contributes nothing and is skipped rather than guessed at.
    """
    versions: list[dict] = []
    for sha in git("log", "--reverse", "--format=%H", "--", str(path)).split():
        blob = subprocess.run(
            ["git", "show", f"{sha}:{path}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if blob.returncode != 0:
            continue
        try:
            day = json.loads(blob.stdout)
        except json.JSONDecodeError:
            continue
        for pick in day.get("picks", []):
            if pick_identity(pick) == pick_identity(current):
                versions.append({"commit": sha, "pick": pick})
                break
    return versions


def payload_versions(history: list[dict]) -> list[str]:
    """Every distinct canonical payload this pick has ever had in this file."""
    seen: list[str] = []
    for version in history:
        pick = version["pick"]
        if "payload" not in pick:
            continue
        try:
            form = canonical_json(pick["payload"], commitment_version(pick))
        except Failure:
            form = json.dumps(pick["payload"], sort_keys=True)
        if form not in seen:
            seen.append(form)
    return seen


def collapse(values: list) -> list:
    """Drop consecutive repeats. [a, a, b, a] -> [a, b, a].

    A commit that rewrites a day file for one rank leaves every other rank
    byte-identical, so the same outcome appears again and again without anything
    having changed. Only a value DIFFERENT from the one before it is a change.
    """
    out: list = []
    for value in values:
        if not out or out[-1] != value:
            out.append(value)
    return out


def correction_failures(
    who: str, history: list[dict], current: dict, pick_date: str | None = None
) -> list[str]:
    """Check 6. An outcome that moved must say so in `revisions`.

    Four assertions, and the first is the one with teeth:

    1. The sequence of outcomes this pick has held, with consecutive repeats
       collapsed, must match the outcomes its final `revisions` array records.
       An outcome edited from `loss` to `win` with no revision appended leaves a
       two-step history against a one-entry array, and fails here.
    2. `revisions` only ever grew: each committed version of the array must be a
       prefix of the next. A shortened or rewritten array fails, which is the
       same edit made one level up.
    3. `commitment_hash` is identical at every point. A correction that moves
       the hash is not a correction, because the commitment is over the pick and
       the pick did not change.
    4. The same disclosure rule as the first, for `withdrawal_reason`: every
       withdrawal the pick has held must appear in `revisions`, in order. A
       withdrawal takes the pick out of the record, so one added silently would
       flatter it exactly as an edited outcome would.

    Note that a legitimate correction PASSES all four. This check does not
    object to an outcome changing. It objects to an outcome changing quietly.
    """
    failures: list[str] = []

    observed = collapse([v["pick"]["outcome"] for v in history if v["pick"].get("outcome")])
    recorded = collapse(
        [entry.get("outcome") for entry in current.get("revisions") or [] if isinstance(entry, dict)]
    )
    if observed and recorded != observed:
        arrow = " -> ".join(observed)
        if len(recorded) < len(observed):
            failures.append(
                f"CORRECTIONS {who}: outcome went {arrow} across history but revisions "
                f"records only {len(recorded)} entry"
                f"{'' if len(recorded) == 1 else ' entries'}"
            )
        else:
            failures.append(
                f"CORRECTIONS {who}: outcome went {arrow} across history but revisions "
                f"records {' -> '.join(str(value) for value in recorded)}"
            )

    previous: list | None = None
    for version in history:
        revisions = version["pick"].get("revisions")
        if revisions is None:
            continue
        if previous is not None and revisions[: len(previous)] != previous:
            failures.append(
                f"CORRECTIONS {who}: revisions was rewritten in {version['commit'][:10]}. "
                f"It held {len(previous)} entry/entries and must only ever be appended to."
            )
            break
        previous = revisions

    # A withdrawal moves the pick out of the record, which is the shape a
    # suppressed loss would take, so it is held to the outcome's rule: every
    # withdrawal this pick has held across history appears in its revisions.
    # A revision written before the field existed records no withdrawal,
    # which is what the pick held then.
    held = collapse(
        [v["pick"].get("withdrawal_reason") for v in history if v["pick"].get("outcome")]
    )
    disclosed = collapse(
        [entry.get("withdrawal_reason") for entry in current.get("revisions") or [] if isinstance(entry, dict)]
    )
    if held and disclosed != held:
        failures.append(
            f"CORRECTIONS {who}: withdrawal went {' -> '.join(str(value) for value in held)} "
            f"across history but revisions record {' -> '.join(str(value) for value in disclosed)}"
        )
    # The site's automatic cancellation withdraws a pick only while it is
    # pending, so such a pick arrives here withdrawn at its first opening, and a
    # withdrawal is never reversed. The exceptions are pinned
    # (KNOWN_LATE_WITHDRAWALS): a pick withdrawn before the ledger endpoint
    # named withdrawals, or by an approved published_after_kickoff correction
    # after it opened here, gains the field once, disclosed above.
    pinned_late = (
        len(held) == 2 and held[0] is None and known_late_withdrawal(pick_date, current)
    )
    if len(held) > 1 and not pinned_late:
        failures.append(
            f"CORRECTIONS {who}: withdrawal went {' -> '.join(str(value) for value in held)} "
            f"after the pick opened. A withdrawal is written before settlement and never reversed."
        )

    hashes = collapse([v["pick"].get("commitment_hash") for v in history])
    hashes = [value for value in hashes if value]
    if len(set(hashes)) > 1:
        failures.append(
            f"CORRECTIONS {who}: commitment_hash changed across history "
            f"({' -> '.join(value[:16] + '...' for value in hashes)}). "
            f"The commitment is over the pick, never over the outcome."
        )
    return failures


def observation_failures(who: str, history: list[dict], current: dict) -> list[str]:
    """A first observation is appended at seal and survives reveal unchanged."""
    values = [version["pick"].get("first_observation") for version in history]
    values.append(current.get("first_observation"))
    if any(value is not None for value in values) and any(value != values[0] for value in values):
        return [f"OBSERVATION {who}: first observation was added later, changed or removed"]
    return []


def tier_stake_failures(
    who: str, history: list[dict], current: dict, pick_date: str
) -> list[str]:
    """Tier, stake, and season identity are write-once and sealed before kickoff in Season II+."""
    failures: list[str] = []
    for field in ("rarity", "stake_units", "season", "season_number"):
        seen_raw = [v["pick"][field] for v in history if field in v["pick"]]
        if field in current:
            seen_raw.append(current[field])
        if not seen_raw:
            continue
        if field == "stake_units":
            normalized = [Decimal(str(val)) for val in seen_raw]
        else:
            normalized = seen_raw
        if any(val != normalized[0] for val in normalized[1:]):
            failures.append(
                f"STAKE    {who}: {field} changed across history ({seen_raw[0]!r} -> {seen_raw[-1]!r})"
            )
    if (
        season_for_date(pick_date) >= 2
        and not current.get("pre_commitment")
        and history
    ):
        first_sealed = next(
            (v["pick"] for v in history if v["pick"].get("commitment_hash")),
            None,
        )
        if first_sealed is not None:
            for field in ("rarity", "stake_units", "season"):
                if field not in first_sealed:
                    failures.append(
                        f"STAKE    {who}: Season II+ committed pick lacked {field} in its first hash commit"
                    )
    return failures


def withdrawn(pick: dict, pick_date: str | None = None) -> bool:
    """Whether the site withdrew this opened pick, so it leaves the record.

    The site's record (its archive, its stats page, its emails) leaves a
    withdrawn pick out of every count and money figure: wins, losses, voids,
    the hit rate, profit, staked and ROI (0xinsider/0xinsider#26254; the
    ledger endpoint's contract is
    `backend/docs/internal-api/167-pick-of-the-day-commitment-ledger.md`).
    This record applies the same rule, so the two publish one record. The pick stays here, opened and verified with its real
    outcome, and the record reports it separately as `withdrawn`.

    A pinned late withdrawal (KNOWN_LATE_WITHDRAWALS) is withdrawn from the
    pin, before its record gains the field: the pin is the reviewed fact, and
    the record's figures do not depend on when the mirror next runs.
    """
    return pick.get("state") == "opened" and (
        pick.get("withdrawal_reason") is not None
        or known_late_withdrawal(pick_date or pick.get("pick_date"), pick)
    )


def in_money(pick: dict, pick_date: str | None = None) -> bool:
    """Whether a pick's stake counts in profit, staked and ROI.

    An opened win or loss, unless the site withdrew the pick (`withdrawn`). A
    void is not staked: its game had no winner, so the record counts it as no
    bet. It stays in the outcome tallies as a void and enters no money figure,
    as it enters no hit rate (0xinsider/0xinsider#26178). The site's owner of
    the rule is `pick_staked_outcome` in 0xinsider/0xinsider
    `backend/crates/core/src/pick_valuation.rs` (#25784, #26178).
    """
    return (
        pick.get("state") == "opened"
        and pick.get("outcome") in ("win", "loss")
        and not withdrawn(pick, pick_date)
    )


def stake_return(
    outcome: str, price: Decimal, stake_usd: Decimal = STAKE_USD
) -> Decimal | None:
    """What `stake_usd` returned (`STAKE_USD * stake_units`). Mirrors the site's own arithmetic.

    The stake buys `stake_usd/price` shares. A win pays 1 on each, so it returns
    `stake_usd/price`; a loss pays nothing. A void has no return: its game had
    no winner, so the record counts it as no bet and leaves it out of every
    money figure (0xinsider/0xinsider#26178). The site's owner is
    `pick_gross_return` in 0xinsider/0xinsider
    `backend/crates/core/src/pick_valuation.rs`. A settled pick with no usable
    price is excluded from money totals rather than guessed at, and is still
    counted in the outcome tallies.
    """
    if outcome == "win":
        return None if price <= 0 else stake_usd / price
    if outcome == "loss":
        return Decimal(0)
    return None


def load_ledger() -> list[tuple[Path, dict]]:
    if not LEDGER_DIR.is_dir():
        raise SystemExit(f"no {LEDGER_DIR}/ directory -- run this from the repository root")
    days = []
    stable_ids: set[str] = set()
    for path in sorted(LEDGER_DIR.rglob("*.json")):
        try:
            day = json.loads(path.read_text())
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path}: not valid JSON: {exc}")
        pick_date = day.get("pick_date")
        if not isinstance(pick_date, str) or path != LEDGER_DIR / pick_date[:4] / pick_date[5:7] / f"{pick_date}.json":
            raise SystemExit(f"{path}: filename does not match pick_date {pick_date!r}")
        seen: set[tuple[str, str | int]] = set()
        for pick in day.get("picks", []):
            rank = pick.get("pick_rank")
            try:
                identity = pick_identity(pick)
                version = commitment_version(pick)
            except Failure as exc:
                raise SystemExit(f"{path}: {exc}") from None
            if identity in seen:
                raise SystemExit(f"{path}: repeated pick identity {identity!r}")
            seen.add(identity)
            if identity[0] == "id":
                pick_id = pick["pick_id"]
                if pick_id in stable_ids:
                    raise SystemExit(f"{path}: repeated stable pick_id {pick_id}")
                stable_ids.add(pick_id)
                if "publication_order" not in pick:
                    raise SystemExit(f"{path}: stable pick lacks publication_order")
                if type(pick.get("is_free_selection")) is not bool:
                    raise SystemExit(f"{path}: stable pick lacks explicit free designation")
                replacement = pick.get("supersedes_pick_id")
                if replacement is not None and (
                    not valid_pick_id(replacement) or replacement == pick_id
                ):
                    raise SystemExit(f"{path}: invalid supersedes_pick_id")
            order = pick.get("publication_order", rank)
            if type(order) is not int or not 1 <= order <= MAX_PICK_RANK:
                raise SystemExit(f"{path}: invalid publication_order {order!r}")
            if "withdrawal_reason" in pick and (
                pick.get("state") != "opened"
                or pick["withdrawal_reason"] not in WITHDRAWAL_REASONS
            ):
                # The mirror writes the field only on an opened pick, and only
                # when the site withdrew it; a counted pick carries no key.
                raise SystemExit(f"{path}: {identity!r} invalid withdrawal_reason")
            payload = pick.get("payload")
            observation = pick.get("first_observation")
            if pick.get("state") == "sealed" and not pick.get("kickoff") and observation is None:
                raise SystemExit(f"{path}: {identity!r} hidden sealed kickoff lacks its first observation")
            if observation is not None:
                if not isinstance(observation, dict) or set(observation) != {"observed_at", "parent_commit", "run"}:
                    raise SystemExit(f"{path}: {identity!r} invalid first_observation structure")
                if not all(isinstance(value, str) and value for value in observation.values()):
                    raise SystemExit(f"{path}: {identity!r} invalid first_observation values")
                try:
                    if not observation["observed_at"].endswith("Z"):
                        raise Failure("first observation must be an explicit UTC instant")
                    parse_ts(observation["observed_at"], "first observation")
                except Failure as exc:
                    raise SystemExit(f"{path}: {identity!r}: {exc}") from None
            if isinstance(payload, dict) and (
                payload.get("pick_date") != pick_date
                or (version == 1 and payload.get("pick_rank") != rank)
                or (version == 2 and payload.get("pick_id") != pick.get("pick_id"))
            ):
                raise SystemExit(f"{path}: {identity!r} payload identity disagrees with its ledger row")
            if isinstance(payload, dict) and not pick.get("pre_commitment"):
                try:
                    canonical_json(payload, version)
                except Failure as exc:
                    raise SystemExit(f"{path}: {identity!r}: {exc}") from None
            try:
                validate_season_and_stake(pick, pick_date)
            except Failure as exc:
                raise SystemExit(f"{path}: {identity!r}: {exc}") from None
        days.append((path, day))
    return days


def parse_season_filter(raw: str, now: datetime) -> int | None:
    """Return `None` for `all`, or the positive season integer to verify."""
    cleaned = raw.strip().lower()
    if cleaned == "all":
        return None
    if cleaned == "current":
        et_now = now - timedelta(hours=5)
        return season_for_date(et_now.strftime("%Y-%m-%d"))
    if cleaned.isdecimal() and int(cleaned) >= 1:
        return int(cleaned)
    raise SystemExit(
        f"invalid --season {raw!r}: expected 'all', 'current', or a positive integer (1, 2, ...)"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--skip-git",
        action="store_true",
        help="skip the history checks (2, 3 and 6). They need a full clone, not a shallow one.",
    )
    parser.add_argument(
        "--season",
        default="all",
        help="verify one season ('1', '2', ..., or 'current') or 'all' (default).",
    )
    args = parser.parse_args()

    self_test()
    print(f"self-test OK  algo={COMMITMENT_ALGO}\n")

    now = datetime.now(timezone.utc)
    target_season = parse_season_filter(args.season, now)
    days = load_ledger()
    if target_season is not None:
        days = [
            (path, day)
            for path, day in days
            if season_for_date(day["pick_date"]) == target_season
        ]
        print(
            f"scope       {season_label(target_season)} ({season_year(target_season)})"
        )
    if not days:
        if target_season is not None:
            print(
                f"PASSED  {season_label(target_season)} ({season_year(target_season)}) has 0 published picks yet."
            )
            return 0
        print("ledger is empty: nothing to verify, and nothing is claimed.")
        return 0

    windows = {window["id"]: window for window in load_outages()}

    failures: list[str] = []
    skips: list[str] = []
    outage_notes: list[str] = []
    pending_notes: list[str] = []
    late_notes: list[str] = []
    opened = sealed = pre_commitment = outage = late_unproven = 0
    wins = losses = voids = 0
    # Opened picks the site withdrew, by their real outcome. They leave the
    # record (`withdrawn`) and are reported beside it.
    withdrawn_outcomes = {"win": 0, "loss": 0, "void": 0}
    profit = Decimal(0)
    staked = Decimal(0)
    has_tiered_stakes = False
    season_tallies: dict[int, dict[str, object]] = {}

    def season_bucket(season_num: int) -> dict[str, object]:
        if season_num not in season_tallies:
            season_tallies[season_num] = {
                "opened": 0,
                "sealed": 0,
                "wins": 0,
                "losses": 0,
                "voids": 0,
                "withdrawn": 0,
                "profit": Decimal(0),
                "staked": Decimal(0),
            }
        return season_tallies[season_num]

    for path, day in days:
        pick_date = day.get("pick_date", "")
        s_bucket = season_bucket(season_for_date(pick_date))
        for pick in day.get("picks", []):
            rank = pick.get("pick_rank")
            identity = pick_identity(pick)
            who = f"{pick_date} {identity[0]} {identity[1]}"
            state = pick.get("state")

            if state == "sealed":
                sealed += 1
                s_bucket["sealed"] = int(s_bucket["sealed"]) + 1
                kickoff_raw = pick.get("kickoff")
                if kickoff_raw:
                    try:
                        if parse_ts(kickoff_raw, "kickoff") + SETTLEMENT_GRACE < now:
                            failures.append(
                                f"GAPS     {who}: sealed, still unopened "
                                f"{SETTLEMENT_GRACE} after kickoff. A suppressed "
                                f"loss would look exactly like this."
                            )
                    except Failure as exc:
                        failures.append(f"GAPS     {who}: {exc}")
                else:
                    pending_notes.append(
                        f"PENDING  {who}: kickoff withheld; pre-game timing and "
                        "kickoff-based gap checks await the canonical opened payload."
                    )
                if not args.skip_git and (
                    pick.get("first_observation") is not None
                    or any(k in pick for k in ("rarity", "stake_units", "season", "season_number"))
                ):
                    try:
                        sealed_history = pick_history(path, pick)
                        if pick.get("first_observation") is not None:
                            failures.extend(observation_failures(who, sealed_history, pick))
                        failures.extend(tier_stake_failures(who, sealed_history, pick, pick_date))
                    except Failure as exc:
                        failures.append(f"OBSERVATION {who}: {exc}")
                continue

            if state != "opened":
                failures.append(f"STATE    {who}: unknown state {state!r}")
                continue

            opened += 1
            s_bucket["opened"] = int(s_bucket["opened"]) + 1
            outcome = pick.get("outcome")
            if outcome not in ("win", "loss", "void"):
                failures.append(f"STATE    {who}: unknown outcome {outcome!r}")
            elif withdrawn(pick, pick_date):
                withdrawn_outcomes[outcome] += 1
                s_bucket["withdrawn"] = int(s_bucket["withdrawn"]) + 1
            elif outcome == "win":
                wins += 1
                s_bucket["wins"] = int(s_bucket["wins"]) + 1
            elif outcome == "loss":
                losses += 1
                s_bucket["losses"] = int(s_bucket["losses"]) + 1
            else:
                voids += 1
                s_bucket["voids"] = int(s_bucket["voids"]) + 1

            # Walked once here and read by checks 3 and 6. Check 6 covers EVERY
            # opened pick, `pre_commitment` ones included: those carry no hash
            # to verify, but their outcome can be edited in place exactly like
            # any other, and that edit is what check 6 is for.
            history: list[dict] | None = None
            if not args.skip_git:
                try:
                    history = pick_history(path, pick)
                except Failure as exc:
                    skips.append(f"HISTORY  {who}: {exc}")

            if pick.get("pre_commitment"):
                pre_commitment += 1
            else:
                # 1. HASH
                try:
                    payload = pick["payload"]
                    recomputed = seal(payload, pick["commitment_nonce"], commitment_version(pick))
                    if recomputed != pick["commitment_hash"]:
                        failures.append(
                            f"HASH     {who}: recomputed {recomputed[:16]}... "
                            f"but the ledger committed {pick['commitment_hash'][:16]}..."
                        )
                    elif not args.skip_git:
                        # 2. PRE-GAME
                        try:
                            problems, notice, unproven_class = pre_game_check(
                                who, path, pick, payload, windows
                            )
                            failures.extend(problems)
                            if unproven_class == "outage" and notice is not None:
                                outage_notes.append(notice)
                                outage += 1
                            elif unproven_class == "late" and notice is not None:
                                late_notes.append(notice)
                                late_unproven += 1
                        except Failure as exc:
                            failures.append(f"PRE-GAME {who}: {exc}")
                    elif pick.get("outage"):
                        # History was not walked, so the ordering that is the
                        # only reason to believe a window cannot be checked. The
                        # marker is counted so the totals have the same shape
                        # either way, and the skip notice at the end says what
                        # that count is worth here.
                        outage += 1
                    elif pick.get("late_unproven"):
                        late_unproven += 1
                except KeyError as exc:
                    failures.append(f"HASH     {who}: opened pick missing {exc}")
                except Failure as exc:
                    failures.append(f"HASH     {who}: {exc}")

                # 3. IMMUTABLE
                if history is not None:
                    versions = payload_versions(history)
                    if len(versions) > 1:
                        failures.append(
                            f"IMMUTABLE {who}: payload changed {len(versions)} times "
                            f"in this file's history. It must be written once."
                        )

            # 6. CORRECTIONS
            if history is not None:
                failures.extend(correction_failures(who, history, pick, pick_date))
                failures.extend(observation_failures(who, history, pick))
                failures.extend(tier_stake_failures(who, history, pick, pick_date))

            # 5. RECORD
            try:
                price = Decimal(str(pick.get("payload", {}).get("backed_price", "")))
            except (InvalidOperation, ValueError):
                price = Decimal(-1)
            pick_stake = pick_stake_usd(pick, pick_date)
            value = stake_return(outcome, price, pick_stake) if price > 0 else None
            if value is not None and in_money(pick, pick_date):
                profit += value - pick_stake
                staked += pick_stake
                if pick_stake != STAKE_USD or tiered_stakes_active(pick_date, pick.get("sealed_at")):
                    has_tiered_stakes = True
                s_bucket["profit"] = Decimal(s_bucket["profit"]) + (value - pick_stake)
                s_bucket["staked"] = Decimal(s_bucket["staked"]) + pick_stake

    decided = wins + losses
    print(f"picks       {opened} opened, {sealed} sealed and pending")
    if pre_commitment:
        print(
            f"            {pre_commitment} of the opened picks predate this ledger "
            f"and carry NO pre-game proof"
        )
    if outage:
        print(
            f"            {outage} kicked off during a committed mirror outage and "
            f"carry NO pre-game proof either"
        )
    if late_unproven:
        print(
            f"            {late_unproven} hashes first appeared after kickoff "
            f"and carry NO pre-game proof"
        )
    print(f"record      {wins}W {losses}L {voids}V")
    withdrawn_count = sum(withdrawn_outcomes.values())
    if withdrawn_count:
        print(
            f"withdrawn   {withdrawn_count} opened and verified, left out of the record as on "
            f"the site ({withdrawn_outcomes['win']}W {withdrawn_outcomes['loss']}L "
            f"{withdrawn_outcomes['void']}V)"
        )
    if decided:
        print(f"hit rate    {wins / decided * 100:.1f}%  over {decided} decided")
    if staked > 0:
        tiered = has_tiered_stakes or any(s >= 2 for s in season_tallies) or (
            target_season is not None and target_season >= 2
        )
        label = f"${STAKE_USD:,.0f}/unit" if tiered else f"${STAKE_USD:,.0f}/pick"
        units = profit / STAKE_USD
        print(
            f"profit at {label}: {profit:+,.2f} USD ({units:+.2f}u) on {staked:,.0f} "
            f"staked, before fees ({profit / staked * 100:+.1f}% ROI)"
        )
    if target_season is None and season_tallies:
        for s_num in sorted(season_tallies):
            sb = season_tallies[s_num]
            s_w = int(sb["wins"])
            s_l = int(sb["losses"])
            s_v = int(sb["voids"])
            s_dec = s_w + s_l
            s_prof = Decimal(sb["profit"])
            s_staked = Decimal(sb["staked"])
            s_units = s_prof / STAKE_USD
            s_hr = f"{s_w / s_dec * 100:.1f}%" if s_dec else "n/a"
            s_roi = f"{s_prof / s_staked * 100:+.1f}% ROI" if s_staked else "0 staked"
            print(
                f"season {s_num}    {season_label(s_num)} ({season_year(s_num)}): "
                f"{s_w}W {s_l}L {s_v}V ({s_hr}), {s_units:+.2f}u / {s_prof:+,.2f} USD ({s_roi})"
            )
    print("            compare these against https://0xinsider.com/pick-of-the-day\n")

    for note in outage_notes + late_notes:
        print(f"  {note}")
    if outage_notes or late_notes:
        print()

    for note in pending_notes:
        print(note)
    if pending_notes:
        print("         Withheld clocks are unresolved checks, not pre-game proof.\n")

    for note in skips:
        print(f"SKIP {note}")
    if skips:
        print()

    if failures:
        print(f"FAILED  {len(failures)} problem(s):\n")
        for line in failures:
            print(f"  {line}")
        return 1

    proven = opened - pre_commitment - outage - late_unproven
    if args.skip_git:
        print(f"PASSED  arithmetic and available hashes; {proven} pick(s) are unverified by this run.")
    else:
        print(f"PASSED  {proven} pick(s) have a git author date before kickoff.")
        print("        Author dates alone do not prove when GitHub received a hash.")
    if outage:
        print(
            f"        {outage} more reached kickoff during a committed mirror outage\n"
            f"        and are reported above. They are NOT proven by this repository."
        )
    if args.skip_git:
        print(
            "        History checks were skipped, so nothing here rules out a\n"
            "        backdated seal, an outcome edited in place, or an outage\n"
            "        window written after the hash it claims to explain."
        )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
