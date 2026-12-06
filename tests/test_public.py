"""Public smoke tests for the TPM2 quote reader."""

from __future__ import annotations

import hashlib

import pytest

from tpmpcr import STAGES, parse_attest, profile, run_quote, selected_indexes

NONCE = hashlib.sha256(b"nonce").hexdigest()
SIGNER = hashlib.sha256(b"ak-name").hexdigest()
KEYID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
WIDTHS = {"sha1": 40, "sha256": 64, "sha384": 96}


def value(bank, index):
    seed = hashlib.sha256(("%s:%d" % (bank, index)).encode("ascii")).hexdigest()
    return (seed * 2)[: WIDTHS[bank]]


def indexes_of(item):
    if "indexes" in item:
        return sorted(item["indexes"])
    picked = []
    for position, char in enumerate(item["bitmap"]):
        value = int(char, 16)
        for bit in range(4):
            if value & (1 << bit):
                picked.append(position * 4 + bit)
    return sorted(picked)


def expected_digest(selection, values):
    parts = []
    for item in selection:
        for index in indexes_of(item):
            parts.append(item["bank"])
            parts.append(str(index))
            parts.append(values[item["bank"]][str(index)])
    return hashlib.sha256("|".join(parts).encode("ascii")).hexdigest()


def expected_signature(digest, extra, signer):
    return hashlib.sha256(
        "|".join(("quote", digest, extra, signer)).encode("ascii")
    ).hexdigest()


def document(
    selection=None,
    values=None,
    magic="ff544347",
    kind="8018",
    extra=None,
    sig=None,
    clock=100,
    reset_count=2,
):
    selection = selection or [{"bank": "sha256", "bitmap": "18"}]
    if values is None:
        values = {"sha256": {"0": value("sha256", 0), "7": value("sha256", 7)}}
    extra = NONCE if extra is None else extra
    digest = expected_digest(selection, values)
    quote = {
        "magic": magic,
        "type": kind,
        "qualified_signer": SIGNER,
        "extra_data": extra,
        "signature": {"keyid": KEYID, "sig": sig or expected_signature(digest, extra, SIGNER)},
    }
    return {
        "quote": quote,
        "select": selection,
        "values": values,
        "pcr_digest": digest,
        "clock": clock,
        "reset_count": reset_count,
    }


def test_profile_and_magic_words():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["magic"] == "ff544347"
    assert parse_attest(document()["quote"])["type"] == "8018"
    upper = document(magic="FF544347")
    assert run_quote(upper, NONCE)["stage"] == "attest"
    assert run_quote(document(), NONCE)["state"] == "accepted"


def test_bitmap_bit_order():
    assert selected_indexes("18") == [0, 7]
    assert selected_indexes("0001") == [12]
    assert selected_indexes("0f") == [4, 5, 6, 7]


def test_empty_selection_rejected():
    assert run_quote(document(selection=[{"bank": "sha256", "bitmap": "00"}]), NONCE)[
        "stage"
    ] == "select"
    with pytest.raises(ValueError):
        selected_indexes("00")


def test_digest_spans_banks_in_order():
    selection = [
        {"bank": "sha256", "bitmap": "18"},
        {"bank": "sha1", "bitmap": "18"},
    ]
    values = {
        "sha256": {"0": value("sha256", 0), "7": value("sha256", 7)},
        "sha1": {"0": value("sha1", 0), "7": value("sha1", 7)},
    }
    document_one = document(selection=selection, values=values)
    assert run_quote(document_one, NONCE)["state"] == "accepted"


def test_nonce_must_be_lowercase_hex():
    assert run_quote(document(), NONCE.upper())["stage"] == "nonce"
    assert run_quote(document(), NONCE)["state"] == "accepted"