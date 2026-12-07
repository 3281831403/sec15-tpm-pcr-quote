"""TPM2 quote attestation structure and PCR digest validation."""

from __future__ import annotations

import hashlib

ERROR = "invalid tpm quote"
STAGES = ("attest", "select", "values", "digest", "nonce", "policy")
BANKS = ("sha1", "sha256", "sha384")
WIDTHS = {"sha1": 40, "sha256": 64, "sha384": 96}
MAGIC = "ff544347"
TYPE = "8018"
POLICIES = ("strict", "audit")
MAX_PCR = 23
HEX = frozenset("0123456789abcdef")
GUID_CHARS = frozenset("0123456789abcdef-")


def _uint(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _guid(value):
    text = value if isinstance(value, str) else ""
    if len(text) != 36 or any(char not in GUID_CHARS for char in text):
        raise ValueError(ERROR)
    for position in (8, 13, 18, 23):
        if text[position] != "-":
            raise ValueError(ERROR)
    return text


def profile(policy="strict"):
    """Expose the vocabulary, the stage list and the PCR budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "banks": list(BANKS),
        "widths": dict(WIDTHS),
        "stages": list(STAGES),
        "magic": MAGIC,
        "max_pcr": MAX_PCR,
    }


def selected_indexes(bitmap):
    """Decode a PCR selection bitmap, least significant bit first."""
    if not isinstance(bitmap, str) or len(bitmap) < 2 or len(bitmap) % 2:
        raise ValueError(ERROR)
    if any(char not in HEX for char in bitmap):
        raise ValueError(ERROR)
    picked = []
    for position, char in enumerate(bitmap):
        value = int(char, 16)
        for bit in range(4):
            if value & (1 << bit):
                index = position * 4 + bit
                if index > MAX_PCR:
                    raise ValueError(ERROR)
                picked.append(index)
    if not picked:
        raise ValueError(ERROR)
    return sorted(picked)


def parse_attest(quote):
    """Validate the TPMS_ATTEST style envelope of the quote."""
    if not isinstance(quote, dict):
        raise ValueError(ERROR)
    expected = {"magic", "type", "qualified_signer", "extra_data", "signature"}
    if set(quote) != expected:
        raise ValueError(ERROR)
    magic = _hex(quote["magic"], 8)
    if magic != MAGIC:
        raise ValueError(ERROR)
    kind = _hex(quote["type"], 4)
    if kind != TYPE:
        raise ValueError(ERROR)
    signer = _hex(quote["qualified_signer"], 64)
    nonce = _hex(quote["extra_data"], 64)
    signature = quote["signature"]
    if not isinstance(signature, dict) or set(signature) != {"keyid", "sig"}:
        raise ValueError(ERROR)
    return {
        "magic": magic,
        "type": kind,
        "qualified_signer": signer,
        "extra_data": nonce,
        "signature": {"keyid": _guid(signature["keyid"]), "sig": _hex(signature["sig"], 64)},
    }


def pcr_digest(selection, values):
    """Hash the selected PCR values in contract order.

    Banks follow the selection table's declared order; within one bank the
    PCR indexes are ascending. Every entry contributes the three segments
    ``bank``, ``index`` and ``value`` joined by vertical bars.
    """
    parts = []
    for item in selection:
        bank = item["bank"]
        table = values[bank]
        indexes = item.get("indexes")
        if indexes is None:
            indexes = selected_indexes(item["bitmap"])
        for index in sorted(indexes):
            parts.append(bank)
            parts.append(str(index))
            parts.append(table[str(index)])
    material = "|".join(parts)
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def signature_value(pcr_digest_text, extra_data, qualified_signer):
    """Derive the quote signature material."""
    material = "|".join(("quote", pcr_digest_text, extra_data, qualified_signer))
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def _reject(stage, reason, policy):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "selected": {},
        "pcr_digest": "",
        "nonce": "",
        "clock": 0,
        "policy": policy,
    }


def run_quote(document, nonce, cached=None, policy="strict"):
    """Walk attest, select, values, digest, nonce and policy in order."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    expected = {"quote", "select", "values", "pcr_digest", "clock", "reset_count"}
    if set(document) != expected:
        raise ValueError(ERROR)
    try:
        quote = parse_attest(document["quote"])
    except (ValueError, TypeError, KeyError):
        return _reject("attest", "attest_shape", policy)
    try:
        selection = document["select"]
        if not isinstance(selection, list) or not 1 <= len(selection) <= 3:
            raise ValueError(ERROR)
        parsed = []
        seen_banks = set()
        for item in selection:
            if not isinstance(item, dict) or set(item) != {"bank", "bitmap"}:
                raise ValueError(ERROR)
            bank = item["bank"]
            if bank not in BANKS or bank in seen_banks:
                raise ValueError(ERROR)
            seen_banks.add(bank)
            parsed.append({"bank": bank, "indexes": selected_indexes(item["bitmap"])})
    except (ValueError, TypeError, KeyError):
        return _reject("select", "pcr_selection", policy)
    try:
        values = document["values"]
        if not isinstance(values, dict) or not values:
            raise ValueError(ERROR)
        banks = [item["bank"] for item in parsed]
        if set(values) != set(banks):
            raise ValueError(ERROR)
        for item in parsed:
            bank = item["bank"]
            table = values[bank]
            if not isinstance(table, dict) or not table:
                raise ValueError(ERROR)
            chosen = set(item["indexes"])
            width = WIDTHS[bank]
            for key, value in table.items():
                if not isinstance(key, str) or not key.isdigit():
                    raise ValueError(ERROR)
                index = int(key)
                if index > MAX_PCR or index not in chosen:
                    raise ValueError(ERROR)
                if not isinstance(value, str):
                    raise ValueError(ERROR)
                if len(value) != width or any(char not in HEX for char in value):
                    raise ValueError(ERROR)
            for index in chosen:
                if str(index) not in table:
                    raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("values", "pcr_values", policy)
    try:
        expected_digest = pcr_digest(parsed, values)
        if _hex(document["pcr_digest"], 64) != expected_digest:
            raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("digest", "pcr_digest", policy)
    try:
        caller_nonce = _hex(nonce, 64)
        if quote["extra_data"] != caller_nonce:
            raise ValueError(ERROR)
        expected_sig = signature_value(
            document["pcr_digest"], quote["extra_data"], quote["qualified_signer"]
        )
        if quote["signature"]["sig"] != expected_sig:
            raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("nonce", "nonce_binding", policy)
    clock = 0
    try:
        clock = _uint(document["clock"], 0, (1 << 64) - 1)
        reset_count = _uint(document["reset_count"], 0, (1 << 32) - 1)
        if cached is not None:
            if not isinstance(cached, dict):
                raise ValueError(ERROR)
            previous_clock = _uint(cached.get("clock"), 0, (1 << 64) - 1)
            previous_reset = _uint(cached.get("reset_count"), 0, (1 << 32) - 1)
            if reset_count < previous_reset:
                raise ValueError(ERROR)
            if reset_count == previous_reset and clock < previous_clock:
                raise ValueError(ERROR)
        if policy == "strict":
            chosen = set()
            for item in parsed:
                chosen.update(item["indexes"])
            if 0 not in chosen or 7 not in chosen:
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("policy", "clock_policy", policy)
    return {
        "state": "accepted",
        "stage": "policy",
        "reason": "",
        "stages": list(STAGES),
        "selected": {item["bank"]: list(item["indexes"]) for item in parsed},
        "pcr_digest": document["pcr_digest"],
        "nonce": quote["extra_data"],
        "clock": clock,
        "reset_count": reset_count,
        "signer": quote["qualified_signer"],
        "policy": policy,
    }