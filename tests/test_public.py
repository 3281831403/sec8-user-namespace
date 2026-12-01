"""Public contract tests for user namespace id maps."""

from __future__ import annotations

import pytest

from usernsm import (
    advance_userns,
    check_setgroups,
    map_inside,
    map_outside,
    open_userns,
    parse_id_map,
    resolve_ids,
    verify_userns,
)

UID_MAP = "0 100000 65536"
GID_MAP = "0 200000 65536"
SPEC = {
    "uid_map": UID_MAP,
    "gid_map": GID_MAP,
    "setgroups": "deny",
    "privileged": False,
}


def test_id_map_grammar_is_canonical() -> None:
    assert parse_id_map("0 1000 1\n1 2000 5") == [(0, 1000, 1), (1, 2000, 5)]
    assert parse_id_map("  0\t1000 1  ") == [(0, 1000, 1)]
    for bad in (
        "0 01000 1",
        "0 1000 0",
        "1 2000 1\n0 1000 1",
        "0 1000",
        "0 1000 1\n\n1 3000 1",
        "0 1000 1 2",
    ):
        with pytest.raises(ValueError):
            parse_id_map(bad)


def test_inside_and_outside_mapping_agree() -> None:
    mapping = parse_id_map("0 1000 100")
    assert map_inside(mapping, 0) == 1000
    assert map_inside(mapping, 99) == 1099
    assert map_outside(mapping, 1000) == 0
    assert map_outside(mapping, 1099) == 99
    with pytest.raises(ValueError):
        map_inside(mapping, 100)
    with pytest.raises(ValueError):
        map_outside(mapping, 1100)
    assert resolve_ids(mapping, [99, 0, 99]) == [1099, 1000, 1099]
    with pytest.raises(ValueError):
        resolve_ids(mapping, [0, 500])


def test_setgroups_policy_is_monotonic() -> None:
    assert check_setgroups(None, "deny", False, True) == "deny"
    assert check_setgroups(None, "allow", True, True) == "allow"
    assert check_setgroups("deny", "deny", True, False) == "deny"
    with pytest.raises(ValueError):
        check_setgroups("deny", "allow", True, True)
    with pytest.raises(ValueError):
        check_setgroups(None, "allow", False, True)
    with pytest.raises(ValueError):
        check_setgroups(None, "maybe", True, True)
    with pytest.raises(ValueError):
        check_setgroups(None, "allow", 1, True)


def test_userns_specification_is_strict() -> None:
    session = open_userns(SPEC)
    assert session["stage"] == "declared"
    assert session["uid_map"] is None
    for bad in (
        {"uid_map": UID_MAP, "gid_map": GID_MAP, "privileged": False},
        {
            "uid_map": UID_MAP,
            "gid_map": GID_MAP,
            "setgroups": "sometimes",
            "privileged": False,
        },
        {"uid_map": "", "gid_map": GID_MAP, "setgroups": "deny", "privileged": False},
        {
            "uid_map": UID_MAP,
            "gid_map": GID_MAP,
            "setgroups": "deny",
            "privileged": "no",
        },
    ):
        with pytest.raises(ValueError):
            open_userns(bad)


def test_pipeline_stages_are_ordered_and_atomic() -> None:
    session = open_userns(SPEC)
    with pytest.raises(ValueError):
        advance_userns(session, "gated")
    mapped = advance_userns(session, "mapped")
    gated = advance_userns(mapped, "gated")
    assert gated["caps_full"] is True
    with pytest.raises(ValueError):
        advance_userns(gated, "mapped")
    with pytest.raises(ValueError):
        advance_userns(gated, "resolved", {"uid": [0]})
    resolved = advance_userns(gated, "resolved", {"uid": [0, 65535], "gid": [0]})
    assert resolved["resolved"]["uid"] == [100000, 165535]
    final = advance_userns(resolved, "verified")
    assert final["verified"] is True
    assert session["stage"] == "declared"
    assert session["uid_map"] is None
    result = verify_userns(SPEC, {"uid": [0], "gid": [0]})
    assert result == {
        "verified": True,
        "caps_full": True,
        "host_root": 100000,
        "uid": [100000],
        "gid": [200000],
    }