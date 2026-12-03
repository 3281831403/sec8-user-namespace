"""User namespace id maps: canonical uid_map/gid_map grammar, forward and
reverse id translation, setgroups policy and the namespace stage machine.

A namespace walks ``declared -> mapped -> gated -> resolved -> verified`` and a
failed stage leaves the session at the stage it already reached. Every stage
returns a fresh session; the caller's session is never mutated.
"""

from __future__ import annotations

import copy
import re

MAX_ID = 2 ** 32 - 1
MAX_LINES = 32
STAGES = ("declared", "mapped", "gated", "resolved", "verified")
SETGROUPS = ("allow", "deny")

# Canonical decimal only: ``0`` or a non-zero leading digit. Signs and
# leading zeros (``01000``, ``+1``, ``-1``) are rejected.
_DECIMAL = re.compile(r"(0|[1-9][0-9]*)\Z")
_SPACE = re.compile(r"[ \t]+")


def _whole(value, what, ceiling=MAX_ID):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s must be an integer" % what)
    if not 0 <= value <= ceiling:
        raise ValueError("%s is out of range" % what)
    return value


def _mapping(mapping, what):
    """Validate a raw ``(inside, outside, count)`` sequence.

    ``count`` is an extent length rather than an id: a full 32-bit extent has
    ``count == 2**32`` (its last id is ``2**32 - 1``), so the count field is
    allowed up to ``MAX_ID + 1``; the endpoint check below still guarantees
    that no covered id leaves the unsigned 32-bit range.
    """
    if not isinstance(mapping, (list, tuple)) or not mapping:
        raise ValueError("%s must be a non-empty sequence" % what)
    entries = []
    for entry in mapping:
        if not isinstance(entry, (list, tuple)) or len(entry) != 3:
            raise ValueError("%s entries need three integers" % what)
        inside = _whole(entry[0], what)
        outside = _whole(entry[1], what)
        count = _whole(entry[2], what, MAX_ID + 1)
        if count < 1:
            raise ValueError("%s entries must cover at least one id" % what)
        if inside + count - 1 > MAX_ID or outside + count - 1 > MAX_ID:
            raise ValueError("%s entry overflows the id space" % what)
        entries.append((inside, outside, count))
    return entries


def parse_id_map(text):
    """Parse ``inside outside count`` lines into a validated mapping.

    The document order is authoritative and is preserved in the result; the
    parser never sorts. Inside extents must be strictly ascending and
    disjoint; outside extents only need to be pairwise disjoint (their order
    is free). Any violation rejects the whole document.
    """
    if not isinstance(text, str) or not text:
        raise ValueError("id map must be a non-empty string")
    body = text.strip("\n")
    if not body:
        raise ValueError("id map is empty")
    lines = body.split("\n")
    if len(lines) > MAX_LINES:
        raise ValueError("id map has more than %d lines" % MAX_LINES)
    entries = []
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            raise ValueError("id map line %d is empty" % number)
        fields = _SPACE.split(line)
        if len(fields) != 3:
            raise ValueError("id map line %d needs three fields" % number)
        values = []
        for field in fields:
            if not _DECIMAL.match(field):
                raise ValueError("id map line %d is not canonical decimal" % number)
            values.append(int(field))
        inside, outside, count = values
        if count < 1:
            raise ValueError("id map line %d maps no ids" % number)
        # Half-open extent [base, base + count); the highest covered id is
        # base + count - 1 and must stay within the u32 id space.
        if inside + count - 1 > MAX_ID or outside + count - 1 > MAX_ID:
            raise ValueError("id map line %d overflows the id space" % number)
        entries.append((inside, outside, count))
    # Consecutive inside extents must not overlap. Because each count is at
    # least one, ``current_start >= previous_end`` also makes the starts
    # strictly ascending, so descending or duplicated rows are rejected here.
    for previous, current in zip(entries, entries[1:]):
        if current[0] < previous[0] + previous[2]:
            raise ValueError("inside ranges must be strictly ascending and disjoint")
    # Outside extents have no required order, but every pair must be disjoint.
    for index, first in enumerate(entries):
        for second in entries[index + 1:]:
            if (first[1] < second[1] + second[2]
                    and second[1] < first[1] + first[2]):
                raise ValueError("outside ranges must stay disjoint")
    return entries


def map_inside(mapping, uid):
    """Translate a namespace (inside) id into its host (outside) id."""
    uid = _whole(uid, "inside id")
    for inside, outside, count in _mapping(mapping, "id map"):
        if inside <= uid < inside + count:
            return outside + (uid - inside)
    raise ValueError("inside id %d is not mapped" % uid)


def map_outside(mapping, host_id):
    """Translate a host (outside) id back into its namespace (inside) id."""
    host_id = _whole(host_id, "outside id")
    for inside, outside, count in _mapping(mapping, "id map"):
        if outside <= host_id < outside + count:
            return inside + (host_id - outside)
    raise ValueError("outside id %d is not mapped" % host_id)


def resolve_ids(mapping, ids):
    """Translate a sequence of namespace ids, preserving order and repeats.

    Any unmapped id makes the whole call fail; nothing is skipped and no
    partial translation is returned.
    """
    if not isinstance(ids, (list, tuple)):
        raise ValueError("ids must be a sequence")
    return [map_inside(mapping, item) for item in ids]


def check_setgroups(current, requested, privileged, gid_map_present):
    """Validate one setgroups policy write/transition.

    The policy only tightens in the ``allow -> deny`` direction: an initial
    value is free (subject to the privilege rule below), repeating the same
    value is allowed, and ``deny -> allow`` is rejected. An unprivileged
    namespace that has a gid map must use ``deny`` (the kernel requires
    setgroups to be denied before the gid map can be written).
    """
    if requested not in SETGROUPS:
        raise ValueError("unknown setgroups policy: %r" % (requested,))
    if current is not None and current not in SETGROUPS:
        raise ValueError("unknown current setgroups policy: %r" % (current,))
    if not isinstance(privileged, bool) or not isinstance(gid_map_present, bool):
        raise ValueError("privileged and gid_map_present must be booleans")
    if current == "deny" and requested == "allow":
        raise ValueError("setgroups policy can only tighten one way")
    if gid_map_present and not privileged and requested != "deny":
        raise ValueError("unprivileged namespaces must deny setgroups first")
    return requested


def open_userns(spec):
    """Open a namespace session in the declared stage.

    The specification is validated strictly up front; map text is parsed later
    at the ``mapped`` stage.
    """
    if not isinstance(spec, dict):
        raise ValueError("namespace specification must be a mapping")
    for key in ("uid_map", "gid_map"):
        value = spec.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError("%s must be a non-empty string" % key)
    if "setgroups" not in spec:
        raise ValueError("setgroups policy is required")
    requested = spec["setgroups"]
    if requested not in SETGROUPS:
        raise ValueError("unknown setgroups policy: %r" % (requested,))
    privileged = spec.get("privileged")
    if not isinstance(privileged, bool):
        raise ValueError("privileged must be a boolean")
    return {
        "stage": "declared",
        "spec": {
            "uid_map": spec["uid_map"],
            "gid_map": spec["gid_map"],
            "setgroups": requested,
            "privileged": privileged,
        },
        "uid_map": None,
        "gid_map": None,
        "resolved": None,
        "caps_full": False,
        "verified": False,
    }


def _covers(mapping, value):
    return any(inside <= value < inside + count for inside, _, count in mapping)


def advance_userns(session, stage, payload=None):
    """Return a new namespace session moved exactly one stage forward.

    Stages are ``declared -> mapped -> gated -> resolved -> verified``.
    Skipping ahead, moving back and repeating the current stage are all
    errors. The input session is never modified: a deep copy is staged and
    returned, so a failed transition leaves the caller's session intact.
    """
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live user namespace")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("user namespace stages advance one step at a time")
    state = copy.deepcopy(session)
    spec = state["spec"]
    if stage == "mapped":
        if payload is not None:
            raise ValueError("mapping takes no payload")
        state["uid_map"] = parse_id_map(spec["uid_map"])
        state["gid_map"] = parse_id_map(spec["gid_map"])
    elif stage == "gated":
        if payload is not None:
            raise ValueError("gating takes no payload")
        check_setgroups(None, spec["setgroups"], spec["privileged"], True)
        if not _covers(state["uid_map"], 0):
            raise ValueError("namespace root uid must be mapped")
        if not _covers(state["gid_map"], 0):
            raise ValueError("namespace root gid must be mapped")
        # Full capability set is granted only with setgroups denied; an
        # explicit allow always degrades the session.
        state["caps_full"] = spec["setgroups"] == "deny"
    elif stage == "resolved":
        if not isinstance(payload, dict) or set(payload) != {"uid", "gid"}:
            raise ValueError("resolution needs uid and gid probes")
        state["resolved"] = {
            "uid": resolve_ids(state["uid_map"], payload["uid"]),
            "gid": resolve_ids(state["gid_map"], payload["gid"]),
        }
    else:  # verified
        if payload is not None:
            raise ValueError("verification takes no payload")
        if state["resolved"] is None:
            raise ValueError("namespace ids must be resolved first")
        state["verified"] = True
    state["stage"] = stage
    return state


def verify_userns(spec, probe):
    """Run the whole namespace pipeline in one call and report the result."""
    session = open_userns(spec)
    session = advance_userns(session, "mapped")
    session = advance_userns(session, "gated")
    session = advance_userns(session, "resolved", probe)
    session = advance_userns(session, "verified")
    return {
        "verified": True,
        "caps_full": session["caps_full"],
        "host_root": map_inside(session["uid_map"], 0),
        "uid": list(session["resolved"]["uid"]),
        "gid": list(session["resolved"]["gid"]),
    }
