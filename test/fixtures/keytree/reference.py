#!/usr/bin/env python3
"""
Independent reference for the key tree's shared test vectors, straight from the spec (stdlib only).

Both the Endpoint (C++) and the Bridge (TypeScript) read the vectors this writes, so neither implementation is the
source of the other's expectations. Change a layout here first, from the spec, then make both sides agree.

    H = sha256; u8/u32/u64 big-endian; lp(s) = u32(len) || s; a domain tag ends in NUL
    RH = H("pmx-tree-roster\\0" || list(members))     the members whatever their role, sorted by UTF-8 bytes
    SB = "pmx-tree-commit-v2\\0" || lp(groupId) || u32(treeVersion) || u64(seq) || lp(prevDigest) || u8(op) || u64(date)
         || u64(keyVersion) || lp(groupPubKey) || u64(rosterVersion) || RH || TH || lp(committer)
         || lp(committerPubKey) || u32(committerSeat) || u32(#path) || (u32(v) || u32(gen) || lp(pk) || CH)*
         || list(added) || list(removed)        list(l) = u32(#l) || lp(x)*

    Roles and rules are not signed (v2): they grant no key, so they are the Bridge's state. A rules object still
    holds exactly the eight rules, each "managers", "members" or "nobody"; `invalidRules` is what both sides refuse.

Usage:
    reference.py                 write keytree-vectors.json next to this script
    reference.py --check PATH    regenerate in memory and fail unless PATH is byte-identical
    reference.py --self-test     the domain tags are distinct, NUL-terminated and prefix-free
"""

import hashlib
import json
import os
import struct
import sys

# Every domain tag of the key tree, in one place. Later branches append theirs.
TAGS = [
    b"pmx-tree-commit-v2\0",
    b"pmx-tree-roster\0",
    b"pmx-space-id\0",
    b"pmx-space-roster-v1\0",
    b"pmx-space-key\0",
    b"pmx-space-statement\0",
    b"pmx-space-via\0",
]

# 6 and 7 were the v1 `policy` and `roles` ops; unused.
OP_CODES = {"create": 1, "add": 2, "remove": 3, "selfUpdate": 4, "rotate": 5, "reseat": 8}

RULE_FIELDS = [
    "addMembers", "removeMembers", "replaceMemberKeys", "changeRoles", "changeRules", "changeVisibility",
    "editPublicMeta", "editPrivateMeta",
]
ALL_MANAGERS = {field: "managers" for field in RULE_FIELDS}


def u8(v):
    return struct.pack(">B", v)


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def lp(b):
    if isinstance(b, str):
        b = b.encode("utf-8")
    return u32(len(b)) + b


def tag(name):
    t = name.encode("utf-8") + b"\0"
    assert t in TAGS, name
    return t


def utf8_sorted(ids):
    return sorted(set(ids), key=lambda x: x.encode("utf-8"))


def roster_hash(members):
    m = utf8_sorted(members)
    return hashlib.sha256(tag("pmx-tree-roster") + u32(len(m)) + b"".join(lp(x) for x in m)).hexdigest()


def signed_bytes(s):
    b = tag("pmx-tree-commit-v2")
    b += lp(s["groupId"]) + u32(s["treeVersion"]) + u64(s["seq"]) + lp(bytes.fromhex(s["prevDigest"]))
    b += u8(OP_CODES[s["op"]]) + u64(s["date"]) + u64(s["keyVersion"]) + lp(s["groupPubKey"])
    b += u64(s["rosterVersion"]) + bytes.fromhex(s["rosterHash"]) + bytes.fromhex(s["treeHash"])
    b += lp(s["committer"]) + lp(s["committerPubKey"]) + u32(s["committerSeat"])
    b += u32(len(s["path"]))
    for e in s["path"]:
        b += u32(e["nodeIndex"]) + u32(e["generation"]) + lp(e["publicKey"]) + bytes.fromhex(e["subtreeHash"])
    for name in ("added", "removed"):
        b += u32(len(s[name]))
        for x in s[name]:
            b += lp(x)
    return b


# Rules objects both sides refuse: a field missing, one unknown, a value outside the field's set, the old grammar.
INVALID_RULES = [
    {k: v for k, v in ALL_MANAGERS.items() if k != "changeVisibility"},
    dict(ALL_MANAGERS, history="shared"),
    dict(ALL_MANAGERS, trimHistory="nobody"),
    dict(ALL_MANAGERS, manage="managers"),
    dict(ALL_MANAGERS, addMembers="manager"),
    dict(ALL_MANAGERS, removeMembers="manager,owner"),
    dict(ALL_MANAGERS, editPublicMeta="all"),
    dict(ALL_MANAGERS, editPrivateMeta=""),
    dict(ALL_MANAGERS, addMembers=1),
    {},
]

ROSTERS = [[], ["alice"], ["carol", "alice", "bob"], ["bob", "alice", "bob"], ["Zoe", "alice", "\u00e9mile", "\U0001f600x"]]

# The tiny tree of TreeCommitsTest.cpp (its tree hash a vector there): alice removes bob, carol and alice stay.
REMOVAL = {
    "groupId": "grp-1", "treeVersion": 2, "seq": 7, "prevDigest": "22" * 32, "op": "remove",
    "date": 1760000000000, "keyVersion": 4, "groupPubKey": "GPK", "rosterVersion": 9,
    "rosterHash": roster_hash(["carol", "alice"]),
    "treeHash": "b4db5638b91886d6a97283612ab5a836890e362e279f43dc77f8e059dc17598d",
    "committer": "alice", "committerPubKey": "APK", "committerSeat": 0,
    "path": [{"nodeIndex": 3, "generation": 2, "publicKey": "pk3", "subtreeHash": "11" * 32}],
    "added": [], "removed": ["bob"],
}

# dave and bob join (whatever their roles): no epoch, the roster version moves.
ADDITION = dict(
    REMOVAL, seq=8, prevDigest="33" * 32, op="add", date=1760000000001, rosterVersion=10,
    rosterHash=roster_hash(["carol", "alice", "dave", "bob"]), added=utf8_sorted(["dave", "bob"]), removed=[],
)

# A removal's statement in every field but the op: `removed` names who was reseated.
RESEAT = dict(REMOVAL, seq=10, prevDigest="55" * 32, op="reseat", date=1760000000003, keyVersion=5, rosterVersion=11)


# -- a Space's statements (proposals/space-log-format.md), version 2: deltas + rosterHash ---------------------
#
#   RH = H("pmx-space-roster-v1\0" || u32(#groups) || (lp(groupId) || lp(role) || u64(groupKeyVersion) || lp(groupPubKey))*
#          || u32(#users) || (lp(userId) || lp(pubKey) || lp(role))*)        the full roster after the statement
#   SB = "pmx-space-statement\0" || u8(2) || lp(spaceId) || lp(contextId) || u64(seq) || lp(prevDigest) || u8(op)
#        || u64(date) || u64(keyVersion) || keyCommit(32) || RH(32)
#        || u32(#addedGroups) || (lp(groupId) || lp(role) || u64(groupKeyVersion) || lp(groupPubKey))*
#        || u32(#addedUsers) || (lp(userId) || lp(pubKey) || lp(role))*
#        || u32(#removedGroups) || lp(groupId)* || u32(#removedUsers) || lp(userId)*
#        || u32(#refreshedGroups) || (lp(groupId) || u64(groupKeyVersion) || lp(groupPubKey))*
#        || lp(signer) || lp(signerPubKey) || lp(via)
#   every list sorted by id (UTF-8 bytes), whatever order it came in

SPACE_OPS = {"create": 1, "add": 2, "remove": 3, "rotate": 4}


def by_id(entries, key):
    return sorted(entries, key=lambda e: (e[key] if isinstance(e, dict) else e).encode("utf-8"))


def space_group(g):
    return lp(g["groupId"]) + lp(g["role"]) + u64(g["groupKeyVersion"]) + lp(g["groupPubKey"])


def space_user(u):
    return lp(u["userId"]) + lp(u["pubKey"]) + lp(u["role"])


def space_roster_hash(groups, users):
    b = tag("pmx-space-roster-v1") + u32(len(groups))
    for g in by_id(groups, "groupId"):
        b += space_group(g)
    b += u32(len(users))
    for u in by_id(users, "userId"):
        b += space_user(u)
    return hashlib.sha256(b).digest()


def space_key_commit(space_id, key_version, key_hex):
    return hashlib.sha256(tag("pmx-space-key") + lp(space_id) + u64(key_version) + bytes.fromhex(key_hex)).hexdigest()


def space_signed_bytes(s):
    prev = bytes.fromhex(s["prevDigest"])
    assert len(prev) == (0 if s["seq"] == 1 else 32)
    key_commit = bytes.fromhex(s["keyCommit"])
    roster_hash = bytes.fromhex(s["rosterHash"])
    assert len(key_commit) == 32 and len(roster_hash) == 32
    b = tag("pmx-space-statement") + u8(2) + lp(s["spaceId"]) + lp(s["contextId"]) + u64(s["seq"]) + lp(prev)
    b += u8(SPACE_OPS[s["op"]]) + u64(s["date"]) + u64(s["keyVersion"]) + key_commit + roster_hash
    b += u32(len(s["addedGroups"])) + b"".join(space_group(g) for g in by_id(s["addedGroups"], "groupId"))
    b += u32(len(s["addedUsers"])) + b"".join(space_user(u) for u in by_id(s["addedUsers"], "userId"))
    b += u32(len(s["removedGroups"])) + b"".join(lp(x) for x in by_id(s["removedGroups"], None))
    b += u32(len(s["removedUsers"])) + b"".join(lp(x) for x in by_id(s["removedUsers"], None))
    b += u32(len(s["refreshedGroups"])) + b"".join(
        lp(g["groupId"]) + u64(g["groupKeyVersion"]) + lp(g["groupPubKey"]) for g in by_id(s["refreshedGroups"], "groupId")
    )
    return b + lp(s["signer"]) + lp(s["signerPubKey"]) + lp(s["via"])


def space_via_bytes(s):
    return tag("pmx-space-via") + hashlib.sha256(space_signed_bytes(s)).digest()


def space_apply(groups, users, s):
    """The roster after `s`, deltas applied the way both sides apply them (validity is not this file's concern)."""
    groups = [g for g in groups if g["groupId"] not in s["removedGroups"]]
    users = [u for u in users if u["userId"] not in s["removedUsers"]]
    for r in s["refreshedGroups"]:
        groups = [dict(g, groupKeyVersion=r["groupKeyVersion"], groupPubKey=r["groupPubKey"])
                  if g["groupId"] == r["groupId"] else g for g in groups]
    return groups + s["addedGroups"], users + s["addedUsers"]


SPACE_ID = "5a" * 32
SPACE_KEY = "11" * 32
SPACE_GROUPS = [
    {"groupId": "sales", "role": "manager", "groupKeyVersion": 3, "groupPubKey": "SALES-PK"},
    {"groupId": "Support", "role": "user", "groupKeyVersion": 1, "groupPubKey": "SUPPORT-PK"},
]
SPACE_USERS = [
    {"userId": "bob", "pubKey": "BOB-PK", "role": "user"},
    {"userId": "alice", "pubKey": "ALICE-PK", "role": "manager"},
]
NO_DELTAS = {"addedGroups": [], "addedUsers": [], "removedGroups": [], "removedUsers": [], "refreshedGroups": []}


def space_chain():
    """Create, a rotation through sales that refreshes sales, a removal, an addition: each with its rosterHash."""
    steps = [
        dict(NO_DELTAS, spaceId=SPACE_ID, contextId="ctx-1", seq=1, prevDigest="", op="create", date=1760000000000,
             keyVersion=1, keyCommit=space_key_commit(SPACE_ID, 1, SPACE_KEY), addedGroups=SPACE_GROUPS,
             addedUsers=SPACE_USERS, signer="alice", signerPubKey="ALICE-PK", via=""),
        dict(NO_DELTAS, spaceId=SPACE_ID, contextId="ctx-1", seq=2, prevDigest="33" * 32, op="rotate",
             date=1760000000001, keyVersion=2, keyCommit=space_key_commit(SPACE_ID, 2, "22" * 32),
             refreshedGroups=[{"groupId": "sales", "groupKeyVersion": 4, "groupPubKey": "SALES-PK-4"}],
             signer="carol", signerPubKey="CAROL-PK", via="sales"),
        dict(NO_DELTAS, spaceId=SPACE_ID, contextId="ctx-1", seq=3, prevDigest="44" * 32, op="remove",
             date=1760000000002, keyVersion=3, keyCommit=space_key_commit(SPACE_ID, 3, "33" * 32),
             removedGroups=["Support"], removedUsers=["bob"], signer="alice", signerPubKey="ALICE-PK", via=""),
        dict(NO_DELTAS, spaceId=SPACE_ID, contextId="ctx-1", seq=4, prevDigest="55" * 32, op="add",
             date=1760000000003, keyVersion=3, keyCommit=space_key_commit(SPACE_ID, 3, "33" * 32),
             addedUsers=[{"userId": "dave", "pubKey": "DAVE-PK", "role": "user"}],
             addedGroups=[{"groupId": "billing", "role": "user", "groupKeyVersion": 2, "groupPubKey": "BILLING-PK"}],
             signer="alice", signerPubKey="ALICE-PK", via=""),
    ]
    groups, users, out = [], [], []
    for s in steps:
        groups, users = space_apply(groups, users, s)
        out.append(dict(s, rosterHash=space_roster_hash(groups, users).hex()))
    return out, groups, users


SPACE_STATEMENTS, _, _ = space_chain()


def vectors():
    return {
        "signedBytes": [
            {"statement": s, "expectedHex": signed_bytes(s).hex()} for s in (REMOVAL, ADDITION, RESEAT)
        ],
        "rosterHash": [
            {"members": m, "expectedHex": roster_hash(m)} for m in ROSTERS
        ],
        "invalidRules": INVALID_RULES,
        "spaceStatement": [
            {
                "statement": st,
                "rosterHashHex": st["rosterHash"],
                "signedBytesHex": space_signed_bytes(st).hex(),
                "signedBytesSha256Hex": hashlib.sha256(space_signed_bytes(st)).hexdigest(),
                "viaBytesHex": space_via_bytes(st).hex(),
            }
            for st in SPACE_STATEMENTS
        ],
        "spaceKeyCommit": [
            {"spaceId": SPACE_ID, "keyVersion": v, "keyHex": k, "expectedHex": space_key_commit(SPACE_ID, v, k)}
            for v, k in ((1, SPACE_KEY), (2, SPACE_KEY), (1, "22" * 32))
        ],
    }


def render():
    return json.dumps(vectors(), indent=2) + "\n"


def self_test():
    assert len(set(TAGS)) == len(TAGS), "duplicate tag"
    for t in TAGS:
        assert t.endswith(b"\0") and t.count(b"\0") == 1, t
    for a in TAGS:
        for b in TAGS:
            assert a == b or not b.startswith(a), (a, b)
    # Order and repeats do not matter, membership does.
    assert roster_hash(["carol", "alice", "bob"]) == roster_hash(["bob", "alice", "carol", "bob"])
    hashes = [v["expectedHex"] for v in vectors()["rosterHash"]]
    assert len(set(hashes)) == len(hashes)


def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    if argv[1:2] == ["--self-test"]:
        self_test()
        print("ok")
        return 0
    if argv[1:2] == ["--check"]:
        with open(argv[2], "r", encoding="utf-8") as f:
            if f.read() != render():
                print(f"{argv[2]} differs from the reference", file=sys.stderr)
                return 1
        print("ok")
        return 0
    with open(os.path.join(here, "keytree-vectors.json"), "w", encoding="utf-8") as f:
        f.write(render())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
