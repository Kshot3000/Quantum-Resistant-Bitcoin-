"""BIP-360 Pay-to-Merkle-Root (P2MR) construction and script-path checks.

Follows the BIP-360 draft (v0.12.x, bitcoin/bips master, Dec 2026):
  * output = OP_2 OP_PUSHBYTES_32 <merkle_root>  (SegWit v2, bech32m, "bc1z...")
  * merkle root built exactly as BIP-341 (TapLeaf / TapBranch tagged hashes)
  * control block = [control byte] + 32*m Merkle path, no internal key
  * control byte = leaf_version | 1 (parity bit always 1)

P2MR is a DRAFT soft fork. It is not active anywhere except regtest forks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Union

from . import segwit_addr
from .encoding import compact_size, ser_bytes, tagged_hash

TAPSCRIPT_LEAF_VERSION = 0xC0
P2MR_WITNESS_VERSION = 2
MAX_DEPTH = 128
ANNEX_TAG = 0x50

HRP = {"mainnet": "bc", "testnet": "tb", "signet": "tb", "regtest": "bcrt"}


class P2MRError(ValueError):
    pass


@dataclass
class Leaf:
    script: bytes
    leaf_version: int = TAPSCRIPT_LEAF_VERSION
    name: str = ""

    def __post_init__(self) -> None:
        if self.leaf_version & 1 or not 0 <= self.leaf_version <= 0xFE:
            raise P2MRError("leaf version must be even and < 0xff")
        if self.leaf_version == ANNEX_TAG:
            raise P2MRError("leaf version 0x50 collides with the annex tag")

    @property
    def leaf_hash(self) -> bytes:
        return tapleaf_hash(self.script, self.leaf_version)


# A script tree is a Leaf or a 2-element list/tuple of subtrees (BIP-341 style).
Tree = Union[Leaf, list, tuple]


def tapleaf_hash(script: bytes, leaf_version: int = TAPSCRIPT_LEAF_VERSION) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + ser_bytes(script))


def tapbranch_hash(a: bytes, b: bytes) -> bytes:
    if b < a:
        a, b = b, a
    return tagged_hash("TapBranch", a + b)


@dataclass
class TreeInfo:
    merkle_root: bytes
    leaves: list[Leaf] = field(default_factory=list)
    paths: list[list[bytes]] = field(default_factory=list)  # Merkle path per leaf (bottom-up)

    def control_block(self, index: int) -> bytes:
        leaf = self.leaves[index]
        return bytes([leaf.leaf_version | 1]) + b"".join(self.paths[index])


def build_tree(tree: Tree | None) -> TreeInfo:
    """Compute the Merkle root and per-leaf Merkle paths (DFS leaf order)."""
    if tree is None or (isinstance(tree, (list, tuple)) and len(tree) == 0):
        raise P2MRError("P2MR requires a script tree with at least one leaf")

    def rec(node: Tree) -> tuple[bytes, list[tuple[Leaf, list[bytes]]]]:
        if isinstance(node, Leaf):
            return node.leaf_hash, [(node, [])]
        if isinstance(node, (list, tuple)) and len(node) == 2:
            lh, left = rec(node[0])
            rh, right = rec(node[1])
            left = [(lf, p + [rh]) for lf, p in left]
            right = [(lf, p + [lh]) for lf, p in right]
            return tapbranch_hash(lh, rh), left + right
        if isinstance(node, (list, tuple)) and len(node) == 1:
            return rec(node[0])
        raise P2MRError("tree nodes must be a Leaf or a pair of subtrees")

    root, items = rec(tree)
    for _, p in items:
        if len(p) > MAX_DEPTH:
            raise P2MRError("script tree deeper than 128")
    return TreeInfo(root, [lf for lf, _ in items], [p for _, p in items])


def tree_from_bip_json(node: Any) -> Tree:
    """Convert the BIP-341/360 test-vector JSON tree format into Leaf/list nodes."""
    if isinstance(node, dict):
        return Leaf(bytes.fromhex(node["script"]), node["leafVersion"], str(node.get("id", "")))
    if isinstance(node, list):
        return [tree_from_bip_json(n) for n in node]
    raise P2MRError("P2MR requires a script tree with at least one leaf")


def script_pubkey(merkle_root: bytes) -> bytes:
    if len(merkle_root) != 32:
        raise P2MRError("merkle root must be 32 bytes")
    return bytes([0x52, 0x20]) + merkle_root  # OP_2 OP_PUSHBYTES_32


def address(merkle_root: bytes, network: str = "regtest") -> str:
    addr = segwit_addr.encode(HRP[network], P2MR_WITNESS_VERSION, merkle_root)
    if addr is None:
        raise P2MRError("bech32m encoding failed")
    return addr


def decode_address(addr: str) -> tuple[str, bytes]:
    for net, hrp in HRP.items():
        ver, prog = segwit_addr.decode(hrp, addr)
        if ver is not None:
            if ver != P2MR_WITNESS_VERSION or len(prog) != 32:
                raise P2MRError("not a P2MR (witness v2, 32-byte) address")
            return net, bytes(prog)
    raise P2MRError("invalid bech32m address")


def build_witness(stack: list[bytes], info: TreeInfo, index: int, annex: bytes | None = None) -> list[bytes]:
    """Witness for a P2MR script-path spend: [stack..., script, control_block, (annex)]."""
    w = list(stack) + [info.leaves[index].script, info.control_block(index)]
    if annex is not None:
        if not annex or annex[0] != ANNEX_TAG:
            raise P2MRError("annex must start with 0x50")
        w.append(annex)
    return w


def serialize_witness(witness: list[bytes]) -> bytes:
    return compact_size(len(witness)) + b"".join(ser_bytes(x) for x in witness)


@dataclass
class ScriptPathSpend:
    leaf_version: int
    script: bytes
    stack: list[bytes]
    annex: bytes | None
    tapleaf_hash: bytes
    depth: int


def verify_commitment(spk: bytes, witness: list[bytes]) -> ScriptPathSpend:
    """BIP-360 script-validation steps up to (not including) tapscript execution.

    Returns the parsed spend so a script interpreter can run the leaf.
    Raises P2MRError on any rule violation.
    """
    if len(spk) != 34 or spk[0] != 0x52 or spk[1] != 0x20:
        raise P2MRError("scriptPubKey is not P2MR")
    q = spk[2:]
    w = list(witness)
    if len(w) < 2:
        raise P2MRError("witness stack must have two or more elements")
    if len(w) == 2 and w[-1][:1] == bytes([ANNEX_TAG]):
        raise P2MRError("two-element witness may not end in an annex")
    annex = None
    if len(w) >= 3 and w[-1][:1] == bytes([ANNEX_TAG]):
        annex = w.pop()
    if len(w) < 2:
        raise P2MRError("need script and control block")
    c = w.pop()
    s = w.pop()
    if len(c) < 1 or (len(c) - 1) % 32 or (len(c) - 1) // 32 > MAX_DEPTH:
        raise P2MRError("control block must be 1 + 32*m bytes, 0 <= m <= 128")
    if c[0] & 1 != 1:
        raise P2MRError("control byte parity bit must be 1 for P2MR")
    v = c[0] & 0xFE
    m = (len(c) - 1) // 32
    k = tapleaf_hash(s, v)
    leaf = k
    for j in range(m):
        e = c[1 + 32 * j : 33 + 32 * j]
        k = tapbranch_hash(k, e)
    if k != q:
        raise P2MRError("Merkle root mismatch: witness does not commit to this output")
    return ScriptPathSpend(v, s, w, annex, leaf, m)
