"""Source-tree compatibility import for the local two-VM controller."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
from az_move_protocol import IDLE, Node, Record, digest, reserve_openvpn, transfer

__all__ = ["IDLE", "Node", "Record", "digest", "reserve_openvpn", "transfer"]
