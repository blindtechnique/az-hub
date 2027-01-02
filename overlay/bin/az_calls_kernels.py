"""ABI-specific additions to calls-4. Keep v1, udp21 and the saved policy intact."""
from dataclasses import dataclass
import os
from pathlib import Path

from az_calls_assets import PACK, _stage_folder, trusted_path, verify


@dataclass(frozen=True)
class Kernel:
    image: str
    stock: str
    native_file: str
    files: dict[str, str]
    notes: dict[str, str]


EXTRA = {
    "7.0.0-56-generic": Kernel(
        image="6519d9d01a2995ae4ebd99cd553ae567d9e1eda9ed7a41869d6bca32cd4389ca",
        stock="47c993d83787ef3d2e9f21b0c4dfe1fd844ce7db2030f41127a4ffc174a34bd9",
        native_file="0e61d052dbb2edfd56e18837e1c2d315d3a57de2ecaec66672f03d7bd552c96f",
        files={
            "ovpn-14.ko": "3679ddb71d2f15dc4ae7eb6f6d3900ae8531b552918b06af65175f1db27ae9de",
            "ovpn-13.ko": "484dcde35f6780d44f9dd9b0b9f41b3cb1b19bfeb83488de504ffc732d37e753",
            "ovpn-14-udp21.ko": "990d06195727cffaf9fc0cc6cb3591b26845a09e7c752ee04ebfbc3503c843a2",
            "ovpn-13-udp21.ko": "bfa74118463f277e3a01fc80b60cb9395924520e9aa13a12c7388f701fc14ae9",
        },
        notes={
            "ovpn-14.ko": "715e2b8c101d6792c1289265fa70aaae19410e4c8f8175ca4b1ffdea2ba6e7a2",
            "ovpn-13.ko": "7128261505719d2354b0eb188114066516f6324caaeb0425122ad75e9e26f518",
            "ovpn-14-udp21.ko": "121701280d8a8207bef496ddbbae36f86a607f0e31b2af1f0fc6c33c916d35b4",
            "ovpn-13-udp21.ko": "7c914325044dc7d77c747da9fc816a8fffb57408b9ba76a56e7114a7d9fe9ef1",
        },
    ),
}


def directory(root: Path, kernel: str) -> Path:
    if kernel not in EXTRA:
        raise ValueError("Нет проверенной сборки для указанного ядра.")
    return (root / PACK).parent / ("dco-" + kernel)


def check(root: Path, kernel: str) -> None:
    target = directory(root, kernel)
    trusted_path(root / "opt", True)
    verify(target, hashes=EXTRA[kernel].files)


def install(root: Path, kernel: str, source: Path) -> None:
    """Only copy locally verified files, even when the previous ABI is still in use."""
    target = directory(root, kernel)
    trusted_path(root / "opt", True)
    verify(root / PACK)
    hashes = EXTRA[kernel].files
    verify(source, trusted=False, hashes=hashes)
    if not os.path.lexists(target):
        _stage_folder(target, source, hashes)
    check(root, kernel)
