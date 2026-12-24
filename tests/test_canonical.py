from supply_chain_lab.canonical import canonical_bytes, sha256_bytes


def test_canonical_json_is_order_independent() -> None:
    assert canonical_bytes({"b": 2, "a": 1}) == canonical_bytes({"a": 1, "b": 2})


def test_sha256_bytes_is_stable() -> None:
    assert sha256_bytes(b"cortex") == "1ee11af4ed5d63caf142a30a96ba124b1dde039d93b15b69858251295d4a92a6"
