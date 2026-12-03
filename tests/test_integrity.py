import pytest

import compression
import crypto


def test_compression_roundtrip(tmp_path):
    original = tmp_path / "original"
    original.mkdir()

    (original / "arquivo.txt").write_text(
        "Conteudo de teste",
        encoding="utf-8"
    )

    (original / "subpasta").mkdir()

    packed = compression.pack_directory(original)

    assert compression.verify_directory(packed)


def test_compression_rejects_invalid_data():
    assert not compression.verify_directory(b"nao e um zip")


def test_encrypted_data_cannot_be_modified():
    original = b"Conteudo importante."
    password = "senha123"

    encrypted, metadata = crypto.encrypt(original, password)

    altered = bytearray(encrypted)
    altered[-1] ^= 1

    with pytest.raises(ValueError):
        crypto.decrypt(bytes(altered), password, metadata)


def test_metadata_modification_is_detected():
    original = b"Conteudo importante."
    password = "senha123"

    encrypted, metadata = crypto.encrypt(original, password)

    altered_metadata = metadata.copy()
    altered_metadata["time_cost"] = 4

    with pytest.raises(ValueError):
        crypto.decrypt(
            encrypted,
            password,
            altered_metadata
        )
