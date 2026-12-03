import pytest

import lock_format


@pytest.fixture
def metadata():
    return {
        "version": "1.0",
        "kdf": "Argon2id",
        "cipher": "AES-256-GCM",
        "salt": "00112233445566778899aabbccddeeff",
        "nonce": "00112233445566778899aabb",
        "time_cost": 3,
        "memory_cost": 65536,
        "parallelism": 2
    }


def test_write_and_read_container(tmp_path, metadata):
    path = tmp_path / "teste.lock"
    encrypted_data = b"conteudo_criptografado"

    lock_format.write_container(path, encrypted_data, metadata)

    recovered_data, recovered_metadata = (
        lock_format.read_container(path)
    )

    assert recovered_data == encrypted_data
    assert recovered_metadata == metadata


def test_invalid_magic(tmp_path, metadata):
    path = tmp_path / "invalido.lock"

    lock_format.write_container(
        path,
        b"conteudo",
        metadata
    )

    data = bytearray(path.read_bytes())
    data[0] ^= 1
    path.write_bytes(data)

    with pytest.raises(ValueError):
        lock_format.read_container(path)


def test_truncated_file(tmp_path, metadata):
    path = tmp_path / "incompleto.lock"

    lock_format.write_container(
        path,
        b"conteudo",
        metadata
    )

    path.write_bytes(path.read_bytes()[:-3])

    with pytest.raises((ValueError, EOFError)):
        lock_format.read_container(path)


def test_trailing_data(tmp_path, metadata):
    path = tmp_path / "extra.lock"

    lock_format.write_container(
        path,
        b"conteudo",
        metadata
    )

    with path.open("ab") as file:
        file.write(b"extra")

    with pytest.raises(ValueError):
        lock_format.read_container(path)


def test_empty_payload(tmp_path, metadata):
    path = tmp_path / "vazio.lock"

    with pytest.raises(ValueError):
        lock_format.write_container(
            path,
            b"",
            metadata
        )
