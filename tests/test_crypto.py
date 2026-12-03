import pytest

import crypto


def test_encrypt_decrypt():
    original = b"Este e um arquivo secreto."
    password = "SenhaDeTeste123!"

    encrypted, metadata = crypto.encrypt(original, password)
    decrypted = crypto.decrypt(encrypted, password, metadata)

    assert decrypted == original


def test_wrong_password():
    original = b"Conteudo protegido."

    encrypted, metadata = crypto.encrypt(original, "senha_correta")

    with pytest.raises(ValueError):
        crypto.decrypt(encrypted, "senha_errada", metadata)


def test_encryption_changes_data():
    original = b"Teste de criptografia."

    encrypted, metadata = crypto.encrypt(original, "senha123")

    assert encrypted != original


def test_different_encryptions():
    original = b"Mesmo conteudo."
    password = "senha123"

    encrypted1, metadata1 = crypto.encrypt(original, password)
    encrypted2, metadata2 = crypto.encrypt(original, password)

    assert encrypted1 != encrypted2
    assert metadata1["salt"] != metadata2["salt"]
    assert metadata1["nonce"] != metadata2["nonce"]


def test_tampered_ciphertext():
    original = b"Conteudo que sera adulterado."

    encrypted, metadata = crypto.encrypt(original, "senha123")

    altered = bytearray(encrypted)
    altered[0] ^= 1

    with pytest.raises(ValueError):
        crypto.decrypt(bytes(altered), "senha123", metadata)


def test_empty_password():
    with pytest.raises(ValueError):
        crypto.encrypt(b"teste", "")
