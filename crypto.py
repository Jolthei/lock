import json
import secrets

from argon2.low_level import (
    Type,
    hash_secret_raw
)

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


# LOCK 1.0 cryptographic parameters

KDF_NAME = "Argon2id"
CIPHER_NAME = "AES-256-GCM"

KEY_LENGTH = 32
SALT_LENGTH = 16
NONCE_LENGTH = 12

TIME_COST = 3
MEMORY_COST = 65536  # KiB (64 MiB)
PARALLELISM = 2


def validate_password(password: str):
    if not isinstance(password, str):
        raise TypeError("A senha precisa ser uma string.")

    if not password:
        raise ValueError("A senha não pode estar vazia.")


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Deriva uma chave AES-256 usando Argon2id.
    """

    validate_password(password)

    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=TIME_COST,
        memory_cost=MEMORY_COST,
        parallelism=PARALLELISM,
        hash_len=KEY_LENGTH,
        type=Type.ID
    )


def create_metadata() -> dict:
    """
    Gera os parâmetros públicos necessários
    para a descriptografia.
    """

    salt = secrets.token_bytes(SALT_LENGTH)
    nonce = secrets.token_bytes(NONCE_LENGTH)

    return {
        "version": "1.0",
        "kdf": KDF_NAME,
        "cipher": CIPHER_NAME,
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "time_cost": TIME_COST,
        "memory_cost": MEMORY_COST,
        "parallelism": PARALLELISM
    }


def validate_metadata(metadata: dict):
    """
    Valida os parâmetros criptográficos antes
    de executar a derivação da chave.
    """

    if not isinstance(metadata, dict):
        raise ValueError("Metadados inválidos.")

    expected = {
        "version": "1.0",
        "kdf": KDF_NAME,
        "cipher": CIPHER_NAME,
        "time_cost": TIME_COST,
        "memory_cost": MEMORY_COST,
        "parallelism": PARALLELISM
    }

    for key, value in expected.items():
        if metadata.get(key) != value:
            raise ValueError(
                f"Parâmetro criptográfico inválido: {key}"
            )

    try:
        salt = bytes.fromhex(metadata["salt"])
        nonce = bytes.fromhex(metadata["nonce"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("Salt ou nonce inválido.")

    if len(salt) != SALT_LENGTH:
        raise ValueError("Tamanho de salt inválido.")

    if len(nonce) != NONCE_LENGTH:
        raise ValueError("Tamanho de nonce inválido.")

    return salt, nonce


def get_aad(metadata: dict) -> bytes:
    """
    Produz dados autenticados associados.
    Os metadados também ficam protegidos contra alterações.
    """

    return json.dumps(
        metadata,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")


def encrypt(data: bytes, password: str) -> tuple[bytes, dict]:
    """
    Criptografa dados usando AES-256-GCM.
    Retorna os dados criptografados e os metadados.
    """

    if not isinstance(data, bytes):
        raise TypeError("Os dados precisam estar em formato bytes.")

    validate_password(password)

    metadata = create_metadata()
    salt, nonce = validate_metadata(metadata)

    key = derive_key(password, salt)

    aes = AESGCM(key)

    encrypted_data = aes.encrypt(
        nonce,
        data,
        get_aad(metadata)
    )

    return encrypted_data, metadata


def decrypt(
    encrypted_data: bytes,
    password: str,
    metadata: dict
) -> bytes:
    """
    Descriptografa e autentica os dados.
    Rejeita senhas incorretas e dados adulterados.
    """

    if not isinstance(encrypted_data, bytes):
        raise TypeError("Os dados precisam estar em formato bytes.")

    validate_password(password)

    salt, nonce = validate_metadata(metadata)

    if len(encrypted_data) < 16:
        raise ValueError("Dados criptografados inválidos.")

    key = derive_key(password, salt)

    aes = AESGCM(key)

    try:
        return aes.decrypt(
            nonce,
            encrypted_data,
            get_aad(metadata)
        )

    except InvalidTag:
        raise ValueError(
            "Não foi possível autenticar os dados. "
            "Senha incorreta ou contêiner adulterado."
        )
