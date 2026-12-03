import json
import os
import struct
from pathlib import Path


# LOCK 1.0 binary format

MAGIC = b"LOCK\r\n\x1a\n"

VERSION_MAJOR = 1
VERSION_MINOR = 0

HEADER = struct.Struct(">8sHHIQ")

MAX_METADATA_SIZE = 64 * 1024
MAX_PAYLOAD_SIZE = 16 * 1024**3  # 16 GiB


def serialize_metadata(metadata: dict) -> bytes:
    """Converte os metadados em JSON binário."""

    if not isinstance(metadata, dict):
        raise TypeError("Metadados precisam ser um dicionário.")

    try:
        data = json.dumps(
            metadata,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ValueError("Metadados inválidos.") from error

    if len(data) > MAX_METADATA_SIZE:
        raise ValueError("Metadados excedem o limite permitido.")

    return data


def deserialize_metadata(data: bytes) -> dict:
    """Lê e valida os metadados."""

    def reject_duplicates(pairs):
        result = {}

        for key, value in pairs:
            if key in result:
                raise ValueError("Chave duplicada nos metadados.")

            result[key] = value

        return result

    try:
        metadata = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=reject_duplicates
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise ValueError("Metadados corrompidos.") from error

    if not isinstance(metadata, dict):
        raise ValueError("Estrutura de metadados inválida.")

    return metadata


def write_container(
    path: Path,
    encrypted_data: bytes,
    metadata: dict
) -> Path:
    """Escreve um contêiner LOCK 1.0."""

    path = Path(path)

    if not isinstance(encrypted_data, bytes):
        raise TypeError("O payload precisa ser bytes.")

    if not encrypted_data:
        raise ValueError("O payload não pode estar vazio.")

    if len(encrypted_data) > MAX_PAYLOAD_SIZE:
        raise ValueError("Payload excede o limite de 16 GiB.")

    if path.exists():
        if not path.is_file() or path.stat().st_size != 0:
            raise FileExistsError(f"O arquivo já existe: {path}")

    metadata_bytes = serialize_metadata(metadata)

    header = HEADER.pack(
        MAGIC,
        VERSION_MAJOR,
        VERSION_MINOR,
        len(metadata_bytes),
        len(encrypted_data)
    )

    with path.open("wb") as file:
        file.write(header)
        file.write(metadata_bytes)
        file.write(encrypted_data)

        file.flush()
        os.fsync(file.fileno())

    return path


def read_container(path: Path) -> tuple[bytes, dict]:
    """Lê um contêiner LOCK 1.0."""

    path = Path(path)

    with path.open("rb") as file:

        header_data = file.read(HEADER.size)

        if len(header_data) != HEADER.size:
            raise ValueError("Cabeçalho incompleto.")

        (
            magic,
            major,
            minor,
            metadata_length,
            payload_length
        ) = HEADER.unpack(header_data)

        if magic != MAGIC:
            raise ValueError("Arquivo não reconhecido como LOCK.")

        if (major, minor) != (VERSION_MAJOR, VERSION_MINOR):
            raise ValueError(
                f"Versão incompatível: {major}.{minor}"
            )

        if not 0 < metadata_length <= MAX_METADATA_SIZE:
            raise ValueError("Tamanho de metadados inválido.")

        if not 16 <= payload_length <= MAX_PAYLOAD_SIZE:
            raise ValueError("Tamanho de payload inválido.")

        metadata_data = file.read(metadata_length)

        if len(metadata_data) != metadata_length:
            raise ValueError("Metadados incompletos.")

        metadata = deserialize_metadata(metadata_data)

        payload = file.read(payload_length)

        if len(payload) != payload_length:
            raise ValueError("Payload incompleto.")

        if file.read(1):
            raise ValueError("Dados extras após o payload.")

    return payload, metadata
