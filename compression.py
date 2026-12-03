import io
import stat
import unicodedata
import zipfile

from pathlib import Path, PurePosixPath


# LOCK 1.0 compression limits

MAX_ENTRIES = 100_000
MAX_UNCOMPRESSED_SIZE = 16 * 1024**3  # 16 GiB

SUPPORTED_COMPRESSION = {
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED
}

WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10))
}


def _normalize_name(name: str) -> tuple[str, ...]:
    """
    Valida e normaliza um caminho interno do ZIP.
    Os caminhos LOCK usam sempre separadores POSIX.
    """

    if not isinstance(name, str) or not name:
        raise ValueError("Nome de arquivo inválido.")

    if "\x00" in name:
        raise ValueError("Nome de arquivo contém caractere nulo.")

    if "\\" in name:
        raise ValueError("Separadores de Windows não são permitidos.")

    if name.startswith("/"):
        raise ValueError("Caminhos absolutos não são permitidos.")

    is_directory = name.endswith("/")
    raw_name = name[:-1] if is_directory else name

    if not raw_name:
        raise ValueError("Caminho vazio.")

    parts = raw_name.split("/")

    for part in parts:
        if part in ("", ".", ".."):
            raise ValueError("Componente de caminho inválido.")

        if ":" in part:
            raise ValueError("Dois-pontos não são permitidos nos nomes.")

        if part.endswith((" ", ".")):
            raise ValueError("Nome incompatível com sistemas Windows.")

        if any(ord(char) < 32 for char in part):
            raise ValueError("Nome contém caracteres de controle.")

        if any(char in '<>:"|?*' for char in part):
            raise ValueError("Nome contém caracteres não portáveis.")

        reserved_name = part.split(".")[0].upper()

        if reserved_name in WINDOWS_RESERVED_NAMES:
            raise ValueError("Nome reservado do Windows.")

    return tuple(parts)


def _canonical_key(parts: tuple[str, ...]) -> tuple[str, ...]:
    """
    Cria uma chave para detectar nomes equivalentes
    em sistemas com regras diferentes de comparação.
    """

    return tuple(
        unicodedata.normalize("NFC", part).casefold()
        for part in parts
    )


def _inspect_archive(archive: zipfile.ZipFile):
    """
    Valida todas as entradas antes de qualquer extração.
    Retorna os registros validados e os diretórios necessários.
    """

    infos = archive.infolist()

    if len(infos) > MAX_ENTRIES:
        raise ValueError("Quantidade máxima de entradas excedida.")

    entries = {}
    total_size = 0

    for info in infos:

        if info.flag_bits & 0x1:
            raise ValueError("ZIP criptografado não é suportado.")

        if info.compress_type not in SUPPORTED_COMPRESSION:
            raise ValueError("Método de compressão não suportado.")

        if info.file_size < 0 or info.compress_size < 0:
            raise ValueError("Tamanho de entrada inválido.")

        total_size += info.file_size

        if total_size > MAX_UNCOMPRESSED_SIZE:
            raise ValueError("Tamanho descompactado excede 16 GiB.")

        parts = _normalize_name(info.filename)
        key = _canonical_key(parts)

        is_directory = info.is_dir()

        if is_directory and info.file_size != 0:
            raise ValueError("Diretório contém dados inesperados.")

        if key in entries:
            raise ValueError("Entradas duplicadas no pacote.")

        # Verifica o tipo de arquivo indicado pelos atributos ZIP.
        mode = (info.external_attr >> 16) & 0xFFFF
        file_type = stat.S_IFMT(mode)

        if file_type == stat.S_IFLNK:
            raise ValueError("Links simbólicos não são suportados.")

        if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise ValueError("Tipo especial de arquivo não suportado.")

        if file_type == stat.S_IFDIR and not is_directory:
            raise ValueError("Tipo de entrada inconsistente.")

        if file_type == stat.S_IFREG and is_directory:
            raise ValueError("Tipo de entrada inconsistente.")

        entries[key] = {
            "info": info,
            "parts": parts,
            "directory": is_directory
        }

    # Detecta conflitos: um arquivo não pode ser pai de outro caminho.
    file_keys = {
        key
        for key, entry in entries.items()
        if not entry["directory"]
    }

    for key in entries:
        for index in range(1, len(key)):
            parent = key[:index]

            if parent in file_keys:
                raise ValueError(
                    "Um arquivo não pode conter outros arquivos."
                )

    # Identifica todos os diretórios, inclusive os implícitos.
    directories = set()

    for key, entry in entries.items():

        parts = key

        for index in range(1, len(parts) + 1):
            directories.add(parts[:index])

        if not entry["directory"]:
            directories.discard(key)

    return entries, directories


def pack_directory(directory: Path) -> bytes:
    """
    Compacta uma pasta inteira em memória.
    Retorna os dados binários do arquivo compactado.
    """

    directory = Path(directory).resolve(strict=True)

    if not directory.is_dir():
        raise ValueError("O caminho informado não é uma pasta.")

    buffer = io.BytesIO()

    with zipfile.ZipFile(
        buffer,
        mode="w",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=6,
        allowZip64=True
    ) as archive:

        for item in sorted(directory.rglob("*")):

            relative = item.relative_to(directory).as_posix()

            if item.is_symlink():
                raise ValueError(
                    f"Links simbólicos não são suportados: {relative}"
                )

            if item.is_dir():

                info = zipfile.ZipInfo(relative.rstrip("/") + "/")
                info.create_system = 3
                info.external_attr = (stat.S_IFDIR | 0o755) << 16
                info.external_attr |= 0x10

                archive.writestr(info, b"")

            elif item.is_file():

                info = zipfile.ZipInfo.from_file(
                    item,
                    arcname=relative
                )

                info.create_system = 3

                archive.write(
                    item,
                    arcname=relative,
                    compress_type=zipfile.ZIP_DEFLATED,
                    compresslevel=6
                )

            else:
                raise ValueError(
                    f"Tipo de arquivo não suportado: {relative}"
                )

            if len(archive.infolist()) > MAX_ENTRIES:
                raise ValueError("Quantidade máxima de entradas excedida.")

    packed_data = buffer.getvalue()

    if len(packed_data) > 16 * 1024**3:
        raise ValueError("Pacote excede o limite de 16 GiB.")

    return packed_data


def verify_directory(data: bytes) -> bool:
    """
    Verifica a integridade estrutural do pacote compactado.
    """

    if not isinstance(data, bytes):
        return False

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as archive:

            _inspect_archive(archive)

            if archive.testzip() is not None:
                return False

            return True

    except (
        zipfile.BadZipFile,
        OSError,
        ValueError,
        RuntimeError,
        NotImplementedError
    ):
        return False


def unpack_directory(data: bytes, destination: Path) -> Path:
    """
    Extrai o conteúdo compactado para um diretório,
    sem permitir sobrescrita ou escape do destino.
    """

    if not isinstance(data, bytes):
        raise TypeError("Os dados precisam estar em formato bytes.")

    destination = Path(destination)

    if destination.exists():

        if not destination.is_dir():
            raise FileExistsError("O destino não é uma pasta.")

        if any(destination.iterdir()):
            raise FileExistsError(
                "O destino precisa estar vazio."
            )

    if not verify_directory(data):
        raise ValueError("Pacote compactado inválido ou corrompido.")

    destination.mkdir(parents=True, exist_ok=True)

    root = destination.resolve(strict=True)

    with zipfile.ZipFile(io.BytesIO(data), "r") as archive:

        entries, directories = _inspect_archive(archive)

        # Cria os diretórios em ordem de profundidade.
        for key in sorted(directories, key=len):

            parts = entries[key]["parts"] if key in entries else key

            target = root.joinpath(*parts)

            resolved = target.resolve(strict=False)

            if resolved != root and root not in resolved.parents:
                raise ValueError("Caminho de extração inválido.")

            target.mkdir(parents=True, exist_ok=True)

        # Extrai os arquivos individualmente.
        for key, entry in entries.items():

            if entry["directory"]:
                continue

            target = root.joinpath(*entry["parts"])

            resolved = target.resolve(strict=False)

            if resolved == root or root not in resolved.parents:
                raise ValueError("Caminho de extração inválido.")

            target.parent.mkdir(parents=True, exist_ok=True)

            # "xb" impede sobrescrever arquivos existentes.
            with archive.open(entry["info"], "r") as source:
                with target.open("xb") as output:

                    while True:
                        chunk = source.read(1024 * 1024)

                        if not chunk:
                            break

                        output.write(chunk)

    return destination
