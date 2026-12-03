import argparse
import getpass
import hashlib
import os
import shutil
import tempfile
import uuid
from pathlib import Path
import sys
import termios
import tty

import compression
import crypto
import lock_format
from self_test import run_tests


def fingerprint_directory(directory: Path) -> str:
    """Calcula uma impressão digital do conteúdo da pasta."""
    digest = hashlib.sha256()

    for item in sorted(directory.rglob("*")):
        relative = item.relative_to(directory).as_posix()

        if item.is_symlink():
            raise ValueError(
                f"Links simbólicos não são suportados: {relative}"
            )

        digest.update(relative.encode("utf-8"))

        if item.is_dir():
            digest.update(b"D")

        elif item.is_file():
            digest.update(b"F")

            with item.open("rb") as file:
                while chunk := file.read(1024 * 1024):
                    digest.update(chunk)

        else:
            raise ValueError(
                f"Tipo de arquivo não suportado: {relative}"
            )

    return digest.hexdigest()

def input_password(prompt=""):
    sys.stdout.write(prompt)
    sys.stdout.flush()

    senha = ""
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)

    try:
        tty.setraw(fd)

        while True:
            ch = sys.stdin.read(1)

            if ch in ("\n", "\r"):
                sys.stdout.write("\n")
                break

            elif ch in ("\x7f", "\x08"):
                if senha:
                    senha = senha[:-1]
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()

            elif ch == "\x03":
                raise KeyboardInterrupt

            elif ch.isprintable():
                senha += ch
                sys.stdout.write("*")
                sys.stdout.flush()

    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)

    return senha

def get_password():
    password = input_password("Senha: ")
    confirmation = input_password("Confirme a senha: ")

    if not password:
        raise ValueError("A senha não pode estar vazia.")

    if password != confirmation:
        raise ValueError("As senhas não coincidem.")

    return password

def create_lock(source: Path, password: str) -> Path:
    """Cria e valida um contêiner LOCK."""

    source = source.resolve(strict=True)

    if not source.is_dir():
        raise ValueError("O caminho informado não é uma pasta.")

    if source.parent == source:
        raise ValueError("Não é permitido criptografar a raiz do sistema.")

    output = source.parent / (source.name + ".lock")

    if output.exists():
        raise FileExistsError(
            f"O arquivo já existe: {output}"
        )

    print("[1/5] Verificando arquivos...")
    original_fingerprint = fingerprint_directory(source)

    print("[2/5] Compactando...")
    packed_data = compression.pack_directory(source)

    print("[3/5] Criptografando...")
    encrypted_data, crypto_metadata = crypto.encrypt(
        packed_data,
        password
    )

    # O arquivo temporário fica no mesmo diretório do destino.
    # Isso permite publicar o resultado sem sobrescrever arquivos.
    fd, temporary_name = tempfile.mkstemp(
        prefix=".lock_temp_",
        dir=source.parent
    )
    os.close(fd)

    temporary = Path(temporary_name)
    published = False

    try:
        print("[4/5] Criando contêiner...")

        lock_format.write_container(
            temporary,
            encrypted_data,
            crypto_metadata
        )

        # Lê o arquivo realmente gravado, não apenas os dados em memória.
        stored_data, stored_metadata = lock_format.read_container(temporary)

        # Verifica a descriptografia e a integridade.
        recovered_data = crypto.decrypt(
            stored_data,
            password,
            stored_metadata
        )

        if recovered_data != packed_data:
            raise ValueError(
                "A validação do contêiner falhou."
            )

        # Confirma que a pasta não foi modificada durante o processo.
        if fingerprint_directory(source) != original_fingerprint:
            raise RuntimeError(
                "A pasta original foi modificada durante a operação."
            )

        print("[5/5] Publicando e removendo originais...")

        # Cria o destino sem sobrescrever um arquivo existente.
        # A operação é atômica quando suportada pelo sistema de arquivos.
        os.link(temporary, output)
        published = True

        temporary.unlink()

        # Renomeia a pasta original antes da remoção.
        # Se a remoção falhar, o conteúdo ainda poderá ser recuperado.
        quarantine = source.parent / (
            f".{source.name}.lock_pending_{uuid.uuid4().hex}"
        )

        source.rename(quarantine)

        try:
            shutil.rmtree(quarantine)
        except OSError:
            raise RuntimeError(
                f"LOCK criado em {output}, mas não foi possível "
                f"remover completamente os originais. "
                f"Os arquivos restantes estão em {quarantine}"
            )

        print(f"\nLOCK criado com sucesso: {output}")

        return output

    except Exception:
        if not published:
            print(
                "\nA operação falhou. "
                "A pasta original foi preservada."
            )
        raise

    finally:
        if temporary.exists():
            temporary.unlink()


def main():
    parser = argparse.ArgumentParser(
        description="LOCK 1.0 - Criador de contêineres criptografados."
    )

    parser.add_argument(
        "folder",
        help="Pasta que será transformada em um arquivo .lock"
    )

    args = parser.parse_args()

    try:
        source = Path(args.folder)

        if source.is_symlink():
            raise ValueError("A pasta não pode ser um link simbólico.")
        
        if not run_tests():
            print("LOCK cancelado por falha nos autotestes.")
            return

        password = get_password()

        create_lock(source, password)

    except (ValueError, OSError, RuntimeError) as error:
        print(f"\nERRO: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
