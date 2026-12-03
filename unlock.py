import argparse
import getpass
import shutil
import tempfile
from pathlib import Path
import sys
import termios
import tty

import compression
import crypto
import lock_format
from self_test import run_tests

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

def get_password() -> str:
    """Solicita a senha do contêiner."""

    password = input_password("Senha: ")

    if not password:
        raise ValueError("A senha não pode estar vazia.")

    return password


def unlock_file(
    lock_path: Path,
    password: str,
    destination: Path | None = None
) -> Path:
    """Descriptografa e extrai um contêiner LOCK."""

    lock_path = Path(lock_path).resolve(strict=True)

    if not lock_path.is_file():
        raise ValueError("O caminho informado não é um arquivo.")

    if destination is None:
        if lock_path.suffix != ".lock":
            raise ValueError("O arquivo precisa ter extensão .lock.")

        destination = lock_path.with_suffix("")

    destination = Path(destination).resolve()

    if destination.exists():
        raise FileExistsError(
            f"O destino já existe: {destination}"
        )

    parent = destination.parent

    if not parent.is_dir():
        raise FileNotFoundError(
            f"O diretório de destino não existe: {parent}"
        )

    temporary = Path(
        tempfile.mkdtemp(
            prefix=".lock_extract_",
            dir=parent
        )
    )

    try:
        print("[1/4] Lendo contêiner...")

        encrypted_data, metadata = lock_format.read_container(
            lock_path
        )

        print("[2/4] Descriptografando...")

        recovered_data = crypto.decrypt(
            encrypted_data,
            password,
            metadata
        )

        print("[3/4] Verificando conteúdo...")

        if not compression.verify_directory(recovered_data):
            raise ValueError(
                "O conteúdo recuperado está corrompido."
            )

        print("[4/4] Extraindo arquivos...")

        compression.unpack_directory(
            recovered_data,
            temporary
        )

        # Publica a pasta somente depois da extração.
        if destination.exists():
            raise FileExistsError(
                f"O destino já existe: {destination}"
            )

        temporary.rename(destination)

        print(f"\nArquivos recuperados em: {destination}")

        return destination

    finally:
        # Se a operação falhar, remove a pasta temporária.
        if temporary.exists():
            shutil.rmtree(temporary)


def main():
    parser = argparse.ArgumentParser(
        description="LOCK 1.0 - Recuperador de contêineres."
    )

    parser.add_argument(
        "file",
        help="Arquivo .lock que será aberto"
    )

    parser.add_argument(
        "-o",
        "--output",
        help="Diretório onde os arquivos serão recuperados"
    )

    args = parser.parse_args()

    try:
        if not run_tests():
            print("UNLOCK cancelado por falha nos autotestes.")
            return
        
        password = get_password()

        destination = unlock_file(
            Path(args.file),
            password,
            Path(args.output) if args.output else None
        )

    except (ValueError, OSError, RuntimeError) as error:
        print(f"\nERRO: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
