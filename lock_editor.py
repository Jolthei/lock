import sys
import os
import time
import hashlib
import tempfile
import threading
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk

from pathlib import Path
from tkinter import messagebox

import compression
import crypto
import lock_format

from self_test import run_tests


# Extensões de arquivos suportadas.
TEXT_EXTENSIONS = {
    ".txt", ".md", ".py", ".json", ".js",
    ".html", ".css", ".xml", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".csv", ".log",
    ".sh", ".bat", ".c", ".cpp", ".h",
    ".hpp", ".java", ".kt", ".rs", ".go",
    ".sql", ".php", ".rb", ".ts", ".tsx",
    ".jsx", ".vue", ".svg"
}

POLL_INTERVAL = 0.5
SAVE_DELAY = 1.0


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


def is_text_file(path: Path) -> bool:
    """Verifica se a extensão é suportada."""

    return (
        path.is_file()
        and path.suffix.lower() in TEXT_EXTENSIONS
    )


def extract_lock(
    lock_path: Path,
    password: str,
    destination: Path
):
    """Descriptografa, verifica e extrai o LOCK."""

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
        destination
    )


def update_lock(
    lock_path: Path,
    directory: Path,
    password: str
):
    """Cria e valida uma nova versão do LOCK."""

    print("\n[LOCK] Compactando...")

    packed_data = compression.pack_directory(directory)

    if not compression.verify_directory(packed_data):
        raise ValueError(
            "A pasta compactada não passou na verificação."
        )

    print("[LOCK] Criptografando...")

    encrypted_data, metadata = crypto.encrypt(
        packed_data,
        password
    )

    # Arquivo temporário no mesmo diretório do LOCK.
    fd, temporary_name = tempfile.mkstemp(
        prefix=".lock_editor_",
        dir=lock_path.parent
    )
    os.close(fd)

    temporary = Path(temporary_name)

    try:
        print("[LOCK] Gravando nova versão...")

        lock_format.write_container(
            temporary,
            encrypted_data,
            metadata
        )

        # Valida o arquivo realmente gravado.
        stored_data, stored_metadata = (
            lock_format.read_container(temporary)
        )

        recovered_data = crypto.decrypt(
            stored_data,
            password,
            stored_metadata
        )

        if recovered_data != packed_data:
            raise ValueError(
                "A validação da nova versão do LOCK falhou."
            )

        # Substituição atômica do contêiner.
        os.replace(temporary, lock_path)

        print("[LOCK] Atualizado com sucesso!")

    finally:
        if temporary.exists():
            temporary.unlink()

class TextEditor:

    def __init__(self, parent, file_path):
        self.parent = parent
        self.file_path = Path(file_path)

        self.window = tk.Toplevel(parent.root)
        self.window.title(
            f"LOCK Editor - {self.file_path.name}"
        )
        self.window.geometry("850x600")
        self.window.minsize(500, 350)

        self.encoding = "utf-8"
        self.newline = "\n"
        self.original_text = ""

        self.modified = False
        self.loading = False

        self.create_widgets()
        self.load_file()

        self.window.protocol(
            "WM_DELETE_WINDOW",
            self.close
        )

        self.window.bind(
            "<Control-s>",
            self.save_file
        )

        self.window.bind(
            "<Control-z>",
            self.undo
        )

        self.window.bind(
            "<Control-y>",
            self.redo
        )

        self.window.bind(
            "<Control-f>",
            self.show_find
        )

        self.window.bind(
            "<Control-a>",
            self.select_all
        )

    def create_widgets(self):

        # Barra de menus.
        menu_bar = tk.Menu(self.window)

        file_menu = tk.Menu(
            menu_bar,
            tearoff=0
        )

        file_menu.add_command(
            label="Salvar",
            accelerator="Ctrl+S",
            command=self.save_file
        )

        file_menu.add_separator()

        file_menu.add_command(
            label="Fechar",
            command=self.close
        )

        menu_bar.add_cascade(
            label="Arquivo",
            menu=file_menu
        )

        edit_menu = tk.Menu(
            menu_bar,
            tearoff=0
        )

        edit_menu.add_command(
            label="Desfazer",
            accelerator="Ctrl+Z",
            command=self.undo
        )

        edit_menu.add_command(
            label="Refazer",
            accelerator="Ctrl+Y",
            command=self.redo
        )

        edit_menu.add_separator()

        edit_menu.add_command(
            label="Selecionar tudo",
            accelerator="Ctrl+A",
            command=self.select_all
        )

        edit_menu.add_command(
            label="Localizar",
            accelerator="Ctrl+F",
            command=self.show_find
        )

        menu_bar.add_cascade(
            label="Editar",
            menu=edit_menu
        )

        self.window.config(menu=menu_bar)

        # Área principal.
        main_frame = tk.Frame(self.window)
        main_frame.pack(
            fill=tk.BOTH,
            expand=True
        )

        # Numeração de linhas.
        self.line_numbers = tk.Text(
            main_frame,
            width=5,
            padx=5,
            takefocus=0,
            borderwidth=0,
            background="#eeeeee",
            foreground="#777777",
            font=("Courier New", 11),
            state=tk.DISABLED,
            wrap=tk.NONE
        )

        self.line_numbers.pack(
            side=tk.LEFT,
            fill=tk.Y
        )

        # Área de texto.
        self.text = tk.Text(
            main_frame,
            wrap=tk.NONE,
            undo=True,
            autoseparators=True,
            maxundo=-1,
            font=("Courier New", 11),
            background="white",
            foreground="black",
            insertbackground="black",
            selectbackground="#b4d7ff",
            padx=8,
            pady=8,
            borderwidth=0
        )

        self.text.pack(
            side=tk.LEFT,
            fill=tk.BOTH,
            expand=True
        )

        # Barras de rolagem.
        self.vertical_scroll = tk.Scrollbar(
            main_frame,
            orient=tk.VERTICAL,
            command=self.scroll_vertical
        )

        self.vertical_scroll.pack(
            side=tk.RIGHT,
            fill=tk.Y
        )

        horizontal_scroll = tk.Scrollbar(
            self.window,
            orient=tk.HORIZONTAL,
            command=self.text.xview
        )

        horizontal_scroll.pack(
            fill=tk.X
        )

        self.text.config(
            yscrollcommand=self.on_text_scroll,
            xscrollcommand=horizontal_scroll.set
        )

        # Barra de status.
        self.status = tk.Label(
            self.window,
            text="Pronto",
            anchor=tk.W,
            relief=tk.SUNKEN,
            padx=5
        )

        self.status.pack(
            side=tk.BOTTOM,
            fill=tk.X
        )

        self.text.bind(
            "<KeyRelease>",
            self.on_text_change
        )

        self.text.bind(
            "<ButtonRelease-1>",
            self.update_status
        )

        self.text.bind(
            "<MouseWheel>",
            self.update_line_numbers
        )

        self.text.bind(
            "<Button-4>",
            self.update_line_numbers
        )

        self.text.bind(
            "<Button-5>",
            self.update_line_numbers
        )

    def load_file(self):

        data = self.file_path.read_bytes()

        if data.startswith(b"\xef\xbb\xbf"):
            self.encoding = "utf-8-sig"

        elif data.startswith(b"\xff\xfe"):
            self.encoding = "utf-16"

        elif data.startswith(b"\xfe\xff"):
            self.encoding = "utf-16"

        else:
            self.encoding = "utf-8"

        content = data.decode(self.encoding)

        if "\r\n" in content:
            self.newline = "\r\n"

        elif "\r" in content:
            self.newline = "\r"

        else:
            self.newline = "\n"

        content = content.replace("\r\n", "\n")
        content = content.replace("\r", "\n")

        self.loading = True

        self.text.insert("1.0", content)

        self.loading = False

        self.original_text = content

        self.update_line_numbers()
        self.update_status()

        self.text.edit_reset()
        self.text.edit_modified(False)

        self.text.focus_set()

    def save_file(self, event=None):

        content = self.text.get(
            "1.0",
            "end-1c"
        )

        content = content.replace(
            "\n",
            self.newline
        )

        try:
            encoded = content.encode(
                self.encoding
            )

            with self.file_path.open("wb") as file:
                file.write(encoded)

            self.original_text = self.text.get(
                "1.0",
                "end-1c"
            )

            self.text.edit_modified(False)
            self.modified = False

            self.update_status()

            self.window.title(
                f"LOCK Editor - {self.file_path.name}"
            )

            return "break"

        except (UnicodeEncodeError, OSError) as error:

            messagebox.showerror(
                "Erro ao salvar",
                str(error),
                parent=self.window
            )

            return "break"

    def on_text_change(self, event=None):

        if self.loading:
            return

        self.modified = True

        self.update_line_numbers()
        self.update_status()

        self.window.title(
            f"LOCK Editor - {self.file_path.name} *"
        )

    def update_line_numbers(self, event=None):

        total_lines = int(
            self.text.index("end-1c").split(".")[0]
        )

        numbers = "\n".join(
            str(number)
            for number in range(1, total_lines + 1)
        )

        self.line_numbers.config(
            state=tk.NORMAL
        )

        self.line_numbers.delete(
            "1.0",
            tk.END
        )

        self.line_numbers.insert(
            "1.0",
            numbers
        )

        self.line_numbers.config(
            state=tk.DISABLED
        )

        self.line_numbers.yview_moveto(
            self.text.yview()[0]
        )

    def on_text_scroll(self, first, last):

        self.line_numbers.yview_moveto(first)

        # A barra vertical acompanha o texto.
        if hasattr(self, "vertical_scroll"):
            self.vertical_scroll.set(first, last)

    def scroll_vertical(self, *args):

        self.text.yview(*args)
        self.line_numbers.yview(*args)

    def update_status(self, event=None):

        position = self.text.index(
            tk.INSERT
        )

        line, column = position.split(".")

        state = "Modificado" if self.modified else "Salvo"

        self.status.config(
            text=f"Linha {line}, coluna {int(column) + 1} | {state} | Texto puro"
        )

    def undo(self, event=None):

        try:
            self.text.edit_undo()
        except tk.TclError:
            pass

        self.on_text_change()

        return "break"

    def redo(self, event=None):

        try:
            self.text.edit_redo()
        except tk.TclError:
            pass

        self.on_text_change()

        return "break"

    def select_all(self, event=None):

        self.text.tag_add(
            tk.SEL,
            "1.0",
            tk.END
        )

        self.text.mark_set(
            tk.INSERT,
            "1.0"
        )

        self.text.see(tk.INSERT)

        return "break"

    def show_find(self, event=None):

        dialog = tk.Toplevel(self.window)

        dialog.title("Localizar")
        dialog.geometry("350x110")
        dialog.resizable(False, False)
        dialog.transient(self.window)

        tk.Label(
            dialog,
            text="Texto para localizar:"
        ).pack(pady=(10, 3))

        entry = tk.Entry(
            dialog,
            width=38
        )

        entry.pack()

        def find_text():

            query = entry.get()

            self.text.tag_remove(
                "search",
                "1.0",
                tk.END
            )

            if not query:
                return

            start = "1.0"
            found = False

            while True:

                position = self.text.search(
                    query,
                    start,
                    stopindex=tk.END,
                    nocase=True
                )

                if not position:
                    break

                end = f"{position}+{len(query)}c"

                self.text.tag_add(
                    "search",
                    position,
                    end
                )

                start = end
                found = True

            self.text.tag_config(
                "search",
                background="#ffe58a",
                foreground="black"
            )

            if found:
                first = self.text.tag_nextrange(
                    "search",
                    "1.0"
                )

                if first:
                    self.text.mark_set(
                        tk.INSERT,
                        first[0]
                    )

                    self.text.see(first[0])

                    self.text.focus_set()

            else:
                messagebox.showinfo(
                    "Localizar",
                    "Nenhuma ocorrência encontrada.",
                    parent=dialog
                )

        tk.Button(
            dialog,
            text="Localizar todas",
            command=find_text
        ).pack(pady=8)

        entry.bind(
            "<Return>",
            lambda event: find_text()
        )

        entry.focus_set()

        return "break"

    def close(self):

        if self.modified:

            answer = messagebox.askyesnocancel(
                "LOCK Editor",
                "Existem alterações não salvas.\n\n"
                "Deseja salvar antes de fechar?",
                parent=self.window
            )

            if answer is None:
                return

            if answer:
                self.save_file()

                if self.text.edit_modified():
                    return

        self.window.destroy()


class LockEditor:

    def __init__(self, lock_path: Path):
        self.lock_path = lock_path.resolve(strict=True)

        self.root = tk.Tk()
        self.root.title("LOCK Editor")
        self.root.geometry("440x330")
        self.root.resizable(False, False)

        self.password = None

        self.temp_directory = None
        self.directory = None

        self.files = []

        self.running = False
        self.stop_event = threading.Event()
        self.monitor_thread = None

        self.last_fingerprint = None
        self.monitor_error = None

        self.create_widgets()

        self.root.protocol(
            "WM_DELETE_WINDOW",
            self.close
        )

    def create_widgets(self):

        tk.Label(
            self.root,
            text="LOCK Editor",
            font=("Arial", 22, "bold")
        ).pack(pady=(18, 5))

        tk.Label(
            self.root,
            text=f"Arquivo: {self.lock_path.name}",
            wraplength=390
        ).pack(pady=5)

        tk.Label(
            self.root,
            text="Digite sua senha:"
        ).pack(pady=(15, 3))

        self.password_entry = tk.Entry(
            self.root,
            show="*",
            width=38
        )

        self.password_entry.pack()
        self.password_entry.focus_set()

        self.password_entry.bind(
            "<Return>",
            lambda event: self.unlock()
        )

        self.unlock_button = tk.Button(
            self.root,
            text="Desbloquear",
            command=self.unlock,
            width=20
        )

        self.unlock_button.pack(pady=12)

        self.status = tk.Label(
            self.root,
            text="Aguardando desbloqueio.",
            fg="gray"
        )

        self.status.pack(pady=5)

    def set_status(self, text, color="gray"):
        self.status.config(
            text=text,
            fg=color
        )

    def unlock(self):

        password = self.password_entry.get()

        if not password:
            messagebox.showwarning(
                "LOCK Editor",
                "Digite uma senha."
            )
            return

        self.unlock_button.config(state=tk.DISABLED)

        try:
            if not run_tests():
                raise RuntimeError(
                    "LOCK Editor cancelado por falha nos autotestes."
                )

            self.set_status(
                "Desbloqueando...",
                "blue"
            )

            self.root.update_idletasks()

            # Cria uma pasta temporária exclusiva.
            self.temp_directory = tempfile.TemporaryDirectory(
                prefix="lock_editor_"
            )

            self.directory = Path(
                self.temp_directory.name
            )

            extract_lock(
                self.lock_path,
                password,
                self.directory
            )

            self.password = password

            self.last_fingerprint = fingerprint_directory(
                self.directory
            )

            self.running = True

            self.show_files()

            self.password_entry.destroy()
            self.unlock_button.destroy()

            self.set_status(
                "LOCK desbloqueado. Monitoramento ativo.",
                "green"
            )

            self.monitor_thread = threading.Thread(
                target=self.monitor_directory,
                daemon=True
            )

            self.monitor_thread.start()

        except Exception as error:

            self.running = False

            if self.temp_directory:
                self.temp_directory.cleanup()
                self.temp_directory = None
                self.directory = None

            messagebox.showerror(
                "Falha ao desbloquear",
                str(error)
            )

            self.unlock_button.config(state=tk.NORMAL)
            self.password_entry.delete(0, tk.END)
            self.password_entry.focus_set()

            self.set_status(
                "Falha no desbloqueio.",
                "red"
            )

    def show_files(self):

        tk.Label(
            self.root,
            text="Arquivos disponíveis:",
            font=("Arial", 11, "bold")
        ).pack(pady=(10, 5))

        self.file_list = tk.Listbox(
            self.root,
            width=55,
            height=7
        )

        self.file_list.pack(padx=15)

        self.files = [
            path
            for path in sorted(self.directory.rglob("*"))
            if is_text_file(path)
        ]

        for file in self.files:
            relative = file.relative_to(
                self.directory
            ).as_posix()

            self.file_list.insert(
                tk.END,
                relative
            )

        self.file_list.bind(
            "<Double-Button-1>",
            lambda event: self.open_selected_file()
        )

        tk.Button(
            self.root,
            text="Abrir arquivo",
            command=self.open_selected_file,
            width=20
        ).pack(pady=8)

    def open_selected_file(self):
        selection = self.file_list.curselection()

        if not selection:
            messagebox.showwarning(
                "LOCK Editor",
                "Selecione um arquivo."
            )
            return

        target = self.files[selection[0]]

        if not hasattr(self, "editors"):
            self.editors = {}

        # Evita abrir duas janelas do mesmo arquivo.
        key = str(target)

        if key in self.editors:
            editor = self.editors[key]

            if editor.window.winfo_exists():
                editor.window.lift()
                editor.window.focus_force()
                return

        self.editors[key] = TextEditor(self, target)

    def monitor_directory(self):
        """Monitora alterações e atualiza o LOCK."""

        pending_fingerprint = None
        pending_since = None

        try:
            while not self.stop_event.wait(POLL_INTERVAL):

                current = fingerprint_directory(
                    self.directory
                )

                if current == self.last_fingerprint:
                    pending_fingerprint = None
                    pending_since = None
                    continue

                if current != pending_fingerprint:
                    pending_fingerprint = current
                    pending_since = time.monotonic()
                    continue

                if (
                    time.monotonic() - pending_since
                    < SAVE_DELAY
                ):
                    continue

                # Confere novamente a estabilidade.
                stable = fingerprint_directory(
                    self.directory
                )

                if stable != pending_fingerprint:
                    pending_fingerprint = stable
                    pending_since = time.monotonic()
                    continue

                update_lock(
                    self.lock_path,
                    self.directory,
                    self.password
                )

                self.last_fingerprint = stable

                pending_fingerprint = None
                pending_since = None

                self.root.after(
                    0,
                    lambda: self.set_status(
                        "Alterações salvas no LOCK.",
                        "green"
                    )
                )

            # Ao encerrar, verifica se existe algo pendente.
            final_fingerprint = fingerprint_directory(
                self.directory
            )

            if final_fingerprint != self.last_fingerprint:

                self.root.after(
                    0,
                    lambda: self.set_status(
                        "Salvando alterações finais...",
                        "blue"
                    )
                )

                update_lock(
                    self.lock_path,
                    self.directory,
                    self.password
                )

                self.last_fingerprint = final_fingerprint

        except Exception as error:

            self.monitor_error = error

            self.root.after(
                0,
                lambda e=str(error): self.set_status(
                    f"Erro ao salvar: {e}",
                    "red"
                )
            )

    def close(self):

        if not messagebox.askyesno(
            "LOCK Editor",
            "Deseja fechar o LOCK Editor?"
        ):
            return

        # Solicita a parada do monitoramento.
        self.running = False
        self.stop_event.set()

        # Aguarda qualquer salvamento em andamento.
        if self.monitor_thread:
            self.monitor_thread.join()

        # Se o monitoramento falhou, tenta salvar novamente.
        if self.monitor_error:

            try:
                current = fingerprint_directory(
                    self.directory
                )

                if current != self.last_fingerprint:

                    update_lock(
                        self.lock_path,
                        self.directory,
                        self.password
                    )

                    self.last_fingerprint = current

            except Exception as error:

                messagebox.showerror(
                    "Erro ao salvar",
                    "Não foi possível salvar as alterações.\n\n"
                    f"{error}\n\n"
                    "Os arquivos temporários foram preservados "
                    "enquanto esta janela permanecer aberta."
                )

                return

        # Só remove os temporários depois do salvamento.
        try:
            if self.temp_directory:
                self.temp_directory.cleanup()

        except Exception as error:

            messagebox.showerror(
                "Erro ao remover temporários",
                str(error)
            )

            return

        self.password = None

        self.root.destroy()

    def run(self):
        self.root.mainloop()


def main():

    if len(sys.argv) < 2:

        root = tk.Tk()
        root.withdraw()

        messagebox.showerror(
            "LOCK Editor",
            "Nenhum arquivo LOCK foi informado."
        )

        root.destroy()
        return

    lock_path = Path(sys.argv[1])

    if not lock_path.is_file():

        root = tk.Tk()
        root.withdraw()

        messagebox.showerror(
            "LOCK Editor",
            "O arquivo informado não existe."
        )

        root.destroy()
        return

    if lock_path.suffix.lower() != ".lock":

        root = tk.Tk()
        root.withdraw()

        messagebox.showerror(
            "LOCK Editor",
            "O arquivo precisa ter extensão .lock."
        )

        root.destroy()
        return

    app = LockEditor(lock_path)
    app.run()


if __name__ == "__main__":
    main()
