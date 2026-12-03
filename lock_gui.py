import sys
import tkinter as tk
from tkinter import messagebox
from pathlib import Path

import unlock
from self_test import run_tests


class LockWindow:
    def __init__(self, lock_path):
        self.lock_path = Path(lock_path).resolve()

        self.root = tk.Tk()
        self.root.title("LOCK - Desbloquear arquivo")
        self.root.geometry("380x220")
        self.root.resizable(False, False)

        self.create_widgets()

    def create_widgets(self):
        tk.Label(
            self.root,
            text="LOCK",
            font=("Arial", 20, "bold")
        ).pack(pady=(18, 5))

        tk.Label(
            self.root,
            text=f"Arquivo: {self.lock_path.name}",
            wraplength=340
        ).pack(pady=5)

        tk.Label(
            self.root,
            text="Digite sua senha:"
        ).pack(pady=(10, 3))

        self.password_entry = tk.Entry(
            self.root,
            show="*",
            width=35
        )
        self.password_entry.pack()
        self.password_entry.focus_set()

        self.password_entry.bind(
            "<Return>",
            lambda event: self.unlock()
        )

        tk.Button(
            self.root,
            text="Desbloquear",
            command=self.unlock,
            width=18
        ).pack(pady=15)

    def unlock(self):
        password = self.password_entry.get()

        if not password:
            messagebox.showwarning(
                "LOCK",
                "Digite uma senha."
            )
            return

        try:
            if not run_tests():
                raise Exception("UNLOCK cancelado por falha nos autotestes.")
            
            unlock.unlock_file(
                self.lock_path,
                password
            )

            messagebox.showinfo(
                "LOCK",
                "Arquivo desbloqueado com sucesso!"
            )
            self.root.destroy()

        except Exception as error:
            messagebox.showerror(
                "Falha ao desbloquear",
                str(error)
            )
            self.password_entry.delete(0, tk.END)
            self.password_entry.focus_set()

    def run(self):
        self.root.mainloop()


def main():
    if len(sys.argv) < 2:
        messagebox.showerror(
            "LOCK",
            "Nenhum arquivo .lock foi informado."
        )
        return

    lock_path = Path(sys.argv[1])

    if not lock_path.is_file():
        messagebox.showerror(
            "LOCK",
            "O arquivo informado não existe."
        )
        return

    app = LockWindow(lock_path)
    app.run()


if __name__ == "__main__":
    main()
