import secrets
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag

MAGIC = b'ENC2'
KEY_MAGIC = b'KEY2'
LIMIT = 100 * 1024 * 1024
ALGORITHMS = {'AES-256-GCM': 1, 'ChaCha20-Poly1305': 2}


def derive_key(password, salt):
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode('utf-8'))


def cipher_for(algorithm, key):
    if len(key) != 32:
        raise ValueError('A 256-bit key is required.')
    if algorithm == 1:
        return AESGCM(key)
    if algorithm == 2:
        return ChaCha20Poly1305(key)
    raise ValueError('Unknown encryption algorithm.')


def encrypt_data(data, key, algorithm):
    nonce = secrets.token_bytes(12)
    header = MAGIC + bytes([algorithm]) + nonce
    return header + cipher_for(algorithm, key).encrypt(nonce, data, header)


def decrypt_data(data, key):
    if len(data) < 33 or data[:4] != MAGIC:
        raise ValueError('Unsupported or damaged encrypted file. Legacy files are not supported.')
    header = data[:17]
    return cipher_for(data[4], key).decrypt(data[5:17], data[17:], header)


def protect_key(key, password):
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    header = KEY_MAGIC + salt + nonce
    return header + AESGCM(derive_key(password, salt)).encrypt(nonce, key, header)


def recover_key(data, password):
    if len(data) != 80 or data[:4] != KEY_MAGIC:
        raise ValueError('Invalid protected key file.')
    return AESGCM(derive_key(password, data[4:20])).decrypt(data[20:32], data[32:], data[:32])


def read_limited(path, limit=LIMIT):
    with open(path, 'rb') as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError('File exceeds the supported size limit.')
    return data


class EncryptionApp:
    def __init__(self, root):
        self.root = root
        self.key = None
        root.title('Advanced Encryption & Decryption Tool')
        root.geometry('780x650')
        root.minsize(620, 520)
        style = ttk.Style(root)
        style.configure('Title.TLabel', font=('Segoe UI', 19, 'bold'))
        main = ttk.Frame(root, padding=18)
        main.pack(fill='both', expand=True)
        ttk.Label(main, text='Secure Encryption Tool', style='Title.TLabel').pack(anchor='w')
        ttk.Label(main, text='Authenticated encryption | AES-256-GCM and ChaCha20-Poly1305').pack(anchor='w', pady=(4, 14))
        keys = ttk.LabelFrame(main, text='Key management', padding=10)
        keys.pack(fill='x')
        ttk.Button(keys, text='Generate key', command=self.generate_key).pack(side='left', padx=3)
        ttk.Button(keys, text='Save protected key', command=self.save_key).pack(side='left', padx=3)
        ttk.Button(keys, text='Load protected key', command=self.load_key).pack(side='left', padx=3)
        self.key_status = tk.StringVar(value='No key loaded')
        ttk.Label(keys, textvariable=self.key_status).pack(side='left', padx=8)
        self.algorithm = tk.StringVar(value='AES-256-GCM')
        self.status = tk.StringVar(value='Ready')
        tabs = ttk.Notebook(main)
        tabs.pack(fill='both', expand=True, pady=12)
        text_tab = ttk.Frame(tabs, padding=12)
        file_tab = ttk.Frame(tabs, padding=12)
        tabs.add(text_tab, text='Text encryption')
        tabs.add(file_tab, text='File encryption / decryption')
        ttk.Label(text_tab, text='Algorithm').pack(anchor='w')
        ttk.Combobox(text_tab, textvariable=self.algorithm, values=list(ALGORITHMS), state='readonly').pack(fill='x', pady=5)
        ttk.Label(text_tab, text='Message / decrypted text').pack(anchor='w', pady=(8, 0))
        self.message = tk.Text(text_tab, wrap='word', height=12, undo=True)
        self.message.pack(fill='both', expand=True, pady=6)
        row = ttk.Frame(text_tab)
        row.pack(fill='x')
        ttk.Button(row, text='Encrypt text to file', command=self.encrypt_text).pack(side='left', padx=3)
        ttk.Button(row, text='Decrypt text file', command=self.decrypt_text).pack(side='left', padx=3)
        ttk.Button(row, text='Clear', command=lambda: self.message.delete('1.0', 'end')).pack(side='left', padx=3)
        ttk.Label(file_tab, text='Encrypt any file up to 100 MiB. Original files are not modified.', wraplength=550).pack(anchor='w', pady=10)
        ttk.Label(file_tab, text='Encryption algorithm').pack(anchor='w')
        ttk.Combobox(file_tab, textvariable=self.algorithm, values=list(ALGORITHMS), state='readonly').pack(fill='x', pady=5)
        ttk.Button(file_tab, text='Choose file to encrypt', command=self.encrypt_file).pack(fill='x', pady=10)
        ttk.Button(file_tab, text='Choose file to decrypt', command=self.decrypt_file).pack(fill='x', pady=10)
        ttk.Label(file_tab, text='Decryption detects the algorithm automatically. Choose the original extension when saving decrypted files.', wraplength=550).pack(anchor='w', pady=10)
        ttk.Label(main, textvariable=self.status).pack(anchor='w')

    def perform(self, action):
        try:
            action()
        except InvalidTag:
            messagebox.showerror('Authentication failed', 'Wrong key/password or modified encrypted data.')
        except Exception as exc:
            messagebox.showerror('Error', str(exc))

    def require_key(self):
        if self.key is None:
            raise ValueError('Generate or load a key first.')
        return self.key

    def generate_key(self):
        if self.key is not None and not messagebox.askyesno('Replace key?', 'Save your existing key first if needed. Replace it now?'):
            return
        self.key = secrets.token_bytes(32)
        self.key_status.set('256-bit key ready')
        self.status.set('New key generated. Save it before encrypting.')

    def save_key(self):
        def action():
            key = self.require_key()
            password = simpledialog.askstring('Protect key', 'Choose a strong password (at least 12 characters):', show='*')
            if password is None:
                return
            if len(password) < 12:
                raise ValueError('Use at least 12 characters.')
            confirm = simpledialog.askstring('Confirm password', 'Repeat password:', show='*')
            if confirm is None:
                return
            if password != confirm:
                raise ValueError('Passwords do not match.')
            path = filedialog.asksaveasfilename(defaultextension='.key', filetypes=[('Protected key', '*.key')])
            if path:
                Path(path).write_bytes(protect_key(key, password))
                self.status.set('Protected key saved.')
        self.perform(action)

    def load_key(self):
        def action():
            path = filedialog.askopenfilename(filetypes=[('Protected key', '*.key'), ('All files', '*.*')])
            if not path:
                return
            password = simpledialog.askstring('Unlock key', 'Enter key password:', show='*')
            if password is None:
                return
            self.key = recover_key(read_limited(path, 80), password)
            self.key_status.set('256-bit key ready')
            self.status.set('Protected key loaded.')
        self.perform(action)

    def save_output(self, data, extension, initial='', source=None):
        path = filedialog.asksaveasfilename(defaultextension=extension, initialfile=initial)
        if not path:
            return False
        if source and Path(path).resolve() == Path(source).resolve():
            raise ValueError('Choose a different output file to preserve the original.')
        Path(path).write_bytes(data)
        self.status.set('Saved: ' + path)
        return True

    def encrypt_text(self):
        def action():
            key = self.require_key()
            data = self.message.get('1.0', 'end-1c').encode('utf-8')
            if not data:
                raise ValueError('Enter a message first.')
            self.save_output(encrypt_data(data, key, ALGORITHMS[self.algorithm.get()]), '.enc', 'message.enc')
        self.perform(action)

    def decrypt_text(self):
        def action():
            key = self.require_key()
            path = filedialog.askopenfilename(filetypes=[('Encrypted files', '*.enc'), ('All files', '*.*')])
            if path:
                text = decrypt_data(read_limited(path, LIMIT + 33), key).decode('utf-8')
                self.message.delete('1.0', 'end')
                self.message.insert('1.0', text)
                self.status.set('Text decrypted and authenticated.')
        self.perform(action)

    def encrypt_file(self):
        def action():
            key = self.require_key()
            path = filedialog.askopenfilename()
            if path:
                data = encrypt_data(read_limited(path), key, ALGORITHMS[self.algorithm.get()])
                self.save_output(data, '.enc', Path(path).name + '.enc', path)
        self.perform(action)

    def decrypt_file(self):
        def action():
            key = self.require_key()
            path = filedialog.askopenfilename(filetypes=[('Encrypted files', '*.enc'), ('All files', '*.*')])
            if path:
                data = decrypt_data(read_limited(path, LIMIT + 33), key)
                name = Path(path).name
                self.save_output(data, '', name[:-4] if name.endswith('.enc') else 'decrypted_file', path)
        self.perform(action)


if __name__ == '__main__':
    root = tk.Tk()
    EncryptionApp(root)
    root.mainloop()
