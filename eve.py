# eve.py - attacker console (local lab only): Browser -> Eve (9443) -> server (8443)
#   python eve.py              (use --insecure if the server runs with --insecure)
import collections, json, queue, shlex, socket, sqlite3, sys, threading, time
import tkinter as tk
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes

from crypto_utils import b64, unb64

HOST, LISTEN, TARGET = "0.0.0.0", 9443, 8443
TARGET_HOST = "127.0.0.1"
DATA = Path(__file__).parent / "data"

def database_path():
    preferred = DATA / ("insecure.db" if "--insecure" in sys.argv else "chat.db")
    alternate = DATA / ("chat.db" if "--insecure" in sys.argv else "insecure.db")
    if preferred.is_file() or not alternate.is_file():
        return preferred
    return alternate

HELP = """NETWORK ATTACKS (Eve sits between the app and the server)
  packets              list the captured connections
  show <n>             display what connection n contains
  search <word>        look for a password or a message in all traffic
  tamper on|off        change one byte in app-to-server network traffic
  cut on|off           block the connection
  clear                erase the captures
DATABASE ATTACKS (Eve has access to the selected server database)
  users                read the accounts
  messages             read the stored messages
  crack <id>           try to decrypt a message with Eve's own key
  modify               inject an altered copy of the last stored message
  replay               inject a repeated copy of the last stored message
  swapkey <user>       replace a user's public key with Eve's key
  help                 this list"""


class Proxy:
    def __init__(self, events):
        self.events = events
        self.captures = collections.OrderedDict()    # number -> record
        self.lock = threading.Lock()
        self.count = 0
        self.tamper = self.cut = False

    def start(self):
        s = socket.socket()
        if sys.platform != "win32":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, LISTEN))
        s.listen(64)
        threading.Thread(target=self.accept, args=(s,), daemon=True).start()

    def accept(self, listener):
        while True:
            client, _ = listener.accept()
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client):
        if self.cut:
            self.events.put("connection BLOCKED by Eve")
            return client.close()
        try:
            server = socket.create_connection((TARGET_HOST, TARGET), timeout=15)
        except OSError as exc:
            print(f"[eve] cannot reach server: {exc}")
            self.events.put("the server is not running")
            return client.close()
        client.settimeout(15)
        record = {"time": time.strftime("%H:%M:%S"), "up": bytearray(), "down": bytearray()}
        with self.lock:
            self.count += 1
            self.captures[self.count] = record
            while len(self.captures) > 1000:
                self.captures.popitem(last=False)
        back = threading.Thread(target=self.pipe, args=(server, client, record["down"], False),
                                daemon=True)
        back.start()
        self.pipe(client, server, record["up"], True)
        back.join()
        client.close()
        server.close()

    def pipe(self, source, destination, record, upward):
        try:
            while data := source.recv(65536):
                record.extend(data)
                direction = "iPhone/PC -> Eve -> server" if upward else "server -> Eve -> iPhone/PC"
                self.events.put(f"network packet: {len(data)} bytes {direction}")
                if upward and self.tamper and len(data) > 100:
                    data = data[:-5] + bytes([data[-5] ^ 1]) + data[-4:]
                    self.events.put("Eve changed one byte in transit")
                destination.sendall(data)
        except OSError as exc:
            print(f"[eve] relay error: {exc}")
        finally:
            try:
                destination.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def snapshot(self):
        with self.lock:
            return list(self.captures.items())


def readable(data) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in bytes(data))


class Attacker:
    """Executes the commands typed in Eve's terminal."""
    def __init__(self, proxy):
        self.proxy = proxy
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def query(self, sql, args=()):
        db_path = database_path()
        if not db_path.is_file():
            mode = " --insecure" if "--insecure" in sys.argv else ""
            raise ValueError(f"{db_path.name} not found; start `python server.py{mode}` first")
        with closing(sqlite3.connect(db_path, timeout=10)) as db, db:
            return db.execute(sql, args).fetchall()

    def run(self, line: str) -> str:
        try:
            words = shlex.split(line)
            if not words:
                return ""
            action = getattr(self, "do_" + words[0].lower(), None)
            return action(*words[1:]) if action else "unknown command (type help)"
        except TypeError:
            return "wrong number of arguments (type help)"
        except (ValueError, KeyError, sqlite3.Error) as e:
            return f"error: {e}"

    def do_help(self):
        return HELP

    def do_packets(self):
        rows = [f"  #{n:<5}{r['time']}   sent {len(r['up']):>6} B   received {len(r['down']):>6} B"
                for n, r in self.proxy.snapshot()[-25:]]
        return "\n".join(rows) or "nothing captured yet"

    def do_show(self, number):
        r = dict(self.proxy.snapshot())[int(number)]
        return (f"--- app -> server ---\n{readable(r['up'][:1500])}\n"
                f"--- server -> app ---\n{readable(r['down'][:1500])}")

    def do_search(self, *words):
        word = " ".join(words)
        if not word:
            raise TypeError
        found = []
        total = 0
        for n, r in self.proxy.snapshot():
            for data in (bytes(r["up"]), bytes(r["down"])):
                total += len(data)
                i = data.find(word.encode())
                if i >= 0:
                    found.append((n, readable(data[max(0, i - 80): i + 100])))
        head = f"searched {total} captured bytes for '{word}'\n"
        if not found:
            return head + "NOT FOUND: Eve cannot read it."
        return head + f"FOUND in connection #{found[-1][0]}:\n{found[-1][1]}"

    def switch(self, name, value):
        if value not in ("on", "off"):
            return f"use: {name} on|off"
        setattr(self.proxy, name, value == "on")
        return f"{name} is {value}"

    def do_tamper(self, value):
        return self.switch("tamper", value)

    def do_cut(self, value):
        return self.switch("cut", value)

    def do_clear(self):
        with self.proxy.lock:
            self.proxy.captures.clear()
        return "captures erased"

    def do_users(self):
        rows = self.query("SELECT name, hash, enc_key FROM users")
        return "\n".join(f"  {n:<12} Argon2id: {h.hex()[:32]}...  public key: {k[44:68]}..."
                         for n, h, k in rows) or "no accounts"

    def do_messages(self):
        rows = self.query("SELECT id, body FROM messages ORDER BY id DESC LIMIT 20")
        out = []
        for i, body in reversed(rows):
            m = json.loads(body)
            out.append(f"  id {i:<4}{m['from']} -> {m['to']}: {m['ciphertext'][:44]}")
        return "\n".join(out) or "no messages"

    def do_crack(self, number):
        rows = self.query("SELECT body FROM messages WHERE id=?", (int(number),))
        if not rows:
            return "no message with this id"
        m = json.loads(rows[0][0])
        oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA512()),
                            algorithm=hashes.SHA512(), label=None)
        try:
            self.key.decrypt(unb64(m["keyTo"]), oaep)
            return "keys unlocked!"
        except ValueError:
            return (f"ciphertext: {m['ciphertext'][:60]}\n"
                    "DECRYPTION FAILED: only the recipient's private key opens the AES keys.\n"
                    "That key stays in the recipient's browser.")

    def inject(self, change):
        rows = self.query("SELECT sender, recipient, body FROM messages ORDER BY id DESC LIMIT 1")
        if not rows:
            return "send a message in the app first"
        sender, recipient, body = rows[0]
        if change:
            m = json.loads(body)
            raw = bytearray(unb64(m["ciphertext"]))
            raw[0] ^= 1
            m["ciphertext"] = b64(bytes(raw))
            body = json.dumps(m)
        self.query("INSERT INTO messages(sender, recipient, body) VALUES (?,?,?)",
                   (sender, recipient, body))
        return f"injected into {sender} -> {recipient}. Look at the app."

    def do_modify(self):
        return self.inject(True)

    def do_replay(self):
        return self.inject(False)

    def do_swapkey(self, user):
        if not self.query("SELECT 1 FROM users WHERE name=?", (user,)):
            return "unknown user"
        public = b64(self.key.public_key().public_bytes(
            ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo))
        self.query("UPDATE users SET enc_key=? WHERE name=?", (public, user))
        return (f"{user}'s public key replaced. Open the chat with {user}: the server's\n"
                "CMAC check should raise a security alert. (This account stays damaged.)")


class Window:
    BG, PANEL, GREEN, TEXT = "#0b1020", "#151c32", "#34d399", "#e2e8f0"

    def __init__(self, root):
        self.root, self.events, self.history, self.position = root, queue.Queue(), [], 0
        self.proxy = Proxy(self.events)
        self.proxy.start()
        self.attacker = Attacker(self.proxy)
        root.title("EVE - attacker console")
        root.geometry("980x660")
        root.configure(bg=self.BG)
        mono = ("Consolas" if sys.platform == "win32" else "DejaVu Sans Mono", 10)

        self.status = tk.Label(root, bg=self.BG, fg=self.GREEN, font=(mono[0], 12, "bold"))
        self.status.pack(fill="x", padx=10, pady=8)
        self.topology = tk.Canvas(root, height=220, bg="#08111f",
                                  highlightthickness=1, highlightbackground="#1d3550")
        self.topology.pack(fill="x", padx=10, pady=(0, 8))
        self.topology_frame = 0
        self.draw_topology()
        bar = tk.Frame(root, bg=self.BG)
        bar.pack(fill="x", padx=10)
        for label, command in [("Help", "help"), ("Packets", "packets"), ("Users", "users"),
                               ("Messages", "messages"), ("Alter msg", "modify"),
                               ("Replay msg", "replay"), ("Tamper packets", "tamper on"),
                               ("Tamper off", "tamper off")]:
            tk.Button(bar, text=label, bg=self.PANEL, fg=self.TEXT, relief="flat", padx=8,
                      command=lambda c=command: self.execute(c)).pack(side="left", padx=2)

        bottom = tk.Frame(root, bg=self.PANEL)
        bottom.pack(side="bottom", fill="x", padx=10, pady=8)
        tk.Label(bottom, text="eve@lab:~$", bg=self.PANEL, fg=self.GREEN,
                 font=mono).pack(side="left", padx=6)
        self.entry = tk.Entry(bottom, bg=self.PANEL, fg=self.TEXT, insertbackground=self.TEXT,
                              relief="flat", font=mono)
        self.entry.pack(side="left", fill="x", expand=True, ipady=7)
        self.entry.bind("<Return>", lambda e: self.execute(self.entry.get()))
        self.entry.bind("<Up>", lambda e: self.recall(-1))
        self.entry.bind("<Down>", lambda e: self.recall(1))

        frame = tk.Frame(root, bg=self.BG)
        frame.pack(fill="both", expand=True, padx=10, pady=(8, 0))
        scroll = tk.Scrollbar(frame)
        scroll.pack(side="right", fill="y")
        self.output = tk.Text(frame, bg="#05080f", fg=self.TEXT, font=mono, wrap="char",
                              relief="flat", padx=10, pady=8, yscrollcommand=scroll.set)
        self.output.pack(fill="both", expand=True)
        scroll.config(command=self.output.yview)
        for tag, color in (("cmd", self.GREEN), ("event", "#fbbf24"), ("bad", "#f87171")):
            self.output.tag_config(tag, foreground=color)
        self.write(HELP + "\n")
        self.entry.focus()
        self.refresh()

    def write(self, text, tag=None):
        self.output.config(state="normal")
        self.output.insert("end", text + "\n", tag)
        self.output.see("end")
        self.output.config(state="disabled")

    def execute(self, line):
        self.entry.delete(0, "end")
        if not line.strip():
            return
        self.history.append(line)
        self.position = len(self.history)
        self.write(f"eve@lab:~$ {line}", "cmd")
        result = self.attacker.run(line)
        self.write(result + "\n", "bad" if "FAILED" in result or "NOT FOUND" in result else None)

    def recall(self, step):
        if self.history:
            self.position = max(0, min(len(self.history), self.position + step))
            self.entry.delete(0, "end")
            if self.position < len(self.history):
                self.entry.insert(0, self.history[self.position])

    def draw_topology(self):
        canvas = self.topology
        canvas.delete("all")
        width = max(620, canvas.winfo_width())
        height = 220

        canvas.create_polygon(20, 170, width - 20, 170, width - 100, 205,
                              100, 205, fill="#0d1a2b", outline="#203955")
        canvas.create_line(100, 205, 100, 195, 240, 195, 240, 205,
                           fill="#203955", width=1)

        nodes = {
            "iphone": (width * 0.16, 105),
            "android": (width * 0.36, 105),
            "eve": (width * 0.58, 105),
            "server": (width * 0.82, 105),
        }
        connections = [("iphone", "eve"), ("android", "eve"), ("eve", "server")]
        for left, right in connections:
            x1, y1 = nodes[left]
            x2, y2 = nodes[right]
            color = "#f87171" if self.proxy.cut else (
                "#fbbf24" if self.proxy.tamper and left == "eve" else "#2dd4bf"
            )
            canvas.create_line(x1 + 34, y1, x2 - 34, y2, fill=color,
                               width=3, smooth=True)

        captures = len(self.proxy.snapshot())
        offset = (self.topology_frame * 18) % max(40, width)
        packet_positions = []
        if captures:
            packet_positions = [
                (width * 0.16 + offset % int(width * 0.42), 103),
                (width * 0.58 - offset % int(width * 0.24), 107),
            ]
        for px, py in packet_positions:
            canvas.create_oval(px - 7, py - 7, px + 7, py + 7,
                               fill="#fbbf24" if self.proxy.tamper else "#63e6be",
                               outline="")

        labels = [
            ("iphone", "IPHONE\nEXPO GO"),
            ("android", "ANDROID\n2nd USER"),
            ("eve", "EVE\nATTACKER"),
            ("server", "PYTHON\nSERVER"),
        ]
        for key, label in labels:
            x, y = nodes[key]
            fill = "#7f1d1d" if key == "eve" and self.proxy.cut else (
                "#3f3420" if key == "eve" and self.proxy.tamper else "#102a3a"
            )
            canvas.create_oval(x - 42, y - 31, x + 42, y + 31,
                               fill=fill, outline="#34d399", width=2)
            canvas.create_oval(x - 34, y - 24, x + 34, y + 24,
                               fill="#0b1725", outline="")
            canvas.create_text(x, y, text=label, fill="#e2e8f0",
                               font=("Consolas", 9, "bold"), justify="center")

        canvas.create_text(width - 18, 18, anchor="ne",
                           text=f"REAL TRAFFIC  |  {captures} captured",
                           fill="#94a3b8", font=("Consolas", 9))
        self.topology_frame += 1

    def refresh(self):
        while not self.events.empty():
            self.write("[!] " + self.events.get(), "event")
        self.draw_topology()
        p = self.proxy
        db_path = database_path()
        db_label = db_path.name if db_path.is_file() else f"{db_path.name} missing"
        self.status.config(text=f"Listening on {LISTEN}  |  db: {db_label}  |  "
                                f"captured: {p.count} connections  |  "
                                f"tamper: {'ON' if p.tamper else 'off'}  |  "
                                f"cut: {'ON' if p.cut else 'off'}")
        self.root.after(300, self.refresh)


if __name__ == "__main__":
    root = tk.Tk()
    try:
        Window(root)
    except OSError:
        sys.exit("Port 9443 is already used. Close the old Eve and retry.")
    root.mainloop()
