# SecureChat Mobile

The Expo app uses the existing SecureChat protocol and private storage on each device.
Messages use AES-GCM encryption plus AES-CMAC integrity, with RSA-OAEP key wrapping and RSA-PSS signatures.
Client RSA-2048 keys are used for faster enrollment; the server's separate envelope key remains RSA-3072.
Private keys are stored as separate SecureStore items on the creating device.

## PC setup

Start the server in a first PowerShell window and leave it open:

```powershell
cd C:\Users\dell\Downloads\secure_chat_v2\secure_chat_v2
python server.py --insecure
```

Start Eve in a second PowerShell window and leave it open too:

```powershell
cd C:\Users\dell\Downloads\secure_chat_v2\secure_chat_v2
python eve.py --insecure
```

Find the PC LAN IPv4 address:

```powershell
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^127\.' }
```

Set that address in `.env`:

```text
EXPO_PUBLIC_API_URL=http://YOUR_PC_LAN_IP:9443
EXPO_PUBLIC_ANDROID_API_URL=http://10.0.2.2:9443
EXPO_PUBLIC_SERVER_KEY_SHA256=SHA256_OF_SERVER_ENVELOPE_PUBLIC_KEY
```

The port `9443` is Eve. The server listens on `8443`.
The mobile app connects through Eve, so registration and login fail if Eve is closed.
The Android Emulator uses `10.0.2.2` to reach services on the PC; iPhone uses the PC's LAN IP.
For a physical Android device or BlueStacks, set `EXPO_PUBLIC_ANDROID_API_URL` to the PC's LAN IP.
Keep Eve's `tamper` mode off for normal use; turning it on intentionally modifies packets
and should cause the server to reject the protected login/register envelope.
Login and registration derive the same PBKDF2-HMAC-SHA512 proof with 210,000 iterations, now
using Python's native `hashlib` on the local server instead of slow JavaScript on the phone.
This keeps existing accounts compatible. The password is encrypted to the server inside the
existing RSA/AES envelope; the server handles it transiently and does not store or log it.
The app pins the envelope key fingerprint so Eve cannot replace the server key and read passwords.
The server prints its SHA-256 fingerprint on startup; update the `.env` pin if that key changes.

Eve's database mode should match the server's `--insecure` flag. If only one database file
exists, Eve also detects and uses that file automatically. The Eve status line shows the active DB.
Use **Tamper packets** to alter in-transit app requests; **Alter msg** and **Replay msg** inject
modified or repeated copies of the last stored message through the server database.

## Expo Go

```powershell
cd mobile
npx expo start --lan --clear
```

Scan the QR code with Expo Go on iPhone. The phone and PC must be on the same Wi-Fi network.

For the Android Studio Emulator, install Expo Go from its Play Store image and scan the Metro QR code.
Use a separate account on each device to create the two chat users.

## Reset server data

Stop the server and Eve first. The following removes all server accounts and messages; it does not
remove private keys stored on phones or emulators:

```powershell
$data = "C:\Users\dell\Downloads\secure_chat_v2\secure_chat_v2\data"
Remove-Item "$data\insecure.db", "$data\chat.db" -ErrorAction SilentlyContinue
```

The server recreates the selected database and its tables at startup.
