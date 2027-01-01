# fanqie-audio-decrypt

Decrypt the Fanqie (番茄小说) offline audiobook cache on your own machine into plain, playable `m4a` files.

Fanqie's audiobook cache — `Android/data/com.dragon.read/files/audio_cache/<novel_id>/<book_id>/<tone>/<item_id>.mp4` — is standard CENC-encrypted m4a: AES-128-CTR, one 8-byte IV per sample, and a separate 16-byte content key per file. The key is not stored on disk. The playback info API returns it as `encryption_key` (a value called `spade_a`); this tool derives the 16-byte key from it and decrypts locally. Nothing is downloaded again.

Full write-up: [docs/how-it-works.md](docs/how-it-works.md) · 中文版：[docs/how-it-works.zh-CN.md](docs/how-it-works.zh-CN.md)

## How it works

```
phone: fqapp (has Argus signing + device pool)
        │  local HTTP API on 127.0.0.1:18921
        ▼
Mac:   adb forward tcp:18921 tcp:18921
        │
        │  GET /api/v1/audio/books/<book_id>/chapters/<item_id>?tone_id=0
        │  ──> data[0].encryption_key (spade_a)
        ▼
fqdecrypt.py:  derive_spade_key(spade_a) ──> 16-byte AES key
        │
        │  parse stbl (stsz / stsc / stco / senc), decrypt each sample with
        │  AES-128-CTR, rename enca→mp4a and senc/saiz/saio/sinf→free
        ▼
plain m4a  ──> ffmpeg full decode check
```

`fqdecrypt.py` is a single file with four subcommands:

| Command | Purpose |
|---|---|
| `inspect <file>` | Show CENC parameters (scheme, KID, IV size, sample count) |
| `key --book <id> --item <id>` | Fetch one episode's key |
| `decrypt <in> <out> --key <hex>` / `--keys keys.json` | Decrypt one file |
| `batch <srcdir> <outdir> --book <id>` | Whole book: fetch keys → decrypt → verify → write `INDEX.md` |

## Requirements

- Python 3.9+ and `pycryptodome` (`pip install -r requirements.txt`)
- `ffmpeg` and `ffprobe` on `PATH`
- An Android phone with Fanqie installed and the audiobook episodes already downloaded, reachable over `adb`
- [fqapp](https://github.com/ch6vip/fqapp) installed on the phone (it provides the signed playback API)

## Setup

```sh
python3 -m pip install -r requirements.txt

# Put fqapp in the foreground and forward its local API port
adb shell monkey -p com.fqapp.fqapp -c android.intent.category.LAUNCHER 1
adb forward tcp:18921 tcp:18921
curl -s http://127.0.0.1:18921/health      # -> {"devices":N,"status":"ok"}
```

Copy the downloaded cache from the phone first (the files are under `Android/data/com.dragon.read/files/audio_cache/…`; pull the whole `<book_id>/<tone>/` directory so filenames stay the item IDs).

## Usage

```sh
# 1) Inspect a file
python3 fqdecrypt.py inspect input.mp4

# 2) Fetch the key for one episode
python3 fqdecrypt.py key --book <book_id> --item <item_id>

# 3) Decrypt one file
python3 fqdecrypt.py decrypt input.mp4 output.m4a --key <hex>

# 3') …or decrypt from a keys.json keyed by KID
python3 fqdecrypt.py decrypt input.mp4 output.m4a --keys keys.json

# 4) Whole book (recommended)
python3 fqdecrypt.py batch /path/to/cache /path/to/out --book <book_id> --tone 0
```

`batch` scans `srcdir` for `.mp4`/`.m4a` files whose stem is the `item_id`, fetches each key (cached by KID, so repeated KIDs are not requested twice), writes `NN_<item_id>.m4a`, runs a full decode check per episode, and writes `keys.json` plus `INDEX.md` (length, size, decode errors, mean volume) into `outdir`.

- `--tone` picks the voice/tone directory (`tone_id`, default `0`). A different tone means different files and different KIDs.
- `--api` overrides the local API base URL (default `http://127.0.0.1:18921`).
- `--book` is the **second** directory level (the audiobook `book_id`), not the novel ID in the first level.

## Verification

Three layers, all done automatically by `batch`:

1. **Container**: `ffprobe -count_packets` packet count must equal the `stsz` sample count, and duration should look sane. Broken box rewrites show up here immediately.
2. **Decode**: `ffmpeg -v error -i out.m4a -f null -` must print nothing. A wrong key makes AAC report `channel element x.y is not allocated`.
3. **Content**: `volumedetect` mean volume should be in roughly -20 to -10 dB (not silence). `batch` flags anything above -60 dB as suspicious.

A correct decrypt is also deterministic: decrypting the same input twice produces byte-identical output.

## Known issues

| Issue | Notes |
|---|---|
| `invalid aid` | The `/api/v1/audio/play` route is rejected upstream; the tool uses the `chapters/<item_id>` playinfo route instead |
| Wrong key / decode errors | Check `--tone`; different tones use different files and KIDs |
| `BOOK_REMOVE` or "cannot listen" | You passed the novel ID; use the audiobook `book_id` from the second cache directory |
| KID is not the key | The KID is only an identifier (its first 4 bytes are a Unix timestamp); the key cannot be derived from it |
| fqapp killed by the system | After long backgrounding the local API stops responding; launch fqapp again |
| Key fetch returns an error | Confirm `adb forward` is still alive and `curl http://127.0.0.1:18921/health` responds |

## Scope

- Only decrypt cache files already downloaded to your device that your account can play.
- Do not redistribute decrypted audio; `keys.json` is equivalent to the keys for those files, so keep it out of git (it is in `.gitignore`).
- This project does not bypass payment or re-download content.

## Credits

- [ch6vip/fqapp](https://github.com/ch6vip/fqapp) (GPL-3.0) — Android Fanqie client that exposes the signed playback API on loopback. The `spade_a` derivation in `fqdecrypt.py` follows fqapp's Rust implementation and is checked against its unit-test vector. No fqapp code or binary is included in this repository.

## License

[MIT](LICENSE)
