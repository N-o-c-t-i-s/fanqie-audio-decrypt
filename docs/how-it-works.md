# How Fanqie offline audiobook decryption works

Goal: turn the encrypted audio files Fanqie has already downloaded to the device (`.mp4` / `m4a`) into playable files.

Short version: these files are standard CENC-encrypted m4a. Without the key they cannot be opened — there is no "rename the extension" or "fixed key" shortcut. But the key is not a black box: it is derived from `spade_a`, returned by the playback info API. With `spade_a` in hand the whole process runs locally and automatically. The pipeline below has been exercised end to end on a 40-episode book.

## 1. What is on disk

Cache location on Android (`/sdcard` is readable without root):

```
Android/data/com.dragon.read/files/audio_cache/<novel_id>/<book_id>/<tone>/<item_id>.mp4
```

The three directory levels are:

1. the original novel id (not the audiobook id),
2. the audiobook `book_id` (the one the API expects),
3. the tone/quality tier (`tone_id`).

The filename is the 19-digit `item_id` — one episode.

There is no sidecar key file next to the audio. `cache/dataloader/*.mdl` looks suspicious but is cached mp4 media (`ftyp isom`), not a playback model. The `.alog.hot` logs are held open by the app and cannot be read.

## 2. File format

`fqdecrypt.py inspect <file>` prints something like:

```json
{
  "scheme": "cenc",
  "kid": "67e9a323f8818bc30cdf782c0007178a",
  "iv_size": 8,
  "samples": 13955,
  "first_iv": "5b777492fc256146",
  "entry": "enca"
}
```

The box layout is textbook CENC:

```
moov → trak → mdia → minf → stbl
  ├─ stsd → enca (frma=mp4a, schm=cenc, schi→tenc: isProtected=1, IV=8, KID=16B)
  ├─ stsz / stsc / stco       sample sizes, chunk table, chunk offsets
  ├─ senc                     per-sample 8-byte IV (no subsample info; whole-sample encryption)
  └─ saio / saiz
mdat        ciphertext
```

Consequences:

- **AES-128-CTR**; each sample uses its own 8-byte IV as the counter prefix, with the block counter starting at 0.
- Ciphertext and plaintext have the same length, so **files can be decrypted in place**; the container does not need to be rebuilt.
- Every file has its own **KID** (40 unique values for 40 files), i.e. one key per file issued one-to-one by the API. There is no master key.

## 3. Where the key comes from

This is the crux. The key is not in the file, not on external storage, and not derivable from the KID. Instead:

```
playback info API → encryption_key (spade_a) → derivation → 16-byte AES key
```

Derivation (`derive_spade_key` in `fqdecrypt.py`):

1. Base64-decode the value (padding is added if missing).
2. Effective length `len(raw) - (raw[0]^raw[1]^raw[2]) + 0x2F`; data starts at `raw[1]`.
3. Per-byte interleaved cursor obfuscation: on even positions XOR with the previous cursor pair, subtract `popcount(i)` and `0x15`, mod 256; odd positions are carried through with the other cursor.
4. The first 33 bytes are a hex string; decode it to get the 16-byte key.

Verified against the official test vector from fqapp's Rust unit tests:

```
spade_a = l7wZ+1azG8pUsS7NVIcYzWKCGvlWhCrVV5sa1lWsK+NnqC+2tg==
key     = 61826b7eceb342a9ad4fd9d7556be625     ← byte-for-byte match
```

(`tests/test_spade.py` asserts this.)

## 4. Why it cannot be done purely offline

The app must keep the decryption key somewhere to support offline playback, but it lives under `/data/data/com.dragon.read/`, which `adb shell` (uid 2000) cannot read: `Permission denied`. Without root, `run-as` does not work for a release build. Digging the key out of the device is therefore a dead end.

Calling Fanqie's API directly also fails without its request signing: a bare request to `/novelfm/playerapi/video_model/mget/v1` returns `{"code":403,"message":"invalid aid"}`.

## 5. The approach used here

Instead of reimplementing Argus signing, borrow an open-source client that already implements it as a "signing machine":

1. Install [fqapp](https://github.com/ch6vip/fqapp) on the phone (GPL-3.0 Android client; signing and device pool live in its Rust core).
2. Once launched, it exposes a read-only local API on `127.0.0.1:18921`.
3. On the Mac, `adb forward tcp:18921 tcp:18921` exposes that port.
4. Ask it for playback info and read `encryption_key`:

```
GET http://127.0.0.1:18921/api/v1/audio/books/<book_id>/chapters/<item_id>?tone_id=0
→ data[0].encryption_key   # spade_a
```

> Note: do not use `/api/v1/audio/play` (it goes through `novelfm.../video_model/mget`); its hard-coded `aid=3040` is rejected upstream and always returns `invalid aid`. The `chapters/<item_id>` playinfo route works on the first try.

With `spade_a` in hand everything else is local: derive the key → walk samples via `stsz/stsc/stco` → AES-CTR decrypt each sample → rename `enca` back to `mp4a` and `sinf/senc/saiz/saio` to equally long `free` boxes (sizes unchanged, so offsets stay valid).

**Nothing is re-downloaded**: the files decrypted are the ones the phone already had.

## 6. Tool usage

```sh
# 0) One-time preparation
adb forward tcp:18921 tcp:18921
adb shell monkey -p com.fqapp.fqapp -c android.intent.category.LAUNCHER 1
curl -s http://127.0.0.1:18921/health          # {"devices":N,"status":"ok"}

# 1) Check that a file uses this scheme
python3 fqdecrypt.py inspect episode.mp4

# 2) Single episode: key + decrypt + verify
python3 fqdecrypt.py key --book <book_id> --item <item_id>
python3 fqdecrypt.py decrypt episode.mp4 out.m4a --key <hex from above>

# 3) Whole book (recommended): fetch keys → decrypt → verify → INDEX.md
python3 fqdecrypt.py batch /path/to/cache /path/to/out --book <book_id> --tone 0
```

`batch`:

- fetches a key per episode using the `item_id` in the filename and **caches by KID** (shared KIDs are reused);
- writes `NN_<item_id>.m4a` in episode order;
- runs a full decode check per episode and prints the number of problems at the end;
- writes `keys.json` (KID → key) and `INDEX.md` (length/size/errors/volume) into the output directory.

Reference run: 40 episodes (about 5 h 56 min, 128 MB) went from key fetch to verified output in 34 seconds; 40/40 decoded with 0 errors, mean volume -16 dB.

## 7. How to tell it really worked

Three layers, all needed:

1. **Container**: `ffprobe -count_packets` packet count must equal the `stsz` sample count (e.g. 13955); duration should match. Wrong offsets or box rewrites fail here immediately.
2. **Decode**: `ffmpeg -v error -i out.m4a -f null -` must produce empty stderr. With a wrong key AAC reports `channel element x.y is not allocated`.
3. **Content**: `volumedetect` mean volume in about -20 to -10 dB (reference case -16.0 dB, peak 0 dB) rules out silence.

Reproducibility: decrypting the same input twice must produce identical md5s. The reference run's 40 outputs were re-created from the script and matched md5 by md5.

## 8. Known pitfalls

| Pitfall | Explanation |
|---|---|
| `invalid aid` | `/audio/play` uses a dead aid; use the `chapters/<item_id>` playinfo route |
| `tone_id` | A book can have several tones; different tones → different files → different KIDs. `0` is usually the main tone; if decryption fails, try another `--tone` |
| Wrong `book_id` | The first cache directory is the novel id; the second is the audiobook `book_id`. Querying with the first yields `BOOK_REMOVE` / "cannot listen" |
| KID is not the key | The KID is only an identifier, and its first 4 bytes are a Unix timestamp from encryption; it cannot be reversed into the key |
| fqapp killed | After the phone locks or the app sits in the background, the API stops responding; relaunch fqapp. The tool reports when the API is unreachable |
| That 14 MB "decryption script" | Its header is `37 7A BC AF 27 1C` (7-Zip) and it is password-protected; it is not Python and does not run |

## 9. Boundaries

- Decrypt only files already downloaded on your own device; do not bypass payment or re-fetch content.
- Decrypted audio is for your own cross-device listening; do not redistribute it.
- Keys are bound to individual files per KID; `keys.json` is the keyring for those files, do not share it.

## 10. Alternative routes (not used, kept for reference)

1. **Windows VM + third-party downloader**: bypass decryption and download plaintext audio. Needs a Windows environment and depends on the third party for coverage.
2. **Implement Argus signing yourself**: port `x-argus` from fqapp's Rust source, register anonymous devices, call the API directly. Feasible but a lot of work, and the signing changes between versions.
3. **root + Frida hook on `SecretKeySpec`**: capture keys while playing, the "proper" way, but requires root which most current phones do not offer.
