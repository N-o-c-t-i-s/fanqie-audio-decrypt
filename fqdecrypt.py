#!/usr/bin/env python3
"""
fqdecrypt - decrypt Fanqie offline audiobook cache (CENC/AES-128-CTR m4a).

The cache files are standard CENC-encrypted m4a. Each file has its own 16-byte
content key, which is never stored on disk. The key is derived from the
`encryption_key` (spade_a) returned by the playback info API; see
docs/how-it-works.md for the full write-up.

The tool does two things: fetch spade_a from fqapp's local API and derive the
key, then decrypt locally.

Subcommands
  inspect <file>                      show CENC parameters of a file
  key     --book <id> --item <id>     fetch the key for one episode
  decrypt <in> <out> (--key HEX | --keys J)   decrypt one file with a given key
  batch   <srcdir> <outdir> --book <id>       key -> decrypt -> verify -> INDEX.md

Dependencies: python3 + pycryptodome, ffmpeg/ffprobe on PATH.
Fetching keys requires fqapp running on the phone with the port forwarded:
  adb forward tcp:18921 tcp:18921
"""
import argparse
import base64
import json
import os
import re
import struct
import subprocess
import time

try:
    from Cryptodome.Cipher import AES
    from Cryptodome.Util import Counter
except ImportError:  # fall back to the other distribution name
    from Crypto.Cipher import AES
    from Crypto.Util import Counter

DEFAULT_API = "http://127.0.0.1:18921"
PLAYINFO = "{api}/api/v1/audio/books/{book}/chapters/{item}?tone_id={tone}"


# ------------------------------------------------------------ spade_a -> key

def derive_spade_key(value: str) -> bytes:
    """Derive a 16-byte content key from spade_a.

    Test vector (from fqapp's Rust unit tests):
      l7wZ+1azG8pUsS7NVIcYzWKCGvlWhCrVV5sa1lWsK+NnqC+2tg==
      -> 61826b7eceb342a9ad4fd9d7556be625
    """
    if not value:
        return b""
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4))
    except Exception:
        return b""
    if len(raw) < 3:
        return b""
    out_len = len(raw) - (raw[0] ^ raw[1] ^ raw[2]) + 0x2F
    if out_len < 33 or out_len + 1 > len(raw):
        return b""
    buf = bytearray(raw[1:1 + out_len])
    src = bytes(buf)
    prev_a, prev_b = 0x55, 0xF6
    for i, cur in enumerate(src):
        if i & 1:
            keep = cur
        else:
            keep = prev_a
            prev_a = prev_b
            prev_b = cur
        buf[i] = ((prev_a ^ cur) - bin(i).count("1") - 0x15) & 0xFF
        prev_a = keep
    try:
        key = bytes.fromhex(buf[1:33].decode())
    except Exception:
        return b""
    return key if len(key) == 16 else b""


# --------------------------------------------------------------- MP4 / CENC

def _boxes(d, start, end):
    off = start
    while off + 8 <= end:
        size = struct.unpack(">I", d[off:off + 4])[0]
        typ = d[off + 4:off + 8]
        hdr = 8
        if size == 1:
            size = struct.unpack(">Q", d[off + 8:off + 16])[0]
            hdr = 16
        elif size == 0:
            size = end - off
        if size < hdr:
            return
        yield off, size, typ, hdr
        off += size


def _find(d, start, end, typ):
    for off, size, t, hdr in _boxes(d, start, end):
        if t == typ:
            return off, size, hdr
    return None


def _walk(d, start, end, path):
    cur = (start, end)
    for want in path:
        r = _find(d, cur[0], cur[1], want)
        if not r:
            return None
        cur = (r[0] + r[2], r[0] + r[1])
    return cur


class Cenc:
    """Encryption parameters of one file."""

    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            d = self.data = bytearray(f.read())
        moov = _find(d, 0, len(d), b"moov")
        if not moov:
            raise SystemExit(f"{path}: not an MP4 (no moov)")
        stbl = _walk(d, moov[0] + moov[2], moov[0] + moov[1],
                     [b"trak", b"mdia", b"minf", b"stbl"])
        if not stbl:
            raise SystemExit(f"{path}: no stbl")
        self.stbl = stbl
        s, e = stbl
        self.stsz = _find(d, s, e, b"stsz")
        self.stco = _find(d, s, e, b"stco")
        self.stsc = _find(d, s, e, b"stsc")
        self.senc = _find(d, s, e, b"senc")
        stsd = _find(d, s, e, b"stsd")
        if not (self.stsz and self.stco and self.stsc and self.senc and stsd):
            raise SystemExit(f"{path}: missing CENC boxes; not encrypted or unsupported format")
        self.entry = None
        self.kid = None
        self.iv_size = 8
        self.scheme = None
        n = struct.unpack(">I", d[stsd[0] + stsd[2] + 4: stsd[0] + stsd[2] + 8])[0]
        p = stsd[0] + stsd[2] + 8
        for _ in range(n):
            esz = struct.unpack(">I", d[p:p + 4])[0]
            etyp = d[p + 4:p + 8]
            if etyp in (b"enca", b"encv"):
                self.entry = (p, esz)
                child = p + 8 + (78 if etyp == b"encv" else 28)
                sinf = _find(d, child, p + esz, b"sinf")
                if sinf:
                    schm = _find(d, sinf[0] + sinf[2], sinf[0] + sinf[1], b"schm")
                    if schm:
                        self.scheme = bytes(d[schm[0] + 12: schm[0] + 16]).decode("latin1")
                    schi = _find(d, sinf[0] + sinf[2], sinf[0] + sinf[1], b"schi")
                    if schi:
                        tenc = _find(d, schi[0] + schi[2], schi[0] + schi[1], b"tenc")
                        if tenc:
                            body = d[tenc[0] + tenc[2]: tenc[0] + tenc[1]]
                            self.iv_size = body[7]
                            self.kid = bytes(body[8:24]).hex()
            p += esz

    # -- sample tables
    def samples(self):
        d = self.data
        fixed = struct.unpack(">I", d[self.stsz[0] + self.stsz[2] + 4: self.stsz[0] + self.stsz[2] + 8])[0]
        cnt = struct.unpack(">I", d[self.stsz[0] + self.stsz[2] + 8: self.stsz[0] + self.stsz[2] + 12])[0]
        if fixed:
            sizes = [fixed] * cnt
        else:
            base = self.stsz[0] + self.stsz[2] + 12
            sizes = list(struct.unpack(">%dI" % cnt, d[base:base + 4 * cnt]))
        nchunk = struct.unpack(">I", d[self.stco[0] + self.stco[2] + 4: self.stco[0] + self.stco[2] + 8])[0]
        coff = list(struct.unpack(">%dI" % nchunk,
                                  d[self.stco[0] + self.stco[2] + 8:
                                    self.stco[0] + self.stco[2] + 8 + 4 * nchunk]))
        nent = struct.unpack(">I", d[self.stsc[0] + self.stsc[2] + 4: self.stsc[0] + self.stsc[2] + 8])[0]
        ents = [struct.unpack(">II", d[self.stsc[0] + self.stsc[2] + 8 + 12 * i:
                                      self.stsc[0] + self.stsc[2] + 16 + 12 * i])
                for i in range(nent)]
        offs = [0] * cnt
        si = 0
        for ci in range(nchunk):
            spc = None
            for fc, sp in ents:
                if fc <= ci + 1:
                    spc = sp
            for _ in range(spc):
                if si >= cnt:
                    break
                offs[si] = coff[ci]
                coff[ci] += sizes[si]
                si += 1
        if si != cnt:
            raise SystemExit(f"{self.path}: inconsistent sample tables ({si} != {cnt})")
        base = self.senc[0] + self.senc[2] + 8
        ivs = [bytes(d[base + i * self.iv_size: base + (i + 1) * self.iv_size])
               for i in range(cnt)]
        return sizes, offs, ivs

    def describe(self):
        sizes, offs, ivs = self.samples()
        return {
            "file": os.path.basename(self.path),
            "size": os.path.getsize(self.path),
            "scheme": self.scheme,
            "kid": self.kid,
            "iv_size": self.iv_size,
            "samples": len(sizes),
            "first_iv": ivs[0].hex() if ivs else None,
            "entry": self.entry and bytes(self.data[self.entry[0] + 4:self.entry[0] + 8]).decode("latin1"),
        }

    # -- decrypt and write out
    def decrypt(self, out_path, key: bytes):
        if len(key) != 16:
            raise SystemExit("key must be 16 bytes")
        d = self.data
        sizes, offs, ivs = self.samples()
        for i, (off, sz, iv) in enumerate(zip(offs, sizes, ivs)):
            ctr = Counter.new(64, prefix=iv.ljust(8, b"\0")[:8], initial_value=0)
            ct = bytes(d[off:off + sz])
            d[off:off + sz] = AES.new(key, AES.MODE_CTR, counter=ctr).decrypt(ct)
        # Rename protection boxes to same-length `free`; sizes stay identical so
        # sample offsets remain valid.
        if self.entry:
            d[self.entry[0] + 4:self.entry[0] + 8] = b"mp4a"
            rr = _find(d, self.entry[0] + 8 + 28, self.entry[0] + self.entry[1], b"sinf")
            if rr:
                d[rr[0] + 4:rr[0] + 8] = b"free"
        for name in (b"senc", b"saiz", b"saiO", b"saio"):
            r = _find(d, self.stbl[0], self.stbl[1], name)
            if r:
                d[r[0] + 4:r[0] + 8] = b"free"
        with open(out_path, "wb") as f:
            f.write(bytes(d))
        return len(sizes)


# ------------------------------------------------------------------ key fetch

def fetch_spade(book, item, tone=0, api=DEFAULT_API, timeout=40):
    """Fetch one episode's encryption_key (spade_a) from fqapp's local API."""
    url = PLAYINFO.format(api=api, book=book, item=item, tone=tone)
    raw = subprocess.run(["curl", "-s", "-m", str(timeout), url],
                         capture_output=True, text=True).stdout
    if not raw.strip():
        return None, ("no response from API: make sure fqapp is running in the "
                      "foreground and `adb forward tcp:18921 tcp:18921` is in effect")
    try:
        d = json.loads(raw)
    except Exception:
        return None, f"invalid response: {raw[:120]}"
    data = d.get("data")
    if isinstance(data, dict):
        data = [data]
    if not data:
        return None, d.get("message") or f"code={d.get('code')}"
    sp = data[0].get("encryption_key") or ""
    if not sp:
        return None, "response has no encryption_key (episode may be unencrypted)"
    return sp, None


def key_for(book, item, tone, api):
    sp, err = fetch_spade(book, item, tone, api)
    if not sp:
        return None, err
    k = derive_spade_key(sp)
    if len(k) != 16:
        return None, "spade_a derivation failed"
    return k, None


# ------------------------------------------------------------------ verify

def check_audio(path):
    """Full decode check: (packets, duration seconds, decode errors, mean volume dB)."""
    probe = subprocess.run(
        ["ffprobe", "-v", "error", "-count_packets", "-show_entries",
         "stream=nb_read_packets,codec_name", "-show_entries", "format=duration",
         "-of", "json", path], capture_output=True, text=True).stdout
    try:
        j = json.loads(probe)
        st = (j.get("streams") or [{}])[0]
        pk = int(st.get("nb_read_packets") or 0)
        dur = float((j.get("format") or {}).get("duration") or 0)
    except Exception:
        pk, dur = 0, 0.0
    dec = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-f", "null", "-"],
                         capture_output=True, text=True).stderr
    err = len([l for l in dec.splitlines() if l.strip()])
    vol = subprocess.run(["ffmpeg", "-hide_banner", "-nostats", "-i", path,
                          "-af", "volumedetect", "-f", "null", "-"],
                         capture_output=True, text=True).stderr
    m = re.search(r"mean_volume:\s*(-?[\d.]+) dB", vol)
    return pk, dur, err, float(m.group(1)) if m else None


# ---------------------------------------------------------------- subcommands

def cmd_inspect(a):
    print(json.dumps(Cenc(a.file).describe(), ensure_ascii=False, indent=2))


def cmd_key(a):
    k, err = key_for(a.book, a.item, a.tone, a.api)
    if not k:
        raise SystemExit(f"failed to get key: {err}")
    print(k.hex())


def cmd_decrypt(a):
    c = Cenc(a.file)
    if a.key:
        key = bytes.fromhex(a.key.replace("0x", ""))
    else:
        with open(a.keys) as f:
            keys = json.load(f)
        keys = {x.lower(): y for x, y in keys.items()}
        kid = (a.kid or c.kid or "").lower()
        if not kid or kid not in keys:
            raise SystemExit(f"KID not found in keys file: {kid}")
        key = bytes.fromhex(keys[kid])
    n = c.decrypt(a.out, key)
    pk, dur, err, vol = check_audio(a.out)
    print(f"{a.out}  samples={n}  packets={pk}  duration={dur:.1f}s  decode_errors={err}  mean_volume={vol}dB")


def cmd_batch(a):
    files = sorted(f for f in os.listdir(a.srcdir) if f.lower().endswith((".mp4", ".m4a")))
    if not files:
        raise SystemExit("no mp4/m4a files in source directory")
    os.makedirs(a.outdir, exist_ok=True)
    keys_path = os.path.join(a.outdir, "keys.json")
    keys = {}
    rows, bad = [], 0
    t0 = time.time()
    total_dur = 0.0
    for i, fn in enumerate(files, 1):
        src = os.path.join(a.srcdir, fn)
        item = os.path.splitext(fn)[0]
        if not re.fullmatch(r"\d{6,}", item):
            print(f"[{i:02d}/{len(files)}] skip (filename is not an item_id): {fn}")
            continue
        try:
            c = Cenc(src)
        except SystemExit as e:
            print(f"[{i:02d}] skip: {e}")
            continue
        key_hex = keys.get(c.kid)
        if not key_hex:
            key, err = key_for(a.book, item, a.tone, a.api)
            if not key:
                print(f"[{i:02d}/{len(files)}] {item} key fetch failed: {err}")
                bad += 1
                continue
            key_hex = key.hex()
            keys[c.kid] = key_hex
        else:
            key = bytes.fromhex(key_hex)
        out = os.path.join(a.outdir, f"{i:02d}_{item}.m4a")
        try:
            n = c.decrypt(out, key)
        except SystemExit as e:
            print(f"[{i:02d}] decrypt failed: {e}")
            bad += 1
            continue
        pk, dur, err, vol = check_audio(out)
        good = err == 0 and pk > 0 and (vol is None or vol > -60)
        print(f"[{i:02d}/{len(files)}] {'OK ' if good else 'BAD'} {item}  "
              f"samples={n}  duration={dur:.0f}s  decode_errors={err}  volume={vol}dB")
        total_dur += dur
        rows.append((i, item, c.kid, key.hex(), pk, dur, os.path.getsize(out), err, vol))
        bad += 0 if good else 1
    with open(keys_path, "w") as f:
        json.dump(keys, f, indent=1)
    write_index(a.outdir, rows, total_dur, a.book)
    print(f"\nDone: {len(rows)} episodes, {bad} problems, {time.time() - t0:.1f}s")
    print(f"Key table: {keys_path}")


def write_index(outdir, rows, total_dur, book):
    L = ["# Decrypt result", "",
         f"- Audiobook book_id `{book}`, {len(rows)} episodes, total length "
         f"{int(total_dur // 3600)} h {int(total_dur % 3600 // 60)} min",
         "- Format: m4a (AAC-LC), decrypted, ready to play",
         f"- Full ffmpeg decode check per episode: {sum(1 for r in rows if r[7] == 0)}/{len(rows)} with 0 errors",
         "", "| # | File | Length | Size | Decode errors | Mean volume |", "|---|---|---|---|---|---|"]
    for i, item, kid, key, pk, dur, sz, err, vol in rows:
        L.append(f"| {i} | `{i:02d}_{item}.m4a` | {int(dur // 60)}:{int(dur % 60):02d} | "
                 f"{sz / 2**20:.1f} MB | {err} | {vol} dB |")
    with open(os.path.join(outdir, "INDEX.md"), "w") as f:
        f.write("\n".join(L) + "\n")


def main():
    ap = argparse.ArgumentParser(prog="fqdecrypt", description="Decrypt Fanqie audiobook CENC cache")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("inspect", help="show CENC parameters of a file")
    p.add_argument("file")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("key", help="fetch one episode's key")
    p.add_argument("--book", required=True)
    p.add_argument("--item", required=True)
    p.add_argument("--tone", type=int, default=0)
    p.add_argument("--api", default=DEFAULT_API)
    p.set_defaults(func=cmd_key)

    p = sub.add_parser("decrypt", help="decrypt one file with a given key")
    p.add_argument("src")
    p.add_argument("dst")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--key", help="16-byte key in hex")
    g.add_argument("--keys", help="keys.json (lookup by KID read from the file, or --kid)")
    p.add_argument("--kid", help="explicit KID (default: read from the file)")
    p.set_defaults(func=cmd_decrypt)

    p = sub.add_parser("batch", help="whole book: key -> decrypt -> verify -> INDEX.md")
    p.add_argument("srcdir")
    p.add_argument("outdir")
    p.add_argument("--book", required=True)
    p.add_argument("--tone", type=int, default=0)
    p.add_argument("--api", default=DEFAULT_API)
    p.set_defaults(func=cmd_batch)

    a = ap.parse_args()
    if a.cmd == "decrypt":
        a.file, a.out = a.src, a.dst
    a.func(a)


if __name__ == "__main__":
    main()
