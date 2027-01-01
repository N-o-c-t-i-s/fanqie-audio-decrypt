# 番茄听书离线缓存解密方案

> 目标：把番茄 App 里已经下载到本机的加密音频（`.mp4` / m4a）还原成能直接播放的文件。
> 前提：只处理**你自己账号下载、已有权收听**的内容，别分发。

结论先放这儿：这些文件是标准 CENC 加密的 m4a，**没有密钥就是解不开，也不存在"改后缀"或"固定密钥"的捷径**。但密钥不是黑盒——它由播放信息接口里的 `spade_a` 派生，拿到 `spade_a` 就能在本地全自动解密。整套流程已经在 40 集真实数据上跑通。

## 一、先看现场

文件位置（Android，`/sdcard` 直读）：

```
Android/data/com.dragon.read/files/audio_cache/<原著书 id>/<有声书 book_id>/<音质>/<item_id>.mp4
```

三层目录分别对应：原著小说 id、有声书 `book_id`（接口里就是它）、音质/音色档位。文件名是 19 位雪花数（如 `7487622984241480254`），即 `item_id`，也就是"第几集"。

旁边**没有**任何 sidecar 密钥文件。`cache/dataloader/*.mdl` 看着可疑，其实是缓存的 mp4 媒体（`ftyp isom`），不是播放模型；日志 `.alog.hot` 被 App 占用读不出来。

## 二、格式解剖

用 `fqdecrypt.py inspect` 看一眼就清楚：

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

box 结构是教科书式的 CENC：

```
moov → trak → mdia → minf → stbl
  ├─ stsd → enca (frma=mp4a, schm=cenc, schi→tenc: isProtected=1, IV=8, KID=16B)
  ├─ stsz / stsc / stco       样本大小、块表、偏移
  ├─ senc    逐样本 8 字节 IV（无 subsample 信息，整样本加密）
  └─ saio / saiz
mdat       密文
```

含义：

- **AES-128-CTR**，每个样本用自己的 8 字节 IV 作 counter 前缀，块计数器从 0 开始；
- 密文与明文等长，所以**可以原地解密**，不需要重建容器；
- 每个文件的 `tenc` 里 **KID 各不相同**（40 个文件 40 个唯一值），说明每个文件一把独立密钥，接口一对一发放，不存在"一把总钥匙"。

## 三、密钥从哪来

这是整件事的关键。密钥**不在文件里、不在外部存储里、也不是从 KID 算出来的**，而是：

```
播放信息接口 → encryption_key（就是 spade_a） → 派生 → 16 字节 AES 密钥
```

派生算法（`spade.py` / `fqdecrypt.py` 里的 `derive_spade_key`）：

1. Base64 解码（缺 padding 时补齐）；
2. 有效长度 `len(raw) - (raw[0]^raw[1]^raw[2]) + 0x2F`，数据从 `raw[1]` 起；
3. 逐字节做交错游标混淆：偶数位用上一对游标异或，再减去 `popcount(i)` 和 `0x15`，取模 256；奇数位随另一游标带过；
4. 结果前 33 字节是 hex 字符串，解出 16 字节密钥。

**已对拍官方测试向量**（来自 fqapp 的 Rust 单测）：

```
spade_a = l7wZ+1azG8pUsS7NVIcYzWKCGvlWhCrVV5sa1lWsK+NnqC+2tg==
key     = 61826b7eceb342a9ad4fd9d7556be625     ← 逐字节一致
```

（`tests/test_spade.py` 会断言这一条。）

## 四、为什么不能纯离线

手机上那些文件的解密密钥，App 自己必须存着（否则断网听不了），但它存在 `/data/data/com.dragon.read/` 里。实测 `adb shell` 是 `uid=2000(shell)`，`ls /data/data/com.dragon.read` 直接 `Permission denied`；手机没 root，`run-as` 又不适用于 release 包。所以**从设备内部挖密钥这条路是死的**。

同时番茄的接口带 Argus 签名 + 匿名设备池，裸调被挡：

```
GET /novelfm/playerapi/video_model/mget/v1 → {"code":403,"message":"invalid aid"}
```

## 五、落地路线（本次采用）

不去逆签名，而是借一个已经把签名实现好的开源客户端当"签名机"：

1. 手机装 [fqapp](https://github.com/ch6vip/fqapp)（GPL-3.0，Android 端番茄聚合客户端，签名/设备池都在它 Rust 核心里）；
2. 它启动后在本机开只读接口 `127.0.0.1:18921`；
3. Mac 侧 `adb forward tcp:18921 tcp:18921` 把这个口转出来；
4. 用这个接口要播放信息，取 `encryption_key`：

```
GET http://127.0.0.1:18921/api/v1/audio/books/<book_id>/chapters/<item_id>?tone_id=0
→ data[0].encryption_key   # spade_a
```

> 注意：别用 `/api/v1/audio/play`（走 `novelfm.../video_model/mget`），那条路 fqapp 里硬编码的 `aid=3040` 已被上游拒，恒返回 `invalid aid`。上面的 `chapters/<item_id>` 路由是好的，一次通。

拿到 `spade_a` 之后全部本地完成：派生密钥 → 按 `stsz/stsc/stco` 遍历样本 → 每样本 AES-CTR 解密 → 把 `enca` 改回 `mp4a`、`sinf/senc/saiz/saio` 改名为等长 `free`（尺寸不变，偏移不用重算）。

**没有重新下载任何内容**，解的就是设备上原有的文件。

## 六、工具用法

```bash
# 0) 一次性准备
adb forward tcp:18921 tcp:18921          # 端口转发
adb shell monkey -p com.fqapp.fqapp -c android.intent.category.LAUNCHER 1   # 让 fqapp 在前台
curl -s http://127.0.0.1:18921/health    # 应返回 {"devices":N,"status":"ok"}

# 1) 看文件是不是这套加密
python3 fqdecrypt.py inspect 某个.mp4

# 2) 单集：取密钥 + 解密 + 校验
python3 fqdecrypt.py key --book <book_id> --item <item_id>
python3 fqdecrypt.py decrypt 某个.mp4 输出.m4a --key <上一步的 hex>

# 3) 整本批量（推荐）：取名 → 解密 → 校验 → 写 INDEX.md
python3 fqdecrypt.py batch /path/to/cache /path/to/out --book <book_id> --tone 0
```

`batch` 会：

- 按文件名里的 `item_id` 逐集取密钥，按 **KID 缓存**（同 KID 复用，避免重复请求）；
- 输出 `NN_<item_id>.m4a`，序号即章节顺序；
- 每集跑一次全量解码校验，末尾统计异常数；
- 输出目录里同时写 `keys.json`（KID→密钥）和 `INDEX.md`（时长/大小/错误数/音量）。

实测参考：40 集（约 5 小时 56 分、128 MB）从取名到解完校验 **34 秒**；40/40 全量解码 0 错误，平均音量 -16 dB。

## 七、怎么判断"真解开了"

三层校验，缺一不可：

1. **容器层**：`ffprobe -count_packets` 读出的包数必须等于 `stsz` 的样本数（本例 13955），时长也应吻合——偏移或 box 改坏时这里立刻不对；
2. **解码层**：`ffmpeg -v error -i out.m4a -f null -` 的 stderr 必须为空。密钥错时 AAC 会报 `channel element x.y is not allocated`；
3. **内容层**：`volumedetect` 平均音量落在 -20 ~ -10 dB 区间（本例 -16.0 dB，峰值 0 dB），排除"解出来是静音"。

补充（可复现性）：同一份输入跑两次，产物 md5 必须完全一致。本案验收时用重构后的 `fqdecrypt.py` 重跑，与首次产出的文件逐一对过 md5，全部相同。

## 八、已知的坑

| 坑 | 说明 |
|---|---|
| `invalid aid` | `/audio/play` 那条路由的 aid 已失效，用 `chapters/<item_id>` 路由 |
| `tone_id` | 真人讲书可能有多个音色，音色不同 → 文件不同 → KID 不同。默认 `0` 通常是主音色；解不开就换 `--tone` |
| book_id 认错 | 缓存目录第一层是**原著小说** id，第二层才是**有声书** book_id。拿第一层去查会得到 `BOOK_REMOVE` / "此书无法收听" |
| KID 不等于密钥 | KID 只是标识，且前 4 字节是加密时的 unix 时间戳，别想着从它反推 |
| fqapp 被系统收掉 | 手机锁屏/后台一段时间后接口就没响应；重新 launch 一次即可。工具会在无响应时提示 |
| 那个 14 MB 的"解密脚本" | 文件头是 `37 7A BC AF 27 1C`（7-Zip），而且带密码，`7zz l` 直接问密码。不是 py，也跑不起来 |

## 九、边界

- 只解密**本机已下载**的文件，不绕过付费、不重新抓取；
- 解出来的文件是给你自己跨设备听的，别二次分发；
- 密钥按 KID 绑定单文件，`keys.json` 等同于这些文件的钥匙，别外传。

## 十、备用路线（本方案不采用，留档）

1. **Windows 虚拟机 + 第三方下载器**：绕开解密，直接下明文音频。代价是要 Windows 环境，且内容覆盖面看作者脸色。
2. **自己实现 Argus 签名**：从 fqapp 的 Rust 源码移植 `x-argus`，自己注册匿名设备直接打接口。可行但工作量大，且签名会随版本变。
3. **root + Frida hook `SecretKeySpec`**：边播边抓密钥，最"正统"，但要求 root，且新版国产机基本无解。
