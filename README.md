# ntqq-exporter

从本机 NTQQ（Windows 版 QQ 9.9.x）的加密数据库里导出自己的聊天记录。

不联网、不上传、不改动 QQ 安装文件，只读取本机磁盘和你自己账号的数据。

```
locate  →  key  →  decrypt  →  list  →  export
找文件     取口令     转明文      看会话     出 CSV
```

**实测基线：QQ 9.9.37-54395（2026-12），872 MB 的 `nt_msg.db` 全量解密 3.3 秒。**

---

## 先说清楚

**这个工具只适合导出你自己账号、位于你自己电脑上的聊天记录。**

- 它不提供任何"破解他人 QQ"的能力。口令来自你本机正在运行的 QQ 进程，你没有登录的账号就没有口令。
- NTQQ 的数据库是加密的，官方客户端不提供导出成表格的功能。这个项目填补的就是这个缺口：让你能对自己产生过的数据做统计、检索、备份。
- 逆向客户端数据库可能违反腾讯的服务条款。**风险自负**，建议只在个人设备、个人数据上使用。
- 本项目与腾讯无任何关联。

## 它解决什么问题

官方客户端能导出的只有"迁移"和"备份"——都是加密包，只能在 QQ 里恢复，拿去做分析是不可能的。而 NTQQ 的数据库是改造过的 SQLCipher，口令只存在进程内存里。

这个项目做四件事：

1. **取口令**——用 Frida 钩住 QQ 进程里的 `nt_sqlite3_key_v2`，读出它自己用的那把口令
2. **派生密钥**——口令经 `PBKDF2-HMAC-SHA512(iter=4000)` 派生成 AES-256 密钥
3. **转明文**——按 NTQQ 的页格式解密，产出一个标准 SQLite 文件
4. **解消息**——把 `40800` 字段里的嵌套 protobuf 还原成文字、时间、发送者

做完这四步，数据就是普通的表了，`pandas`、`sqlite3`、Excel 都能直接用。

## 快速开始

```
pip install -r requirements.txt

# 1. 看看本机装在哪、有哪些账号
python -m ntqq_exporter locate

# 2. 抓口令（QQ 要在线）
python -m ntqq_exporter key --wait 180 --out keys.json

# 3. 解密（口令 → 密钥的派生在这一步自动做）
python -m ntqq_exporter decrypt --key keys.json --out nt_msg_plain.db

# 4. 看有哪些会话
python -m ntqq_exporter list --db nt_msg_plain.db --limit 20

# 5. 导出其中一个
python -m ntqq_exporter export --db nt_msg_plain.db --peer u_xxxxxxxx --out chat.csv
```

导出的 CSV 是 UTF-8 BOM，Excel 双击就能开，四列：`时间 / 方向 / 类型 / 内容`。

`decrypt` 不带 `--db` 时会自动挑最大的那个 `nt_msg.db`（多账号下通常就是当前在用的账号）。
`key` 一次可能抓到好几个口令，`decrypt` 会逐个试解页 1、自动选中能解开的那个。

## 命令一览

| 命令 | 作用 |
|---|---|
| `locate` | 打印安装目录、`wrapper.node` 位置、账号列表、各库的 salt 与大小 |
| `key` | 挂钩等待口令，输出 JSON（`--show-targets` 只打印定位结果，不挂钩） |
| `decrypt` | 派生密钥并解密 `nt_msg.db` |
| `probe` | 只解页 1 做校验，不写整库；排查口令对不对时用 |
| `list` | 列会话及条数 |
| `export` | 导出单个会话为 CSV |
| `bak` | 解密旧版 QQ（9.7 及更早）导出的 `.bak` 文件 |

## 0.2.0 改了什么

上一版（0.1.0）在 9.9.37 上会死在第一步：`key` 报 `pattern hits=0`。
原因是腾讯换了实现，同时又加了一层口令派生。这一版按实测结果重写了关键环节。

### 取口令：不再写死机器码，改成字符串锚定

`wrapper.node` 只导出 66 个 C++ 符号，`sqlite3_key` 不在导出表里，只能扫代码找。
0.1.0 用的是 20 字节特征码，在 9.9.37 里 **0 命中**。现在改成三步定位：

1. 在 `.rdata` 找腾讯自己的日志串 `nt_sqlite3_key_v2: db=%p zDb=%s`
2. 在 `.text` 找引用它的 `lea rdx,[rip+disp]`
3. 用 PE 的 `.pdata` 异常表反查函数起点

第 3 步是关键：两个函数在 9.9.37 里是**紧挨着**的，中间一个 `0xCC` 填充都没有，
靠"往回找填充"会把 `nt_sqlite3_key_v2` 错认成前一个函数的地址。
`.pdata` 里的 RUNTIME_FUNCTION 是编译器写进去的权威边界，正好解决这个问题。

### 解密：口令不是密钥

`sqlite3_key_v2` 收到的 16 字节是**口令**，SQLCipher 内部才派生成密钥：

```
key = PBKDF2-HMAC-SHA512(口令, 页 1 前 16 字节 salt, iter=4000, dklen=32)
```

直接把它当 AES 密钥用，解出的页 1 `page_size` 是个随机数，整库都是乱码。
旧版本如果给的就是裸密钥，加 `--raw-key` 走直通路径（`decrypt` 默认也会自动回退试一次）。

迭代次数和摘要算法可以用 `--iter` / `--hash` 调整，换版本时先跑 `probe` 看诊断。

### `reserved` 字段会撒谎

0.1.0 的注释写着"页 1 偏移 20 必须写 48"。实测 9.9.37 的库里这个字段写的是 **80**，
而真实保留区仍是 48 —— 按 80 去切会把 IV 当密文，整页解崩。
现在的做法是：字段值合理（32/48/64/80）就原样写进输出，不合理或为 0 才强制 48。

## 几个技术细节

### NTQQ 的库不是标准 SQLCipher

| 项 | 标准 SQLCipher | NTQQ |
|---|---|---|
| 魔数 | `SQLite format 3` | `SQLite header 3` |
| 文件前缀 | 无 | 1024 字节私有头 |
| 页大小 | 4096 | 4096 |
| 保留区 | 48 | 48（但页 1 头部字段写 80） |

### 读大字段会撞坏页

QQ 运行中数据库一直在写，主库里有未合并的 WAL 页。一次性 `SELECT 40800 FROM c2c_msg_table` 很容易抛 `malformed`。

本项目的做法是**两步读**：先只取小字段（`rowid / 40001 / 40020 / 40021 / 40050`）
定位行，再逐行 `SELECT 40800 WHERE rowid = ?`。坏行单独跳过，不影响其他记录。
实测坏页比例约 0.1%–0.2%。

### 旧版 QQ 的 `.bak`

旧版（9.7.x）的消息管理器可以右键导出好友记录，得到一个加密 SQLite。
它的加密没有公开的完整实现，所以本项目**借 QQ 自己的 sqlite3 引擎**：

```
sqlite3_open(副本) → sqlite3_key(原密钥) → sqlite3_rekey(空密钥) → 关闭
```

rekey 到空之后文件就是明文，去掉开头 1024 字节即可。

注意**每个文件一把密钥**：`Registry2.0.db` 的密钥开不了 `Msg3.0.db`，
导出文件的密钥又是另一把。正确做法是挂上钩子后，在 QQ 里重新导出一次，
抓那把专属密钥。

正文是 TLV 结构：

```
01 <len1:2> 01 <len2:2> <len2 字节 UTF-16LE 文本>     其中 len1 = len2 + 3
```

## 格式文档

字段编号、消息类型对照、protobuf 结构见 [docs/FORMAT.md](docs/FORMAT.md)。

## 已知限制

- **只能拿本机数据**。服务器上的漫游记录拉不下来；如果你在手机上聊得多，先在手机端用「聊天记录迁移到电脑」同步一次，再跑本工具。
- **不解密 WAL**。正在运行中的库，最新几条可能在 WAL 里读不到。
- **只验证过 Windows**。macOS / Linux 的 NTQQ 数据库格式可能不同，口令提取路径也不同。
- **版本敏感**。锚点是腾讯的日志文案 `nt_sqlite3_key_v2: db=%p zDb=%s`，文案一改就要重新找锚点——但比机器码稳定得多。
- **图片/语音不落地**。只解析文字与消息类型，媒体文件留在 QQ 自己的缓存目录里。

## 依赖

```
frida        # 只用于 key 和 bak 命令
cryptography # 只用于 decrypt 命令
```

只要读取已解密的库，这两个都不需要，`sqlite3` 是标准库。

## 致谢

口令提取的函数定位与偏移思路参考了 [QQBackup/qq-win-db-key](https://github.com/QQBackup/qq-win-db-key)，
旧版 `.bak` 的 rekey 方案也受该项目启发。本项目在这些基础上：

- 把机器码特征码换成"日志串 → 交叉引用 → `.pdata` 定界"的定位方式，9.9.37 起可用
- 补上 PBKDF2 口令派生，否则新版本抓到口令也解不开
- 修正 `reserved` 字段的处理（原实现写死 48，新版库头部写 80）
- 加了坏页容错的两步读取、流式解密（872 MB / 3.3 s）
- 把两代 QQ 的处理整合成同一套 CLI

## License

MIT
