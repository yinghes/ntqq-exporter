# ntqq-exporter

从本机 NTQQ（Windows 版 QQ 9.9.x）的加密数据库里导出自己的聊天记录。

不联网、不上传、不改动 QQ 安装文件，只读取本机磁盘和你自己账号的数据。

```
locate  →  key  →  decrypt  →  list  →  export
找文件     取密钥     转明文      看会话     出 CSV
```

---

## 先说清楚

**这个工具只适合导出你自己账号、位于你自己电脑上的聊天记录。**

- 它不提供任何"破解他人 QQ"的能力。密钥来自你本机正在运行的 QQ 进程，你没有登录的账号就没有密钥。
- NTQQ 的数据库是加密的，官方客户端不提供导出成表格的功能。这个项目填补的就是这个缺口：让你能对自己产生过的数据做统计、检索、备份。
- 逆向客户端数据库可能违反腾讯的服务条款。**风险自负**，建议只在个人设备、个人数据上使用。
- 本项目与腾讯无任何关联。

## 它解决什么问题

官方客户端能导出的只有"迁移"和"备份"——都是加密包，只能在 QQ 里恢复，拿去做分析是不可能的。而 NTQQ 的数据库是改造过的 SQLCipher，密钥只存在进程内存里。

这个项目做三件事：

1. **取密钥**——用 Frida 钩住 QQ 进程里的 `sqlite3_key`，读出它自己用的那把密钥
2. **转明文**——按 NTQQ 的页格式解密，产出一个标准 SQLite 文件
3. **解消息**——把 `40800` 字段里的嵌套 protobuf 还原成文字、时间、发送者

做完这三步，数据就是普通的表了，`pandas`、`sqlite3`、Excel 都能直接用。

## 快速开始

```bash
pip install -r requirements.txt

# 1. 看看本机装在哪、有哪些账号
python -m ntqq_exporter locate

# 2. 抓密钥（QQ 要在线，等待期间在 QQ 里打开一次消息管理器）
python -m ntqq_exporter key --wait 180 --out keys.json
#    └─ 保持这条命令运行，切到 QQ 打开「消息管理器」，密钥会被打印出来

# 3. 解密
python -m ntqq_exporter decrypt --key keys.json --out nt_msg_plain.db

# 4. 看有哪些会话
python -m ntqq_exporter list --db nt_msg_plain.db --limit 20

# 5. 导出其中一个
python -m ntqq_exporter export --db nt_msg_plain.db --peer u_xxxxxxxx --out chat.csv
```

导出的 CSV 是 UTF-8 BOM，Excel 双击就能开，四列：`时间 / 方向 / 类型 / 内容`。

## 为什么第 2 步要"打开一次消息管理器"

这是整个流程最容易踩的坑。

`sqlite3_key` 只在**数据库被打开的那一刻**调用一次。QQ 登录后就把消息库打开了，之后再挂钩子，什么也抓不到。有三条路可以绕：

| 做法 | 可靠性 | 说明 |
|---|---|---|
| 挂上钩子后，在 QQ 里打开消息管理器 / 导出聊天记录 | 高 | 会重新触发开库，推荐 |
| 挂上钩子后，重启 QQ 进程 | 中 | 但钩子必须在新进程启动前就位 |
| `frida.spawn` 拉起 QQ 再挂钩 | 低 | 实测会被 QQ 的安全模块掐断（连接被重置），不推荐 |

代码里 `key` 命令就是按第一种设计的：它先挂上钩子，然后等你操作。

## 命令一览

| 命令 | 作用 |
|---|---|
| `locate` | 打印安装目录、`wrapper.node` 位置、账号列表、各库的 salt 与大小 |
| `key` | 挂钩等待密钥，输出 JSON |
| `decrypt` | 解密 `nt_msg.db` |
| `list` | 列会话及条数 |
| `export` | 导出单个会话为 CSV |
| `bak` | 解密旧版 QQ（9.7 及更早）导出的 `.bak` 文件 |

## 几个技术细节

### NTQQ 的库不是标准 SQLCipher

| 项 | 标准 SQLCipher | NTQQ |
|---|---|---|
| 魔数 | `SQLite format 3` | `SQLite header 3` |
| 文件前缀 | 无 | 1024 字节私有头 |
| 页大小 | 4096 | 4096 |
| 保留区 | 48 | 48 |

**关键：解密输出的页 1 里，`reserved` 字段（偏移 20）必须写成 48。**

写成 0 的话，SQLite 会把每页尾部的 IV/HMAC 区当成真实内容，
读大字段时报 `database disk image is malformed` —— 这个坑很多人踩过，
表现是"小字段能读、一读消息正文就崩"。

### 读大字段会撞坏页

QQ 运行中数据库一直在写，主库里有未合并的 WAL 页。一次性
`SELECT 40800 FROM c2c_msg_table` 很容易抛 `malformed`。

本项目的做法是**两步读**：先只取小字段（`rowid / 40001 / 40020 / 40021 / 40050`）
定位行，再逐行 `SELECT 40800 WHERE rowid = ?`。坏行单独跳过，
不影响其他记录。实测坏页比例约 0.1%–0.2%。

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
- **只验证过 Windows**。macOS / Linux 的 NTQQ 数据库格式可能不同，密钥提取路径也不同。
- **版本敏感**。特征码在 9.7 ~ 9.9 系列上实测有效，腾讯改动 `KernelUtil.dll` 后可能需要重新定位。
- **图片/语音不落地**。只解析文字与消息类型，媒体文件留在 QQ 自己的缓存目录里。

## 依赖

```
frida        # 只用于 key 和 bak 命令
cryptography # 只用于 decrypt 命令
```

只要读取已解密的库，这两个都不需要，`sqlite3` 是标准库。

## 致谢

密钥提取的函数定位与偏移思路参考了 [QQBackup/qq-win-db-key](https://github.com/QQBackup/qq-win-db-key)，
旧版 `.bak` 的 rekey 方案也受该项目启发。本项目在这些基础上：

- 修正了 `reserved` 字段的处理（原实现输出 0，导致读 BLOB 失败）
- 加了坏页容错的两步读取
- 把两代 QQ 的处理整合成同一套 CLI

## License

MIT
