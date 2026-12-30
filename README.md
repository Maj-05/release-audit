# Release Audit 0.4.0

发布插件、小型模型或静态站点前，离线检查一个 ZIP 的打包路径、完整性和可选的预期摘要。Python 3.10+ 标准库（含 zlib），无需安装依赖。复制 release_audit.py 即可使用。

## 快速试用

在源码目录运行。Windows 可将 python3 替换为 python。重定向输出使用 UTF-8。样例脚本只在当前目录新建 demo.zip，已有同名文件时退出。

```sh
python3 example.py
python3 release_audit.py demo.zip
python3 release_audit.py --json demo.zip
python3 -B -m unittest -v
```

若已从可信渠道获得发布方提供的 64 位十六进制 SHA-256，可用以下命令比较。将占位符换成实际值。

```sh
python3 release_audit.py --sha256 "HEX" --json release.zip
```

退出码 0 表示全部选定检查通过，1 表示检查失败、无法读取或超出支持范围，2 表示参数错误（stderr，无 JSON）。以短横线开头的文件名请放在 -- 后。

## 比较两个版本的发布清单

```sh
python3 release_audit.py --compare old.zip new.zip
python3 release_audit.py --json --compare old.zip new.zip
```

先指定旧包，再指定新包。**成功比较会显示变动条目的完整归档路径**，请留意终端和 CI 日志的可见范围。两个包依次独立执行单包的路径、结构、资源上限和 CRC 校验，各自计算整个 ZIP 的 SHA-256。每包分别计限，比较模式只接受一组包和可选的 --json。预期摘要与清单断言请单独运行单包命令。

比较 JSON 使用 mode 为 compare 的独立结构，包含 schema（1）、version、ok、old、new 和 diff。old、new 各为单包报告。两包均通过时退出 0，即使清单有变化也一样。diff 包含三个按 Unicode 码点排序的路径数组。

|字段|判定|
|---|---|
|added|仅新包存在|
|removed|仅旧包存在|
|changed|同名条目的未压缩字节数或 CRC-32 不同|

任一包未通过则退出 1，diff 为 null，可检查 old.error 和 new.error。参数错误退出 2，无 JSON。CI 应先检查退出码，再按需要判断三个数组是否为空。

按完整路径逐字符比较，区分大小写和 Unicode 表示。只计显式条目，目录以 / 结尾，不合成隐式父目录。改名、移动或顶层版本目录变化会列为删除与新增。忽略顺序、时间戳、压缩方式、权限等元数据差异，不展开嵌套包。**大小和 CRC-32 只提供变更线索**。即使三个数组均为空，也不能证明内容逐字节一致、安全或来源可信。CRC-32 不提供密码学证明。

## 可选的发布清单检查

用示例包验证 CI 命令。以下检查要求两个文件都存在，且不能包含指定的源文件。

```sh
python3 release_audit.py --json --require site/index.html --require site/说明.txt --forbid site/source.psd demo.zip
```

- 两个精确匹配选项都可重复。同一选项重复同一路径有效。两者指定同一路径、缺少值或路径不合法时退出 2。路径沿用 ZIP 条目的安全规则。以短横线开头的值写作 `--require=-file`。
- 使用 ZIP 内完整相对路径，分隔符为 /。例如 GitHub 风格包要写 `project-1.0/README.md`。按解码后的字符逐字匹配，区分大小写，不折叠 Unicode 等价形式，不移除顶层目录，不展开通配符。请给含特殊字符的参数加引号，避免 shell 展开。
- `src` 只匹配文件，`src/` 只匹配显式目录记录。**仅用 --forbid 禁止目录记录不会禁止目录里的文件**。若只有 `src/a.py`，则 `--forbid src/` 通过，`--require src/` 失败。要禁止该文件，请写 `--forbid src/a.py`。
- 目录、CRC 和可选摘要均通过后才判定清单。命中禁止项返回 forbidden_member，缺少必需项返回 missing_required，两者同时发生时优先报告禁止项。两者均退出 1，JSON 的 ok 为 false、entry 为 null。没有断言时不推断敏感名称。
- 单包报告不打印路径。命令行本身可能出现在 shell 历史、进程列表或 CI 日志中。匹配只检查条目名称，无法发现改名、其他路径或嵌套包内的文件。

### 按目录检查后代

```sh
python3 release_audit.py --json --require-tree site/ --forbid-tree site/src/ demo.zip
```

每个 `--require-tree DIR/` 要求该目录下至少有一个后代条目，每个 `--forbid-tree DIR/` 禁止该目录下出现任何后代条目。两个选项都可重复。必须写出相对路径和末尾的 `/`，并为后代留出至少一层、一个字节。匹配区分大小写，保留原始 Unicode 字符，不做归一化。每个条目只在路径分隔处查找父目录，最多 63 次集合查询。

|ZIP 中唯一的条目|满足 `--require-tree src/`|满足 `--forbid-tree src/`|
|---|---|---|
|`src` 文件或 `src/` 空目录记录|否|是|
|`src/a.py` 或 `src/sub/a.py`，无需显式父目录|是|否|
|`src/sub/` 显式空子目录|是|否|
|`src-old/a`、`Src/a` 或 `other/src/a`|否|是|

若要连目录自身的记录一起排除，组合 `--forbid src/ --forbid-tree src/`。若要确认某个具体文件存在，使用 `--require src/a.py`。目录断言无法证明存在非空文件，也不检查嵌套 ZIP 内的路径，不能保证没有敏感内容。

四种断言合计最多 10000 次。启用目录树检查时，要求禁止树本身有后代、要求其下的条目或子树、必需路径之间存在文件与目录冲突或大小写及规范化冲突，都会在读取 ZIP 前退出 2。要求目录记录同时禁止其后代是允许的。禁止特定文件也允许要求其所在目录有其他后代。

目录和完整性检查通过后，按以下顺序返回首个失败码。任一失败均退出 1，schema 1 的 ok 为 false，entry 为 null，不打印路径。

1. forbidden_member 命中禁止的精确条目
2. forbidden_tree 命中禁止的后代
3. missing_required 缺少必需的精确条目
4. missing_tree 必需的目录没有后代

## 单包自动化

合法调用带 --json 时 stdout 为单行对象。schema 1 包含以下字段。

|字段|含义|
|---|---|
|schema / version|报告结构版本 / 工具版本|
|ok / error|布尔结果 / 首个错误码，成功为 null|
|sha256 / match|整个输入的十六进制摘要 / 是否匹配。无法计算时均为 null，未指定期望值时 match 为 null|
|directory / entries|passed 或 incomplete / 目录声明条目数，未知为 null|
|crc_checked / entry|已通过 CRC 的条目数（含目录） / 出错时所在条目序号，从 1 起，无对应项时为 null|

先算摘要，再检查目录和本地头，最后逐条校验实际长度与 CRC-32。结构或 CRC 失败时停止，未完成的条目没有通过验证。即使摘要不符也继续检查，自动化可单独查看 match。

- drive、absolute、traversal、unsafe_name、device 表示路径风险。拒绝反斜杠、空分段、尾点或尾空格、控制与格式字符及常见 Windows 保留名。
- duplicate、case_collision、type_collision 表示重名、大小写或 Unicode NFC 冲突、文件与目录冲突。special_file 包括按属性标记的符号链接和特殊文件。
- bad_crc、size_mismatch、hash_mismatch 表示完整性问题，请重新核对打包源与传输过程。
- invalid_zip、layout、empty_zip、unsupported_zip、unsupported_extra 表示异常或不受支持的包。可尝试重新打包。
- 后缀 _limit 表示超限。io_error、regular_file_required 表示读取失败或输入类型不符。

## 边界

只打开显式指定的本地普通文件，不跟随末级符号链接。请使用可信本地路径，避免网络挂载、设备路径及并发替换。一次读入最多 128 MiB 加一个探测字节，超过上限不计算摘要。目录最多 8 MiB、10000 条，名称最多 1024 字节、64 层。单条解压上限 128 MiB，累计 512 MiB。以 64 KiB 分块解码，超出声明长度一个字节即失败。内存还需容纳目录索引和 Python 运行时，无硬性运行时间限制。

仅支持经典单卷 ZIP、Stored 和 Deflate、UTF-8 标志或默认 CP437。要求本地记录连续且与目录同序。拒绝加密、ZIP64、前置程序和未知扩展字段，仅接受 0x5455、0x7875、0x000a 元数据字段。某些合法 ZIP 也会被拒绝。

检查程序不联网、不解压到磁盘、不执行归档内容、不递归扫描嵌套包。仅检查上述规则，不验证所有元数据、特定解压器的路径行为、数字签名、来源、恶意代码、插件功能或模型安全。通过不保证可安全安装或运行。

MIT 许可。测试与示例完全使用合成数据。
