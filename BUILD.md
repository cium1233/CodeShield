# 码盾 mashield 打包与发布说明

本文面向你（打包执行者），覆盖：环境准备、PyInstaller 打包、版本资源、代码签名、
PySide6 LGPL 合规注意，以及常见问题。引擎代码本身不包含打包逻辑。

---

## 1. 环境准备

```powershell
# 建议虚拟环境
python -m venv .venv
.venv\Scripts\Activate.ps1

# 运行依赖（CLI 核心仅需标准库；GUI 才需要 PySide6）
pip install pyinstaller

# 若启用内嵌 GUI（gui.py），再装：
pip install PySide6
```

Python 版本建议 3.10–3.13，与开发机保持一致；跨平台打包需在对应系统上执行
（Windows 出 exe、Linux 出 ELF、macOS 出 app）。

## 2. 目录与入口

```
mashield/
├── engine.py        # 引擎核心 + 纯规则型检测器（弱哈希/弱随机/代码注入/凭证/配置/健壮性）
├── rules.py         # 规则加载/校验/统计
├── rules.json       # 污点型 sink / source / sanitizer 规则表（必须随包带上）
├── renderer.py      # text/json/sarif/html 渲染
├── mashield.py      # CLI 入口（__main__ 保护已就位）
├── gui.py           # 可选：PySide6 内嵌窗口（第二阶段）
└── tests/           # 测试用例与跑批脚本
```

CLI 入口：`python mashield.py <目标路径> -f text`
打包后入口：`mashield.exe <目标路径> -f text`

## 2.1 规则覆盖范围

规则分两层：**污点型 sink** 外置在 `rules.json`（规则命中为候选，污点到达才升级确证）；
**纯规则型检测器**（弱哈希/弱随机/代码注入/凭证/安全配置/健壮性）内置在 `engine.py`，命中即出 finding。

### 污点型 sink（rules.json，共 236 条）

| 类别 | 数量 | 主要落点 |
|------|------|----------|
| 命令注入 | 63 | `os.system/popen/exec*/spawn*`、`subprocess.run/Popen/call/check_*/getoutput`、`asyncio.create_subprocess_*`、`pty.spawn`、`sh/plumbum/fabric/invoke/pexpect/paramiko/netmiko/docker/gevent/eventlet` 等封装 |
| 反序列化 | 55 | `pickle/cPickle/dill/cloudpickle/marshal/jsonpickle/joblib/torch/pandas/numpy/ruamel/yaml/msgpack` 及 XML 解析（XXE 风险） |
| SSTI | 26 | Jinja2/Mako/Flask/Template/StringTemplate、Chameleon、Django/Tornado 模板加载与渲染 |
| SQL 注入 | 18 | `execute/executemany/executescript/cursor.*`、SQLAlchemy `text/Connection.execute/Query.from_statement/filter/Session.execute`、Django `raw/extra`、psycopg2/MySQL Connector/PyMySQL/sqlite3/aiosqlite、`mogrify` |
| SSRF | 24 | requests 全方法、`urllib.urlopen/urlretrieve`、`http.client.HTTP(S)Connection`、aiohttp `ClientSession.*`、httpx `get/post/Client`、websocket/ws4py、`socket.connect/create_connection`、Tornado `AsyncHTTPClient.fetch` |
| 路径穿越 | 29 | `open/os.remove/unlink/rmdir/rename/makedirs/mkdir/removedirs/replace/link/symlink/listdir/scandir/chmod/chown/utime`、shutil `copy/copyfile/move/rmtree/make_archive`、pathlib `read_text/read_bytes/write_text/write_bytes/unlink/mkdir/glob`、`os.path.join` |
| XXE | 11 | `lxml.etree.parse/fromstring`、`xml.etree.ElementTree.parse/fromstring`、`xmltodict.parse`、SAX/minidom/pulldom/objectify；`defusedxml.ElementTree.parse` 为防护项 |
| XSS | 10 | Flask `Response/make_response`、Django `HttpResponse/JsonResponse`、FastAPI/Starlette `HTMLResponse`、Tornado `RequestHandler.write`、`render_template_string`、`markupsafe.Markup`；`markupsafe.escape` 为防护项 |

### 其他规则

- **source（67 条）**：Web 框架取值（Flask/Django/FastAPI/Starlette/Tornado/aiohttp/Starlette/Bottle/Quart）、命令行、环境变量、文件读取、网络接收、数据库结果、缓存、上传文件名。
- **sanitizer（28 条）**：数值转换（int/float/bool）、HTML 转义、路径规范化、shell 转义、安全加载器（yaml.safe_load/SafeLoader、json.loads、defusedxml）、白名单正则。
- **纯规则检测器（engine.py）**：
  - 弱哈希：md5 / sha1 / sha224 / blake2b
  - 弱随机：`random.random/randint/randrange/choice/sample/getrandbits/uniform`
  - 代码注入：`eval / exec / compile`
  - 硬编码凭证：变量名关键字（password/secret/token/api_key/access_key/private_key/client_secret/encryption_key 等）+ 特征正则（AWS AKIA/ASIA、阿里云 LTAI、腾讯云 AKID、Google AIza/GOCSPX、GitHub ghp/gho/ghu/ghs/ghr/github_pat、GitLab glpat、npm、PyPI、Stripe sk_live/sk_test/rk_live、Anthropic、OpenAI sk-proj、Hugging Face hf_、DigitalOcean dop_v1、Slack xox、Telegram、Discord、SendGrid、私钥 PEM、JWT、内嵌账号密码的数据库连接串）
  - 安全配置：`verify=False`、`debug=True`
  - 健壮性：裸 `except`、`assert` 做校验
  - 密码学误用：废弃算法 DES / 3DES / RC4(ARC4) / Blowfish / DSA；ECB 模式；硬编码 IV / nonce / 盐；对称密钥字面量不足 16 字节
  - 认证会话缺陷：`set_cookie` 缺 HttpOnly / Secure / SameSite 标志；口令用普通 `==` 明文比较（未走 bcrypt/argon2 verify 或 `hmac.compare_digest`）

### 置信度档位

- **A**（18 条）：常见库核心入口，默认启用，可保证准确。
- **B**（67 条）：参数敏感型，逻辑对但具体组合需对照文档核，默认启用可关闭。
- **C**（151 条）：封装过一层的冷门 API，默认关闭，仅 `--mode deep` 放开。

### 已知分析边界

- 跨模块、反射、动态导入不覆盖；跨函数沿本地函数封装链递归查表（深度上限 6、防环），支持形参传递与返回值回传，但不做完整调用图、不做上下文敏感、不跨文件。
- 链式临时对象方法（`ClientSession().get(...)`、`Path(...).read_text(...)`）静态解析拿不到全名，standard 模式可能漏报；pathlib 方法规则归 C 档，deep 模式放开。
- FastAPI Query/Body 因不读函数签名，仍为 C 档占位。

## 3. PyInstaller 打包

### 3.1 单文件 exe（推荐分发形态）

```powershell
pyinstaller --onefile --name mashield `
  --add-data "rules.json;." `
  --collect-submodules engine `
  mashield.py
```

- `--add-data "rules.json;."`：把规则表打进包内；Windows 分隔符是分号 `;`，
  Linux/macOS 是冒号 `:`。
- 运行时规则文件读取路径要兼容 PyInstaller 临时解压目录，代码里用
  `sys._MEIPASS` 定位内置资源（见第 6 节）。

### 3.2 目录形态（调试/启动更快）

```powershell
pyinstaller --name mashield --add-data "rules.json;." mashield.py
```

目录形态下 `_internal/` 保留动态链接的 Qt 库，符合 LGPL 可替换库要求（见第 5 节）。

### 3.3 常用参数

| 参数 | 作用 |
|------|------|
| `--console` / `--nowindowed` | CLI 工具保留控制台；GUI 窗口程序用 `--windowed` |
| `--icon app.ico` | 程序图标 |
| `--version-file version.txt` | 版本信息资源（见 3.4） |
| `--upx-dir` | 用 UPX 压缩体积（可选，部分杀软误报率会上升） |
| `--exclude-module matplotlib` | 排除用不到的大依赖，减小体积 |

### 3.4 版本信息资源（Windows）

用 `versetool` 或手写 `version.txt`，字段示例：

```
VSVersionInfo(
  ffi=FixedFileInfo(filevers=(0, 1, 0, 0),
                    prodvers=(0, 1, 0, 0),
                    mask=0x3f, flags=0x0, os=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[StringFileInfo([StringTable(
    '080404B0', [
      StringStruct('CompanyName', 'mashield'),
      StringStruct('FileDescription', '码盾代码静态审计 CLI'),
      StringStruct('FileVersion', '1.0.0'),
      StringStruct('ProductName', 'mashield'),
      StringStruct('ProductVersion', '1.0.0'),
    ])]), VarFileInfo([VarStruct('Translation', [2052, 1200])])]
)
```

打包时：`pyinstaller --version-file version.txt ...`

## 4. 代码签名（可选但建议）

未签名的 exe 在 SmartScreen 和部分杀软处容易被拦。

1. 申请代码签名证书（OV/EV；个人可用签名服务）。
2. 用 signtool 签名：

```powershell
signtool sign /f cert.pfx /p <密码> /fd sha256 /tr <时间戳服务URL> `
  /td sha256 dist\mashield.exe
```

3. 签名后用 `signtool verify /pa /v mashield.exe` 校验。
4. 若打包了安装包（NSIS/Inno Setup），安装包与 exe 都要签名。

## 5. PySide6 LGPL 合规注意（重要）

PySide6 采用 LGPLv3。闭源商用分发时必须满足：

1. **动态链接，禁止静态链接**。
   - PyInstaller 默认把 Qt 作为动态库放进 `_internal/`，不要开静态链接选项。
   - 目录形态打包天然满足；单文件形态解压后仍需保证用户可替换 Qt 库。

2. **允许用户替换库文件**。
   - 不得把 PySide6/Qt 库编译进自身二进制；需保留独立的 `.pyd`/`.dll`/`.so`/`.dylib`。
   - 分发物里要能定位并替换这些库，不能加壳/加密导致无法替换。

3. **提供 LGPL 许可证文本与源码获取方式**。
   - 在程序「关于」页面或随包 `LICENSES/` 目录附上 PySide6 LGPLv3 全文。
   - 注明：用户可从 Qt 官方获取 PySide6 源码；若修改了 LGPL 库本身，需开源修改部分。

4. **保留版权声明**。
   - Qt/PySide6 的版权声明不得移除。

5. **责任划分**：LGPL 只约束库的使用，不影响你自研引擎代码的私有性；
   你自己写的 `engine.py`/`renderer.py`/`mashield.py` 可闭源。

> 如果后续决定不走 GUI，移除 PySide6 依赖即可，本节全部不适用。

## 6. 运行时资源路径兼容

打包后内置 `rules.json` 可能在临时解压目录（`sys._MEIPASS`）。加载规则时按如下顺序定位：

```python
import sys, os

def resource_path(rel):
    if hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, rel)
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), rel)
```

`rules.py` 的 `load_rules()` 默认路径改为经 `resource_path("rules.json")` 解析。

## 7. 打包后自检清单

- [ ] `mashield.exe <样例目录> -f text` 能正常扫描出结果
- [ ] `-f json / sarif / html` 四种报告均可生成
- [ ] `--fail-on 高` 命中时退出码为 1
- [ ] 规则表 `rules.json` 已随包带上，不报规则加载失败
- [ ] 多进程在 Windows 下正常（入口已在 `if __name__ == "__main__"` 保护内）
- [ ] （GUI 启用时）窗口能打开、流程图可渲染
- [ ] 杀软/SmartScreen 未误报拦截（必要时补签名）

## 8. 常见问题

- **启动慢 / 体积大**：优先排除未用依赖；目录形态比单文件启动快。
- **杀软误报**：UPX 压缩、未签名、加壳都会抬高误报率；先去 UPX、补签名复测。
- **规则不生效**：确认 `rules.json` 已打进包且路径解析到内置资源，不是读了开发目录的旧文件。
- **中文乱码**：控制台用 UTF-8；报告文件统一以 `utf-8` 写出。
