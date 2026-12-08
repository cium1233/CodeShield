# 跨文件污点追踪演示样例

一套用于验证「码盾」跨文件污点传播能力的最小工程：视图文件采集 Web 请求污点，
经函数调用跨到另一个文件中的处理函数，最终落到危险 API（sink）。

## 目录结构

| 文件 | 角色 | 说明 |
|---|---|---|
| `views.py` | 视图层（source） | 唯一接触 `request` 的文件，采集查询参数 / 表单 / JSON / 原始 body 等污点 |
| `handlers.py` | 外部处理层（sink） | 与视图层分属不同文件；函数形参在本文件内部直落危险 API |
| `safe.py` | 安全对照 | 参数化查询、数值清洗、静态串、模板文件、`safe_load`，预期不产生确证告警 |

## 应被跨文件追踪命中的 6 条链路

| # | 漏洞类型 | source（views.py） | 跨文件调用 | sink（handlers.py） |
|---|---|---|---|---|
| 1 | 命令注入 | `request.args.get("q")` | `handle_ping(q)` | `os.system("ping -c 1 " + arg)` |
| 2 | 反序列化 | `request.data` | `handle_restore(raw)` | `pickle.loads(raw)` |
| 3 | SQL 注入 | `request.form.get("name")` | `handle_query(name, conn)` | `conn.execute("SELECT ... name = '" + name + "'")` |
| 4 | 路径穿越 | `request.args.get("f")` | `handle_download(path)` | `open("/var/data/" + path, "rb")` |
| 5 | SSTI | `request.args.get("t")` | `handle_render(text)` | `flask.render_template_string(text)` |
| 6 | 反序列化 | `request.json` | `handle_deserialize(raw)` | `cloudpickle.loads(raw)` |

扫描后，上述 6 条应出**确证告警**，且 sink 归属到 `handlers.py`，证据链标注
「跨函数多层确证」，污点路径从 `request` 一直连到危险 API。

## 安全对照（safe.py，不应出确证）

- `safe_query_by_param`：占位符 `?` + 参数元组的参数化查询；
- `safe_shell_with_int`：`int()` 数值清洗后，列表参数 + `shell=False`；
- `safe_static_command`：静态字符串直落 `os.system`，链路上无外部污点；
- `safe_render_template`：模板文件 + `markupsafe.escape` 转义；
- `safe_yaml_load`：`yaml.safe_load` 非危险反序列化入口。

## 如何扫描

- **GUI**：主界面选择本目录 `demo_crossfile/` 后开始扫描，在结果页查看跨文件链路与污点路径对照。
- **命令行**：

  ```bash
  python mashield.py demo_crossfile --mode standard
  ```

## 引擎跨文件能力边界（静态分析粗粒度）

- 跨文件以「调用点 → 另一文件中定义的函数」一层跨接为主：被调函数形参在其
  函数体内直落 sink 时可被确证。
- 仅追踪项目内 `.py`，第三方库 / 标准库不展开；
- 按函数名、模块路径静态匹配，短名在多文件重名且无法区分时放弃，不误报；
- 不做完整调用图、不做上下文敏感；字符串拼接、反射 / `getattr`、高阶回调等
  间接调用追不到。
