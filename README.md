# 码盾 mashield

面向 Python 源码的静态代码安全审计工具，内置基于 AST 的规则匹配、跨函数污点传播、
硬编码凭证检测与组件成分分析（SCA），提供命令行（CLI）与图形界面（GUI）两种使用方式。

## 功能特性

- **漏洞规则检测**：命令注入、SQL 注入、路径穿越、SSRF、SSTI、XSS、XXE、反序列化、
  弱加密算法、弱 TLS 校验、认证缺陷等常见风险。
- **污点追踪**：跨函数、跨层级调用传播污点，标记不可信输入到危险汇点的链路。
- **凭证扫描**：识别硬编码密码、API Key、加密密钥、私钥等敏感信息。
- **多格式报告**：支持文本、JSON 等输出格式，可按风险等级设置失败退出阈值。
- **批量扫描**：基于进程池的多 worker 并行扫描。

## 目录结构

```
mashield/
├── mashield.py        # CLI 入口
├── engine.py          # 审计引擎（规则匹配、污点传播、凭证检测）
├── gui.py             # PySide6 图形界面
├── renderer.py        # 报告渲染
├── rules.py          # 规则加载与置信度过滤
├── sca.py            # 组件成分分析
├── scan_cache.py     # 扫描缓存
├── rules.json        # 规则库
├── assets/           # 界面图片与音效资源
├── demo_crossfile/    # 跨文件污点演示样例
└── tests/            # 测试用例与基准脚本
```

## 环境要求

- Python 3.10 – 3.13
- GUI 依赖：PySide6（CLI 核心仅用标准库，无需安装第三方包）

## 快速开始

### 命令行

```powershell
# 扫描指定目录，文本输出
python mashield.py ./src -f text

# 输出 JSON 报告到文件，命中高危及以上返回非零退出码
python mashield.py ./src -f json -o report.json --fail-on 高

# 深度扫描，4 个 worker 并行
python mashield.py ./src --mode deep --workers 4
```

### 图形界面

```powershell
# 先安装 GUI 依赖
pip install -r requirements.txt

# 启动界面
python gui.py
```

## 测试

```powershell
# 运行引擎单元测试
python -m pytest tests/ -v

# 或运行内置基准 / 状态检查脚本
python tests\run_benchmark.py
```

## 打包发布

详见 [BUILD.md](BUILD.md)，包含 PyInstaller 打包、版本资源与合规注意事项。

## 说明

本工具用于安全自查与教学演示，检测结果需结合人工复核；不可直接作为放行或阻断的唯一依据。
