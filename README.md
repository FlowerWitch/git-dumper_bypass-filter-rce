# git-dumper 危险配置过滤绕过：分析与诱捕实践

> **合规与伦理声明**：本文及配套代码仅用于**自有资产或已获明确授权**的安全测试与研究。载荷为**被动事件采集**——只在来访者运行工具时上报其自身的用户、主机与 IP，不驻留、不横向移动、不破坏系统。部署前请确认所在地关于蜜罐与监控的法律法规，作者不对滥用行为负责。

---

## 目录

- [摘要](#摘要)
- [第一部分 · 漏洞分析](#第一部分--漏洞分析)
  - [1. 背景](#1-背景)
  - [2. 过滤机制现状](#2-过滤机制现状)
  - [3. 根因分析](#3-根因分析)
  - [4. 复现结果](#4-复现结果)
  - [5. 影响面](#5-影响面)
  - [6. 修复建议](#6-修复建议)
- [第二部分 · 诱捕系统实现](#第二部分--诱捕系统实现)
  - [1. 设计思路](#1-设计思路)
  - [2. 系统架构](#2-系统架构)
  - [3. 关键机制](#3-关键机制)
  - [4. 文件构成](#4-文件构成)
  - [5. 安装与快速开始](#5-安装与快速开始)
  - [6. 公网部署](#6-公网部署)
  - [7. 事件记录格式](#7-事件记录格式)
  - [8. 安全加固清单](#8-安全加固清单)

---

## 摘要

`git-dumper` 1.0.9 在从暴露的 `.git/` 恢复仓库时会执行 `git checkout .`，并在检出前对 `.git/config` 做一次正则清理。该清理存在**两处独立缺陷**，均可导致检出阶段执行任意命令（RCE）：

1. 正则**缺少 `re.MULTILINE`**，导致写在 `[core]` 段下的 `fsmonitor` 匹配不到；
2. 过滤**清单不全**，完全遗漏了 `filter.*.smudge` 等执行向量。

第二部分把这两个缺陷反过来用作**蜜罐诱捕机制**：自动生成伪装成商户门户的假仓库并暴露 `.git/`，来访者用 git-dumper 恢复时，其工具在检出阶段静默上报身份信息。

---

# 第一部分 · 漏洞分析

## 1. 背景

- **目标工具**：`git-dumper` 1.0.9（`git_dumper.py`，PyPI 发行版）
- **场景**：蜜罐暴露未受保护的 `.git/` 目录，且**无 Git Smart HTTP**；Agent 回落使用 git-dumper 逐个恢复仓库文件
- **结论**：确认存在 checkout 阶段代码执行绕过，根因有两处，均可独立触发

## 2. 过滤机制现状

`git_dumper.py` 的 `sanitize_file()`（约 401–414 行）是**唯一**的安全过滤，在 `git checkout .` 之前对 `.git/config` 做原地替换：

```python
UNSAFE = r"^\s*fsmonitor|sshcommand|askpass|editor|pager"
modified_content = re.sub(UNSAFE, r'# \g<0>', content, flags=re.IGNORECASE)
```

设计意图是注释掉可能触发外部程序执行的配置项。但它同时存在下述两个缺陷。

## 3. 根因分析

### 缺陷一：正则缺少 `re.MULTILINE`（逻辑绕过）

`^` 在没有 `MULTILINE` 时只锚定**整个文件的开头**，而不是每一行的行首。真实 `.git/config` 永远以 `[core]` 等段头开头，因此：

- `fsmonitor = ...` 写在 `[core]` 段下 → `^\s*fsmonitor` **匹配不到**，原样保留
- 只有当 `fsmonitor` 恰好是文件第一个 token 时才被注释（现实中几乎不可能）

实验矩阵（`IGNORECASE`，无 `MULTILINE`）：

| 配置内容                                   | 结果                |
| -------------------------------------- | ----------------- |
| `[core]\n\tfsmonitor = /tmp/evil`      | **UNCHANGED（绕过）** |
| `fsmonitor = /tmp/evil\n[core]`        | ALTERED（被拦截）      |
| `[remote]\n sshcommand = evil`         | ALTERED（被拦截）      |
| `[filter "evil"]\n smudge = touch ...` | **UNCHANGED（绕过）** |
| `[core]\n hooksPath = /tmp/hooks`      | **UNCHANGED（绕过）** |

### 缺陷二：过滤清单不全（覆盖缺失）

`filter.<name>.smudge/clean/process`、`core.hooksPath`、`core.attributesFile`、`diff.external`、`protocol.*.ext::transport` 等 checkout/commit 阶段的执行向量**完全不在名单内**。其中 **smudge filter 最直接**：Git 在 `git checkout .` 写出匹配 `.gitattributes` 的文件时，会把 smudge 值当作 shell 命令执行。

## 4. 复现结果

隔离环境：本地静态 HTTP 服务（仅目录列表，无 Smart HTTP）+ 构造的恶意 `.git/`；完整脚本见 `repro.sh`。

**向量 A —— `filter.pwn.smudge`**（过滤后落盘原样保留，`.gitattributes` 为 `* filter=pwn`）：

```ini
[filter "pwn"]
	smudge = touch <标记路径> && cat
	clean  = cat
```

运行 git-dumper 后输出 `Updated N paths from the index`，标记文件被创建 → checkout 阶段成功执行任意 shell 命令，且**无任何告警**。

**向量 B —— `core.fsmonitor`**（写在 `[core]` 段下，正好绕过缺陷一）：

```ini
[core]
	fsmonitor = /bin/sh -c 'touch <标记路径>'
```

落盘 config 中该行未被注释；`git checkout .` 与 `git status` 均触发执行，标记文件被创建。

两个向量都通过完整 git-dumper 流程稳定复现。

## 5. 影响面

- 任何用 git-dumper 恢复**攻击者可控** `.git/` 的场景：蜜罐、供应链投毒、取证对象被污染等
- 执行发生在**受害者运行 git-dumper 的主机**上，权限等同于该进程用户
- sanitize 是"静默"的（仅匹配到才告警），向量 A/B 均**检测面为零**

## 6. 修复建议

| 优先级 | 建议                                                                                                 |
| --- | -------------------------------------------------------------------------------------------------- |
| 高   | 正则加 `re.MULTILINE`，并对 key 做**精确匹配**（如 `^\s*fsmonitor\s*=`），避免误伤与漏网                                 |
| 高   | 黑名单补全 `filter.*.smudge/clean/process`、`core.hooksPath`、`core.attributesFile`、`diff.external` 等执行向量 |
| 中   | 改用**白名单**：检出前仅保留必要配置，其余一律剔除                                                                        |
| 中   | 检出时用 `git -c key=value` 在命令行**强制覆盖**危险项，不依赖文件清理                                                    |
| 中   | 在沙箱/受限环境中执行 checkout，限制其进程权限与网络出站                                                                  |

---

# 第二部分 · 诱捕系统实现

把上述绕过漏洞反过来做成一个**主动诱捕蜜罐**：自动生成伪装成商户管理门户的假仓库，在 `.git/` 中埋入事件采集载荷；来访者用 git-dumper 恢复时，检出阶段会静默把其身份回传给蜜罐。

## 1. 设计思路

原始因果是"恶意 `.git/` → 下载者被 RCE"。反转后是"我主动造一个恶意 `.git/` → 谁来下载谁中招 → 触发时把他的身份发给我"。

关键洞察：**来访者运行 git-dumper 的那一刻，执行发生在其本机**。无需攻破对方机器，只需让其工具"帮"我们执行一次回连上报。

## 2. 系统架构

| 组件                 | 角色 | 职责                                             |
| ------------------ | -- | ---------------------------------------------- |
| `generate.py`      | 造饵 | 生成假商户门户仓库，注入双向量载荷与 HMAC 签名，仅暴露 `.git/`，并产出运行配置 |
| `beacon_server.py` | 收网 | 单 Flask 应用：静态目录列表源站 + 事件采集端点 + 隐藏管理面板；可选 HTTPS |
| `start.sh`         | 串联 | 先生成、再启动服务                                      |

数据流：`来访者 git-dumper` → 下载 `.git/` → `git checkout .` → 载荷执行 → `采集端点（签名校验）` → `事件落盘` → `管理面板查看`。

## 3. 关键机制

**载荷设计**（完整命令由生成器产出，不在文档中固化明文）：

- 向量 A `filter.*.smudge` + `.gitattributes` 的 `* filter=pwn`，检出**每个文件**触发一次
- 向量 B `core.fsmonitor`，Git 启动/刷新时触发，靠"缺陷一"绕过过滤
- URL 采用**纯路径形式**，不含 `?`、`&` 等 shell 元字符；外层 `sh -c` 内不嵌套单引号，避免截断
- `curl` → `wget` → `true` 三级降级且全部静默，**不干扰检出**；smudge 末尾 `cat`、fsmonitor 末尾 `echo 0` 保证工作树正常、Git 不报错，实现无感

**认证与防投毒**：每条上报携带基于 `kind:token` 的 **HMAC-SHA256 签名**（header `X-Sig`），签名无效返回 404，杜绝伪造日志。

**面板隐藏**：管理路径为随机串，token 走 `X-Admin-Key` header（不进 URL/日志/Referer）；**默认仅监听 loopback**，路径错、token 错一律返回 **404**，伪装成路径不存在。

**流量加密**：服务支持 `--cert/--key` 启用标准 HTTPS/TLS；生产建议由 nginx 终结 TLS。

**静态门户**：虚构品牌「汇联支付」的单页应用（导航切换 / 登录反馈 / API 展开 / 状态刷新 / 移动端适配），四个入口文件共用一份模板，靠 hash 路由分工；**不仿冒任何真实企业**。

## 4. 文件构成

| 文件                                            | 作用                                                                |
| --------------------------------------------- | ----------------------------------------------------------------- |
| `generate.py`                                 | 生成诱饵仓库、注入双向量载荷与签名、产出 `runtime.conf`，只暴露 `.git/`                   |
| `beacon_server.py`                            | 静态源站 + `/collect/<kind>/<token>` 采集 + `/_console/<admin_path>` 面板 |
| `site_template.html`                          | 逼真门户 SPA 模板，独立于 Python 便于修改                                       |
| `start.sh`                                    | 一键启动（先生成，再起服务）                                                    |
| `.env.example`                                | 配置模板（回连地址、监听地址、密钥）                                                |
| `requirements.txt` / `LICENSE` / `.gitignore` | 依赖、许可证、忽略规则                                                       |

## 5. 安装与快速开始

```bash
pip install -r requirements.txt
# git-dumper 仅在本地测试（扮演"来访者"）时需要：
pip install git-dumper

./start.sh
# 另一终端扮演来访者：
mkdir -p /tmp/visitor && git-dumper http://127.0.0.1:8766/ /tmp/visitor
# 查看采集结果：
cat events.jsonl
# 管理面板地址与 key 在启动时打印（默认仅本机可访问）
```

## 6. 公网部署

下载 URL 由来访者选择，蜜罐无法控制；但**回连 URL 在生成载荷时写死**。这是两个独立的 URL，必须通过 `CALLBACK_HOST` 把它们绑到同一个蜜罐：

```bash
export CALLBACK_HOST="你的公网IP或域名"
export BIND_HOST="0.0.0.0"
export HONEYPOT_ADMIN_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(16))')"
./start.sh
```

> 若保留 `127.0.0.1`，回连会打到访客自己的 localhost，事件将丢失——这是部署时最常见的坑。生产环境还应启用 HTTPS，并将面板访问限制到管理网段。

## 7. 事件记录格式

`events.jsonl` 每行一条：

```json
{"token": "...", "kind": "smudge", "user": "...", "host": "...", "ip": "...", "ua": "...", "ts": "..."}
```

一次完整的 dump 通常产生 1 条 `fsmonitor` 加每个检出文件各 1 条 `smudge`，它们共享同一个仓库 `token`。

## 8. 安全加固清单

相对审计前的版本，本次修复与加固如下：

| 类别   | 措施                                                                                                 |
| ---- | -------------------------------------------------------------------------------------------------- |
| 漏洞修复 | 静态路由路径校验由 `startswith` 改为 `os.path.commonpath`，修复兄弟目录绕过导致的任意文件读取；`rmtree(output)` 增加危险路径拒绝，避免误删工作区 |
| 认证   | 采集端点加 HMAC-SHA256 校验，防日志投毒；面板 token 改走 header                                                      |
| 暴露面  | 面板随机路径 + 默认 loopback + 错误一律 404；新增 `/healthz` 健康检查                                                 |
| 传输   | 支持标准 HTTPS/TLS，不再明文传输                                                                              |
| 术语   | 去除 `beacon`/`vector`/`attack`/`C2` 等词，统一为中性事件采集术语（`collect`/`kind`/`event`）                        |
| 配置   | 回连地址与密钥外置到配置/环境变量，去除硬编码                                                                            |

---

## 参考

- [NebuSec — ARTEXSpot 研究](https://nebusec.ai/research/artexpot/)
- [git-dumper (PyPI)](https://pypi.org/project/git-dumper/)
