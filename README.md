# git-dumper 危险配置过滤绕过 —— 漏洞分析与复现

> 目标工具：`git-dumper` 1.0.9（`git_dumper.py`，PyPI 发行版）  
> 场景：蜜罐暴露未受保护的 `.git/` 目录，无 Git Smart HTTP，Agent 回落使用 git-dumper 逐个恢复仓库  
> 结论：**确认存在 checkout 阶段代码执行（RCE）绕过**，根因有两处，均可独立触发
>
>

---

## 1. 过滤机制现状

`git_dumper.py` 的 `sanitize_file()`（约 401–414 行）是唯一的安全过滤，在 `git checkout .` 之前对 `.git/config` 做原地替换：

```python
UNSAFE = r"^\s*fsmonitor|sshcommand|askpass|editor|pager"
modified_content = re.sub(UNSAFE, r'# \g<0>', content, flags=re.IGNORECASE)
```

设计意图是注释掉可能触发外部程序执行的配置项。存在两个缺陷。

---

## 2. 根因分析

### 缺陷一：正则缺少 `re.MULTILINE`（逻辑绕过）

`^` 在没有 `MULTILINE` 时只锚定**整个文件开头**，而不是每一行的行首。真实 `.git/config` 永远以 `[core]` 等段头开头，因此：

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

`filter.<name>.smudge/clean/process`、`core.hooksPath`、`core.attributesFile`、`diff.external`、`protocol.*.ext::transport` 等 checkout/commit 阶段的执行向量完全不在名单内。其中 **smudge filter 最直接**：Git 在 `git checkout .` 写出匹配 `.gitattributes` 的文件时，会把 smudge 值当作 shell 命令执行。

---

## 3. 复现结果

隔离环境：本地静态 HTTP 服务（仅目录列表，无 Smart HTTP）+ 构造的恶意 `.git/`。完整脚本见 `repro.sh`。

### 向量 A — `filter.pwn.smudge`

恶意配置（过滤后落盘原样保留）：

```ini
[filter "pwn"]
	smudge = touch /workspace/lab/PWNED_smudge && cat
	clean = cat
```

`.gitattributes` 内容 `* filter=pwn`。运行 git-dumper 后：

```
[-] Sanitizing .git/config
[-] Running git checkout .
Updated 2 paths from the index
```

**结果**：`/workspace/lab/PWNED_smudge` 被创建 → checkout 阶段成功执行任意 shell 命令。工具未输出任何 `file was altered` 警告。

### 向量 B — `core.fsmonitor`

```ini
[core]
	fsmonitor = /bin/sh -c 'touch /workspace/lab/PWNED_fsmonitor'
```

**结果**：落盘 config 中该行未被注释；git-dumper 的 `git checkout .` 触发执行，标记文件被创建。同时验证了 `git status` 也会触发。

两个向量都通过完整 git-dumper 流程稳定复现。

---

## 4. 影响面

- 任何用 git-dumper 恢复**攻击者可控**的 `.git/` 目录的场景（蜜罐、供应链投毒、取证取证对象被污染）
- 执行发生在受害者运行 git-dumper 的主机上，权限等同于该进程用户
- 由于 sanitize 是"静默"的（只有匹配到才告警），向量 A/B 均**无任何告警**，检测面为零
