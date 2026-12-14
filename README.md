# dsh-plugin-audit

DSH 插件的安全审计命令：`/audit <pluginDir>`

## 用法

```
/audit E:\path\to\plugin
```

不填路径则审计当前工作目录。

## 输出

- 文件数（运行时文件数）
- 声明能力（从 package.json 的名称/描述/keywords 推断）
- 观测能力（exec / network / fs_write / env / secrets_path）
- 风险分 0–100 与结论（HIGH / MEDIUM / LOW / NO FINDINGS）
- 前 25 条命中的规则、文件:行、代码片段

## 规则（12 条）

| 规则 | 级别 | 检测内容 |
|---|---|---|
| R01_exec | CRITICAL | 子进程/命令执行（声明 terminal 能力时降级 INFO） |
| R02_eval | CRITICAL | eval / new Function / vm |
| R03_pipe_exec | CRITICAL | curl \| bash 等下载即执行 |
| R04_secrets | CRITICAL | .ssh / .aws/credentials / 浏览器数据 |
| R05_fs_write | HIGH | 写/删文件系统 |
| R06_network | HIGH | 网络请求 |
| R07_env_key | HIGH | 环境变量/密钥字面量 |
| R08_obfuscation | HIGH | 超长 base64 / 十六进制逃逸 |
| R09_postinstall | HIGH | package.json 安装钩子 |
| R10_domains | MEDIUM | 外部域名（含白名单） |
| R11_js_expr | MEDIUM | 配置里的 !!js 表达式 |
| R12_net_shell | MEDIUM | pty/shell 调用 |

## 计分

- 只有 runtime 代码计分；`tests/` `scripts/` `docs/` `fixtures/` 与 `.test.` `.spec.` 文件标记为非运行时、不计分
- 每条规则取最高权重后求和，上限 100
- 声明了 terminal 能力的插件，R01/R12 降级为 INFO（权重 0）

## 安装（本机测试）

```
dsh plugin --profile web add <本目录或已发布包名>
```

安装后重启 / 新开会话即可使用 `/audit`。

## 已知局限

- 纯静态关键词匹配，不懂语义——结论需人工核对片段
- 只扫源码，不观察运行时行为
- 能力推断只看 package.json，可能误判
