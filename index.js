/**
 * dsh-plugin-audit — 宿主端（Node ESM，零依赖）
 * 把一个 /audit <插件目录> 斜杠命令注册进 DSH。
 * 审计逻辑移植自 dsh_plugin_audit_v2.py（同样的规则与分层口径）。
 */
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs'
import { join, relative, basename, sep } from 'node:path'

export const name = 'dsh-plugin-audit'
export const inject = []

const RULES = [
  ['R01_exec', 'CRITICAL', 10, '子进程/命令执行', /(child_process|execSync|spawnSync|execFileSync|(?:^|[^.\w])exec\(|(?:^|[^.\w])spawn\()/i],
  ['R02_eval', 'CRITICAL', 10, '动态代码执行', /((?:^|[^.\w])eval\(|new\s+Function\(|vm\.runIn|runInThisContext)/i],
  ['R03_pipe_exec', 'CRITICAL', 10, '下载即执行', /(curl\s+[^|]{0,120}\|\s*(bash|sh|zsh)|iwr\s+[^|]{0,120}\|\s*iex|Invoke-Expression|wget\s+[^|]{0,120}\|\s*sh)/i],
  ['R04_secrets', 'CRITICAL', 8, '读取凭证/浏览器数据', /(?<![\w])\.ssh(?![\w])|id_rsa|id_ed25519|\.aws[/\\]credentials|(?<![\w])\.npmrc|\.git-credentials|Login Data|cookies\.sqlite|Network[/\\]Cookies|(?<![\w])wallet\.dat/i],
  ['R05_fs_write', 'HIGH', 5, '写/删文件系统', /\b(writeFile|writeFileSync|rmSync|unlinkSync|rmdirSync|fs\.rm\(|shutil\.rmtree|Remove-Item)\b/i],
  ['R06_network', 'HIGH', 4, '网络请求', /\b(fetch\(|axios\.|https?\.request|http\.request|WebSocket\(|net\.connect|requests\.(get|post))/i],
  ['R07_env_key', 'HIGH', 4, '读取环境变量/密钥字面量', /(process\.env\.[A-Z_]{3,}|os\.environ|getenv\(|sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})/i],
  ['R08_obfuscation', 'HIGH', 4, '疑似混淆', /([A-Za-z0-9+/]{200,}={0,2}|(?:\\x[0-9a-fA-F]{2}){8,})/i],
  ['R09_postinstall', 'HIGH', 4, 'package.json 安装钩子', /"(postinstall|preinstall|prepare)"\s*:/i],
  ['R10_domains', 'MEDIUM', 2, '外部域名', /https?:\/\/([A-Za-z0-9.-]+\.[A-Za-z]{2,})/i],
  ['R11_js_expr', 'MEDIUM', 3, '配置里的 !!js 表达式', /!!js\b/i],
  ['R12_net_shell', 'MEDIUM', 3, 'pty/shell 调用', /\b(pty\.spawn|node-pty|terminal\.create)\b/i],
]

const TRUSTED = ['github.com', 'raw.githubusercontent.com', 'api.github.com', 'npmjs.org', 'registry.npmjs.org',
  'jsdelivr.net', 'unpkg.com', 'deepseek.com', 'openai.com', 'anthropic.com', 'localhost',
  '127.0.0.1', 'schema.org', 'awesome-dsh-plugin.com', 'w3.org']

const SRC_EXT = ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.sh', '.ps1', '.json', '.yml', '.yaml', '.toml']
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage'])
const NON_RUNTIME_HINTS = new Set(['test', 'tests', '__tests__', 'spec', 'fixtures', 'docs', 'examples', 'scripts', 'benchmark', 'benchmarks'])

export function isNonRuntime(rel) {
  const parts = rel.replace(/\\/g, '/').toLowerCase().split('/')
  if (parts.slice(0, -1).some(p => NON_RUNTIME_HINTS.has(p))) return true
  const fn = parts[parts.length - 1]
  return fn.includes('.test.') || fn.includes('.spec.') || fn.endsWith('.md')
}

export function detectCapabilities(root) {
  let text = ''
  try {
    const pj = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
    text += ' ' + [pj.name, pj.description].filter(Boolean).join(' ') + ' ' + (Array.isArray(pj.keywords) ? pj.keywords.join(' ') : '')
  } catch { /* ignore */ }
  text += ' ' + basename(root)
  const low = text.toLowerCase()
  const caps = []
  const table = {
    terminal: ['terminal', 'pty', 'shell', 'ssh', '终端', '命令行'],
    comfyui: ['comfyui'],
    browser: ['browser', 'playwright', 'puppeteer', 'chrome', '浏览器'],
    network: ['api', 'http', 'fetch', '网络', '请求'],
    filesystem: ['file', 'files', '文件', '目录', 'folder', 'path'],
  }
  for (const [cap, kws] of Object.entries(table)) {
    if (kws.some(k => low.includes(k))) caps.push(cap)
  }
  return caps
}

function* iterFiles(root, maxBytes = 400000, maxFiles = 400) {
  let n = 0
  const stack = [root]
  while (stack.length) {
    const dir = stack.pop()
    let entries
    try { entries = readdirSync(dir, { withFileTypes: true }) } catch { continue }
    for (const e of entries) {
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(join(dir, e.name))
      } else if (e.isFile() && SRC_EXT.some(x => e.name.toLowerCase().endsWith(x))) {
        const p = join(dir, e.name)
        try {
          if (statSync(p).size > maxBytes) continue
          yield [p, readFileSync(p, 'utf8')]
          n++
          if (n >= maxFiles) return
        } catch { /* skip */ }
      }
    }
  }
}

export function auditDir(root, opts = {}) {
  const caps = detectCapabilities(root)
  const findings = []
  let files = 0, runtimeFiles = 0
  for (const [p, txt] of iterFiles(root)) {
    files++
    const rel = relative(root, p)
    const nr = isNonRuntime(rel)
    if (!nr) runtimeFiles++
    const lines = txt.split('\n')
    for (const [code, level, w, desc, rx] of RULES) {
      const flags = rx.flags.includes('g') ? rx.flags : rx.flags + 'g'
      const g = new RegExp(rx.source, flags)
      let m
      while ((m = g.exec(txt)) !== null) {
        const idx = m.index
        const line = txt.slice(0, idx).split('\n').length
        const lineText = (lines[line - 1] || '').trim()
        if (/^(\/\/|\*|\/\*|#|<!--)/.test(lineText)) continue
        if (code === 'R10_domains') {
          const host = (m[1] || '').toLowerCase()
          if (TRUSTED.some(t => host === t || host.endsWith('.' + t))) continue
        }
        let lvl = level, weight = w
        if (opts.caps !== false && (code === 'R01_exec' || code === 'R12_net_shell') && caps.includes('terminal')) {
          lvl = 'INFO'; weight = 0
        }
        const snippet = txt.slice(Math.max(0, idx - 40), idx + 80).replace(/\s+/g, ' ')
        findings.push({ rule: code, level: lvl, weight, desc, file: rel.split(sep).join('/'), line, snippet: snippet.slice(0, 160), non_runtime: nr })
        break
      }
    }
  }
  // 去重：rule+file
  const seen = new Set(); const uniq = []
  for (const f of findings) {
    const k = f.rule + '|' + f.file
    if (seen.has(k)) continue
    seen.add(k); uniq.push(f)
  }
  const perRule = {}
  for (const f of uniq) {
    if (f.non_runtime) continue
    perRule[f.rule] = Math.max(perRule[f.rule] || 0, f.weight)
  }
  const score = Math.min(100, Object.values(perRule).reduce((a, b) => a + b, 0))
  const verdict = score >= 25 ? 'HIGH RISK' : score >= 10 ? 'MEDIUM RISK' : score > 0 ? 'LOW RISK' : 'NO FINDINGS'
  const runtime = uniq.filter(f => !f.non_runtime)
  const observed = []
  if (runtime.some(f => f.rule === 'R01_exec' && f.level !== 'INFO')) observed.push('exec')
  if (runtime.some(f => f.rule === 'R06_network')) observed.push('network')
  if (runtime.some(f => f.rule === 'R05_fs_write')) observed.push('fs_write')
  if (runtime.some(f => f.rule === 'R07_env_key')) observed.push('env')
  if (runtime.some(f => f.rule === 'R04_secrets')) observed.push('secrets_path')
  return { root, files_scanned: files, runtime_files: runtimeFiles, declared_caps: caps,
    observed_caps: observed, score, verdict, findings: runtime,
    non_runtime_findings: uniq.length - runtime.length }
}

export function formatReport(r) {
  const L = [`dsh-plugin-audit 报告 — ${r.root}`,
    `文件 ${r.files_scanned}（运行时 ${r.runtime_files}）｜声明能力: ${r.declared_caps.join(', ') || '—'}｜观测能力: ${r.observed_caps.join(', ') || '—'}`,
    `风险分 ${r.score}/100 → ${r.verdict}｜非运行时命中(不计分): ${r.non_runtime_findings}`]
  if (!r.findings.length) L.push('无运行时命中。')
  for (const f of r.findings.slice(0, 25)) {
    L.push(`- [${f.level}] ${f.rule} ${f.desc} — ${f.file}:${f.line}`)
    L.push(`    ${f.snippet.slice(0, 120)}`)
  }
  if (r.findings.length > 25) L.push(`… 另有 ${r.findings.length - 25} 条`)
  return L.join('\n')
}

export function apply(ctx) {
  ctx.inject(['commands'], (commandCtx) => {
    commandCtx.commands.register({
      name: 'audit',
      description: '审计一个 DSH 插件目录的安全性：/audit <pluginDir>（不填则用当前工作目录）',
      input: { hint: '<pluginDir>' },
      handler: ({ rawInput }) => {
        const dir = (typeof rawInput === 'string' && rawInput.trim()) ? rawInput.trim() : process.cwd()
        try {
          if (!existsSync(dir)) return { kind: 'error', text: `路径不存在: ${dir}` }
          return { kind: 'success', text: formatReport(auditDir(dir)) }
        } catch (e) {
          return { kind: 'error', text: `audit 失败: ${e && e.message ? e.message : String(e)}` }
        }
      },
    })
  })
}
