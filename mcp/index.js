#!/usr/bin/env node
/**
 * conduit-mcp —— 把 Conduit 的能力暴露成 MCP 工具。
 *
 * 为什么要这一层：Conduit 是个命令行工具，模型要先"知道"它存在、还要知道
 * 什么时候该用它。写进规则文件只能解决"知道"，仍然要靠模型主动想起来去敲命令。
 * 一旦它变成 MCP 工具，工具描述就进了模型的工具表 —— 需要 SYSTEM 权限的那一刻，
 * 工具本身就在候选里，不需要任何人提醒。
 *
 * 传输：stdio，按行分隔的 JSON-RPC 2.0（MCP 2024-11-05）。
 * 依赖：无。只用 node 内置模块，任何装了 node 的宿主都能跑。
 */

'use strict'

const { spawn } = require('node:child_process')
const path = require('node:path')
const os = require('node:os')
const fs = require('node:fs')

const PROTOCOL_VERSION = '2024-11-05'
const SERVER_INFO = { name: 'conduit', version: require('./package.json').version }

/** Conduit 可执行文件：优先环境变量，其次按已知位置探测。 */
function resolveConduit() {
  const candidates = [
    process.env.CONDUIT_EXE,
    'D:/compile/Conduit/target/release/Conduit.exe',  // 开发构建（当前主用）
    'C:\\ProgramData\\Conduit\\Conduit.exe',          // 服务部署副本（构建缺失时兜底）
  ].filter(Boolean)
  for (const c of candidates) {
    try {
      if (fs.statSync(c).isFile()) return c
    } catch {}
  }
  return null
}

const CONDUIT = resolveConduit()

/**
 * 本次 MCP 进程（约等于一个 agent 会话）的会话标签。
 *
 * 服务端用它把待确认队列按会话分开：同账户下两个 agent 各自造的单子，
 * `deny --all-mine` 不会互相清掉。它只是软隔离 —— 同账户可以伪造标签，
 * 真正的越权防线是 SID 与管理员身份。
 *
 * 默认每个 MCP 进程生成一个：MCP 随会话起停，天然一一对应。
 * 环境变量给了就用它，便于排障时把同一会话的几路进程串起来。
 */
function sessionTag() {
  const sanitize = (s) => String(s || '').replace(/[^A-Za-z0-9._-]/g, '').slice(0, 64)
  const configured = sanitize(process.env.CONDUIT_SESSION)
  if (configured) return configured
  return sanitize(`mcp-${process.pid}-${Math.random().toString(36).slice(2, 8)}`)
}

const SESSION = sessionTag()

/** 跑一次 Conduit，收集输出。 */
function runCONDUIT(argv, timeoutMs = 120000) {
  return new Promise((resolve) => {
    if (!CONDUIT) {
      resolve({
        ok: false,
        code: -1,
        stdout: '',
        stderr:
          '找不到 Conduit.exe。请先安装（Conduit install），或设置环境变量 CONDUIT_EXE 指向它。',
      })
      return
    }
    const child = spawn(CONDUIT, argv, {
      windowsHide: true,
      env: { ...process.env, CONDUIT_SESSION: SESSION },
    })
    let stdout = ''
    let stderr = ''
    let settled = false
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true
        try {
          child.kill()
        } catch {}
        resolve({ ok: false, code: -1, stdout, stderr: stderr + '\n[CONDUIT-mcp] 超时，已终止' })
      }
    }, timeoutMs)
    child.stdout.on('data', (d) => (stdout += d.toString('utf8')))
    child.stderr.on('data', (d) => (stderr += d.toString('utf8')))
    child.on('error', (e) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({ ok: false, code: -1, stdout, stderr: stderr + String(e && e.message) })
    })
    child.on('close', (code) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({ ok: code === 0, code: code ?? -1, stdout, stderr })
    })
  })
}

/** 统一成 MCP 的 content 结果。 */
function asText(res) {
  const parts = []
  if (res.stdout.trim()) parts.push(res.stdout.trimEnd())
  if (res.stderr.trim()) parts.push('[stderr]\n' + res.stderr.trimEnd())
  if (!parts.length) parts.push(res.ok ? '(无输出)' : '[失败] 退出码 ' + res.code)
  return { content: [{ type: 'text', text: parts.join('\n') }], isError: !res.ok }
}

const TOOLS = [
  {
    name: 'conduit_exec',
    description:
      '以 LocalSystem（SYSTEM）身份执行一条命令，不需要 UAC 弹窗。' +
      '适用于必须提权才能完成的操作：Windows 服务注册/启停、注册表 HKLM 写入、驱动与设备、' +
      '防火墙规则、磁盘/分区（diskpart）、系统目录写入、读取受保护目录、修改其他用户的配置。' +
      '普通文件读写或用户级命令不要用这个 —— 请直接用宿主自带的终端工具，' +
      '因为经中继执行会多一层跳转，且结果只有退出码与合并输出。' +
      'argv 模式不经过 shell，参数必须逐个传入，不要拼成一整条带管道的字符串。',
    inputSchema: {
      type: 'object',
      properties: {
        program: {
          type: 'string',
          description: '程序名（在 PATH 中查找）或绝对路径，例如 "sc.exe"、"diskpart.exe"、"D:\\\\tools\\\\x.exe"',
        },
        args: {
          type: 'array',
          items: { type: 'string' },
          description: '参数数组，逐项传入，例如 ["query","Spooler"]。不要写 shell 语法。',
        },
        cwd: { type: 'string', description: '工作目录（可选）' },
        timeout_ms: { type: 'number', description: '超时毫秒，默认 120000' },
      },
      required: ['program'],
    },
  },
  {
    name: 'conduit_exec_as_user',
    description:
      '以当前登录用户身份执行命令（不是 SYSTEM），在本地直接运行。' +
      '适用于 SYSTEM 身份会被明确拒绝或行为不对的程序：WSL（wsl.exe 拒绝 SYSTEM）、' +
      '依赖用户 profile 与用户环境变量的程序、需要访问用户目录/凭据的工具。' +
      '注意：需要提权的操作在这里会失败（os error 740），那些请改用 conduit_exec。',
    inputSchema: {
      type: 'object',
      properties: {
        program: { type: 'string', description: '程序名或绝对路径' },
        args: { type: 'array', items: { type: 'string' }, description: '参数数组' },
        cwd: { type: 'string', description: '工作目录（可选）' },
      },
      required: ['program'],
    },
  },
  {
    name: 'conduit_explain',
    description:
      '只做策略判定、不执行任何东西，返回完整判定链与最终决策（allow/confirm/deny）。' +
      '在执行一个可能有风险或可能被策略拦下的命令之前调用它，就能知道会不会被拒、' +
      '被哪条规则拒、以及是哪一层决定的。用来避免"试一次看报错"的来回。',
    inputSchema: {
      type: 'object',
      properties: {
        program: { type: 'string', description: '程序名或绝对路径' },
        args: { type: 'array', items: { type: 'string' }, description: '参数数组' },
        cwd: { type: 'string' },
        json: { type: 'boolean', description: '返回结构化 JSON（默认文本）' },
      },
      required: ['program'],
    },
  },
  {
    name: 'conduit_log',
    description:
      '查询 Conduit 的执行审计流（谁、在哪台机、以什么身份、执行了什么、退出码、命中的策略规则）。' +
      '用于事后核对"刚才那条提权命令到底跑了没有、结果如何"，或排查策略为什么放行/拒绝。',
    inputSchema: {
      type: 'object',
      properties: {
        since: { type: 'string', description: '时间窗，例如 "1h"、"30m"、"2d"' },
        type: { type: 'string', description: '事件类型过滤，例如 "command_audit"、"policy_decision"' },
        caller: { type: 'string', description: '调用者过滤，例如 "Administrator"' },
        limit: { type: 'number', description: '最多返回条数，默认 50' },
        json: { type: 'boolean', description: '原样输出 JSON 行（默认人类可读）' },
      },
      required: [],
    },
  },
  {
    name: 'conduit_job',
    description:
      '查看/等待/终止 Conduit 的后台作业。用于跑超过 10 分钟的命令（大编译、大复制、磁盘压缩）：' +
      '先用 conduit_exec 配合 background 启动，再用本工具等待或取输出。' +
      '不传 id 时列出全部作业。',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: '作业 ID；留空则列出全部' },
        wait: { type: 'boolean', description: '阻塞到作业结束' },
        kill: { type: 'boolean', description: '终止该作业' },
        timeout_ms: { type: 'number', description: '等待超时毫秒，默认 60000' },
      },
      required: [],
    },
  },
]

async function callTool(name, a) {
  a = a || {}
  switch (name) {
    case 'conduit_exec': {
      if (!a.program) throw new Error('缺少 program')
      const argv = ['exec', '--json', '--', String(a.program), ...(a.args || []).map(String)]
      if (a.cwd) argv.splice(2, 0, '--cwd', String(a.cwd))
      if (a.timeout_ms) argv.splice(2, 0, '--timeout', String(a.timeout_ms))
      const res = await runCONDUIT(argv, (a.timeout_ms || 120000) + 15000)
      // --json 输出的是一整段 JSON，取出其中的 stdout/stderr 更好读
      try {
        const j = JSON.parse(res.stdout)
        return {
          content: [
            {
              type: 'text',
              text:
                (j.stdout || '') +
                (j.stderr ? '\n[stderr]\n' + j.stderr : '') +
                `\n[exit=${j.exit_code} decision=${j.decision || '?'} rule=${j.rule_id || '?'}` +
                (j.timed_out ? ' TIMEOUT' : '') +
                ']',
            },
          ],
          isError: !j.ok,
        }
      } catch {
        return asText(res)
      }
    }
    case 'conduit_exec_as_user': {
      if (!a.program) throw new Error('缺少 program')
      const argv = ['exec', '--as-user', '--', String(a.program), ...(a.args || []).map(String)]
      if (a.cwd) argv.splice(2, 0, '--cwd', String(a.cwd))
      return asText(await runCONDUIT(argv, 150000))
    }
    case 'conduit_explain': {
      if (!a.program) throw new Error('缺少 program')
      const argv = ['explain', '--', String(a.program), ...(a.args || []).map(String)]
      if (a.cwd) argv.splice(2, 0, '--cwd', String(a.cwd))
      if (a.json) argv.splice(1, 0, '--json')
      return asText(await runCONDUIT(argv, 30000))
    }
    case 'conduit_log': {
      const argv = ['log']
      if (a.since) argv.push('--since', String(a.since))
      if (a.type) argv.push('--type', String(a.type))
      if (a.caller) argv.push('--caller', String(a.caller))
      argv.push('--limit', String(a.limit || 50))
      if (a.json) argv.push('--json')
      return asText(await runCONDUIT(argv, 30000))
    }
    case 'conduit_job': {
      const argv = ['job']
      if (a.id) argv.push(String(a.id))
      if (a.wait) argv.push('--wait')
      if (a.kill) argv.push('--kill')
      if (a.timeout_ms) argv.push('--timeout', String(a.timeout_ms))
      return asText(await runCONDUIT(argv, (a.timeout_ms || 60000) + 10000))
    }
    default:
      throw new Error(`未知工具: ${name}`)
  }
}

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n')
}

function reply(id, result) {
  send({ jsonrpc: '2.0', id, result })
}

function replyError(id, code, message) {
  send({ jsonrpc: '2.0', id, error: { code, message } })
}

let buf = ''
process.stdin.setEncoding('utf8')
// 未完成的请求数。stdin 关闭后不能立刻退出：工具调用是异步的（要 spawn 子进程），
// 管道输入结束时它们还在跑，直接 exit 会把响应吞掉 —— MCP 客户端只能看到空结果。
let pending = 0
let inputEnded = false
const maybeExit = () => {
  if (inputEnded && pending === 0) process.exit(0)
}

process.stdin.on('data', (chunk) => {
  buf += chunk
  let idx
  while ((idx = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, idx).trim()
    buf = buf.slice(idx + 1)
    if (!line) continue
    let msg
    try {
      msg = JSON.parse(line)
    } catch {
      continue
    }
    pending += 1
    handle(msg)
      .catch((e) => {
        if (msg && msg.id !== undefined) replyError(msg.id, -32603, String(e && e.message))
      })
      .finally(() => {
        pending -= 1
        maybeExit()
      })
  }
})

process.stdin.on('end', () => {
  inputEnded = true
  maybeExit()
})

async function handle(msg) {
  const { id, method, params } = msg || {}
  if (method === 'initialize') {
    reply(id, {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO,
    })
    return
  }
  if (method === 'notifications/initialized' || method === 'notifications/cancelled') return
  if (method === 'ping') {
    reply(id, {})
    return
  }
  if (method === 'tools/list') {
    reply(id, { tools: TOOLS })
    return
  }
  if (method === 'tools/call') {
    const name = params && params.name
    try {
      const result = await callTool(name, params && params.arguments)
      reply(id, result)
    } catch (e) {
      reply(id, {
        content: [{ type: 'text', text: String(e && e.message) }],
        isError: true,
      })
    }
    return
  }
  if (id !== undefined) replyError(id, -32601, `未实现的方法: ${method}`)
}

