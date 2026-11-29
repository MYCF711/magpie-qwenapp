#!/usr/bin/env node
// 单进程、显式 live 的短信登录验收。默认只打印帮助，不读取手机号或启动网络。
import http from "node:http"
import { randomBytes } from "node:crypto"
import { spawn, spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { resolve } from "node:path"
import { fileURLToPath } from "node:url"

const OTP_TIMEOUT_MS = 10 * 60_000
const OTP_BODY_LIMIT = 1024
const CHAT_MARKER = "QWEN_SMS_LIVE_OK"
const CHAT_QUOTA_MARKER = "今日体验额度已达上限"
const MAGPIE_SAVE_TIMEOUT_MS = 30_000

const USAGE = `Qianwen SMS live login (explicit opt-in)

Usage:
  QIANWEN_LIVE=1 QIANWEN_MOBILE='<mobile>' node scripts/sms-live-login.mjs

The script listens on 127.0.0.1 and prints:
  OTP_PORT=<random-port>
  OTP_ENDPOINT=http://127.0.0.1:<port>/<random-control-token>

After SMS_SEND=accepted, submit the current six-digit OTP with hidden input:
  OTP_ENDPOINT='<printed-endpoint>'
  read -rsp 'OTP: ' QWEN_OTP; echo
  printf '{"otp":"%s"}' "$QWEN_OTP" | curl -sS -X POST "$OTP_ENDPOINT" -H 'Content-Type: application/json' --data-binary @-
  unset QWEN_OTP

The listener accepts only the exact Host/local Origin and control-token path.
Body limit: 1024 bytes. Total OTP wait: 10 minutes. One send and one OTP submission only.
No mobile, OTP, Cookie, credential key, or response content is printed or written.
After native verification, one qwen4-max chat checks ${CHAT_MARKER} and prints only status/marker/usage.
Set QIANWEN_SAVE=1 to save the verified credential to the main magpie before chat.
The credential goes only to magpie.com plugin login qwenapp 2 stdin, never argv/files/logs.`

function printTo(output, line) {
  if (typeof output === "function") output(line)
  else if (output && typeof output.log === "function") output.log(line)
  else process.stdout.write(`${line}\n`)
}

function httpError(status, code) {
  const error = new Error(code)
  error.status = status
  error.code = code
  return error
}

function safeCode(value, fallback = "internal_error") {
  const code = String(value || fallback).toLowerCase().replace(/[^a-z0-9_.-]/g, "_").slice(0, 80)
  return code || fallback
}

function safeStatus(value) {
  const number = Number(value)
  return Number.isInteger(number) && number >= 100 && number <= 599 ? number : 0
}

function staticJson(res, status, value) {
  if (res.writableEnded || res.destroyed) return
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  })
  res.end(JSON.stringify(value))
}

function collectInfoKeys(payload) {
  const paths = new Set()
  const root = payload?.data ?? payload?.content?.data
  function walk(value, path, depth) {
    if (!value || typeof value !== "object" || depth > 8 || paths.size >= 256) return
    if (Array.isArray(value)) {
      for (const item of value.slice(0, 4)) walk(item, `${path}[]`, depth + 1)
      return
    }
    for (const key of Object.keys(value).sort()) {
      if (!/^[A-Za-z0-9_-]{1,80}$/.test(key)) continue
      const next = `${path}.${key}`
      paths.add(next)
      walk(value[key], next, depth + 1)
    }
  }
  walk(root, "data", 0)
  return [...paths].sort().join(",") || "none"
}

function setCookieNames(headers) {
  let lines = []
  if (typeof headers?.getSetCookie === "function") lines = headers.getSetCookie()
  if (!lines.length) {
    const raw = headers?.get?.("set-cookie")
    if (raw) lines = raw.split(/,(?=\s*[!#$%&'*+.^_`|~0-9A-Za-z-]+=[^;]*)/g)
  }
  const names = new Set()
  for (const line of lines) {
    const name = String(line).split(";", 1)[0].split("=", 1)[0].trim()
    if (/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) names.add(name)
  }
  return [...names].sort().join(",") || "none"
}

function nativeMissingFields(message) {
  const text = String(message || "")
  return ["serviceTicket", "kpsWg", "uId", "nickname"].filter((field) => new RegExp(`\\b${field}\\b`).test(text))
}

async function defaultResolveMagpie() {
  const lookup = process.platform === "win32" ? "where.exe" : "which"
  const result = spawnSync(lookup, ["magpie.com"], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 5_000,
    env: Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("QIANWEN_") && key !== "QWEN_OTP")),
  })
  if (result.error || result.status !== 0) throw httpError(404, "magpie_not_found")
  const executable = String(result.stdout || "").split(/\r\n|\r|\n/).map((line) => line.trim()).find((line) => /magpie\.com$/i.test(line) && existsSync(line))
  if (!executable) throw httpError(404, "magpie_not_found")
  return executable
}

async function saveCredentialToMagpie({ credential, output, resolveExecutable = defaultResolveMagpie, spawnImpl = spawn }) {
  let child = null
  try {
    const executable = await resolveExecutable()
    const env = { ...process.env }
    for (const key of Object.keys(env)) if (key.startsWith("QIANWEN_") || key === "QWEN_OTP") delete env[key]
    child = spawnImpl(executable, ["plugin", "login", "qwenapp", "2"], {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      timeout: MAGPIE_SAVE_TIMEOUT_MS,
      env,
    })
    return await new Promise((resolveSave) => {
      let settled = false
      let timedOut = false
      let timer = null
      let forceTimer = null
      let capturedOut = ""
      let capturedErr = ""
      const capture = (current, chunk) => current.length >= 4096 ? current : (current + String(chunk)).slice(0, 4096)
      child.stdout?.on("data", (chunk) => { capturedOut = capture(capturedOut, chunk) })
      child.stderr?.on("data", (chunk) => { capturedErr = capture(capturedErr, chunk) })
      const finish = (ok, code) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        clearTimeout(forceTimer)
        capturedOut = ""
        capturedErr = ""
        if (!ok && child && child.exitCode === null && !child.killed) { try { child.kill("SIGTERM") } catch {} }
        printTo(output, ok ? "MAGPIE_SAVE=ok" : `MAGPIE_SAVE=failed code=${safeCode(code, "save_failed")}`)
        resolveSave(ok)
      }
      child.once("error", (error) => finish(false, error?.code || "spawn_failed"))
      child.once("close", (code, signal) => {
        if (timedOut) finish(false, "save_timeout")
        else finish(code === 0, code === 0 ? "" : signal ? `signal_${signal}` : `exit_${code}`)
      })
      child.stdin?.once("error", (error) => finish(false, error?.code || "stdin_failed"))
      timer = setTimeout(() => {
        timedOut = true
        try { child.kill("SIGTERM") } catch {}
        forceTimer = setTimeout(() => {
          try { child.kill("SIGKILL") } catch {}
          finish(false, "save_timeout")
        }, 2_000)
      }, MAGPIE_SAVE_TIMEOUT_MS)
      child.stdin.end(`${credential}\n`)
    })
  } catch (error) {
    if (child && child.exitCode === null) { try { child.kill("SIGTERM") } catch {} }
    printTo(output, `MAGPIE_SAVE=failed code=${safeCode(error?.code, "save_failed")}`)
    return false
  }
}

async function boundedBody(req, limit) {
  const declared = Number(req.headers["content-length"] || 0)
  if (declared > limit) {
    req.resume()
    throw httpError(413, "body_too_large")
  }
  return new Promise((resolveBody, rejectBody) => {
    const chunks = []
    let bytes = 0
    let tooLarge = false
    req.on("data", (chunk) => {
      bytes += chunk.length
      if (bytes > limit) {
        tooLarge = true
        chunks.length = 0
        return
      }
      if (!tooLarge) chunks.push(chunk)
    })
    req.on("end", () => {
      if (tooLarge) rejectBody(httpError(413, "body_too_large"))
      else resolveBody(Buffer.concat(chunks).toString("utf8"))
    })
    req.on("error", () => rejectBody(httpError(400, "body_read_failed")))
    req.on("aborted", () => rejectBody(httpError(400, "body_aborted")))
  })
}

/** 仅 loopback 的短期 OTP 接收器；token 只在 endpoint 中返回，绝不记录请求体。 */
export async function createOtpReceiver({ timeoutMs = OTP_TIMEOUT_MS, maxBodyBytes = OTP_BODY_LIMIT } = {}) {
  const controlToken = randomBytes(24).toString("base64url")
  const sockets = new Set()
  let pending = null
  let accepted = false
  let closed = false
  let closePromise = null

  const server = http.createServer(async (req, res) => {
    try {
      if (closed) throw httpError(503, "listener_closed")
      const address = server.address()
      const expectedHost = `127.0.0.1:${address.port}`
      if (req.headers.host !== expectedHost) throw httpError(403, "host_forbidden")
      const origin = req.headers.origin
      if (origin !== undefined && origin !== `http://${expectedHost}`) throw httpError(403, "origin_forbidden")
      if (req.method !== "POST") throw httpError(405, "method_not_allowed")
      if (req.url !== `/${controlToken}`) throw httpError(404, "not_found")
      const contentType = String(req.headers["content-type"] || "").split(";", 1)[0].trim().toLowerCase()
      if (!new Set(["application/json", "application/x-www-form-urlencoded"]).has(contentType)) {
        throw httpError(415, "content_type_not_allowed")
      }
      const text = await boundedBody(req, maxBodyBytes)
      let otp
      try {
        if (contentType === "application/json") {
          const value = JSON.parse(text)
          if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("shape")
          otp = value.otp ?? value.sms_code
        } else {
          otp = new URLSearchParams(text).get("otp") || new URLSearchParams(text).get("sms_code")
        }
      } catch { throw httpError(400, "invalid_json") }
      if (!/^\d{6}$/.test(String(otp || ""))) throw httpError(400, "invalid_otp")
      if (accepted || !pending) throw httpError(409, "otp_not_expected")
      const current = pending
      pending = null
      accepted = true
      staticJson(res, 200, { accepted: true })
      current.resolve(String(otp))
    } catch (error) {
      const status = safeStatus(error?.status) || 400
      staticJson(res, status, { error: safeCode(error?.code, "bad_request") })
    }
  })
  server.requestTimeout = 10_000
  server.headersTimeout = 5_000
  server.keepAliveTimeout = 1_000
  server.on("connection", (socket) => {
    sockets.add(socket)
    socket.on("close", () => sockets.delete(socket))
  })

  await new Promise((resolveListen, rejectListen) => {
    server.once("error", rejectListen)
    server.listen(0, "127.0.0.1", () => {
      server.off("error", rejectListen)
      resolveListen()
    })
  })
  const port = server.address().port
  const origin = `http://127.0.0.1:${port}`
  const endpoint = `${origin}/${controlToken}`
  const deadline = Date.now() + timeoutMs

  async function close() {
    if (closePromise) return closePromise
    closed = true
    clearTimeout(deadlineTimer)
    if (pending) {
      const current = pending
      pending = null
      current.reject(httpError(503, "listener_closed"))
    }
    closePromise = new Promise((resolveClose) => {
      if (!server.listening) { resolveClose(); return }
      server.close(() => resolveClose())
      for (const socket of sockets) socket.destroy()
    })
    return closePromise
  }

  function waitForOtp() {
    if (closed) return Promise.reject(httpError(503, "listener_closed"))
    if (accepted) return Promise.reject(httpError(409, "otp_already_accepted"))
    if (pending) return Promise.reject(httpError(409, "otp_wait_exists"))
    const remaining = deadline - Date.now()
    if (remaining <= 0) return Promise.reject(httpError(504, "OTP_TIMEOUT"))
    return new Promise((resolveOtp, rejectOtp) => {
      const timer = setTimeout(() => {
        pending = null
        rejectOtp(httpError(504, "OTP_TIMEOUT"))
      }, remaining)
      pending = {
        resolve(value) { clearTimeout(timer); resolveOtp(value) },
        reject(error) { clearTimeout(timer); rejectOtp(error) },
      }
    })
  }

  const deadlineTimer = setTimeout(() => {
    if (pending) {
      const current = pending
      pending = null
      current.reject(httpError(504, "OTP_TIMEOUT"))
    }
    void close()
  }, timeoutMs)

  return { port, origin, endpoint, waitForOtp, close }
}

async function chatThroughLoader({ pluginFactory, auth, output }) {
  const plugin = await pluginFactory()
  const loader = await plugin.auth.loader(async () => auth)
  if (typeof loader?.fetch !== "function" || !loader.baseURL) throw httpError(500, "loader_unavailable")
  const response = await loader.fetch(`${loader.baseURL}/chat/completions`, {
    method: "POST",
    headers: {
      ...(loader.headers || {}),
      "content-type": "application/json",
      accept: "application/json",
    },
    body: JSON.stringify({
      model: "qwen4-max",
      messages: [{ role: "user", content: `Reply with exactly: ${CHAT_MARKER}` }],
      stream: false,
    }),
  })
  let payload = {}
  try { payload = await response.json() } catch {}
  const content = payload?.choices?.[0]?.message?.content
  const quota = (typeof content === "string" && content.includes(CHAT_QUOTA_MARKER)) || JSON.stringify(payload).includes(CHAT_QUOTA_MARKER)
  if (quota) {
    printTo(output, `CHAT_STATUS=${response.status}`)
    printTo(output, "CHAT_QUOTA=limited")
    return "quota"
  }
  if (!response.ok || payload?.error) {
    const status = safeStatus(payload?.error?.status || response.status) || 502
    const code = safeCode(payload?.error?.code, "upstream_error")
    // 插件已把“额度已达上限”从正文改为 429 rate_limited；这同样证明登录与原生路由到达了上游。
    if (status === 429 && code === "rate_limited") {
      printTo(output, `CHAT_STATUS=${status}`)
      printTo(output, "CHAT_QUOTA=limited")
      return "quota"
    }
    printTo(output, `CHAT_ERROR status=${status} code=${code}`)
    return "failed"
  }
  const marker = typeof content === "string" && content.includes(CHAT_MARKER)
  printTo(output, `CHAT_STATUS=${response.status}`)
  printTo(output, `CHAT_MARKER=${marker ? "matched" : "missing"}`)
  const usage = payload?.usage && typeof payload.usage === "object" ? payload.usage : {}
  for (const key of ["prompt_tokens", "completion_tokens", "total_tokens"]) {
    const value = Number(usage[key])
    printTo(output, `USAGE ${key}=${Number.isFinite(value) && value >= 0 ? value : "unknown"}`)
  }
  return marker ? "matched" : "failed"
}

/** 依赖可注入以便完全合成测试；生产默认只使用现有 SMS method 与宿主 loader。 */
export async function runLiveLogin(options = {}) {
  const output = options.output || console
  const live = options.live ?? process.env.QIANWEN_LIVE
  if (live !== "1") {
    printTo(output, USAGE)
    return 0
  }

  let receiver = null
  let inputs = null
  let auth = null
  let stage = "init"
  let resultCode = 1
  try {
    const [{ createSmsLoginMethod }, { normalizeMobile, ACCOUNT_INFO_URL, SMS_LOGIN_PATH }, { QwenAppAuthPlugin }, { readBounded }] = await Promise.all([
      import("../src/sms-login.mjs"),
      import("../src/sms-protocol.mjs"),
      import("../index.mjs"),
      import("../src/errors.mjs"),
    ])
    const rawMobile = options.mobile ?? process.env.QIANWEN_MOBILE ?? ""
    const mobile = normalizeMobile(rawMobile)
    if (!mobile) {
      printTo(output, "ERROR stage=mobile status=400 code=invalid_mobile")
      return 1
    }

    receiver = await createOtpReceiver({ timeoutMs: options.timeoutMs || OTP_TIMEOUT_MS })
    printTo(output, `OTP_PORT=${receiver.port}`)
    printTo(output, `OTP_ENDPOINT=${receiver.endpoint}`)
    const baseFetch = options.fetchImpl || globalThis.fetch
    const diagnosticFetch = async (input, init) => {
      const response = await baseFetch(input, init)
      const url = new URL(String(input))
      if (url.href === ACCOUNT_INFO_URL) {
        let keys = "unavailable"
        try {
          const text = await readBounded(response.clone(), { limit: 1024 * 1024, totalMs: 15_000 })
          keys = collectInfoKeys(JSON.parse(text))
        } catch {}
        printTo(output, `INFO_KEYS=${keys}`)
      } else if (url.origin === "https://passport.qianwen.com" && url.pathname === SMS_LOGIN_PATH) {
        printTo(output, `LOGIN_COOKIE_NAMES=${setCookieNames(response.headers)}`)
      }
      return response
    }
    const method = createSmsLoginMethod({ fetchImpl: diagnosticFetch })
    const initial = await method.ask({})
    if (initial?.key !== "mobile") {
      printTo(output, "ERROR stage=mobile status=500 code=invalid_state")
      return 1
    }

    stage = "send"
    inputs = { mobile }
    const sent = await method.ask(inputs)
    if (sent?.key !== "sms_code") {
      printTo(output, "ERROR stage=send status=400 code=send_rejected")
      return 1
    }
    printTo(output, "SMS_SEND=accepted")

    stage = "otp"
    const otp = await receiver.waitForOtp()
    printTo(output, "OTP_RECEIVED=1")
    stage = "verify"
    inputs = { mobile, sms_code: otp }
    const verified = await method.ask(inputs)
    inputs.sms_code = ""
    if (verified?.key === "sms_code") {
      printTo(output, "ERROR stage=verify status=400 code=verification_rejected")
      return 1
    }
    if (verified !== null) {
      printTo(output, "ERROR stage=verify status=500 code=invalid_state")
      return 1
    }

    stage = "authorize"
    const authorized = await method.authorize({})
    if (authorized?.type !== "success" || !authorized.key) {
      const missing = nativeMissingFields(authorized?.error)
      if (missing.length) printTo(output, `NATIVE_MISSING=${missing.join(",")}`)
      printTo(output, "ERROR stage=authorize status=400 code=native_credential_incomplete")
      return 1
    }
    auth = { type: "api", key: authorized.key, metadata: authorized.metadata }
    printTo(output, "AUTH_NATIVE=accepted")

    const shouldSave = options.save ?? (process.env.QIANWEN_SAVE === "1")
    if (shouldSave) {
      stage = "save"
      const saved = await saveCredentialToMagpie({
        credential: auth.key,
        output,
        resolveExecutable: options.resolveMagpie || defaultResolveMagpie,
        spawnImpl: options.spawnImpl || spawn,
      })
      if (!saved) return 1
    } else {
      printTo(output, "MAGPIE_SAVE=skipped")
    }

    stage = "chat"
    const chatResult = await chatThroughLoader({ pluginFactory: options.pluginFactory || QwenAppAuthPlugin, auth, output })
    if (chatResult === "quota") {
      printTo(output, "RESULT=login_ok_chat_quota")
      resultCode = 0
      return resultCode
    }
    if (chatResult !== "matched") return 1
    printTo(output, "RESULT=ok")
    resultCode = 0
    return resultCode
  } catch (error) {
    const timeout = error?.code === "OTP_TIMEOUT"
    const status = timeout ? 504 : safeStatus(error?.status)
    const code = timeout ? "upstream_timeout" : safeCode(error?.code)
    printTo(output, `ERROR stage=${stage} status=${status || "unknown"} code=${code}`)
    return 1
  } finally {
    if (inputs) {
      inputs.mobile = ""
      inputs.sms_code = ""
    }
    auth = null
    if (options.mobile === undefined) delete process.env.QIANWEN_MOBILE
    if (receiver) await receiver.close()
    printTo(output, "CLEANUP=done")
  }
}

const direct = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (direct) {
  try { process.exitCode = await runLiveLogin() }
  catch { process.exitCode = 1 }
}
