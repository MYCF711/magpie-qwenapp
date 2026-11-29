import test from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { spawnSync } from "node:child_process"
import http from "node:http"
import { EventEmitter } from "node:events"
import { Writable } from "node:stream"
import { fileURLToPath } from "node:url"
import { resolve } from "node:path"
import { createOtpReceiver, runLiveLogin } from "../scripts/sms-live-login.mjs"
import { LOGIN_PAGE_URL, SEND_SMS_PATH, SMS_LOGIN_PATH, ACCOUNT_INFO_URL } from "../src/sms-protocol.mjs"

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)))
const SCRIPT = resolve(ROOT, "scripts", "sms-live-login.mjs")
const MOBILE = "19900000000"
const OTP = ["654", "321"].join("")
const MARKER = "QWEN_SMS_LIVE_OK"
const fixture = (name) => readFileSync(new URL(`../reference/fixtures/${name}`, import.meta.url), "utf8")
const jsonFixture = (name) => JSON.parse(fixture(name))

function localRequest(url, { method = "POST", headers = {}, body = "" } = {}) {
  return new Promise((resolveRequest, rejectRequest) => {
    const target = new URL(url)
    const req = http.request({
      hostname: "127.0.0.1",
      port: target.port,
      path: `${target.pathname}${target.search}`,
      method,
      headers: { host: target.host, ...headers },
    }, (res) => {
      const chunks = []
      res.on("data", (chunk) => chunks.push(chunk))
      res.on("end", () => resolveRequest({ status: res.statusCode, text: Buffer.concat(chunks).toString("utf8") }))
    })
    req.on("error", rejectRequest)
    req.setTimeout(2_000, () => req.destroy(new Error("local request timeout")))
    if (body) req.write(body)
    req.end()
  })
}

function smsFetchMock({ infoPayload = null } = {}) {
  const calls = []
  return {
    calls,
    async fetch(input, init = {}) {
      const url = new URL(String(input))
      calls.push({ url, init })
      if (url.href === LOGIN_PAGE_URL) {
        const headers = new Headers({ "content-type": "text/html" })
        headers.append("set-cookie", "XSRF-TOKEN=synthetic-cookie-xsrf; Path=/havanaone; HttpOnly")
        headers.append("set-cookie", "_samesite_flag_=synthetic-flag; Domain=.qianwen.com; Path=/; Secure")
        return new Response(fixture("login-page.html"), { headers })
      }
      if (url.pathname === SEND_SMS_PATH) return new Response(JSON.stringify(jsonFixture("login-send-success.json")), { headers: { "content-type": "application/json" } })
      if (url.pathname === SMS_LOGIN_PATH) {
        const headers = new Headers({ "content-type": "application/json" })
        headers.append("set-cookie", "tongyi_sso_ticket=synthetic-cookie-ticket; Domain=.qianwen.com; Path=/; HttpOnly")
        headers.append("set-cookie", "tongyi_sso_ticket_hash=synthetic-ticket-hash; Domain=.qianwen.com; Path=/; HttpOnly")
        headers.append("set-cookie", "XSRF-TOKEN=synthetic-chat-xsrf; Domain=.qianwen.com; Path=/")
        return new Response(JSON.stringify(jsonFixture("login-verify-success.json")), { headers })
      }
      if (url.href === ACCOUNT_INFO_URL) return new Response(JSON.stringify(infoPayload || jsonFixture("login-info-with-kps.json")), { headers: { "content-type": "application/json" } })
      throw new Error("unexpected synthetic SMS URL")
    },
  }
}

function nativeChatResponse(content = MARKER) {
  const events = [
    { object: "ModelRequestProxy", choices: [{ index: 0, delta: { content, reasoning_content: "" }, finish_reason: "null" }] },
    { object: "ModelRequestProxy", choices: [{ index: 0, delta: { content: "", reasoning_content: "" }, finish_reason: "stop" }], usage: { prompt_tokens: 8, completion_tokens: 5, total_tokens: 13 } },
  ]
  return new Response(`${events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join("")}data:[DONE]\n\n`, { headers: { "content-type": "text/event-stream" } })
}

function fakeMagpieSpawn({ exitCode = 0, events = [] } = {}) {
  const calls = []
  function spawnImpl(executable, args, options) {
    events.push("save")
    const child = new EventEmitter()
    child.stdout = new EventEmitter()
    child.stderr = new EventEmitter()
    child.exitCode = null
    child.killed = false
    const call = { executable, args, options, stdin: "" }
    calls.push(call)
    child.stdin = new Writable({
      write(chunk, _encoding, callback) {
        call.stdin += chunk.toString("utf8")
        callback()
      },
    })
    child.kill = (signal) => {
      child.killed = true
      queueMicrotask(() => { child.exitCode = 1; child.emit("close", 1, signal) })
      return true
    }
    child.stdin.on("finish", () => {
      queueMicrotask(() => {
        child.stdout.emit("data", `synthetic host stdout ${call.stdin}`)
        child.stderr.emit("data", `synthetic host stderr ${MOBILE} ${OTP}`)
        child.exitCode = exitCode
        child.emit("close", exitCode, null)
      })
    })
    return child
  }
  return { spawnImpl, calls }
}

function outputCollector() {
  const lines = []
  let endpointResolve
  let sendResolve
  const endpoint = new Promise((resolveEndpoint) => { endpointResolve = resolveEndpoint })
  const sent = new Promise((resolveSent) => { sendResolve = resolveSent })
  return {
    lines,
    endpoint,
    sent,
    output: {
      log(line) {
        lines.push(line)
        if (line.startsWith("OTP_ENDPOINT=")) endpointResolve(line.slice("OTP_ENDPOINT=".length))
        if (line === "SMS_SEND=accepted") sendResolve()
      },
    },
  }
}

async function withDeadline(promise, label) {
  let timer
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${label} timeout`)), 5_000) }),
    ])
  } finally { clearTimeout(timer) }
}

test("sms-live-login 默认及非1 live值只打印帮助，不读手机号/不开端口", () => {
  for (const live of [undefined, "0", "true", "yes"]) {
    const env = { ...process.env }
    for (const key of Object.keys(env)) if (key.startsWith("QIANWEN_")) delete env[key]
    if (live !== undefined) env.QIANWEN_LIVE = live
    env.QIANWEN_MOBILE = MOBILE
    const result = spawnSync(process.execPath, [SCRIPT], { env, encoding: "utf8", timeout: 10_000, windowsHide: true })
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, /explicit opt-in/)
    assert.doesNotMatch(result.stdout, /OTP_PORT=\d|OTP_ENDPOINT=http:\/\/127\.0\.0\.1:\d|^SMS_SEND=accepted$/m)
    assert.ok(!result.stdout.includes(MOBILE))
  }
})

test("OTP receiver 固定Host/Origin/token路径、body上限与单次提交", async (t) => {
  const receiver = await createOtpReceiver({ timeoutMs: 2_000, maxBodyBytes: 64 })
  t.after(() => receiver.close())
  assert.ok(receiver.port > 0)
  assert.match(receiver.endpoint, /^http:\/\/127\.0\.0\.1:\d+\/[A-Za-z0-9_-]{32}$/)
  const waiting = receiver.waitForOtp()

  const wrongPath = await localRequest(`${receiver.origin}/wrong`, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) })
  assert.equal(wrongPath.status, 404)
  const wrongHost = await localRequest(receiver.endpoint, { headers: { host: "evil.invalid", "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) })
  assert.equal(wrongHost.status, 403)
  const wrongOrigin = await localRequest(receiver.endpoint, { headers: { origin: "https://evil.invalid", "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) })
  assert.equal(wrongOrigin.status, 403)
  const wrongType = await localRequest(receiver.endpoint, { headers: { "content-type": "text/plain" }, body: OTP })
  assert.equal(wrongType.status, 415)
  const oversized = await localRequest(receiver.endpoint, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: OTP, padding: "x".repeat(100) }) })
  assert.equal(oversized.status, 413)
  const invalid = await localRequest(receiver.endpoint, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: "123" }) })
  assert.equal(invalid.status, 400)

  const accepted = await localRequest(receiver.endpoint, {
    headers: { origin: receiver.origin, "content-type": "application/json" },
    body: JSON.stringify({ otp: OTP }),
  })
  assert.equal(accepted.status, 200)
  assert.equal(await waiting, OTP)
  await assert.rejects(() => receiver.waitForOtp(), (error) => error.code === "otp_already_accepted")
  assert.ok(!accepted.text.includes(OTP))
  const replay = await localRequest(receiver.endpoint, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) })
  assert.equal(replay.status, 409)
})

test("OTP receiver 到期拒绝并清理随机端口", async () => {
  const receiver = await createOtpReceiver({ timeoutMs: 30 })
  await assert.rejects(() => receiver.waitForOtp(), (error) => error.code === "OTP_TIMEOUT" && error.status === 504)
  await receiver.close()
  await assert.rejects(() => receiver.waitForOtp(), (error) => error.code === "listener_closed")
})

test("SMS live harness 全流程只发一次短信，经真实现有loader完成qwen4-max native marker/usage且输出脱敏", async (t) => {
  const sms = smsFetchMock()
  let saveCalls = 0
  const previousSave = process.env.QIANWEN_SAVE
  delete process.env.QIANWEN_SAVE
  t.after(() => { if (previousSave === undefined) delete process.env.QIANWEN_SAVE; else process.env.QIANWEN_SAVE = previousSave })
  const chatCalls = []
  const originalFetch = globalThis.fetch
  globalThis.fetch = async (input, init) => {
    chatCalls.push({ url: new URL(String(input)), init })
    return nativeChatResponse()
  }
  t.after(() => { globalThis.fetch = originalFetch })
  const collector = outputCollector()
  const running = runLiveLogin({
    live: "1",
    mobile: MOBILE,
    fetchImpl: sms.fetch,
    output: collector.output,
    timeoutMs: 5_000,
    resolveMagpie: async () => { saveCalls += 1; throw new Error("default must not resolve magpie") },
    spawnImpl: () => { saveCalls += 1; throw new Error("default must not spawn magpie") },
  })
  const endpoint = await withDeadline(collector.endpoint, "endpoint")
  await withDeadline(collector.sent, "send")
  assert.equal(sms.calls.filter((call) => call.url.pathname === SEND_SMS_PATH).length, 1)
  const submitted = await localRequest(endpoint, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) })
  assert.equal(submitted.status, 200)
  const code = await withDeadline(running, "full flow")
  assert.equal(code, 0, collector.lines.join("\n"))

  const text = collector.lines.join("\n")
  assert.match(text, /OTP_PORT=\d+/)
  assert.match(text, /SMS_SEND=accepted/)
  assert.match(text, /AUTH_NATIVE=accepted/)
  assert.match(text, /MAGPIE_SAVE=skipped/)
  assert.equal(saveCalls, 0)
  const infoKeys = collector.lines.find((line) => line.startsWith("INFO_KEYS="))
  assert.match(infoKeys, /data\.service_ticket/)
  assert.match(infoKeys, /data\.kps_wg/)
  assert.match(infoKeys, /data\.userId/)
  const cookieNames = collector.lines.find((line) => line.startsWith("LOGIN_COOKIE_NAMES="))
  assert.match(cookieNames, /tongyi_sso_ticket/)
  assert.match(cookieNames, /tongyi_sso_ticket_hash/)
  assert.match(cookieNames, /XSRF-TOKEN/)
  assert.doesNotMatch(cookieNames, /synthetic-cookie-ticket|synthetic-ticket-hash|synthetic-chat-xsrf/)
  assert.match(text, /CHAT_STATUS=200/)
  assert.match(text, /CHAT_MARKER=matched/)
  assert.match(text, /USAGE prompt_tokens=8/)
  assert.match(text, /USAGE completion_tokens=5/)
  assert.match(text, /USAGE total_tokens=13/)
  assert.match(text, /RESULT=ok/)
  assert.match(text, /CLEANUP=done/)
  for (const secret of [MOBILE, OTP, "synthetic-cookie-ticket", "synthetic-ticket-hash", "synthetic-service-ticket", "synthetic-kps-wg", "synthetic-sms-token", "synthetic-context-token"]) assert.ok(!text.includes(secret), secret)

  assert.equal(sms.calls.filter((call) => call.url.pathname === SEND_SMS_PATH).length, 1)
  assert.equal(sms.calls.filter((call) => call.url.pathname === SMS_LOGIN_PATH).length, 1)
  assert.equal(chatCalls.length, 1)
  assert.equal(chatCalls[0].url.origin, "https://chat2.qianwen.com")
  assert.equal(chatCalls[0].url.pathname, "/v1/chat/completions")
  const chatBody = JSON.parse(chatCalls[0].init.body)
  assert.equal(chatBody.model, "qwen4-max")
  assert.equal(chatBody.fr, "win")
  assert.match(chatBody.ext.raw_query, /QWEN_SMS_LIVE_OK/)
  const chatHeaders = new Headers(chatCalls[0].init.headers)
  assert.match(chatHeaders.get("cookie"), /synthetic-cookie-ticket/)
  assert.doesNotMatch(chatHeaders.get("cookie"), /synthetic-service-ticket|synthetic-kps-wg/)
  await assert.rejects(() => localRequest(endpoint, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) }))
})

test("SMS live harness INFO/COOKIE只输出名称，NATIVE_MISSING仅白名单且缺字段不进入chat/save", async () => {
  const infoPayload = {
    success: true,
    httpCode: 200,
    data: {
      debug: { mobile: MOBILE, otp: OTP, smsToken: "synthetic-info-secret" },
      list: [{ secret: "synthetic-array-secret" }],
    },
  }
  const sms = smsFetchMock({ infoPayload })
  const collector = outputCollector()
  const running = runLiveLogin({ live: "1", mobile: MOBILE, save: false, fetchImpl: sms.fetch, output: collector.output, timeoutMs: 5_000 })
  const endpoint = await withDeadline(collector.endpoint, "endpoint")
  await withDeadline(collector.sent, "send")
  await localRequest(endpoint, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) })
  assert.equal(await withDeadline(running, "missing native"), 1)
  const lines = collector.lines
  const text = lines.join("\n")
  const infoKeys = lines.find((line) => line.startsWith("INFO_KEYS="))
  assert.match(infoKeys, /data\.debug\.mobile/)
  assert.match(infoKeys, /data\.debug\.otp/)
  assert.match(infoKeys, /data\.debug\.smsToken/)
  assert.match(infoKeys, /data\.list\[\]\.secret/)
  assert.doesNotMatch(infoKeys, /19900000000|654321|synthetic-info-secret|synthetic-array-secret/)
  const cookieNames = lines.find((line) => line.startsWith("LOGIN_COOKIE_NAMES="))
  assert.match(cookieNames, /tongyi_sso_ticket/)
  assert.doesNotMatch(cookieNames, /synthetic-cookie-ticket|synthetic-ticket-hash|synthetic-chat-xsrf/)
  assert.match(text, /NATIVE_MISSING=kpsWg,uId,nickname/)
  assert.doesNotMatch(text, /NATIVE_MISSING=.*(?:19900000000|654321|synthetic-info-secret)/)
  assert.match(text, /ERROR stage=authorize status=400 code=native_credential_incomplete/)
  assert.doesNotMatch(text, /MAGPIE_SAVE=ok|CHAT_STATUS|CHAT_ERROR/)
  for (const secret of [MOBILE, OTP, "synthetic-info-secret", "synthetic-array-secret", "synthetic-cookie-ticket", "synthetic-ticket-hash"]) assert.ok(!text.includes(secret))
})

test("SMS live harness QIANWEN_SAVE=1仅stdin传完整key，where/path先于spawn且save成功后才chat", async (t) => {
  const sms = smsFetchMock()
  const events = []
  const fake = fakeMagpieSpawn({ events })
  let chatCalls = 0
  const originalFetch = globalThis.fetch
  const previousMobile = process.env.QIANWEN_MOBILE
  const previousSave = process.env.QIANWEN_SAVE
  process.env.QIANWEN_MOBILE = MOBILE
  process.env.QIANWEN_SAVE = "1"
  globalThis.fetch = async () => { events.push("chat"); chatCalls += 1; return nativeChatResponse() }
  t.after(() => {
    globalThis.fetch = originalFetch
    if (previousMobile === undefined) delete process.env.QIANWEN_MOBILE; else process.env.QIANWEN_MOBILE = previousMobile
    if (previousSave === undefined) delete process.env.QIANWEN_SAVE; else process.env.QIANWEN_SAVE = previousSave
  })
  const collector = outputCollector()
  const running = runLiveLogin({
    live: "1",
    mobile: MOBILE,
    fetchImpl: sms.fetch,
    output: collector.output,
    timeoutMs: 5_000,
    resolveMagpie: async () => { events.push("resolve"); return "C:\\synthetic\\magpie.com" },
    spawnImpl: fake.spawnImpl,
  })
  const endpoint = await withDeadline(collector.endpoint, "endpoint")
  await withDeadline(collector.sent, "send")
  await localRequest(endpoint, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) })
  assert.equal(await withDeadline(running, "save success"), 0, collector.lines.join("\n"))
  assert.equal(fake.calls.length, 1)
  const call = fake.calls[0]
  assert.equal(call.executable, "C:\\synthetic\\magpie.com")
  assert.deepEqual(call.args, ["plugin", "login", "qwenapp", "2"])
  assert.equal(call.options.windowsHide, true)
  assert.equal(call.options.timeout, 30_000)
  assert.equal(Object.keys(call.options.env).some((key) => key.startsWith("QIANWEN_") || key === "QWEN_OTP"), false)
  assert.match(call.stdin, /^\{"cookie":"/)
  assert.match(call.stdin, /synthetic-service-ticket/)
  assert.match(call.stdin, /synthetic-kps-wg/)
  assert.ok(call.stdin.endsWith("\n"))
  assert.ok(!call.args.join(" ").includes(call.stdin.trim()))
  assert.ok(!JSON.stringify(call.options).includes(call.stdin.trim()))
  assert.deepEqual(events, ["resolve", "save", "chat"])
  assert.equal(chatCalls, 1)
  const text = collector.lines.join("\n")
  assert.match(text, /MAGPIE_SAVE=ok/)
  assert.match(text, /RESULT=ok/)
  for (const secret of [MOBILE, OTP, call.stdin.trim(), "synthetic-service-ticket", "synthetic-kps-wg", "synthetic-cookie-ticket"]) assert.ok(!text.includes(secret))
  assert.doesNotMatch(text, /synthetic host stdout|synthetic host stderr/)
})

test("SMS live harness magpie保存失败只给脱敏code，捕获输出和stdin秘密不回显且不chat", async (t) => {
  const sms = smsFetchMock()
  const events = []
  const fake = fakeMagpieSpawn({ exitCode: 7, events })
  let chatCalls = 0
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => { chatCalls += 1; return nativeChatResponse() }
  t.after(() => { globalThis.fetch = originalFetch })
  const collector = outputCollector()
  const running = runLiveLogin({
    live: "1",
    mobile: MOBILE,
    save: true,
    fetchImpl: sms.fetch,
    output: collector.output,
    timeoutMs: 5_000,
    resolveMagpie: async () => "C:\\synthetic\\magpie.com",
    spawnImpl: fake.spawnImpl,
  })
  const endpoint = await withDeadline(collector.endpoint, "endpoint")
  await withDeadline(collector.sent, "send")
  await localRequest(endpoint, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) })
  assert.equal(await withDeadline(running, "save failure"), 1)
  assert.equal(chatCalls, 0)
  const text = collector.lines.join("\n")
  assert.match(text, /MAGPIE_SAVE=failed code=exit_7/)
  assert.doesNotMatch(text, /CHAT_STATUS|CHAT_ERROR|RESULT=ok|synthetic host stdout|synthetic host stderr/)
  for (const secret of [MOBILE, OTP, fake.calls[0].stdin.trim(), "synthetic-service-ticket", "synthetic-kps-wg"]) assert.ok(!text.includes(secret))
  assert.match(text, /CLEANUP=done/)
})

test("SMS live harness quota原文只映射login_ok_chat_quota，不冒充marker且不打印正文", async (t) => {
  const sms = smsFetchMock()
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => nativeChatResponse("今日体验额度已达上限，明天再来吧！")
  t.after(() => { globalThis.fetch = originalFetch })
  const collector = outputCollector()
  const running = runLiveLogin({ live: "1", mobile: MOBILE, save: false, fetchImpl: sms.fetch, output: collector.output, timeoutMs: 5_000 })
  const endpoint = await withDeadline(collector.endpoint, "endpoint")
  await withDeadline(collector.sent, "send")
  await localRequest(endpoint, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) })
  assert.equal(await withDeadline(running, "quota flow"), 0)
  const text = collector.lines.join("\n")
  assert.match(text, /AUTH_NATIVE=accepted/)
  assert.match(text, /CHAT_QUOTA=limited/)
  assert.match(text, /RESULT=login_ok_chat_quota/)
  assert.doesNotMatch(text, /CHAT_MARKER=matched|RESULT=ok/)
  assert.doesNotMatch(text, /今日体验额度已达上限/)
  for (const secret of [MOBILE, OTP, "synthetic-sms-token"]) assert.ok(!text.includes(secret))
  assert.match(text, /CLEANUP=done/)
})

test("SMS live harness chat错误只输出status/code，不反射上游手机号/OTP/token", async (t) => {
  const sms = smsFetchMock()
  const originalFetch = globalThis.fetch
  // 用 5xx 验证“错误不泄漏秘密”；429 已被插件判定为额度错误并映射成 quota 结果。
  globalThis.fetch = async () => new Response(JSON.stringify({ error_msg: `synthetic chat failure ${MOBILE} ${OTP} synthetic-sms-token` }), { status: 500 })
  t.after(() => { globalThis.fetch = originalFetch })
  const collector = outputCollector()
  const running = runLiveLogin({ live: "1", mobile: MOBILE, save: false, fetchImpl: sms.fetch, output: collector.output, timeoutMs: 5_000 })
  const endpoint = await withDeadline(collector.endpoint, "endpoint")
  await withDeadline(collector.sent, "send")
  await localRequest(endpoint, { headers: { "content-type": "application/json" }, body: JSON.stringify({ otp: OTP }) })
  assert.equal(await withDeadline(running, "chat error"), 1)
  const text = collector.lines.join("\n")
  assert.match(text, /CHAT_ERROR status=503 code=upstream_unavailable/)
  assert.match(text, /CLEANUP=done/)
  for (const secret of [MOBILE, OTP, "synthetic-sms-token"]) assert.ok(!text.includes(secret))
  assert.doesNotMatch(text, /synthetic chat failure/)
})

test("SMS live harness 非法手机号在fetch/listen前失败，authorize/auth.key不输出", async () => {
  const lines = []
  let fetches = 0
  const code = await runLiveLogin({
    live: "1",
    mobile: "00000000000",
    fetchImpl: async () => { fetches += 1; throw new Error("must not fetch") },
    output: (line) => lines.push(line),
  })
  assert.equal(code, 1)
  assert.equal(fetches, 0)
  assert.match(lines.join("\n"), /ERROR stage=mobile status=400 code=invalid_mobile/)
  assert.doesNotMatch(lines.join("\n"), /OTP_PORT|OTP_ENDPOINT|auth\.key/)
  assert.match(lines.join("\n"), /CLEANUP=done/)
})
