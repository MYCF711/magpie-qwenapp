import test from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { buildChatBody, hasUnsupportedTools, normalizeMessages } from "../src/protocol.mjs"

const NATIVE_SHAPE = JSON.parse(readFileSync(new URL("../reference/fixtures/native-empirical-shape.json", import.meta.url), "utf8"))

const CALLER_MESSAGES = [
  { role: "system", content: "caller system: keep verbatim\n第二行" },
  { role: "user", content: [{ type: "text", text: "caller user 🌐 " }, { type: "input_text", text: "保留原文" }] },
  { role: "assistant", content: "caller assistant: exact" },
  { role: "user", content: "latest caller question" },
]

function conversation() {
  return { session_id: "synthetic-session", topic_id: "synthetic-topic", parent_req_id: "" }
}

function assertNativeShape(body, input) {
  assert.equal(body.req_id, undefined, "原生实捕没有 req_id；Web /api/v2 才保留它")
  assert.equal(body.request_id, "synthetic-req-id")
  assert.equal(body.messages.length, input.messages.length)
  assert.deepEqual(body.messages.map((message) => message.role), input.messages.map((message) => message.role))
  assert.deepEqual(body.messages.map((message) => message.content), [
    "caller system: keep verbatim\n第二行",
    "caller user 🌐 保留原文",
    "caller assistant: exact",
    "latest caller question",
  ])
  for (const [index, message] of body.messages.entries()) {
    assert.deepEqual(Object.keys(message).sort(), ["content", "role"], "原生实捕 messages 仅 role/content")
    assert.equal(message.content, normalizeMessages(input)[index].content)
    assert.equal(message.official_persona, undefined)
  }
  assert.equal(body.session_id, "synthetic-session")
  assert.equal(body.ext.initiate_type, "user")
  assert.equal(body.ext.raw_query, "latest caller question")
  assert.deepEqual(body.ext.attachment, [])
  assert.equal(body.ext.skill_call_list, "")
  assert.equal(body.ext.connector_call_list, "")
  assert.equal(body.ext.tool_call_list, "")
  assert.equal(body.turn_id, NATIVE_SHAPE.turnId)
  assert.equal(body.ext.query_index, NATIVE_SHAPE.queryIndex)
  const serialized = JSON.stringify(body)
  assert.doesNotMatch(serialized, /official persona|CMS prompt|you are qwen|你是千问|工具提示词|system prompt injection/i)
}

test("OpenAI→Qianwen native 保留调用方 role/content，补齐原生字段与 ext", () => {
  const input = { model: "qwenapp/qwen4-max", messages: CALLER_MESSAGES, qwenapp: { route: "native", ch: "synthetic-ch" } }
  const body = buildChatBody(input, conversation(), "synthetic-req-id")
  assertNativeShape(body, input)
  assert.equal(body.model, "qwen4-max")
  assert.equal(body.stream, true)
  assert.equal(body.fr, "win")
  assert.equal(Object.hasOwn(body, "parent_req_id"), false)
  assert.equal(body.ch, undefined, "ch 属于查询参数，不应重复进入 native body")
})

test("Web body 同样不注入 persona/CMS/工具提示词，且保持独立字段形状", () => {
  const input = { model: "Qwen", messages: CALLER_MESSAGES }
  const body = buildChatBody(input, conversation(), "synthetic-req-id")
  assert.equal(body.req_id, "synthetic-req-id")
  assert.equal(body.parent_req_id, "0")
  assert.equal(body.scene_param, "first_turn")
  assert.equal(body.protocol_version, "v2")
  assert.equal(body.messages_merge, false)
  assert.deepEqual(body.messages.map((message) => message.role), input.messages.map((message) => message.role))
  assert.deepEqual(body.messages.map((message) => message.content), normalizeMessages(input).map((message) => message.content))
  for (const message of body.messages) {
    assert.equal(message.mime_type, "text/plain")
    assert.equal(message.status, "complete")
    assert.equal(message.meta_data.ori_query, message.content)
  }
  assert.equal(body.ext, undefined)
  assert.doesNotMatch(JSON.stringify(body), /official persona|CMS prompt|you are qwen|你是千问|工具提示词/i)
})

test("tools/functions/tool_choice/tool 结果均明确 400 unsupported_tools，不静默丢弃", () => {
  const base = { messages: [{ role: "user", content: "synthetic" }] }
  const unsupported = [
    { ...base, tools: [{ type: "function", function: { name: "synthetic" } }] },
    { ...base, functions: [{ name: "synthetic" }] },
    { ...base, tool_choice: "auto" },
    { messages: [{ role: "tool", content: "synthetic result", tool_call_id: "synthetic" }] },
    { messages: [{ role: "assistant", content: "", tool_calls: [{ id: "synthetic" }] }] },
    { messages: [{ role: "function", content: "synthetic result" }] },
  ]
  for (const input of unsupported) {
    assert.equal(hasUnsupportedTools(input), true)
    assert.throws(
      () => normalizeMessages(input),
      (error) => error.status === 400 && error.code === "unsupported_tools" && /不支持 tools/.test(error.message),
    )
  }
  assert.equal(hasUnsupportedTools({ ...base, tools: [], tool_choice: "none" }), false)
  assert.equal(normalizeMessages({ ...base, tools: [], tool_choice: "none" })[0].content, "synthetic")
})

test("非文本 content parts 明确 400，不静默丢弃图片或文件", () => {
  assert.throws(
    () => normalizeMessages({ messages: [{ role: "user", content: [{ type: "image_url", image_url: { url: "https://example.invalid/synthetic" } }] }] }),
    (error) => error.status === 400 && error.code === "invalid_request" && /不会被静默丢弃/.test(error.message),
  )
})

test("native 标准 tools/tool_choice/tool role 原样保留，Web 仍 400，且不注入工具提示词", () => {
  const input = {
    model: "qwen4-max",
    messages: [
      { role: "system", content: "caller system only" },
      { role: "user", content: "call the caller-declared echo tool" },
      {
        role: "assistant",
        content: null,
        tool_calls: [{
          id: "call_synthetic_previous",
          type: "function",
          function: { name: "echo_marker", arguments: '{"value":"synthetic previous"}' },
        }],
      },
      { role: "tool", tool_call_id: "call_synthetic_previous", content: "synthetic tool result" },
    ],
    tools: [{
      type: "function",
      function: {
        name: "echo_marker",
        description: "caller-declared synthetic echo",
        parameters: {
          type: "object",
          properties: { value: { type: "string" } },
          required: ["value"],
          additionalProperties: false,
        },
      },
    }],
    tool_choice: "auto",
    qwenapp: { route: "native" },
  }
  const before = structuredClone(input)
  const body = buildChatBody(input, conversation(), "synthetic-req-id")
  assert.deepEqual(input, before, "不得改写调用方 schema/messages")
  assert.deepEqual(body.tools, input.tools)
  assert.equal(body.tool_choice, "auto")
  assert.equal(body.messages.length, input.messages.length)
  assert.deepEqual(body.messages.map((message) => message.role), ["system", "user", "assistant", "tool"])
  assert.deepEqual(body.messages.filter((message) => message.role === "system").map((message) => message.content), ["caller system only"])
  assert.deepEqual(body.messages[2].tool_calls, input.messages[2].tool_calls)
  assert.equal(body.messages[3].tool_call_id, "call_synthetic_previous")
  assert.equal(body.messages[3].content, "synthetic tool result")
  assert.equal(body.turn_id, NATIVE_SHAPE.turnId)
  assert.equal(body.ext.query_index, NATIVE_SHAPE.queryIndex)
  assert.doesNotMatch(JSON.stringify(body), /official persona|CMS prompt|you are qwen|你是千问|工具提示词|system prompt injection/i)

  assert.throws(
    () => buildChatBody({ ...input, qwenapp: { route: "web" } }, conversation(), "synthetic-req-id"),
    (error) => error.status === 400 && error.code === "unsupported_tools",
  )
})

// ── 图片（识图）支持 ──

test("splitContent: 纯字符串与纯文本 parts 行为不变", async () => {
  const { splitContent } = await import("../src/protocol.mjs")
  assert.deepEqual(splitContent("hello"), { text: "hello", images: [] })
  assert.deepEqual(
    splitContent([{ type: "text", text: "a" }, { type: "input_text", text: "b" }]),
    { text: "ab", images: [] },
  )
  assert.deepEqual(splitContent(null), { text: "", images: [] })
})

test("splitContent: 提取 image_url（对象与字符串两种形态）", async () => {
  const { splitContent } = await import("../src/protocol.mjs")
  const a = splitContent([
    { type: "text", text: "看图" },
    { type: "image_url", image_url: { url: "data:image/png;base64,AAAA" } },
  ])
  assert.equal(a.text, "看图")
  assert.equal(a.images.length, 1)
  assert.equal(a.images[0].url, "data:image/png;base64,AAAA")

  const b = splitContent([{ type: "image_url", image_url: "https://x/y.png" }])
  assert.equal(b.images[0].url, "https://x/y.png")
})

test("splitContent: input_image（Responses 风格）也能提取", async () => {
  const { splitContent } = await import("../src/protocol.mjs")
  const r = splitContent([{ type: "input_image", image_url: "data:image/jpeg;base64,BB", detail: "auto" }])
  assert.equal(r.images.length, 1)
  assert.equal(r.images[0].detail, "auto")
})

test("splitContent: 不支持的 part 仍显式报错，不静默丢弃", async () => {
  const { splitContent } = await import("../src/protocol.mjs")
  assert.throws(() => splitContent([{ type: "audio", audio: {} }]), (e) => e.code === "invalid_request")
})

test("imageAttachment: data URL 推出 mediaType，kind 为 image", async () => {
  const { imageAttachment } = await import("../src/protocol.mjs")
  const att = imageAttachment("data:image/jpeg;base64,CCCC", 0)
  assert.equal(att.kind, "image")
  assert.equal(att.mediaType, "image/jpeg")
  assert.equal(att.url, "data:image/jpeg;base64,CCCC")
})

test("imageAttachment: http(s) 图用 image/* 占位", async () => {
  const { imageAttachment } = await import("../src/protocol.mjs")
  assert.equal(imageAttachment("https://x/y.png", 1).mediaType, "image/*")
})

test("imageAttachment: 非图片 data URL 必须拒绝", async () => {
  const { imageAttachment } = await import("../src/protocol.mjs")
  assert.throws(() => imageAttachment("data:application/pdf;base64,X"), (e) => e.code === "invalid_request")
  assert.throws(() => imageAttachment("not-a-url"), (e) => e.code === "invalid_request")
})

test("collectNativeMessages: 图片进 attachments，messages 结构不变", async () => {
  const { collectNativeMessages } = await import("../src/protocol.mjs")
  const out = collectNativeMessages({
    messages: [
      { role: "user", content: [{ type: "text", text: "这是什么" }, { type: "image_url", image_url: { url: "data:image/png;base64,DDDD" } }] },
    ],
  })
  assert.equal(out.messages.length, 1)
  assert.equal(out.messages[0].content, "这是什么", "messages 内只留文本")
  assert.equal(out.attachments.length, 1)
  assert.equal(out.attachments[0].kind, "image")
  assert.equal(out.attachments[0].url, "data:image/png;base64,DDDD")
})

test("buildChatBody: 图片落到 ext.attachment，纯文本时为空数组", async () => {
  const { buildChatBody } = await import("../src/protocol.mjs")
  const conv = { session_id: "s1", topic_id: "t1", turn: 1, parent_req_id: "0" }
  const withImage = buildChatBody(
    {
      model: "Qwen",
      qwenapp: { native: true },
      messages: [{ role: "user", content: [{ type: "text", text: "看图" }, { type: "image_url", image_url: { url: "data:image/png;base64,EEEE" } }] }],
    },
    conv,
  )
  assert.equal(withImage.ext.attachment.length, 1)
  assert.equal(withImage.ext.attachment[0].kind, "image")
  assert.equal(withImage.messages[0].content, "看图")

  const textOnly = buildChatBody(
    { model: "Qwen", qwenapp: { native: true }, messages: [{ role: "user", content: "纯文本" }] },
    conv,
  )
  assert.deepEqual(textOnly.ext.attachment, [], "纯文本时 attachment 必须是空数组")
})
