// Run the shipped admin script with an isolated clock and no network.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const html = fs.readFileSync(path.join(__dirname, "../master/static/admin.html"), "utf8");
for (const [, script] of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) new vm.Script(script);
function section(from, to) {
  const start = html.indexOf(from), end = html.indexOf(to, start);
  assert(start >= 0 && end > start);
  return html.slice(start, end);
}
const code = new vm.Script(section("const EN = ", "const SKIP = ") +
  section("function publicHttp()", "function upPct(") + section("function logPct(", "function updateNode("));
const version = "2.0.3";
const started = {started: true, version};
const done = {running: version, installed: version, log: "@@P node 100\n@@P master 100\n__HV_DONE__ 0"};
async function scenario(replies, {lang = "ru", origin = "http://192.0.2.1", post = started} = {}) {
  let now = 0, posts = 0, gets = 0, timer, intro;
  const msg = {}, hints = [];
  const ctx = vm.createContext({
    API: "/api/", LANG: lang, location: new URL(origin), UPL: {}, AbortController,
    Date: {now: () => now}, sleep: async ms => { now += ms; },
    setTimeout: (callback, ms) => timer = {callback, ms},
    clearTimeout: id => { assert.equal(id, timer); timer = null; },
    clearInterval() {}, upStep() {}, upLog() {}, upCreep() {}, upPct() {},
    $: () => msg, esc: s => s, upLock: (_, text) => { intro = text; },
    upFinish: (ok, text, reload) => ({ok, text: ctx.tr(text), reload}),
    async fetch(url, options) {
      assert.equal(options.credentials, "same-origin");
      const send = options.method === "POST";
      assert.equal(url, send ? "/api/update/master" : "/api/update/log");
      if (send) { posts++; assert.equal(JSON.parse(options.body).version, version); }
      else { gets++; hints.push(msg.textContent); }
      const item = send ? post : replies[Math.min(gets - 1, replies.length - 1)];
      if (item === "offline") throw new Error("offline");
      const hang = () => {
        now += timer.ms;
        timer.callback();
        options.signal.throwIfAborted();
      };
      if (item === "hang") hang();
      return {ok: typeof item !== "number", status: item, json: async () => item === "body" ? hang() : item};
    }
  });
  code.runInContext(ctx);
  ctx.installMaster(version, false);
  const result = await ctx.runMaster(version, false);
  assert.equal(posts, 1);
  assert.equal(timer, null);
  return {...result, intro, gets, hints, now};
}
(async () => {
  const waiting = {...done, log: "@@P master 100"};
  const recovered = await scenario(["offline", 502, waiting, done]);
  assert(recovered.ok && recovered.gets === 4);
  assert.match(recovered.intro, /без шифрования/);
  assert.match((await scenario([done], {lang: "en"})).intro, /without encryption/);
  assert.match(recovered.hints[1], /hidevp-panel info/);
  for (const origin of ["http://localhost", "http://127.0.0.1", "http://[::1]", "https://example.org"]) {
    assert.doesNotMatch((await scenario([done], {origin})).intro, /SSH/);
  }
  for (const failure of ["offline", "hang", "body", 503, null]) {
    const result = await scenario([failure], {lang: "en"});
    assert(!result.ok && result.now <= 112000);
    assert.match(result.text, /Result unconfirmed.*SSH tunnel/);
    assert.doesNotMatch(result.text, /[а-яё]/i);
  }
  for (const status of [401, 403, 404]) {
    const r = await scenario([status]);
    assert(!r.ok && r.gets === 1 && r.reload === (status === 401));
  }
  for (const post of ["hang", "body", "offline", {}, 400]) {
    const r = await scenario([], {post});
    assert(!r.ok && r.gets === 0 && r.now <= 120000);
  }
  const timed = await scenario([waiting]);
  assert(!timed.ok && timed.now === 720000);
  assert(!(await scenario([{...done, running: "1.7.4"}])).ok);
  assert(!(await scenario([{...done, installed: "1.7.4"}])).ok);
  assert(!(await scenario([{...done, log: "__HV_DONE__ 78"}])).ok);
  assert(!(await scenario([{...done, log: "__HV_RESTORED__\n__HV_DONE__ 1"}])).ok);
  console.log("Master update UI scenarios passed");
})().catch(error => { console.error(error); process.exitCode = 1; });

{
  const log = {style: {}};
  const ctx = vm.createContext({LANG: "ru", $: () => log});
  new vm.Script(section("function upLog(text)", "function upFinish(")).runInContext(ctx);
  ctx.upLog("NODE-sample\n@@P node 100\nprivate-url\n@@P master 85\n__HV_DONE__ 0");
  assert.equal(log.textContent, "Work · 100%\nMaster · 85%\nКод завершения установки 0");
}
