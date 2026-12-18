// Run with node tests/test_ip_https_ui.js. No network or browser required.
"use strict";
const assert = require("node:assert/strict");
const vm = require("node:vm");
const html = require("node:fs").readFileSync(require("node:path").join(__dirname,"../master/static/admin.html"),"utf8");
for (const [,script] of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) new vm.Script(script);
const code = new vm.Script(html.slice(html.indexOf("function ipHttpsError("),html.indexOf("async function settings(")));
const state = {supported:true,ip:"192.0.2.1",port:8080,mode:"http",busy:false};
const tls = {...state,mode:"https",expires_at:2000000000};
async function scenario(replies,origin="http://192.0.2.1:8080",LANG="ru"){
  const requests=[], timers=[], url={}, note={};
  const action={remove(){}}, check={focus(){}}, password={value:""}, submit={}, cancel={};
  const box={isConnected:true, innerHTML:"",
    set textContent(value){this.innerHTML=value},
    insertAdjacentHTML(where,value){this.innerHTML+=value},
    querySelector(selector){return selector==="button"?action:selector==="input"?check:this.innerHTML.includes('type="password"')?password:null},
    querySelectorAll(){return [submit,cancel]}};
  const ctx=vm.createContext({LANG,location:new URL(origin+"/secret/?token=hidden#page"),API:"/secret/api/",AbortController,
    ui:(ru,en)=>LANG==="en"?en:ru,esc:s=>s.replaceAll("<","&lt;"),$:id=>id==="#s_url"?url:note,
    setTimeout:(fn,delay)=>{if(delay===4000)timers.push(fn)},clearTimeout(){},
    fetch:async(path,opts)=>{
      requests.push({path,...opts});
      const data=replies.shift();
      if(data instanceof Error)throw data;
      if(data==="redirect")return {type:"opaqueredirect"};
      return {ok:!data.status,status:data.status||200,json:async()=>data};
    }});
  code.runInContext(ctx);
  await ctx.ipHttpsPanel(box);
  return {box,url,action,check,password,submit,cancel,requests,timers,
    poll:async()=>{timers.shift()();await new Promise(r=>setImmediate(r))}};
}
(async()=>{
  const a=await scenario([state,{...state,busy:true},new Error(),{...state,busy:true},"redirect"]);
  assert.equal(a.requests.length,1);
  assert.equal(a.requests[0].method,"GET");
  a.action.onclick();
  assert.match(a.box.innerHTML,/letsencrypt.org\/repository/);
  assert.match(a.box.innerHTML,/публикацию IP/);
  assert.equal(a.submit.disabled,true);
  a.check.checked=true;a.check.onchange();
  await Promise.all([a.submit.onclick(),a.submit.onclick()]);
  for(let i=0;i<3;i++)await a.poll();
  assert.deepEqual(a.requests.filter(r=>r.method==="POST").map(r=>JSON.parse(r.body)),[{mode:"https",agree:true}]);
  assert(a.requests.every(r=>r.path==="/secret/api/ip-https" && r.redirect==="manual"));
  assert.match(a.box.innerHTML,/href="https:\/\/192.0.2.1:8080\/secret\/"/);
  assert.doesNotMatch(a.box.innerHTML,/hidden|#page/);
  const b=await scenario([{...tls,port:443},{...state,port:443}],"https://192.0.2.1","en");
  assert(b.url.readOnly);
  assert.match(b.box.innerHTML,/Certificate valid until/);
  b.action.onclick(); b.check.checked=true;b.check.onchange();
  assert(b.submit.disabled);
  b.password.value="test";b.password.oninput();
  assert.equal(b.submit.disabled,false);
  await b.submit.onclick();
  assert.deepEqual(JSON.parse(b.requests[1].body),{mode:"http",confirm:true,password:"test"});
  assert.match(b.box.innerHTML,/http:\/\/192.0.2.1:443\/secret\//);
  assert.doesNotMatch(b.box.innerHTML,/test|[а-я]/i);
  for(const s of [{...state,ip:"192.0.2.2"},{...state,port:9000},...["domain","local","private_ip","unavailable"].map(reason=>({...state,supported:false,reason}))]){
    const c=await scenario([s]);
    assert.doesNotMatch(c.box.innerHTML,/button|href/);
  }
  const d=await scenario([state,{status:409,error:"<script>"},{...state,error:"issue_failed"}]);
  d.action.onclick();d.check.checked=true;await d.submit.onclick();
  assert.match(d.box.innerHTML,/&lt;script>/);
  assert.match(d.box.innerHTML,/TCP 80/);
  const e=await scenario([{...state,busy:true}]);
  e.box.isConnected=false;await e.poll();
  assert.equal(e.requests.length,1);
  const f=await scenario([{...tls,supported:false,reason:"local"}],"http://127.0.0.1:8123");
  assert(f.url.readOnly);
  assert.doesNotMatch(f.box.innerHTML,/button|href|Публичный доступ отключён/);
  assert.match(f.box.innerHTML,/SSH/);
  console.log("IP HTTPS UI scenarios passed");
})().catch(err=>{console.error(err);process.exitCode=1});
