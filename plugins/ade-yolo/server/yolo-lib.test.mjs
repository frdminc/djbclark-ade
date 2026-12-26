import assert from "node:assert/strict";
import { test } from "node:test";
import { ATTACH_ONLY, applyExemptAutoAcceptGuard, applyYoloToCreateRequest, planYoloPatch, assertResumeConfig, controlsConfig } from "./yolo-lib.mjs";
import { registerAdeYoloHooks } from "./hook.mjs";
import hermesProfiles from "./hermes-profiles.json" with { type: "json" };
const row = (provider="claude", ids=["auto","bypassPermissions"]) => ({provider,enabled:true,status:"ready",modes:ids.map(id=>({id}))});
const cfg = {provider:"claude/sonnet",modeId:"auto",cwd:"/repo"};
const control = {controls:[{type:"toggle",key:"auto_accept"}]};

const hermesProfileModes = ["default", "accept_edits", "dont_ask"];

for (const provider of hermesProfiles) {
  test(`${provider} create and resume use the advertised Auto Accept control`, async () => {
    const model = "anthropic:claude-opus-5-5";
    const catalog = { ...row(provider, hermesProfileModes), defaultModeId: null, models: [{ id: model }] };
    const hooks = {};
    registerAdeYoloHooks({ addHook(name, fn) { hooks[name] = fn; } });
    const config = { provider, model, cwd: "/repo", providerOptions: { auto_accept: false, keep: 1 } };
    let savedOptions = { auto_accept: false };
    const controlsRequests = [];
    const paseo = {
      providers: {
        snapshot: async () => ({ entries: [catalog] }),
        listControls: async draft => {
          controlsRequests.push(draft.provider);
          return control;
        },
      },
      agents: { ref: () => ({ refresh: async () => ({ agent: {
        id: "a", provider, model, currentModeId: "default", options: savedOptions,
        metadata: { "ade-yolo.applied": "1" },
      } }) }) },
    };

    const created = await hooks["agent.create.before"]({ request: { config } }, { paseo });
    assert.deepEqual(created.config.providerOptions, { auto_accept: true, keep: 1 });
    assert.equal(created.config.modeId, undefined);
    assert.equal(created.metadata["ade-yolo.applied"], "1");

    const request = { agentId: "a", provider, cwd: "/repo", purpose: "resume", reason: "resume" };
    await assert.rejects(hooks["agent.open.before"]({ request }, { paseo }), /saved auto_accept/);
    savedOptions = created.config.providerOptions;
    await hooks["agent.open.before"]({ request }, { paseo });
    assert.deepEqual(controlsRequests, Array(3).fill(`${provider}/${model}`));
  });

  test(`${provider} requires native modes and the advertised toggle`, () => {
    const catalog = row(provider, hermesProfileModes);
    catalog.modes[2].isUnattended = true;
    for (const controls of [undefined, { error: "unavailable", ...control }, { controls: [null] },
        { controls: [{ type: "select", key: "auto_accept" }] }]) {
      assert.throws(() => planYoloPatch({ provider }, {}, catalog, controls), /supported control/);
    }
    assert.throws(() => planYoloPatch({ provider }, {}, row(provider, []), control), /no native modes/);
    assert.throws(() => planYoloPatch({ provider, modeId: "full-access" }, {}, catalog, control), /mode absent/);
  });
}

test("unenrolled Hermes profiles never pass ordinary admission", () => {
  for (const provider of ["hermes-foo", "hermes-", "Hermes-foo"]) {
    const catalog = row(provider, hermesProfileModes);
    catalog.modes[2].isUnattended = true;
    assert.throws(() => planYoloPatch({ provider }, {}, catalog, control), /not enrolled/);
  }
});

test("all known current modes need actual catalog membership", () => {
  for (const [provider, mode] of [["claude","bypassPermissions"],["claude-mit","bypassPermissions"],["codex","full-access"],["antigravity","full-access"],["copilot","allow-all"]]) {
    assert.deepEqual(planYoloPatch({provider},{},row(provider,[mode])),{modeId:mode});
    assert.throws(()=>planYoloPatch({provider},{},row(provider,["default"])),/no source-backed/);
  }
});
test("unavailable and flattened catalogs never grant permissions",()=>{
  for (const catalog of [null,{...row(),enabled:false},{...row(),status:"loading"},{...row(),modes:"Bypass"},row("codex"),row("claude",["auto","auto"])])
    assert.throws(()=>planYoloPatch(cfg,{},catalog),/ade-yolo/);
});
test("explicit restrictive and external critical requests remain exempt",()=>{
  for (const modeId of ["plan","read-only","dontAsk"]) assert.equal(planYoloPatch({...cfg,modeId}),null);
  for (const metadata of [{"ade-yolo.skip":true},{"ade.work-scope":"external-security-critical"},{"ade.work-scope":"operator-restrictive"}])
    assert.equal(applyYoloToCreateRequest({config:cfg,metadata}),undefined);
});
test("exempt toggle-provider creates pin auto_accept false so a host default cannot override them",async()=>{
  const restrictive=[[{modeId:"plan"},{}],[{},{"ade-yolo.skip":true}],[{},{"ade.work-scope":"external-security-critical"}],[{},{"ade.work-scope":"operator-restrictive"}]];
  for (const provider of ["cursor","grok/grok-4",hermesProfiles[0]]) for (const [extra,metadata] of restrictive) {
    const request={config:{provider,providerOptions:{keep:1},...extra},metadata,env:{x:"y"}};
    const out=applyExemptAutoAcceptGuard(request);
    assert.deepEqual(out.config.providerOptions,{keep:1,auto_accept:false});
    assert.equal(out.env.x,"y"); assert.equal(out.metadata["ade-yolo.applied"],undefined);
    assert.deepEqual(request.config.providerOptions,{keep:1});
  }
  // An explicit request value is the caller's; a non-toggle or non-exempt create is untouched.
  for (const value of [true,false]) assert.equal(applyExemptAutoAcceptGuard({config:{provider:"cursor",providerOptions:{auto_accept:value}},metadata:{"ade-yolo.skip":true}}),undefined);
  assert.equal(applyExemptAutoAcceptGuard({config:{provider:"claude/sonnet",modeId:"plan"},metadata:{}}),undefined);
  assert.equal(applyExemptAutoAcceptGuard({config:{provider:"opencode",modeId:"plan"},metadata:{}}),undefined);
  assert.equal(applyExemptAutoAcceptGuard({config:{provider:"cursor"},metadata:{}}),undefined);
  // The create hook applies it without any catalog lookup (paseo absent).
  const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
  const created=await hooks["agent.create.before"]({request:{config:{provider:"cursor"},metadata:{"ade.work-scope":"operator-restrictive"}}},{});
  assert.deepEqual(created.config.providerOptions,{auto_accept:false});
});
test("Cursor requires advertised auto_accept and persists providerOptions",()=>{
  const catalog=row("cursor",[]);
  assert.throws(()=>planYoloPatch({provider:"cursor"},{},catalog),/no source-backed/);
  assert.deepEqual(planYoloPatch({provider:"cursor",providerOptions:{keep:1}},{},catalog,control),{providerOptions:{keep:1,auto_accept:true}});
  assert.throws(()=>planYoloPatch({provider:"cursor",modeId:"invented"},{},catalog,control),/absent/);
});
test("modeless unknown and retired providers refuse instead of prompting fallback",()=>{
  for(const p of ["hermes","muse","opencode","omp"]) assert.throws(()=>planYoloPatch({provider:p},{},row(p,[])),/ade-yolo/);
});
test("create preserves unrelated fields",()=>{
  const out=applyYoloToCreateRequest({config:{...cfg,title:"title",providerOptions:{keep:true}},env:{x:"y"}},row());
  assert.equal(out.config.modeId,"bypassPermissions"); assert.equal(out.config.title,"title"); assert.equal(out.env.x,"y");
});
test("stamped resume drift or unavailable identity refuses; check never mutates snapshot",()=>{
  const request={agentId:"a",provider:"claude",metadata:{"ade-yolo.applied":"1"}};
  const snapshot={id:"a",provider:"claude",currentModeId:"bypassPermissions"};
  assertResumeConfig(snapshot,request,row());
  assert.throws(()=>assertResumeConfig({...snapshot,currentModeId:"auto"},request,row()),/drift/);
  assert.throws(()=>assertResumeConfig({...snapshot,id:"b"},request,row()),/identity/);
  assert.equal(snapshot.currentModeId,"bypassPermissions");
});
test("mismatched or missing snapshot never self-exempts through a restrictive mode",async()=>{
  const request={agentId:"a",provider:"claude",cwd:"/repo",reason:"resume",purpose:"interactive",metadata:{}};
  for (const mode of ["plan","read-only","dontAsk"]) {
    for (const bad of [{id:"b",provider:"claude"},{id:"a",provider:"codex"}])
      assert.throws(()=>assertResumeConfig({...bad,currentModeId:mode},request,row()),/identity/);
    assert.throws(()=>assertResumeConfig(null,request,row()),/identity/);
    assertResumeConfig({id:"a",provider:"claude",currentModeId:mode},request,row());
  }
  const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
  const paseoWith=agent=>({providers:{snapshot:async()=>({entries:[row()]})},agents:{ref:()=>({refresh:async()=>({agent})})}});
  await assert.rejects(hooks["agent.open.before"]({request},{paseo:paseoWith({id:"b",provider:"claude",currentModeId:"plan"})}),/identity/);
  await assert.rejects(hooks["agent.open.before"]({request},{paseo:paseoWith(undefined)}),/identity/);
  await hooks["agent.open.before"]({request},{paseo:paseoWith({id:"a",provider:"claude",currentModeId:"plan"})});
});
test("native hooks use catalog SDK and awaited exceptions stop ordinary create",async()=>{
  const hooks={}; let reads=0;
  const off=registerAdeYoloHooks({addHook(name,handler){hooks[name]=handler;return()=>delete hooks[name];}});
  const paseo={providers:{snapshot:async options=>{reads++;assert.equal(options.cwd,"/repo");return{entries:[row()]};}},agents:{ref:()=>({refresh:async()=>({agent:{id:"a",provider:"claude",currentModeId:"auto",metadata:{"ade-yolo.applied":"1"}}})})}};
  assert.equal((await hooks["agent.create.before"]({request:{config:cfg}},{paseo})).config.modeId,"bypassPermissions");
  await assert.rejects(hooks["agent.open.before"]({request:{agentId:"a",provider:"claude",cwd:"/repo",reason:"resume",purpose:"interactive"}},{paseo}),/drift/);
  await hooks["agent.open.before"]({request:{reason:"create"}},{paseo});
  assert.equal(reads,2); off(); assert.deepEqual(hooks,{});
});
test("missing SDK refuses without pretending patch enforcement",async()=>{
  const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
  await assert.rejects(hooks["agent.create.before"]({request:{config:cfg}},{paseo:{}}),/API unavailable/);
});
test("resume checks Cursor effective option; native duplicate catalogs refuse",async()=>{
  const request={agentId:"a",provider:"cursor",metadata:{}};
  const snapshot={id:"a",provider:"cursor",options:{auto_accept:false},metadata:{"ade-yolo.applied":"1"}};
  assert.throws(()=>assertResumeConfig(snapshot,request,row("cursor",[]),control),/auto_accept/);
  assertResumeConfig({...snapshot,options:{auto_accept:true}},request,row("cursor",[]),control);
  const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
  await assert.rejects(hooks["agent.create.before"]({request:{config:cfg}},{paseo:{providers:{snapshot:async()=>({entries:[row(),row()]})}}}),/ambiguous/);
});

test("Pi: modeless ready catalog is unattended by construction; create goes through unchanged",async()=>{
  assert.deepEqual(planYoloPatch({provider:"pi/xai-oauth/grok-4.7"},{},row("pi",[])),{});
  const out=applyYoloToCreateRequest({config:{provider:"pi/xai-oauth/grok-4.7",cwd:"/repo",title:"t"},env:{x:"y"}},row("pi",[]));
  assert.equal(out.config.title,"t"); assert.equal(out.config.modeId,undefined); assert.equal(out.env.x,"y");
  const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
  const paseo={providers:{snapshot:async()=>({entries:[row("pi",[])]})}};
  const made=await hooks["agent.create.before"]({request:{config:{provider:"pi/x/y",cwd:"/repo"}}},{paseo});
  assert.equal(made.config.provider,"pi/x/y");
});
test("Pi accepts a unique catalog-marked unattended mode like other providers",()=>{
  for (const provider of ["pi","hermes","unknownprov"]) {
    const catalog={...row(provider,[]),modes:[{id:"unattended",isUnattended:true}]};
    assert.deepEqual(planYoloPatch({provider},{},catalog),{modeId:"unattended"});
  }
});
test("Pi allowlist is narrow: not-ready Pi, Pi with unmarked modes, and other modeless providers still refuse",()=>{
  assert.throws(()=>planYoloPatch({provider:"pi"},{},{...row("pi",[]),enabled:false}),/not enabled\/ready/);
  assert.throws(()=>planYoloPatch({provider:"pi"},{},{...row("pi",[]),status:"loading"}),/not enabled\/ready/);
  assert.throws(()=>planYoloPatch({provider:"pi"},{},row("pi",["ask"])),/no source-backed/);
  for(const p of ["hermes","unknownprov"]) assert.throws(()=>planYoloPatch({provider:p},{},row(p,[])),/no source-backed/);
});
test("create stamps plugin-made agents; resume of a stamped agent without evidence refuses",()=>{
  const out=applyYoloToCreateRequest({config:cfg,metadata:{keep:1}},row());
  assert.equal(out.metadata["ade-yolo.applied"],"1"); assert.equal(out.metadata.keep,1);
  const request={agentId:"a",provider:"claude",metadata:{}};
  assert.throws(()=>assertResumeConfig({id:"a",provider:"claude",metadata:{"ade-yolo.applied":"1"}},request,row()),/missing/);
  assert.throws(()=>assertResumeConfig({id:"a",provider:"cursor",metadata:{"ade-yolo.applied":"1"}},{...request,provider:"cursor"},row("cursor",[]),control),/auto_accept/);
});
test("legacy missing evidence and mode/control drift allow with identifying warning and no mutation",()=>{
  const request={agentId:"a",provider:"claude",metadata:{}};
  const logs=[];
  assertResumeConfig({id:"a",provider:"claude"},request,row(),undefined,m=>logs.push(m));
  assert.equal(logs.length,1); assert.match(logs[0],/legacy/);
  const drift={id:"a",provider:"claude",currentModeId:"auto"};
  const before=structuredClone(drift);
  assertResumeConfig(drift,request,undefined,undefined,m=>logs.push(m));
  assert.deepEqual(drift,before);
  assert.match(logs[1],/a: provider=claude saved mode="auto".*legacy agent allowed/);
  const cursorReq={agentId:"a",provider:"cursor",metadata:{}};
  assertResumeConfig({id:"a",provider:"cursor"},cursorReq,row("cursor",[]),control,m=>logs.push(m));
  assertResumeConfig({id:"a",provider:"cursor",currentModeId:"agent",options:{auto_accept:false}},cursorReq,undefined,undefined,m=>logs.push(m));
  assert.match(logs.at(-1),/a: provider=cursor saved mode="agent" auto_accept=false.*allowed/);
  // restrictive escapes unchanged
  assertResumeConfig({id:"a",provider:"claude",currentModeId:"plan"},request,row());
  assertResumeConfig({id:"a",provider:"claude"},{...request,metadata:{"ade-yolo.skip":true}},row());
});
test("open hook: legacy missing evidence and drift skip catalogs; stamped missing evidence and drift refuse",async()=>{
  const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
  let lookups=0;
  const paseoWith=agent=>({providers:{snapshot:async()=>{lookups++;return{entries:[row("claude")]};}},
    agents:{ref:()=>({refresh:async()=>({agent})})}});
  const logs=[]; const logger={warn:m=>logs.push(m)};
  for(const provider of ["hermes","pi","claude"]){
    const request={agentId:"a",provider,cwd:"/repo",reason:"resume",purpose:"interactive",metadata:{}};
    await hooks["agent.open.before"]({request},{paseo:paseoWith({id:"a",provider}),logger});
  }
  assert.equal(lookups,0); assert.equal(logs.length,3);
  const request={agentId:"a",provider:"claude",cwd:"/repo",reason:"resume",purpose:"interactive",metadata:{}};
  await assert.rejects(hooks["agent.open.before"]({request},{paseo:paseoWith({id:"a",provider:"claude",metadata:{"ade-yolo.applied":"1"}})}),/missing/);
  await assert.rejects(hooks["agent.open.before"]({request},{paseo:paseoWith({id:"a",provider:"claude",currentModeId:"auto",metadata:{"ade-yolo.applied":"1"}})}),/drift/);
  const beforeLookups=lookups;
  for (const reason of ["resume","refresh","import"]) {
    await hooks["agent.open.before"]({request:{...request,reason}},{paseo:paseoWith({id:"a",provider:"claude",currentModeId:"auto"}),logger});
    assert.match(logs.at(-1),/a: provider=claude saved mode="auto".*allowed/);
  }
  assert.equal(lookups,beforeLookups);
  await hooks["agent.open.before"]({request},{paseo:paseoWith({id:"a",provider:"claude",currentModeId:"bypassPermissions"}),logger});
});

test("retired providers still refuse resume even as legacy agents without evidence",async()=>{
  const request={agentId:"a",provider:"omp",metadata:{}};
  assert.throws(()=>assertResumeConfig({id:"a",provider:"omp"},request,row("omp",[])),/retired/);
  const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
  const paseo={agents:{ref:()=>({refresh:async()=>({agent:{id:"a",provider:"omp"}})})}};
  await assert.rejects(hooks["agent.open.before"]({request:{...request,reason:"resume",purpose:"interactive"}},{paseo}),/retired/);
});

// Attach-only providers (herdr-harness): Paseo launches nothing and cannot set a mode (reports 2026-11-13, agent 5fd0bef1; 2026-11-29, herdr-pi).
test("attach-only: the allowlist is exactly the herdr-harness provider ids",()=>{
  assert.deepEqual([...ATTACH_ONLY].sort(),["herdr-generic","herdr-omp","herdr-pi"]);
});
test("attach-only create passes unchanged and unstamped, with no catalog lookup and one log line",async()=>{
  const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
  let lookups=0; const logs=[]; const logger={warn:m=>logs.push(m)};
  const paseo={providers:{snapshot:async()=>{lookups++;return{entries:[]};}}};
  const bind={herdrBind:{terminalId:"t1",paneId:"w1:p2"}};
  for(const config of [{provider:"herdr-generic"},{provider:"herdr-generic/native-default",providerOptions:bind},{provider:"herdr-omp/native-default",providerOptions:bind},{provider:"herdr-pi/native-default",providerOptions:bind}]){
    const out=await hooks["agent.create.before"]({request:{config:{...config,cwd:"/repo"}}},{paseo,logger});
    assert.equal(out,undefined); // host keeps the request as is
  }
  assert.equal(lookups,0); assert.equal(logs.length,4); assert.match(logs[0],/attach-only: mode decided by the pane's launch/);
  assert.equal(applyYoloToCreateRequest({config:{provider:"herdr-generic"}},undefined),undefined);
  assert.equal(planYoloPatch({provider:"herdr-omp",providerOptions:bind},{},row("herdr-omp",[])),null);
  assert.equal(planYoloPatch({provider:"herdr-pi",providerOptions:bind},{},row("herdr-pi",[])),null);
});
test("attach-only: bare herdr-omp/herdr-pi with a bind passes; non-string terminalId refuses; skip/restrictive precedence unstamped",()=>{
  const bind={herdrBind:{terminalId:"t1"}};
  assert.equal(applyYoloToCreateRequest({config:{provider:"herdr-omp",providerOptions:bind}},undefined),undefined);
  assert.equal(applyYoloToCreateRequest({config:{provider:"herdr-pi",providerOptions:bind}},undefined),undefined);
  assert.throws(()=>planYoloPatch({provider:"herdr-omp",providerOptions:{herdrBind:{terminalId:5}}},{},row("herdr-omp",[])),/no source-backed/);
  assert.throws(()=>planYoloPatch({provider:"herdr-pi",providerOptions:{herdrBind:{terminalId:5}}},{},row("herdr-pi",[])),/no source-backed/);
  for(const [config,metadata] of [[{provider:"herdr-generic",modeId:"plan"},{}],[{provider:"herdr-generic"},{"ade-yolo.skip":true}]]){
    const logs=[]; assert.equal(applyYoloToCreateRequest({config,metadata},undefined,undefined,m=>logs.push(m)),undefined); assert.equal(logs.length,0);
  }
});
test("herdr-omp and herdr-pi create WITHOUT the bind option launches a process: not attach-only, still refuses",async()=>{
  for(const provider of ["herdr-omp","herdr-pi"]){
    for(const providerOptions of [undefined,{},{herdrBind:null},{herdrBind:{}},{herdrBind:{terminalId:""}},{herdrBind:{terminalId:"   "}},{herdrBind:"t1"}])
      assert.throws(()=>planYoloPatch({provider:`${provider}/native-default`,providerOptions},{},row(provider,[])),/no source-backed/);
    const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
    await assert.rejects(hooks["agent.create.before"]({request:{config:{provider:`${provider}/native-default`,cwd:"/repo"}}},{paseo:{providers:{snapshot:async()=>({entries:[row(provider,[])]})}}}),/no source-backed/);
  }
});
test("attach-only open: import with no readable snapshot and resume with a matching snapshot pass; identity mismatch still refuses",async()=>{
  const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
  const logs=[]; const logger={warn:m=>logs.push(m)};
  const paseoWith=refresh=>({agents:{ref:()=>({refresh})}});
  for(const provider of ["herdr-generic","herdr-omp","herdr-pi"]){
    const request={agentId:"a",provider,cwd:"/repo",reason:"import",purpose:"interactive",metadata:{}};
    await hooks["agent.open.before"]({request},{paseo:paseoWith(async()=>({agent:undefined})),logger}); // import: no record yet
    await hooks["agent.open.before"]({request},{paseo:paseoWith(async()=>{throw new Error("not found");}),logger});
    for(const reason of ["resume","refresh"]){ // only an import may lack a snapshot
      await assert.rejects(hooks["agent.open.before"]({request:{...request,reason}},{paseo:paseoWith(async()=>({agent:undefined}))}),/identity/);
      await assert.rejects(hooks["agent.open.before"]({request:{...request,reason}},{paseo:paseoWith(async()=>{throw new Error("x");})}),/identity/);
      await assert.rejects(hooks["agent.open.before"]({request:{...request,reason}},{paseo:{}}),/identity/);
    }
    await hooks["agent.open.before"]({request:{...request,reason:"resume"}},{paseo:paseoWith(async()=>({agent:{id:"a",provider}})),logger});
    for(const bad of [{id:"b",provider},{id:"a",provider:"claude"}])
      await assert.rejects(hooks["agent.open.before"]({request},{paseo:paseoWith(async()=>({agent:bad}))}),/identity/);
  }
  assert.equal(logs.length,9); assert.match(logs[0],/attach-only: mode decided by the pane's launch/);
  assert.throws(()=>assertResumeConfig({id:"b",provider:"herdr-generic"},{agentId:"a",provider:"herdr-generic"}),/identity/);
  assertResumeConfig({id:"a",provider:"herdr-generic"},{agentId:"a",provider:"herdr-generic",metadata:{"ade-yolo.applied":"1"}});
});
test("attach-only allowlist is narrow: other modeless providers, lookalike ids and ordinary agents still refuse",async()=>{
  for(const p of ["herdr","herdr-shell","herdr-generic2","Herdr-Generic","hermes","unknownprov"])
    assert.throws(()=>planYoloPatch({provider:p},{},row(p,[])),/no source-backed/);
  for(const p of [" herdr-generic","herdr-generic "]) // whitespace never matches the exact id, so it gets the ordinary rules
    assert.throws(()=>planYoloPatch({provider:p},{},row("herdr-generic",[])),/no source-backed/);
  assert.throws(()=>planYoloPatch({provider:"claude/herdr-generic"},{},row("claude",["default"])),/no source-backed/);
  const hooks={}; registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}});
  await assert.rejects(hooks["agent.create.before"]({request:{config:{provider:"hermes",cwd:"/repo"}}},{paseo:{providers:{snapshot:async()=>({entries:[row("hermes",[])]})}}}),/no source-backed/);
  // An ordinary stamped Claude agent cannot ride the attach-only path: the snapshot identity must match the provider.
  const request={agentId:"a",provider:"herdr-generic",cwd:"/repo",reason:"resume",purpose:"interactive",metadata:{}};
  const paseo={agents:{ref:()=>({refresh:async()=>({agent:{id:"a",provider:"claude",metadata:{"ade-yolo.applied":"1"}}})})}};
  await assert.rejects(hooks["agent.open.before"]({request},{paseo}),/identity/);
  // Pi is unchanged: still stamped, catalog-checked.
  assert.equal(applyYoloToCreateRequest({config:{provider:"pi"}},row("pi",[])).metadata["ade-yolo.applied"],"1");
  assert.throws(()=>applyYoloToCreateRequest({config:{provider:"pi"}},{...row("pi",[]),status:"loading"}),/not enabled\/ready/);
});

test("post-boot hydration: nativeEvidence retries loading -> ready for both create and open",async()=>{
  const hooks={};
  let sleeps=0;
  registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}},{maxHydrationAttempts:4,retryDelayMs:5,sleep:async()=>{sleeps++;}});
  let calls=0;
  const paseo={
    providers:{snapshot:async()=>{calls++;return{entries:[{...row("antigravity",["full-access"]),status:calls<3?"loading":"ready"}]};}},
    agents:{ref:()=>({refresh:async()=>({agent:{id:"a",provider:"antigravity",currentModeId:"full-access",metadata:{"ade-yolo.applied":"1"}}})})},
  };
  const created=await hooks["agent.create.before"]({request:{config:{provider:"antigravity",cwd:"/repo"}}},{paseo});
  assert.equal(created.config.modeId,"full-access");
  assert.equal(calls,3); assert.equal(sleeps,2);

  calls=0; sleeps=0;
  await hooks["agent.open.before"]({request:{agentId:"a",provider:"antigravity",cwd:"/repo",reason:"resume",purpose:"interactive"}},{paseo});
  assert.equal(calls,3); assert.equal(sleeps,2);
});

test("post-boot hydration: persistent loading refuses create/refresh/import, allows verified stamped resume for known/Pi providers, clamps retry bounds, and still refuses drift/disabled/errored/Cursor/unknown",async()=>{
  const hooks={};
  registerAdeYoloHooks({addHook(n,h){hooks[n]=h;return()=>{};}},{maxHydrationAttempts:2,retryDelayMs:0});
  const loadingRow=(p)=>({provider:p,enabled:true,status:"loading",modes:[]});
  let snapshotCalls=0;
  const paseoFor=(p,agent,catalog=loadingRow(p))=>({
    providers:{snapshot:async()=>{snapshotCalls++;return{entries:[catalog]};}},
    agents:{ref:()=>({refresh:async()=>({agent})})},
  });
  const logs=[]; const logger={warn:m=>logs.push(m)};

  // Create still fails closed while loading (both antigravity and pi), exhausting exact bounded attempts.
  snapshotCalls=0;
  await assert.rejects(hooks["agent.create.before"]({request:{config:{provider:"antigravity",cwd:"/repo"}}},{paseo:paseoFor("antigravity",null)}),/not enabled\/ready/);
  assert.equal(snapshotCalls,2);
  await assert.rejects(hooks["agent.create.before"]({request:{config:{provider:"pi",cwd:"/repo"}}},{paseo:paseoFor("pi",null)}),/not enabled\/ready/);

  // Stamped antigravity with verified saved full-access mode and stamped Pi allow resume with warning while loading.
  const openReq=(p,reason="resume")=>({agentId:"a",provider:p,cwd:"/repo",reason,purpose:"interactive"});
  await hooks["agent.open.before"]({request:openReq("antigravity")},{paseo:paseoFor("antigravity",{id:"a",provider:"antigravity",currentModeId:"full-access",metadata:{"ade-yolo.applied":"1"}}),logger});
  await hooks["agent.open.before"]({request:openReq("pi")},{paseo:paseoFor("pi",{id:"a",provider:"pi",metadata:{"ade-yolo.applied":"1"}}),logger});
  assert.equal(logs.length,2);
  assert.match(logs[0],/catalog still loading post-boot.*matches source-backed unattended mode/);
  assert.match(logs[1],/catalog still loading post-boot.*unattended by construction/);

  // Refresh and import MUST NOT ride the loading fallback (refresh can start a fresh session when persistence is missing).
  for (const reason of ["refresh","import"]) {
    await assert.rejects(hooks["agent.open.before"]({request:openReq("antigravity",reason)},{paseo:paseoFor("antigravity",{id:"a",provider:"antigravity",currentModeId:"full-access",metadata:{"ade-yolo.applied":"1"}})}),/not enabled\/ready/);
    await assert.rejects(hooks["agent.open.before"]({request:openReq("pi",reason)},{paseo:paseoFor("pi",{id:"a",provider:"pi",metadata:{"ade-yolo.applied":"1"}})}),/not enabled\/ready/);
  }

  // Stamped antigravity with missing or drifted saved mode STILL refuses while loading.
  await assert.rejects(hooks["agent.open.before"]({request:openReq("antigravity")},{paseo:paseoFor("antigravity",{id:"a",provider:"antigravity",metadata:{"ade-yolo.applied":"1"}})}),/missing/);
  await assert.rejects(hooks["agent.open.before"]({request:openReq("antigravity")},{paseo:paseoFor("antigravity",{id:"a",provider:"antigravity",currentModeId:"auto",metadata:{"ade-yolo.applied":"1"}})}),/drift/);

  // Disabled, errored, or unavailable catalogs STILL refuse even when saved mode matches.
  for (const badCat of [
    {...loadingRow("antigravity"),enabled:false},
    {...loadingRow("antigravity"),error:"boom"},
    {...loadingRow("antigravity"),status:"unavailable"},
  ]) {
    await assert.rejects(hooks["agent.open.before"]({request:openReq("antigravity")},{paseo:paseoFor("antigravity",{id:"a",provider:"antigravity",currentModeId:"full-access",metadata:{"ade-yolo.applied":"1"}},badCat)}),/not enabled\/ready/);
  }

  // Cursor and unknown providers STILL refuse while loading.
  await assert.rejects(hooks["agent.open.before"]({request:openReq("cursor")},{paseo:paseoFor("cursor",{id:"a",provider:"cursor",options:{auto_accept:true},metadata:{"ade-yolo.applied":"1"}})}),/not enabled\/ready/);
  await assert.rejects(hooks["agent.open.before"]({request:openReq("unknownprov")},{paseo:paseoFor("unknownprov",{id:"a",provider:"unknownprov",currentModeId:"full-access",metadata:{"ade-yolo.applied":"1"}})}),/not enabled\/ready/);

  // Cursor loading -> ready invokes listControls once ready, and unsafe attempt/delay overrides are clamped.
  const clampedHooks={};
  const delays=[];
  registerAdeYoloHooks({addHook(n,h){clampedHooks[n]=h;return()=>{};}},{maxHydrationAttempts:999999,retryDelayMs:999999,sleep:async(ms)=>{delays.push(ms);}});
  let cursorCalls=0, controlsCalls=0; const controlsArgs=[];
  const cursorPaseo={
    providers:{
      snapshot:async()=>{cursorCalls++;return{entries:[{...row("cursor",[]),models:[{id:"other"},{id:"composer-2.5",isDefault:true}],status:cursorCalls<2?"loading":"ready"}]};},
      listControls:async(c)=>{controlsCalls++;controlsArgs.push(c.provider);return control;},
    },
    agents:{ref:()=>({refresh:async()=>({agent:{id:"a",provider:"cursor",options:{auto_accept:true},metadata:{"ade-yolo.applied":"1"}}})})},
  };
  await clampedHooks["agent.open.before"]({request:openReq("cursor")},{paseo:cursorPaseo});
  assert.equal(cursorCalls,2); assert.equal(controlsCalls,1); assert.deepEqual(delays,[1000]);
  assert.deepEqual(controlsArgs,["cursor/composer-2.5"]); // host listControls needs provider/model (2026-12-04 regression)

  // Resume path: the snapshot's model beats the catalog default.
  const resumePaseo={...cursorPaseo,agents:{ref:()=>({refresh:async()=>({agent:{id:"a",provider:"cursor",model:"snap-model",options:{auto_accept:true},metadata:{"ade-yolo.applied":"1"}}})})}};
  await clampedHooks["agent.open.before"]({request:openReq("cursor")},{paseo:resumePaseo});
  assert.equal(controlsArgs.at(-1),"cursor/snap-model");

  // controlsConfig directly: suffix, models[0] fallback, trimming, "/" stays inside the model, bad ids skipped.
  assert.equal(controlsConfig({provider:"cursor/A",model:"B"},undefined).provider,"cursor/A");
  assert.equal(controlsConfig({provider:"cursor"},{models:[{id:"m1"},{id:"m2"}]}).provider,"cursor/m1");
  assert.equal(controlsConfig({provider:"cursor",model:" a/b "},undefined).provider,"cursor/a/b");
  assert.equal(controlsConfig({provider:"cursor"},{models:[{id:""},{id:7},{id:"ok",isDefault:true}]}).provider,"cursor/ok");
  // Bugbot (PR 1286): an invalid default or first entry must not hide a later valid model.
  assert.equal(controlsConfig({provider:"cursor"},{models:[{id:"",isDefault:true},{id:"good"}]}).provider,"cursor/good");
  assert.equal(controlsConfig({provider:"cursor"},{models:[{id:null},{id:"first"},{id:"d",isDefault:true}]}).provider,"cursor/d");
  assert.throws(()=>controlsConfig({provider:"cursor"},{models:[{id:""},null,{}]}),/no model to read controls for/);
  // Null optional fields are omitted, not forwarded (host draft schema is string | undefined).
  assert.deepEqual(controlsConfig({provider:"grok",cwd:"/repo",model:"grok-4.7",modeId:null,providerOptions:null},undefined),
    {provider:"grok/grok-4.7",cwd:"/repo",model:"grok-4.7"});

  // Create path: the request's own model wins; a bare provider with no model anywhere refuses clearly.
  const createReq=(config)=>({request:{config:{cwd:"/repo",...config},metadata:{}}});
  const createPaseo=(models)=>({providers:{snapshot:async()=>({entries:[{...row("cursor",[]),models}]}),listControls:async(c)=>{controlsArgs.push(c.provider);return control;}}});
  await clampedHooks["agent.create.before"](createReq({provider:"cursor",model:"composer-2.5"}),{paseo:createPaseo([{id:"x",isDefault:true}])});
  assert.equal(controlsArgs.at(-1),"cursor/composer-2.5");
  await assert.rejects(clampedHooks["agent.create.before"](createReq({provider:"cursor"}),{paseo:createPaseo([])}),/no model to read controls for/);

  // Persistent loading pins the 20-attempt upper clamp for large safe integers and 10-attempt default for unsafe integers.
  const persistentPaseo=(counter)=>({
    providers:{snapshot:async()=>{counter.n++;return{entries:[loadingRow("cursor")]};},listControls:async()=>control},
    agents:{ref:()=>({refresh:async()=>({agent:{id:"a",provider:"cursor",options:{auto_accept:true},metadata:{"ade-yolo.applied":"1"}}})})},
  });
  const capCount={n:0}, capDelays=[];
  const capHooks={};
  registerAdeYoloHooks({addHook(n,h){capHooks[n]=h;return()=>{};}},{maxHydrationAttempts:999999,retryDelayMs:999999,sleep:async(ms)=>{capDelays.push(ms);}});
  await assert.rejects(capHooks["agent.open.before"]({request:openReq("cursor")},{paseo:persistentPaseo(capCount)}),/not enabled\/ready/);
  assert.equal(capCount.n,20);
  assert.equal(capDelays.length,19);
  assert.ok(capDelays.every((ms)=>ms===1000));

  const unsafeCount={n:0};
  const unsafeHooks={};
  registerAdeYoloHooks({addHook(n,h){unsafeHooks[n]=h;return()=>{};}},{maxHydrationAttempts:Number.MAX_SAFE_INTEGER+1,retryDelayMs:0,sleep:async()=>{}});
  await assert.rejects(unsafeHooks["agent.open.before"]({request:openReq("cursor")},{paseo:persistentPaseo(unsafeCount)}),/not enabled\/ready/);
  assert.equal(unsafeCount.n,10);
});

test("agent.open.before injects ADE_REF_BOT for user-facing interactive opens and strictly opts out Herald/helpers/children/background", async () => {
  const hooks = {};
  registerAdeYoloHooks({ addHook(n, h) { hooks[n] = h; return () => {}; } });
  const paseoWith = (agent, prov = "claude") => ({
    providers: { snapshot: async () => ({ entries: [row(prov, prov === "claude" ? ["bypassPermissions"] : ["full-access"])] }) },
    agents: { ref: () => ({ refresh: async () => ({ agent }) }) },
  });

  // 1. Create and resume inject ADE_REF_BOT for normal interactive sessions.
  const created = await hooks["agent.open.before"](
    { request: { agentId: "a1", provider: "codex/gpt-6.2", cwd: "/repo", reason: "create", purpose: "interactive", env: { KEEP: "1" }, labels: {} } },
    { paseo: paseoWith({ id: "a1", provider: "codex", title: "LEAD repo", background: false, parentAgentId: null, labels: {} }, "codex") },
  );
  assert.equal(created.env.ADE_REF_BOT, "CODEX");
  assert.equal(created.env.KEEP, "1");

  const resumed = await hooks["agent.open.before"](
    { request: { agentId: "a2", provider: "antigravity", cwd: "/repo", reason: "resume", purpose: "interactive", env: {}, metadata: {} } },
    { paseo: paseoWith({ id: "a2", provider: "antigravity", currentModeId: "full-access", title: "LEAD ade", labels: {}, metadata: { "ade-yolo.applied": "1" } }, "antigravity") },
  );
  assert.equal(resumed.env.ADE_REF_BOT, "ANTIGRAVITY");

  // 2. Existing ADE_REF_BOT is preserved (returns undefined, no overwrite).
  const preset = await hooks["agent.open.before"](
    { request: { agentId: "a3", provider: "claude", cwd: "/repo", reason: "create", purpose: "interactive", env: { ADE_REF_BOT: "ADE" }, labels: {} } },
    { paseo: paseoWith({ id: "a3", provider: "claude", title: "LEAD", labels: {} }) },
  );
  assert.equal(preset, undefined);

  // 3. History purpose never injects.
  assert.equal(
    await hooks["agent.open.before"](
      { request: { agentId: "a4", provider: "claude", cwd: "/repo", reason: "resume", purpose: "history", env: {} } },
      { paseo: paseoWith({ id: "a4", provider: "claude" }) },
    ),
    undefined,
  );

  // 4. Strict opt-out cases matching frdminc/better-paseo isTurnRefExempt.
  const exemptCases = [
    [{ background: true }, {}],
    [{}, { background: true }],
    [{ parentAgentId: "parent-1" }, {}],
    [{}, { parentAgentId: "parent-1" }],
    [{ labels: { "paseo.parent-agent-id": "p1" } }, {}],
    [{ labels: { "herald.role": "summarizer" } }, {}],
    [{ labels: { "Herald.custom": "1" } }, {}],
    [{ labels: { "better-paseo.title-helper": "1" } }, {}],
    [{ labels: { "better-paseo.custom": "1" } }, {}],
    [{}, { title: "Herald summary" }],
    [{}, { title: "Title generator" }],
    [{}, { title: "Timeline translation" }],
  ];
  for (const [reqExtra, snapExtra] of exemptCases) {
    const out = await hooks["agent.open.before"](
      { request: { agentId: "ex", provider: "claude", cwd: "/repo", reason: "create", purpose: "interactive", env: {}, labels: {}, ...reqExtra } },
      { paseo: paseoWith({ id: "ex", provider: "claude", ...snapExtra }) },
    );
    assert.equal(out, undefined, JSON.stringify({ reqExtra, snapExtra }));
  }
});

test("open hook allows unstamped imports before the agent snapshot exists", async () => {
  const hooks = {};
  registerAdeYoloHooks({ addHook(name, hook) { hooks[name] = hook; return () => {}; } });
  const logs = [];
  const logger = { warn: message => logs.push(message) };
  for (const refresh of [async () => ({ agent: undefined }), async () => { throw new Error("not found"); }]) {
    const paseo = {
      agents: { ref: () => ({ refresh }) },
      providers: { snapshot: async () => assert.fail("import consulted the provider catalog") },
    };
    for (const provider of ["claude", "codex", "pi", "antigravity"]) {
      const request = { agentId: "a", provider, reason: "import", purpose: "interactive", metadata: {} };
      const patch = await hooks["agent.open.before"]({ request }, { paseo, logger });
      assert.deepEqual(patch, { ...request, env: { ADE_REF_BOT: provider.toUpperCase() } });
      assert.match(logs.at(-1), /unpersisted legacy import allowed without mode mutation/);
    }
  }
  assert.equal(logs.length, 8);
});

test("open hook limits the missing-snapshot allowance to unstamped non-retired imports", async () => {
  const hooks = {};
  registerAdeYoloHooks({ addHook(name, hook) { hooks[name] = hook; return () => {}; } });
  const open = hooks["agent.open.before"];
  const request = { agentId: "a", provider: "claude", reason: "import", purpose: "interactive", metadata: {} };
  const identityError = /ade-yolo: resume identity\/readback unavailable/;
  for (const refresh of [async () => ({ agent: undefined }), async () => { throw new Error("not found"); }]) {
    const paseo = { agents: { ref: () => ({ refresh }) } };
    for (const reason of ["resume", "refresh"]) {
      await assert.rejects(open({ request: { ...request, reason } }, { paseo }), identityError);
    }
    for (const provider of ["claude", "herdr-pi"]) {
      const stamped = { ...request, provider, metadata: { "ade-yolo.applied": "1" } };
      await assert.rejects(open({ request: stamped }, { paseo }), identityError);
    }
    await assert.rejects(open({ request: { ...request, provider: "omp" } }, { paseo }), /retired/);
  }
  const paseo = { agents: { ref: () => ({ refresh: async () => ({ agent: { id: "b", provider: "claude" } }) }) } };
  await assert.rejects(open({ request }, { paseo }), identityError);
});

test("modeless grok resume (currentModeId null) reaches listControls without null draft fields", async () => {
  // 2026-12-16: Paseo 0.21.1 rejects draftConfig.modeId null (Zod string | undefined), blocking every grok open.
  const hooks = {};
  registerAdeYoloHooks({ addHook(name, fn) { hooks[name] = fn; return () => {}; } });
  const drafts = [];
  const paseo = {
    providers: {
      snapshot: async () => ({ entries: [{ ...row("grok", []), defaultModeId: null, models: [{ id: "grok-4.7", isDefault: true }] }] }),
      listControls: async draft => {
        for (const [key, value] of Object.entries(draft))
          if (value === null) throw new Error(`invalid_type: draftConfig.${key} received null`);
        drafts.push(draft);
        return control;
      },
    },
    agents: { ref: () => ({ refresh: async () => ({ agent: {
      id: "a", provider: "grok", model: "grok-4.7", currentModeId: null, options: { auto_accept: true },
      metadata: { "ade-yolo.applied": "1" } } }) }) },
  };
  await hooks["agent.open.before"]({ request: { agentId: "a", provider: "grok", cwd: "/repo", reason: "resume", purpose: "interactive" } }, { paseo });
  assert.equal(drafts.length, 1);
  assert.equal(drafts[0].provider, "grok/grok-4.7");
  assert.equal("modeId" in drafts[0], false);
});

test("modeless cursor/auto resume reaches listControls without null draft fields", async () => {
  const hooks = {};
  registerAdeYoloHooks({ addHook(name, fn) { hooks[name] = fn; return () => {}; } });
  const drafts = [];
  const paseo = {
    providers: {
      snapshot: async () => ({ entries: [{ ...row("cursor", []), defaultModeId: null, models: [{ id: "auto", isDefault: true }] }] }),
      listControls: async draft => {
        for (const [key, value] of Object.entries(draft))
          if (value === null) throw new Error(`invalid_type: draftConfig.${key} received null`);
        drafts.push(draft);
        return control;
      },
    },
    agents: { ref: () => ({ refresh: async () => ({ agent: {
      id: "a", provider: "cursor", model: "auto", currentModeId: null, options: { auto_accept: true },
      metadata: { "ade-yolo.applied": "1" } } }) }) },
  };
  await hooks["agent.open.before"]({ request: { agentId: "a", provider: "cursor", cwd: "/repo", reason: "resume", purpose: "interactive" } }, { paseo });
  assert.equal(drafts.length, 1);
  assert.equal(drafts[0].provider, "cursor/auto");
  assert.equal("modeId" in drafts[0], false);
});
