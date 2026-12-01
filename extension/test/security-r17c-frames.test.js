// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm')
const {workerFixture,restartWorker}=require('./fixtures/fake-chrome')
const harness=require('./fixtures/field-redaction-harness')
const tick=()=>new Promise(r=>setImmediate(r))
const reads=id=>[['chrome.dom.snapshot',{tabId:id}],['chrome.accessibility.snapshot',{tabId:id}],['chrome.tabs.list',{includeDetails:true}],['chrome.frames.list',{tabId:id}],['chrome.screenshot',{tabId:id}]]
// Chrome storage dictionaries do not preserve JS insertion order (R17e).
const storageClone=v=>JSON.parse(JSON.stringify(v,(_,x)=>x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x))
function copies(f){for(const [area,data]of [[f.chrome.storage.local,f.stored],[f.chrome.storage.session,f.session]]){const set=area.set;area.set=v=>set(storageClone(v));area.get=async()=>storageClone(data)}}
async function scene(){
 let f=await workerFixture({mayUseMyTabs:true,before:f=>{f.chrome.tabs.onUpdated={addListener:fn=>f.hooks.updated=fn}}});copies(f)
 let frames=[]
 function frame(id,doc,parent=-1){const h=harness({attrs:{},value:'PRIVATE_MARKER',nested:parent!==-1});h.context.navigator.userActivation={hasBeenActive:false};return {id,doc,parent,h}}
 function wire(){for(const x of frames){const w=x.h.context.window;w.frames=frames.filter(y=>y.parent===x.id).map(y=>y.h.context.window);w.parent=x.parent<0?w:frames.find(y=>y.id===x.parent).h.context.window;w.top=frames[0].h.context.window}}
 frames=[frame(0,'top'),frame(2,'child',0)];wire()
 const execute=f.chrome.scripting.executeScript
 f.chrome.scripting.executeScript=(d,cb)=>d.target.allFrames&&!d.args?cb(frames.map(x=>({frameId:x.id,documentId:x.doc,result:vm.runInContext('('+d.func.toString()+')()',x.h.context)}))):execute(d,cb)
 const t=(await f.context.getAgentWorkspace().openTab('moderation','https://www.reddit.com')).tab
 return {get f(){return f},t,get frames(){return frames},frame,wire,change:v=>{frames=v;wire()},restart:async()=>{f=await restartWorker(f)}}
}
async function refuse(s){assert.equal(await s.f.context.tabUseState(s.f.chrome,s.t),'unknown');for(const [tool,args]of reads(s.t.id)){
 const r=await s.f.run(tool,args).catch(e=>e)
 if(r.code)assert.ok(['LOCAL_ACTION_TAB_UNVERIFIABLE','LOCAL_ACTION_USER_USED_TAB'].includes(r.code));else {assert.equal(tool,'chrome.tabs.list');assert.ok(!r.tabs.some(t=>t.id===s.t.id));assert.ok(r.notes.some(n=>n.tabId===s.t.id))}
}assert.equal(s.f.log.sent.filter(x=>x.message.type==='hermes-command').length,0);assert.equal(s.f.log.captured.length,0)}
for(const variant of ['child replaced','child added','child removed','nested replaced','srcdoc replaced'])test('R17c both mark writes fail; '+variant+'; five reads refuse after restart',async()=>{
 const s=await scene()
 if(variant==='nested replaced'){s.change([...s.frames,s.frame(3,'nested',2)]);await s.f.context.activationState(s.f.chrome,s.t.id);await new Promise(r=>setTimeout(r,20))}
 const used=s.frames.at(-1),local=s.f.chrome.storage.local.set,session=s.f.chrome.storage.session.set
 s.f.chrome.storage.local.set=()=>Promise.reject(Error('local mark failed'))
 s.f.chrome.storage.session.set=v=>Object.values(v).some(x=>x?.used===true)?Promise.reject(Error('used record failed')):session(v)
 used.h.context.chrome.runtime.sendMessage=(m,cb)=>s.f.hooks.message(m,{id:'fixture',frameId:used.id,tab:s.t}).then(cb)
 used.h.listeners.input({isTrusted:true});await tick();assert.equal(await s.f.context.tabUseState(s.f.chrome,s.t),'unknown')
 if(variant==='child added')s.change([...s.frames,s.frame(4,'added',0)])
 else if(variant==='child removed')s.change([s.frames[0]])
 else {const last=s.frames.at(-1);s.change([...s.frames.slice(0,-1),s.frame(last.id,variant==='srcdoc replaced'?'about:srcdoc-new':'replacement',last.parent)])}
 s.f.chrome.storage.local.set=local;s.f.chrome.storage.session.set=session;await s.restart();await refuse(s)
})
for(const variant of ['added','removed','replaced','reparented'])test('R17c inactive frame set changed across restart: '+variant,async()=>{
 const s=await scene()
 if(variant==='added')s.change([...s.frames,s.frame(4,'added',0)])
 if(variant==='removed')s.change([s.frames[0]])
 if(variant==='replaced')s.change([s.frames[0],s.frame(2,'new',0)])
 if(variant==='reparented'){s.change([...s.frames,s.frame(3,'nested',2)]);assert.equal(await s.f.context.activationState(s.f.chrome,s.t.id),'unused');await new Promise(r=>setTimeout(r,20));s.frames[2].parent=0;s.wire()}
 await s.restart();await refuse(s)
})
test('R17c legacy top-only provenance cannot restore unused',async()=>{const s=await scene();delete s.f.session[`sidecarTab:${s.t.id}:${s.t.windowId}`].frames;await s.restart();await refuse(s)})
for(const variant of ['static iframe','nested iframe','srcdoc iframe','reordered probe','alive child refresh','complete child refresh'])test('R17c healthy restart availability: '+variant,async()=>{
 const s=await scene()
 if(variant==='nested iframe')s.change([...s.frames,s.frame(3,'nested',2)])
 if(variant==='srcdoc iframe')s.frames[1].doc='srcdoc-static'
 if(variant.includes('refresh'))s.frames[1].doc='child-new'
 if(variant==='complete child refresh')s.f.hooks.updated(s.t.id,{status:'complete'},s.t)
 else assert.equal(await s.f.context.activationState(s.f.chrome,s.t.id),'unused')
 await new Promise(r=>setTimeout(r,20));const record=s.f.session[`sidecarTab:${s.t.id}:${s.t.windowId}`]
 assert.equal(record.frames.length,s.frames.length);assert.ok(record.frames.every(x=>Number.isInteger(x.parentFrameId)))
 if(variant==='reordered probe'){const execute=s.f.chrome.scripting.executeScript;s.f.chrome.scripting.executeScript=(d,cb)=>execute(d,r=>cb(d.target.allFrames&&!d.args?r.reverse():r))}
 await s.restart();assert.equal(await s.f.context.tabUseState(s.f.chrome,s.t),'unused')
 for(const [tool,args]of reads(s.t.id))await s.f.run(tool,args)
})
