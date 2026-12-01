// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test=require('node:test')
const assert=require('node:assert/strict')
const vm=require('node:vm')
const {workerFixture,restartWorker}=require('./fixtures/fake-chrome')
const harness=require('./fixtures/field-redaction-harness')
const R='https://www.reddit.com'
const tick=()=>new Promise(r=>setImmediate(r))
const reads=id=>[['chrome.dom.snapshot',{tabId:id}],['chrome.accessibility.snapshot',{tabId:id}],['chrome.tabs.list',{includeDetails:true}],['chrome.frames.list',{tabId:id}],['chrome.screenshot',{tabId:id}]]
function copies(f){for(const [area,data]of [[f.chrome.storage.local,f.stored],[f.chrome.storage.session,f.session]]){const set=area.set;area.set=values=>set(JSON.parse(JSON.stringify(values)));area.get=async()=>JSON.parse(JSON.stringify(data))}}
function documentProbe(f,h){const execute=f.chrome.scripting.executeScript;f.chrome.scripting.executeScript=(d,cb)=>d.target.allFrames&&!d.args?cb([{frameId:0,documentId:'static',result:vm.runInContext('('+d.func.toString()+')()',h.context)}]):execute(d,cb)}
async function own(f){return(await f.context.getAgentWorkspace().openTab('moderation',R)).tab}
async function refused(f,id){for(const [tool,args]of reads(id)){
 if(tool==='chrome.tabs.list'){const result=await f.run(tool,args).catch(e=>e);if(result.code)assert.ok(['LOCAL_ACTION_TAB_UNVERIFIABLE','LOCAL_ACTION_USER_USED_TAB'].includes(result.code));else {assert.ok(!result.tabs.some(t=>t.id===id));assert.ok(result.notes.some(n=>n.tabId===id&&n.code==='tab_unverifiable'))}}
 else await assert.rejects(f.run(tool,args),e=>['LOCAL_ACTION_TAB_UNVERIFIABLE','LOCAL_ACTION_USER_USED_TAB'].includes(e.code))
}assert.equal(f.log.sent.filter(x=>x.message.type==='hermes-command').length,0);assert.equal(f.log.captured.length,0)}
for(const fault of ['reject','hang'])test(`R17 first journal ${fault}, mark, ungroup and restart: all five reads refuse`,async()=>{
 let f=await workerFixture({mayUseMyTabs:true});copies(f);const t=await own(f);await f.context.getAgentWorkspace().allMemberTabs()
 const member=f.addTab({windowId:t.windowId,groupId:f.tabs.get(t.id).groupId,url:R+'/PRIVATE_MARKER',title:'PRIVATE_MARKER'})
 await f.context.tabUseState(f.chrome,member,{created:true})
 const set=f.chrome.storage.session.set
 f.chrome.storage.session.set=values=>Object.hasOwn(values,'sidecarReadProtected:'+member.id)?(fault==='hang'?new Promise(()=>{}):Promise.reject(Error('first journal failed'))):set(values)
 await f.run('chrome.tabs.list',{includeDetails:true}) // independent local history succeeds
 assert.equal((await f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:member})).ok,true)
 const records=[...Object.entries(f.session),...Object.entries(f.stored)].filter(([k,v])=>(k.startsWith('sidecarTab:'+member.id+':')||k==='sidecarPendingTabUse:'+member.id)&&v?.workspace)
 assert.ok(records.length);assert.ok(records.every(([,v])=>v.profile==='moderation'))
 f.tabs.get(member.id).groupId=-1;f.chrome.storage.session.set=set;f=await restartWorker(f);await refused(f,member.id)
})
for(const fault of ['reject','hang'])for(const type of ['input','beforeinput','compositionstart','compositionupdate','compositionend','paste','drop'])test(`R17 first latch ${fault}, trusted ${type} without sticky activation, same document restart`,async()=>{
 let f=await workerFixture();copies(f);const h=harness({attrs:{},value:'PRIVATE_MARKER'});h.context.navigator.userActivation={hasBeenActive:false};h.context.window.frames=[];documentProbe(f,h);const t=await own(f)
 const set=f.chrome.storage.local.set
 f.chrome.storage.local.set=values=>Object.hasOwn(values,'sidecarPendingTabUse:'+t.id)?(fault==='hang'?new Promise(()=>{}):Promise.reject(Error('latch failed'))):set(values)
 h.context.chrome.runtime.sendMessage=(message,cb)=>f.hooks.message(message,{id:'fixture',tab:t}).then(cb)
 h.listeners[type]?.({isTrusted:true});await tick()
 assert.equal(h.context.sidecarUserUsed,true)
 assert.ok(['unknown','used'].includes(await f.context.tabUseState(f.chrome,t)))
 f.chrome.storage.local.set=set;f=await restartWorker(f);await refused(f,t.id)
})
test('R17 content retries unacknowledged use and reconnect resends it',async()=>{
 const h=harness({attrs:{}});h.context.navigator.userActivation={hasBeenActive:false};let messages=0
 h.context.chrome.runtime.sendMessage=(_m,cb)=>{messages++;cb({ok:messages>1})}
 h.listeners.input({isTrusted:true});await new Promise(r=>setTimeout(r,300));assert.ok(messages>=2)
 const next=harness({attrs:{}});next.context.navigator.userActivation={hasBeenActive:false};let sends=0
 next.context.chrome.runtime.sendMessage=(_m,cb)=>{sends++;cb({ok:false})};next.listeners.input({isTrusted:true});await tick()
 next.message({type:'sidecar:worker-reconnected'},{},()=>{});await tick();assert.ok(sends>=2)
 assert.equal(next.context.sidecarUserUsed,true)
})
// FINAL12/13 fault boundaries through the production content listener and runtime
// handler. Recovery never substitutes a synthetic used storage response.
for(const fault of ['latch-reject','latch-hang','epoch-reject','epoch-hang','all-local-and-removal-reject','used-reject','used-hang','used-and-removal-reject','queued-behind-hang'])for(const replacement of [false,true])test(`R17 matrix ${fault}, replacement=${replacement}: five no-dispatch refusals`,async()=>{
 let f=await workerFixture();copies(f);let h=harness({attrs:{},value:'PRIVATE_MARKER'});h.context.navigator.userActivation={hasBeenActive:false};h.context.window.frames=[];documentProbe(f,h);let t=await own(f)
 const localSet=f.chrome.storage.local.set,sessionSet=f.chrome.storage.session.set,sessionGet=f.chrome.storage.session.get,remove=f.chrome.storage.session.remove
 if(fault.startsWith('latch-'))f.chrome.storage.local.set=values=>Object.hasOwn(values,'sidecarPendingTabUse:'+t.id)?(fault.endsWith('hang')?new Promise(()=>{}):Promise.reject(Error(fault))):localSet(values)
 if(fault.startsWith('epoch-'))f.chrome.storage.session.get=()=>fault.endsWith('hang')?new Promise(()=>{}):Promise.reject(Error(fault))
 if(fault==='all-local-and-removal-reject'){f.chrome.storage.local.set=()=>Promise.reject(Error(fault));f.chrome.storage.session.remove=()=>Promise.reject(Error(fault))}
 if(fault.startsWith('used-'))f.chrome.storage.session.set=values=>Object.values(values).some(v=>v?.used===true)?(fault==='used-hang'?new Promise(()=>{}):Promise.reject(Error(fault))):sessionSet(values)
 if(fault==='used-and-removal-reject')f.chrome.storage.session.remove=()=>Promise.reject(Error(fault))
 if(fault==='queued-behind-hang'){
   const a=t;t=await own(f)
   f.chrome.storage.session.set=values=>Object.hasOwn(values,`sidecarTab:${a.id}:${a.windowId}`)&&Object.values(values).some(v=>v?.used===true)?new Promise(()=>{}):sessionSet(values)
   f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:a});await tick()
 }
 h.context.chrome.runtime.sendMessage=(message,cb)=>f.hooks.message(message,{id:'fixture',tab:t}).then(cb)
 h.listeners.input({isTrusted:true});await tick();assert.ok(['unknown','used'].includes(await f.context.tabUseState(f.chrome,t)))
 f.chrome.storage.local.set=localSet;f.chrome.storage.session.set=sessionSet;f.chrome.storage.session.get=sessionGet;f.chrome.storage.session.remove=remove
 f.tabs.get(t.id).url=R+'/PRIVATE_MARKER';f.tabs.get(t.id).title='PRIVATE_MARKER'
 if(replacement){h=harness({attrs:{},value:'PRIVATE_MARKER'});h.context.navigator.userActivation={hasBeenActive:false};h.context.window.frames=[];const execute=f.chrome.scripting.executeScript;f.chrome.scripting.executeScript=(d,cb)=>d.target.allFrames&&!d.args?cb([{frameId:0,documentId:'replacement',result:{active:false,children:0}}]):execute(d,cb)}
 f=await restartWorker(f);await refused(f,t.id)
})
test('R17 creation provenance failure refuses before grouping; retry read remains unknown',async()=>{
 const f=await workerFixture();const set=f.chrome.storage.session.set
 f.chrome.storage.session.set=values=>Object.keys(values).some(k=>k.startsWith('sidecarTab:'))?Promise.reject(Error('first provenance failed')):set(values)
 await assert.rejects(own(f));assert.equal(f.groups.size,0)
})
for(const source of ['used','pending','unused'])test(`R17 ${source} alone restores protection without history or journal`,async()=>{
 let f=await workerFixture({mayUseMyTabs:true});copies(f);const t=await own(f)
 if(source!=='unused')await f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:t})
 const tabKey=`sidecarTab:${t.id}:${t.windowId}`,pendingKey='sidecarPendingTabUse:'+t.id
 for(const key of Object.keys(f.session))if(key.startsWith('sidecarReadProtected:')||(key.startsWith('sidecarTab:')&&!(source!=='pending'&&key===tabKey)))delete f.session[key]
 for(const key of Object.keys(f.stored))if(key==='sidecarAgentWorkspace'||key.startsWith('sidecarPendingTabUse:')&&!(source==='pending'&&key===pendingKey))delete f.stored[key]
 f.tabs.get(t.id).groupId=-1
 if(source==='unused'){const execute=f.chrome.scripting.executeScript;f.chrome.scripting.executeScript=(d,cb)=>d.target.allFrames&&!d.args?cb([{frameId:0,documentId:'new-private-document',result:{active:false,children:0}}]):execute(d,cb)}
 f=await restartWorker(f);await refused(f,t.id)
})
test('R17 a fresh worker cannot erase membership carried only by its previous pending latch',async()=>{
 let f=await workerFixture();copies(f);const t=await own(f);await f.context.tabUseState(f.chrome,t,{used:true})
 for(const key of Object.keys(f.session))if(key.startsWith('sidecarTab:')||key.startsWith('sidecarReadProtected:'))delete f.session[key]
 delete f.stored.sidecarAgentWorkspace;f.tabs.get(t.id).groupId=-1;f=await restartWorker(f)
 await f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:f.tabs.get(t.id)})
 assert.equal(f.stored['sidecarPendingTabUse:'+t.id].workspace,true);assert.equal(f.stored['sidecarPendingTabUse:'+t.id].profile,'moderation')
})
for(const fault of ['reject','hang'])for(const step of ['member-provenance','unused-refresh','replacement-record'])test(`R17 ${step} ${fault} remains unknown and five reads have no effects`,async()=>{
 let f=await workerFixture({mayUseMyTabs:true});copies(f);let doc='original';const execute=f.chrome.scripting.executeScript
 f.chrome.scripting.executeScript=(d,cb)=>d.target.allFrames&&!d.args?cb([{frameId:0,documentId:doc,result:{active:false,children:0}}]):execute(d,cb)
 let t=await own(f);await f.context.getAgentWorkspace().allMemberTabs();const set=f.chrome.storage.session.set
 if(step==='member-provenance')t=f.addTab({windowId:t.windowId,groupId:f.tabs.get(t.id).groupId,url:R+'/member'})
 if(step==='replacement-record'){const old=t;t=f.addTab({...t,id:t.id+10000});f.tabs.delete(old.id);f.old=old}
 f.chrome.storage.session.set=values=>Object.hasOwn(values,`sidecarTab:${t.id}:${t.windowId}`)?(fault==='hang'?new Promise(()=>{}):Promise.reject(Error(step))):set(values)
 if(step==='unused-refresh'){doc='replacement';assert.equal(await f.context.activationState(f.chrome,t.id),'unused');await new Promise(r=>setTimeout(r,fault==='hang'?550:20))}
 else if(step==='replacement-record'){await f.context.getAgentWorkspace().replaced(t.id,f.old.id);await assert.rejects(f.context.replaceTabUse(f.chrome,t.id,f.old.id))}
 else {const result=await f.run('chrome.tabs.list',{includeDetails:true});assert.ok(!result.tabs.some(x=>x.id===t.id));assert.ok(result.notes.some(x=>x.tabId===t.id))}
 assert.ok(['unknown','used'].includes(await f.context.tabUseState(f.chrome,t)))
 f.chrome.storage.session.set=set
 if(step==='member-provenance')await f.context.getAgentWorkspace().observeTab(t)
 f=await restartWorker(f);await refused(f,t.id)
})
