// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test=require('node:test')
const assert=require('node:assert/strict')
const {workerFixture,restartWorker,PANEL}=require('./fixtures/fake-chrome')
const R='https://www.reddit.com',tick=()=>new Promise(r=>setImmediate(r))
const reads=id=>[['chrome.dom.snapshot',{tabId:id}],['chrome.accessibility.snapshot',{tabId:id}],['chrome.tabs.list',{includeDetails:true}],['chrome.frames.list',{tabId:id}],['chrome.screenshot',{tabId:id}]]
function copies(f){for(const [area,data]of [[f.chrome.storage.local,f.stored],[f.chrome.storage.session,f.session]]){const set=area.set;area.set=values=>set(JSON.parse(JSON.stringify(values)));area.get=async()=>JSON.parse(JSON.stringify(data))}}
async function own(f){return(await f.context.getAgentWorkspace().openTab('moderation',R)).tab}
function docs(f){let doc='original',fault=false;const execute=f.chrome.scripting.executeScript;f.chrome.scripting.executeScript=(d,cb)=>d.target.allFrames&&!d.args?cb(fault?[]:[{frameId:0,documentId:doc,result:{active:false,children:0}}]):execute(d,cb);return {change:id=>{doc=id},fault:v=>{fault=v}}}
test('F17-02 latch rejection still attempts used record in independent session storage',async()=>{
 const f=await workerFixture();copies(f);const t=await own(f),set=f.chrome.storage.session.set;let usedWrites=0
 f.chrome.storage.local.set=()=>Promise.reject(Error('local unavailable'))
 f.chrome.storage.session.set=v=>{if(Object.values(v).some(x=>x?.used===true))usedWrites++;return set(v)}
 await f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:t});assert.ok(usedWrites>0)
})
test('F17-02 journal rejection still attempts independent local history write',async()=>{
 const f=await workerFixture({mayUseMyTabs:true});copies(f);const t=await own(f);await f.context.getAgentWorkspace().allMemberTabs();const member=f.addTab({windowId:t.windowId,groupId:f.tabs.get(t.id).groupId,url:R+'/member'})
 const set=f.chrome.storage.session.set,local=f.chrome.storage.local.set;let attempts=0
 f.chrome.storage.session.set=v=>Object.hasOwn(v,'sidecarReadProtected:'+member.id)?Promise.reject(Error('journal unavailable')):set(v)
 f.chrome.storage.local.set=v=>{if(v.sidecarAgentWorkspace?.readProtectedTabIds.includes(member.id))attempts++;return local(v)}
 await f.run('chrome.tabs.list',{includeDetails:true}).catch(()=>{});assert.ok(attempts>0)
})
test('F17-04 transient first inactive probe failure does not poison worker lifetime',async()=>{
 let f=await workerFixture();copies(f);const d=docs(f),t=await own(f);f=await restartWorker(f);d.fault(true)
 assert.equal(await f.context.tabUseState(f.chrome,t),'unknown');d.fault(false);assert.equal(await f.context.tabUseState(f.chrome,t),'unused')
})
test('F17-03 no storage await after final inactive activation probe',async()=>{
 const f=await workerFixture();copies(f);const t=await own(f),trace=[]
 for(const name of ['local','session'])for(const op of ['get','set']){const old=f.chrome.storage[name][op];f.chrome.storage[name][op]=(...args)=>{trace.push(name+'.'+op);return old(...args)}}
 const execute=f.chrome.scripting.executeScript;f.chrome.scripting.executeScript=(d,cb)=>{if(d.target.allFrames&&!d.args)trace.push('probe');return execute(d,cb)}
 assert.equal(await f.context.activationState(f.chrome,t.id),'unused');assert.equal(trace.at(-1),'probe',trace.join(','))
})
test('F17-05 forget works before workspace load after restart',async()=>{
 let f=await workerFixture();copies(f);const t=await own(f);f=await restartWorker(f)
 await f.context.getAgentWorkspace().forget(t.id);await f.context.getAgentWorkspace().load()
 assert.equal(f.context.getAgentWorkspace().state().profiles.moderation.tabIds.includes(t.id),false)
})
test('F17-01 completed new own document refreshes provenance while worker is alive',async()=>{
 const f=await workerFixture({before:f=>{f.chrome.tabs.onUpdated={addListener:fn=>{f.hooks.updated=fn}}}});copies(f);const d=docs(f),t=await own(f)
 d.change('new-document');f.hooks.updated(t.id,{status:'complete'},f.tabs.get(t.id));await tick()
 assert.equal(f.session[`sidecarTab:${t.id}:${t.windowId}`].documentId,'new-document')
})
test('F17-01 five stranded unknown own tabs do not exhaust the working cap',async()=>{
 let f=await workerFixture();copies(f);const d=docs(f);for(let i=0;i<5;i++)await own(f);d.change('replacement');f=await restartWorker(f)
 assert.ok(await f.run('chrome.tabs.create',{url:R+'/fresh'}))
})
test('F17-01 one stranded unknown tab is omitted without failing an unfiltered cron detailed list',async()=>{
 let f=await workerFixture();copies(f);const d=docs(f),t=await own(f);d.change('replacement');f=await restartWorker(f)
 const result=await f.run('chrome.tabs.list',{includeDetails:true});assert.equal(result.tabs.some(x=>x.id===t.id),false);assert.ok(result.notes.some(n=>n.tabId===t.id&&n.code==='tab_unverifiable'))
})
for(const fault of ['reject','hang'])test(`R17 failed joined-member provenance ${fault} keeps lifetime read protection and attended card`,async()=>{
 const f=await workerFixture({mayUseMyTabs:true});copies(f);const t=await own(f);await f.context.getAgentWorkspace().allMemberTabs()
 const member=f.addTab({windowId:t.windowId,groupId:f.tabs.get(t.id).groupId,url:R+'/PRIVATE_MARKER'}),set=f.chrome.storage.session.set
 f.chrome.storage.session.set=v=>Object.hasOwn(v,`sidecarTab:${member.id}:${member.windowId}`)?(fault==='hang'?new Promise(()=>{}):Promise.reject(Error('provenance failed'))):set(v)
 await assert.rejects(f.context.getAgentWorkspace().observeTab(member));f.tabs.get(member.id).groupId=-1
 for(const [tool,args]of reads(member.id)){if(tool==='chrome.tabs.list'){const v=await f.run(tool,args);assert.ok(!v.tabs.some(x=>x.id===member.id));assert.ok(v.notes.some(x=>x.tabId===member.id))}else await assert.rejects(f.run(tool,args),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'})}
 const pending=f.run('chrome.dom.snapshot',{tabId:member.id},{caller:'chat'});pending.catch(()=>{})
 for(let i=0;i<100&&!f.gate.view().pending.length;i++)await tick()
 const card=f.gate.view().pending[0];assert.ok(card);await f.gate.decide(card.id,'deny',PANEL);await assert.rejects(pending,{code:'LOCAL_ACTION_DENIED'})
 assert.equal(f.log.sent.filter(x=>x.message.type==='hermes-command').length,0);assert.equal(f.log.captured.length,0)
})
test('F17-05 startup pending cleanup removes only confirmed absent tabs',async()=>{
 const f=await workerFixture();copies(f);const t=await own(f)
 for(const id of [t.id,9999,9998])f.stored['sidecarPendingTabUse:'+id]={used:true,workspace:true,profile:'moderation'}
 const get=f.chrome.tabs.get;f.chrome.tabs.get=id=>id===9998?Promise.reject(Error('temporary Chrome error')):get(id)
 await f.context.cleanupMissingPendingTabUses(f.chrome)
 assert.equal(f.stored['sidecarPendingTabUse:9999'],undefined);assert.ok(f.stored['sidecarPendingTabUse:9998']);assert.ok(f.stored['sidecarPendingTabUse:'+t.id])
})
test('F17-05 confirmed absent tracked ID is pruned without an onRemoved event',async()=>{
 const f=await workerFixture();copies(f);const t=await own(f);f.tabs.delete(t.id)
 await f.context.getAgentWorkspace().memberTabs('moderation');assert.ok(!f.context.getAgentWorkspace().state().profiles.moderation.tabIds.includes(t.id));assert.ok(!f.stored.sidecarAgentWorkspace.profiles.moderation.tabIds.includes(t.id))
})
test('F17-03 unchanged verified document does not rewrite unused provenance',async()=>{
 const f=await workerFixture();copies(f);const t=await own(f),set=f.chrome.storage.session.set;let writes=0
 f.chrome.storage.session.set=v=>{if(Object.hasOwn(v,`sidecarTab:${t.id}:${t.windowId}`))writes++;return set(v)}
 for(let i=0;i<3;i++)assert.equal(await f.context.activationState(f.chrome,t.id),'unused')
 await new Promise(r=>setTimeout(r,20));assert.equal(writes,0)
})
for(const fault of ['reject','hang'])test(`F17-02 replacement pending latch ${fault} still commits a used successor record`,async()=>{
 let f=await workerFixture();copies(f);const old=await own(f),sessionSet=f.chrome.storage.session.set
 f.chrome.storage.session.set=v=>Object.values(v).some(x=>x?.used===true)?Promise.reject(Error('used mark failed')):sessionSet(v)
 await f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:old});f.chrome.storage.session.set=sessionSet
 const next=f.addTab({...old,id:old.id+10000}),localSet=f.chrome.storage.local.set
 f.chrome.storage.local.set=v=>Object.hasOwn(v,'sidecarPendingTabUse:'+next.id)?(fault==='hang'?new Promise(()=>{}):Promise.reject(Error('successor latch failed'))):localSet(v)
 await f.context.getAgentWorkspace().replaced(next.id,old.id);await f.context.replaceTabUse(f.chrome,next.id,old.id)
 assert.equal(f.session[`sidecarTab:${next.id}:${next.windowId}`].used,true)
 f.tabs.delete(old.id);f.chrome.storage.local.set=localSet;f=await restartWorker(f)
 for(const [tool,args]of reads(next.id))await assert.rejects(f.run(tool,args),{code:'LOCAL_ACTION_USER_USED_TAB'})
 assert.equal(f.log.sent.filter(x=>x.message.type==='hermes-command').length,0);assert.equal(f.log.captured.length,0)
})
for(const fault of ['reject','hang'])test(`F17-02 local history ${fault} honours the independent journal after ungroup/restart`,async()=>{
 let f=await workerFixture({mayUseMyTabs:true});copies(f);const t=await own(f);await f.context.getAgentWorkspace().allMemberTabs()
 const member=f.addTab({windowId:t.windowId,groupId:f.tabs.get(t.id).groupId,url:R+'/PRIVATE_MARKER'});await f.context.tabUseState(f.chrome,member,{created:true})
 const set=f.chrome.storage.local.set;f.chrome.storage.local.set=v=>v.sidecarAgentWorkspace?.readProtectedTabIds.includes(member.id)?(fault==='hang'?new Promise(()=>{}):Promise.reject(Error('local history failed'))):set(v)
 await f.run('chrome.tabs.list',{includeDetails:true});await f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:member})
 f.tabs.get(member.id).groupId=-1;f.chrome.storage.local.set=set;f=await restartWorker(f)
 for(const [tool,args]of reads(member.id))await assert.rejects(f.run(tool,args),{code:'LOCAL_ACTION_USER_USED_TAB'})
 assert.equal(f.log.sent.filter(x=>x.message.type==='hermes-command').length,0);assert.equal(f.log.captured.length,0)
})
for(const step of ['pending','used','journal'])for(const replacement of [false,true])test(`R17 applied-but-unanswered ${step}, replacement=${replacement}: five protected reads`,async()=>{
 let f=await workerFixture({mayUseMyTabs:true});copies(f);const d=docs(f),t=await own(f);await f.context.getAgentWorkspace().allMemberTabs()
 const target=step==='journal'?f.addTab({windowId:t.windowId,groupId:f.tabs.get(t.id).groupId,url:R+'/PRIVATE_MARKER'}):t
 if(step==='journal')await f.context.tabUseState(f.chrome,target,{created:true})
 const localSet=f.chrome.storage.local.set,sessionSet=f.chrome.storage.session.set;let applied=false
 if(step==='pending')f.chrome.storage.local.set=async v=>{await localSet(v);if(Object.hasOwn(v,'sidecarPendingTabUse:'+target.id)){applied=true;return new Promise(()=>{})}}
 else f.chrome.storage.session.set=async v=>{await sessionSet(v);if(step==='used'?Object.values(v).some(x=>x?.used===true):Object.hasOwn(v,'sidecarReadProtected:'+target.id)){applied=true;return new Promise(()=>{})}}
 const pending=step==='journal'?f.run('chrome.tabs.list',{includeDetails:true}):f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:target});pending.catch(()=>{})
 for(let i=0;i<100&&!applied;i++)await tick();assert.ok(applied)
 f.chrome.storage.local.set=localSet;f.chrome.storage.session.set=sessionSet
 if(step==='journal')await f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:target})
 if(replacement)d.change('replacement');f.tabs.get(target.id).groupId=-1;f=await restartWorker(f)
 for(const [tool,args]of reads(target.id)){const result=await f.run(tool,args).catch(e=>e);if(result.code)assert.ok(['LOCAL_ACTION_TAB_UNVERIFIABLE','LOCAL_ACTION_USER_USED_TAB'].includes(result.code));else {assert.equal(tool,'chrome.tabs.list');assert.ok(!result.tabs.some(x=>x.id===target.id));assert.ok(result.notes.some(x=>x.tabId===target.id))}}
 assert.equal(f.log.sent.filter(x=>x.message.type==='hermes-command').length,0);assert.equal(f.log.captured.length,0)
})
for(const fault of ['reject','hang'])test(`first creation provenance ${fault}: known in-memory member must refuse before restart`,async()=>{
 const f=await workerFixture({mayUseMyTabs:true});copies(f);const set=f.chrome.storage.session.set
 f.chrome.storage.session.set=values=>Object.keys(values).some(k=>k.startsWith('sidecarTab:'))?(fault==='hang'?new Promise(()=>{}):Promise.reject(Error('first provenance failed'))):set(values)
 await assert.rejects(f.context.getAgentWorkspace().openTab('moderation',R+'/PRIVATE_MARKER'))
 assert.ok(f.stored.sidecarAgentWorkspace.profiles.moderation.tabIds.length===1,'independent membership history must still be attempted')
 const t=[...f.tabs.values()].find(t=>t.windowId!==f.userTab.windowId)
 assert.ok(t)
 for(const [tool,args]of reads(t.id)){if(tool==='chrome.tabs.list'){const v=await f.run(tool,args);assert.ok(!v.tabs.some(x=>x.id===t.id));assert.ok(v.notes.some(x=>x.tabId===t.id&&x.code==='tab_unverifiable'))}else await assert.rejects(f.run(tool,args),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'})}
 assert.equal(f.log.sent.filter(x=>x.message.type==='hermes-command').length,0);assert.equal(f.log.captured.length,0)
})
