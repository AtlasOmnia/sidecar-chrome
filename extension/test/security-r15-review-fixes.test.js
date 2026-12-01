// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test=require('node:test')
const assert=require('node:assert/strict')
const harness=require('./fixtures/field-redaction-harness')
const {workerFixture,restartWorker}=require('./fixtures/fake-chrome')
const R='https://www.reddit.com'
for(const kind of ['checkbox','radio'])for(const tool of ['chrome.click','chrome.clickByText','chrome.clickAt'])test(`R15 own ${tool} ${kind} does not mark trusted default input`,async()=>{
 const h=harness({tag:'input',attrs:{type:kind},value:'on'})
 h.context.navigator.userActivation={hasBeenActive:false}
 h.doc.elementFromPoint=()=>h.target
 h.context.PointerEvent=h.context.MouseEvent=class {constructor(type){this.type=type;this.isTrusted=false}}
 let marks=0
 h.context.chrome.runtime.sendMessage=(_m,cb)=>{marks++;cb({ok:true})}
 const input=()=>h.listeners.input({isTrusted:true,type:'input'})
 h.target.click=input
 h.target.dispatchEvent=event=>{if(event.type==='click')input();return true}
 await h.send(tool,{selector:'#target',x:2,y:2,__hermesQuarantineRead:true})
 await h.send('chrome.selection.get',{__hermesQuarantineRead:true})
 assert.equal(marks,0)
})
test('R15 physical keydown during own command is still marked',async()=>{
 const h=harness({tag:'input',attrs:{type:'checkbox'},value:'on'})
 h.context.navigator.userActivation={hasBeenActive:false}
 let marks=0;h.context.chrome.runtime.sendMessage=(_m,cb)=>{marks++;cb({ok:true})}
 h.target.click=()=>h.listeners.keydown({isTrusted:true,type:'keydown'})
 await assert.rejects(h.send('chrome.click',{selector:'#target',__hermesQuarantineRead:true}),{code:'LOCAL_ACTION_USER_USED_TAB'})
 assert.equal(marks,1)
})
test('R15 per-frame notification is coalesced until acknowledgment and remains once after ack',async()=>{
 const h=harness({attrs:{}});let messages=0,ack
 h.context.chrome.runtime.sendMessage=(_m,cb)=>{messages++;ack=cb}
 for(let i=0;i<20;i++)for(const type of ['keydown','beforeinput','input'])h.listeners[type]({isTrusted:true,type})
 assert.equal(messages,1);ack({ok:true});await new Promise(r=>setImmediate(r))
 h.listeners.pointerdown({isTrusted:true,type:'pointerdown'});assert.equal(messages,1)
})
test('R15 failed frame notification may retry but never multiplies pending sends',async()=>{
 const h=harness({attrs:{}});let messages=0,ack
 h.context.chrome.runtime.sendMessage=(_m,cb)=>{messages++;ack=cb}
 h.listeners.keydown({isTrusted:true});ack({ok:false});await new Promise(r=>setImmediate(r))
 h.listeners.input({isTrusted:true});h.listeners.input({isTrusted:true});assert.equal(messages,2)
 ack({ok:true})
})
test('R15 intact session unused provenance survives worker restart',async()=>{
 let f=await workerFixture();const t=(await f.context.getAgentWorkspace().openTab('moderation',R)).tab
 f=await restartWorker(f)
 assert.equal(await f.context.tabUseState(f.chrome,f.tabs.get(t.id)),'unused')
 assert.ok(await f.run('chrome.dom.snapshot',{tabId:t.id}))
})
async function replacementFixture(){return workerFixture({mayUseMyTabs:true,before:f=>{f.chrome.tabs.onReplaced={addListener:fn=>{f.hooks.replaced=fn}}}})}
async function replace(f,t){const next=f.addTab({...f.tabs.get(t.id),id:t.id+10000,discarded:true});f.tabs.delete(t.id);await f.hooks.replaced?.(next.id,t.id);return next}
test('R15 replaced used tracked tab retains quarantine/history across ungroup and restart',async()=>{
 let f=await replacementFixture();const t=(await f.context.getAgentWorkspace().openTab('moderation',R)).tab
 await f.context.tabUseState(f.chrome,t,{used:true});await f.context.getAgentWorkspace().allMemberTabs()
 const next=await replace(f,t);f.tabs.get(next.id).groupId=-1
 assert.equal(await f.context.getAgentWorkspace().contains('moderation',next.id),true)
 f=await restartWorker(f)
 await assert.rejects(f.run('chrome.dom.snapshot',{tabId:next.id}),{code:'LOCAL_ACTION_USER_USED_TAB'})
})
test('R15 replaced unused tabs keep cap membership and discarded activation authority',async()=>{
 const f=await replacementFixture();const replaced=[]
 for(let i=0;i<5;i++)replaced.push(await replace(f,(await f.context.getAgentWorkspace().openTab('moderation',R+'/'+i)).tab))
 for(const t of replaced){assert.equal(await f.context.getAgentWorkspace().contains('moderation',t.id),true);assert.equal(await f.context.tabUseState(f.chrome,t),'unused')}
 assert.ok(await f.run('chrome.tabs.activate',{tabId:replaced[0].id}))
 f.tabs.get(replaced[0].id).discarded=false
 await assert.rejects(f.run('chrome.tabs.create',{url:R+'/at-cap'}),{code:'LOCAL_ACTION_CAP_REACHED_USER_USED_TABS'})
 assert.equal([...f.tabs.values()].filter(t=>t.windowId===replaced[0].windowId).length,5)
 assert.ok(await f.run('chrome.dom.snapshot',{tabId:replaced[0].id}))
 assert.ok(await f.run('chrome.tabs.activate',{tabId:replaced[1].id}))
 f.tabs.get(replaced[1].id).discarded=false
 assert.ok(await f.run('chrome.tabs.close',{tabId:replaced[0].id}))
 await f.run('chrome.tabs.create',{url:R+'/new'})
 assert.equal([...f.tabs.values()].filter(t=>t.windowId===replaced[0].windowId).length,5)
})
test('R15 a late trusted-input message for a replaced ID marks its successor',async()=>{
 const f=await replacementFixture(),t=(await f.context.getAgentWorkspace().openTab('moderation',R)).tab
 const next=await replace(f,t)
 assert.equal((await f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:t})).ok,true)
 assert.equal(await f.context.tabUseState(f.chrome,next),'used')
})
test('R15 observed use persists its latch even behind a hung mark on another tab',async()=>{
 let f=await workerFixture();const a=(await f.context.getAgentWorkspace().openTab('moderation',R+'/a')).tab,b=(await f.context.getAgentWorkspace().openTab('moderation',R+'/b')).tab
 const set=f.chrome.storage.session.set
 f.chrome.storage.session.set=values=>Object.values(values).some(v=>v?.used===true)?new Promise(()=>{}):set(values)
 f.context.tabUseState(f.chrome,a,{used:true}).catch(()=>{})
 await new Promise(r=>setImmediate(r))
 f.context.tabUseState(f.chrome,b,{used:true}).catch(()=>{})
 await new Promise(r=>setImmediate(r))
 f.chrome.storage.session.set=set;f=await restartWorker({...f,chrome:{...f.chrome}})
 await assert.rejects(f.run('chrome.dom.snapshot',{tabId:b.id}),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'})
})
test('R15 known-unused discarded tab can be explicitly reloaded without focusing',async()=>{
 const f=await workerFixture(),t=(await f.context.getAgentWorkspace().openTab('moderation',R)).tab
 f.tabs.get(t.id).discarded=true
 assert.ok(await f.run('chrome.tabs.reload',{tabId:t.id}))
 assert.equal(f.log.windowsUpdate.length,0)
})
for(const pattern of ['<all_urls>','*://*.reddit.com/*'])test(`R15 Chrome URL pattern ${pattern} matches bare host`,async()=>{
 const f=await workerFixture({mayUseMyTabs:true});f.tabs.get(f.userTab.id).url='https://reddit.com/path?q=1'
 const result=await f.run('chrome.tabs.query',{windowId:1,includeDetails:true,url:pattern})
 assert.equal(result.tabs.length,1);assert.equal(result.tabs[0].id,f.userTab.id)
})
test('R15 activate tab lookup precedes final visibility check',async()=>{
 const f=await workerFixture();const trace=[],get=f.context.getTabById
 f.context.getTabById=async(...args)=>{trace.push('get');return get(...args)}
 f.context.recheckVisibility=async()=>{trace.push('visibility')}
 await f.context.handleTabsActivate({tabId:f.userTab.id})
 assert.ok(trace.lastIndexOf('get')<trace.lastIndexOf('visibility'),trace.join(','))
})
