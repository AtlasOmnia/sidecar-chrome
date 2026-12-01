// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R8 production worker regressions. No broker/browser/network.
const test = require('node:test')
const assert = require('node:assert/strict')
const {workerFixture, PANEL} = require('./fixtures/fake-chrome')
test('R8 distinct close outcomes survive the extension wire mapper',async()=>{
 const {brokerError}=await import('../src/broker-client.js')
 assert.equal(brokerError({code:'LOCAL_ACTION_CLOSE_NOT_COMPLETED'}).code,'close_not_completed')
 assert.equal(brokerError({code:'LOCAL_ACTION_USER_WINDOW_CLOSE'}).code,'user_window_close')
})
const R='https://www.reddit.com'
const tick=()=>new Promise(r=>setImmediate(r))
async function fixture(options={}) {
 const f=await workerFixture({links:['moderation','other'],...options}),ws=f.context.getAgentWorkspace()
 const a=(await ws.openTab('moderation',R+'/a')).tab
 const b=(await ws.openTab('moderation',R+'/b')).tab
 const other=(await ws.openTab('other',R+'/other')).tab
 return {f,ws,a,b,other}
}
test('R8 late removal answer cannot dispatch the rest of an abandoned close',async()=>{
 const {f,a,b}=await fixture();const c=f.addTab({windowId:a.windowId,index:2,url:R+'/late'})
 let release;const remove=f.chrome.tabs.remove
 f.chrome.tabs.remove=id=>id===b.id?new Promise(r=>release=()=>remove(id).then(r)):remove(id)
 await assert.rejects(f.run('chrome.tabs.close',{tabIds:[b.id,c.id]},{caller:'chat',deadlineMs:Date.now()+700}),{code:'LOCAL_ACTION_CLOSE_NOT_COMPLETED'})
 release();await tick();await tick();assert.ok(f.tabs.has(c.id));assert.deepEqual(f.log.tabsRemove,[b.id])
})
for(const kind of ['remove','activate','evict']) test(`R8 never-answering ${kind} releases browser lock and workspace queue`,{timeout:4500},async()=>{
 const {f,ws,b,other}=await fixture()
 if(kind==='evict') for(let i=0;i<3;i++)await ws.openTab('moderation',R+'/'+i)
 const update=f.chrome.tabs.update
 if(kind==='activate') f.chrome.tabs.update=(id,...rest)=>id===b.id?new Promise(()=>{}):update(id,...rest)
 else f.chrome.tabs.remove=()=>new Promise(()=>{})
 const start=Date.now()
 const first=f.run(kind==='activate'?'chrome.tabs.activate':kind==='evict'?'chrome.tabs.create':'chrome.tabs.close',kind==='activate'?{tabId:b.id}:kind==='evict'?{url:R+'/new'}:{tabId:b.id},{deadlineMs:Date.now()+900}).catch(e=>e)
 await new Promise(r=>setTimeout(r,30))
 const second=f.run('chrome.tabs.activate',{tabId:other.id},{profile:'other',deadlineMs:Date.now()+1800})
 const error=await first
 if(kind==='evict') { assert.equal(error.action,'created'); assert.match(error.note,/old tab did not close yet/i) }
 else { assert.equal(error.code,kind==='activate'?'DEADLINE_EXCEEDED':'LOCAL_ACTION_CLOSE_NOT_COMPLETED'); if(kind==='remove')assert.match(error.message,/page asked to stay open/i) }
 await second;assert.ok(Date.now()-start<1800);assert.ok(f.tabs.has(b.id))
 if(kind==='evict') { await assert.rejects(f.run('chrome.tabs.create',{url:R+'/after'},{deadlineMs:Date.now()+1500}),{code:'LOCAL_ACTION_WINDOW_SETTLING'}) }
})
test('R8 queued unrelated screenshot/create/no-op activate cannot invalidate close: 0..80 microtasks',async()=>{
 for(const kind of ['chrome.screenshot','chrome.tabs.create','chrome.tabs.activate'])for(let delay=0;delay<=80;delay++){
  const {f,b,other}=await fixture(); const close=f.run('chrome.tabs.close',{tabId:b.id})
  for(let i=0;i<delay;i++)await Promise.resolve()
  const second=f.run(kind,kind==='chrome.tabs.create'?{url:R+'/next'}:{tabId:other.id},{profile:'other'})
  await close;await second;assert.equal(f.tabs.has(b.id),false,`${kind} delay ${delay}`)
 }
})
for(const pair of ['parent-child','parent-unrelated'])test(`R8 opener repoint: ${pair} both removed, other child survives`,async()=>{
 const {f,a,b}=await fixture(); const parent=f.tabs.get(b.id)
 const child=f.addTab({windowId:a.windowId,index:2,url:R+'/child',openerTabId:parent.id})
 const unrelated=f.addTab({windowId:a.windowId,index:3,url:R+'/unrelated'})
 const extra=f.addTab({windowId:a.windowId,index:4,url:R+'/extra',openerTabId:parent.id})
 const second=pair==='parent-child'?child:unrelated
 await f.run('chrome.tabs.close',{tabIds:[parent.id,second.id]},{caller:'chat'})
 assert.equal(f.tabs.has(parent.id),false);assert.equal(f.tabs.has(second.id),false)
 assert.ok(f.tabs.has(extra.id));assert.equal(f.tabs.get(extra.id).openerTabId,undefined)
})
for(const mode of ['risky','everything','yolo'])for(const caller of ['chat','cron'])test(`R8 only own workspace tab closes window: ${mode}/${caller}`,async()=>{
 const f=await workerFixture({mode});const own=(await f.context.getAgentWorkspace().openTab('moderation',R+'/only')).tab
 await f.run('chrome.tabs.close',{tabId:own.id},{caller})
 assert.equal(f.tabs.has(own.id),false);assert.equal(f.windows.has(own.windowId),false);assert.equal(f.gate.view().pending.length,0)
})
test('R8 only user tab card names window closure; deny unchanged; approve closes',async()=>{
 const f=await workerFixture({grants:[]});f.tabs.get(f.userTab.id).url=R+'/user'
 for(const decision of ['deny','approve']){
 const run=f.run('chrome.tabs.close',{tabId:f.userTab.id},{caller:'chat'});run.catch(()=>{})
 for(let i=0;i<100&&!f.gate.view().pending.length;i++)await tick()
 const card=f.gate.view().pending[0];assert.ok(card);assert.match(card.summary,/window will close/i);assert.doesNotMatch(card.summary,/unknown|retry/i)
 await f.gate.decide(card.id,decision,PANEL)
 if(decision==='deny'){await assert.rejects(run,{code:'LOCAL_ACTION_DENIED'});assert.ok(f.windows.has(1))}else{await run;assert.equal(f.windows.has(1),false)}
 }
})
test('R8 cron refuses user-window closure even with existing grant; clear non-retry message',async()=>{
 const f=await workerFixture({mayUseMyTabs:true});f.tabs.get(f.userTab.id).url=R+'/user'
 await assert.rejects(f.run('chrome.tabs.close',{tabId:f.userTab.id}),e=>e.code==='LOCAL_ACTION_USER_WINDOW_CLOSE'&&/user window.*close|close.*user window/i.test(e.message)&&!/Add a site grant|retry/i.test(e.message))
 assert.deepEqual(f.log.tabsRemove,[]);assert.ok(f.windows.has(1))
})
for(const change of ['reorder','activate'])test(`R8 external ${change} after first removal still refuses`,async()=>{
 const {f,a,b}=await fixture();const c=f.addTab({windowId:a.windowId,index:2,url:R+'/c'})
 const remove=f.chrome.tabs.remove
 f.chrome.tabs.remove=async id=>{await remove(id);if(change==='activate')f.activate(f.tabs.get(c.id));else{f.tabs.get(c.id).index=0;f.tabs.get(a.id).index=1}}
 await assert.rejects(f.run('chrome.tabs.close',{tabIds:[b.id,c.id]},{caller:'chat'}),{code:'LOCAL_ACTION_TARGET_CHANGED'})
 assert.deepEqual(f.log.tabsRemove,[b.id]);assert.ok(f.tabs.has(c.id))
})
