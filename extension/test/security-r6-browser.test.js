// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R6 failing-first boundaries: effects, not just final error codes.
const test = require('node:test')
const assert = require('node:assert/strict')
const { workerFixture, PANEL } = require('./fixtures/fake-chrome')
const tick = () => new Promise(r => setImmediate(r))
const R = 'https://www.reddit.com'
async function pending(f) { for (let i=0;i<200 && !f.gate.view().pending.length;i++) await tick(); assert.equal(f.gate.view().pending.length,1); return f.gate.view().pending[0] }
for (const revoke of ['pause','grant-remove','link-remove','deadline']) test(`R6 eviction after group await: ${revoke} causes zero subsequent removals`, async () => {
 const f=await workerFixture(); const ws=f.context.getAgentWorkspace(); const ids=[]
 for(let i=0;i<5;i++) ids.push((await ws.openTab('moderation',`${R}/${i}`)).tab.id)
 const group=f.chrome.tabs.group; let created
 f.chrome.tabs.group=async (...args)=> { const result=await group(...args); created=args[0].tabIds[0]
  if(revoke==='pause') await f.gate.setPaused(true,PANEL)
  else if(revoke==='deadline') await new Promise(r=>setTimeout(r,650))
  else await f.gate.changeAccess({action:revoke,profile:'moderation',origin:'https://*.reddit.com'},PANEL)
  assert.deepEqual(f.log.tabsRemove,[]);return result
 }
 await assert.rejects(f.run('chrome.tabs.create',{url:`${R}/new`},{reads:['https://mail.example'],deadlineMs:Date.now()+(revoke==='deadline'?600:30000)}))
 assert.deepEqual(f.log.tabsRemove,[]);assert.ok(f.tabs.has(ids[1]));assert.ok((await ws.memberTabs('moderation')).some(t=>t.id===created),'already-created tab stays tracked on abort')
})
test('R6 revealed page cannot be hidden by inserting a granted neighbour',async()=>{
 for(const mode of ['risky','everything']) {
 const f=await workerFixture({mode}); const original=f.tabs.get(f.userTab.id);original.url=`${R}/thread`;original.index=0
 const evil=f.addTab({windowId:1,url:'https://evil.example/',openerTabId:original.id,index:1,active:false});
 const mail=f.addTab({windowId:1,url:'https://mail.example/',index:2,active:false})
 await f.run('chrome.dom.snapshot',{tabId:mail.id},{caller:'chat'})
 await f.run('chrome.tabs.create',{url:`${R}/insert`,windowId:1,index:1,active:false},{caller:'chat'})
 // Fake Chrome does not maintain insertion indices; model the resulting real tab strip.
 evil.index=2;mail.index=3;const inserted=[...f.tabs.values()].at(-1);inserted.index=1
 const run=f.run('chrome.tabs.close',{tabId:original.id},{caller:'chat'});run.catch(()=>{})
 const card=await pending(f)
 assert.match(card.summary,/reveal/i);assert.ok(card.reveals?.length,'card names the explicitly selected successor')
 assert.deepEqual(f.log.tabsRemove,[])
 await f.gate.decide(card.id,'approve',PANEL);await run
 assert.equal([...f.tabs.values()].find(t=>t.windowId===1&&t.active).id,card.reveals[0].tabId)
 }
})
test('R6 multi-eviction: revoke after first close prevents the second close', async()=>{
 const f=await workerFixture();const ws=f.context.getAgentWorkspace();const ids=[]
 for(let i=0;i<5;i++) ids.push((await ws.openTab('moderation',`${R}/${i}`)).tab.id)
 // Simulate an over-cap workspace retained after an earlier safe abort.
 const extra=f.addTab({windowId:f.tabs.get(ids[0]).windowId,url:`${R}/extra`,active:false,index:5})
 ws.state().profiles.moderation.tabIds.push(extra.id)
 const remove=f.chrome.tabs.remove
 f.chrome.tabs.remove=async (...args)=>{await remove(...args);await f.gate.setPaused(true,PANEL)}
 await assert.rejects(f.run('chrome.tabs.create',{url:`${R}/next`}),{code:'AGENT_CONTROL_PAUSED'})
 assert.deepEqual(f.log.tabsRemove,[ids[1]]);assert.ok(f.tabs.has(ids[2]))
})
test('R8 supersedes R6 unknown reveal for an only workspace tab: closes its window',async()=>{
 const f=await workerFixture();const own=(await f.context.getAgentWorkspace().openTab('moderation',`${R}/only`)).tab
 await f.run('chrome.tabs.close',{tabId:own.id})
 assert.deepEqual(f.log.tabsRemove,[own.id]);assert.equal(f.windows.has(own.windowId),false)
})
test('R6 fair capture queue: noisy profile capped, another completes despite hung capture',async()=>{
 const f=await workerFixture({links:['moderation','other']}); const ws=f.context.getAgentWorkspace()
 const a=(await ws.openTab('moderation',`${R}/a`)).tab;const b=(await ws.openTab('other',`${R}/b`)).tab
 const capture=f.chrome.tabs.captureVisibleTab
 f.chrome.tabs.captureVisibleTab=(id,...args)=>{if(id===a.windowId) {f.log.captured.push(id);return} return capture(id,...args)}
 const start=Date.now();const noisy=Array.from({length:12},()=>f.run('chrome.screenshot',{tabId:a.id},{deadlineMs:Date.now()+4000}).catch(e=>e.code))
 await new Promise(r=>setTimeout(r,20))
 const result=await f.run('chrome.screenshot',{tabId:b.id},{profile:'other',deadlineMs:Date.now()+2000})
 assert.ok(result.dataUrl);assert.ok(Date.now()-start<2000)
 const failures=await Promise.all(noisy);assert.ok(failures.includes('LOCAL_SCREENSHOT_QUEUE_FULL'))
})
test('R6 queued screenshot expiry causes zero activation or capture',async()=>{
 const f=await workerFixture();const ws=f.context.getAgentWorkspace();const a=(await ws.openTab('moderation',`${R}/a`)).tab;const b=(await ws.openTab('moderation',`${R}/b`)).tab
 f.chrome.tabs.captureVisibleTab=()=>{}
 const first=f.run('chrome.screenshot',{tabId:a.id},{deadlineMs:Date.now()+1100}).catch(e=>e.code)
 await new Promise(r=>setTimeout(r,20));const before=f.log.tabsUpdate.length
 await assert.rejects(f.run('chrome.screenshot',{tabId:b.id},{deadlineMs:Date.now()+500}),{code:'DEADLINE_EXCEEDED'})
 assert.equal(f.log.tabsUpdate.length,before);await first
})
