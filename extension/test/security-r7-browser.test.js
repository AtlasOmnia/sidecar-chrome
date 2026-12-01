// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R7: production dispatch interleavings; assert effects, not just returned codes.
const test = require('node:test')
const assert = require('node:assert/strict')
const {workerFixture} = require('./fixtures/fake-chrome')
const tick = () => new Promise(r => setImmediate(r))
const R = 'https://www.reddit.com'
async function setup(twoWindows=false) {
 const f=await workerFixture(); await f.run('chrome.dom.snapshot',{tabId:f.userTab.id},{caller:'chat'})
 f.tabs.get(f.userTab.id).url=R+'/a'
 const a=f.tabs.get(f.userTab.id)
 const s=f.addTab({windowId:1,url:R+'/successor',index:1})
 const w=twoWindows?f.addWindow().id:1
 if(twoWindows==='background-window') f.addTab({windowId:w,url:R+'/anchor',active:true,index:0})
 const b=f.addTab({windowId:w,url:R+'/b',index:twoWindows?1:2,active:twoWindows===true})
 if(twoWindows) f.addTab({windowId:w,url:R+'/successor-b',openerTabId:b.id,index:1})
 const evil=f.addTab({windowId:w,url:'https://evil.example/',openerTabId:b.id,index:twoWindows?2:3})
 await f.run('chrome.dom.snapshot',{tabId:a.id},{caller:'chat',reads:['https://mail.example']})
 return {f,a,s,b,evil}
}
test('R8 serialized two-command race: close completes before queued activation; no evil reveal',async()=>{
 const {f,a,s,b,evil}=await setup();let release,entered
 const ready=new Promise(r=>entered=r),held=new Promise(r=>release=r), update=f.chrome.tabs.update
 f.chrome.tabs.update=async (...args)=>{const v=await update(...args);if(args[0]===s.id){entered();await held}return v}
 const close=f.run('chrome.tabs.close',{tabIds:[a.id,b.id]},{caller:'chat'}).catch(e=>e.code)
 await ready
 const activate=f.run('chrome.tabs.activate',{tabId:b.id},{caller:'chat'}).catch(e=>e.code)
 // Queued work does not invalidate the owner; it rechecks its now-closed target after release.
 await tick();await tick();assert.equal(f.tabs.get(b.id).active,false)
 const ids=[...f.tabs.keys()]
 release();await close;assert.equal(await activate,'LOCAL_ACTION_TARGET_CHANGED')
 assert.deepEqual(f.log.tabsRemove,[a.id,b.id]);assert.equal(evil.active,false)
 assert.deepEqual([...f.tabs.keys()],ids.filter(id=>![a.id,b.id].includes(id)))
 assert.equal([...f.tabs.values()].find(t=>t.windowId===b.windowId&&t.active)?.id,s.id)
})
for(const twoWindows of [false,true,'background-window']) test(`R7 per-effect external activation after first successor, two windows=${twoWindows}`,async()=>{
 const {f,a,s,b,evil}=await setup(twoWindows);const update=f.chrome.tabs.update
 const late=twoWindows===true?a:b
 f.chrome.tabs.update=async (...args)=>{const v=await update(...args);if(args[0]===s.id)f.activate(late);return v}
 const ids=[...f.tabs.keys()]
 await assert.rejects(f.run('chrome.tabs.close',{tabIds:[a.id,b.id]},{caller:'chat'}),{code:'LOCAL_ACTION_TARGET_CHANGED'})
 assert.deepEqual(f.log.tabsRemove,[]);assert.equal(evil.active,false)
 assert.deepEqual([...f.tabs.keys()],ids);assert.equal(late.active,true)
})
test('R7 ordinary multi-close succeeds, one Chrome removal per tab',async()=>{
 const {f,a,b,s}=await setup();const calls=[],remove=f.chrome.tabs.remove
 f.chrome.tabs.remove=(ids,...rest)=>{calls.push(ids);return remove(ids,...rest)}
 await f.run('chrome.tabs.close',{tabIds:[a.id,b.id]},{caller:'chat'})
 assert.deepEqual(calls,[a.id,b.id]);assert.equal(s.active,true)
})
test('R7 visibility FIFO: fairness, bounded expiry, and non-visibility bypass',async()=>{
 const f=await workerFixture();const serial=f.context.serializeVisibility
 assert.equal(typeof serial,'function');let release;const order=[]
 const first=serial({deadlineAt:Date.now()+3000},()=>new Promise(r=>release=r))
 const expired=serial({deadlineAt:Date.now()+350},()=>order.push('expired')).catch(e=>e.code)
 const second=serial({deadlineAt:Date.now()+3000},()=>order.push('second'))
 const third=serial({deadlineAt:Date.now()+3000},()=>order.push('third'))
 await f.run('chrome.tabs.list');assert.equal(await expired,'DEADLINE_EXCEEDED');assert.deepEqual(order,[])
 release();await Promise.all([first,second,third]);assert.deepEqual(order,['second','third'])
})
test('R7 expired production activation leaves every tab and active selection unchanged',async()=>{
 const {f,b}=await setup();let release
 const owner=f.context.serializeVisibility({deadlineAt:Date.now()+3000},()=>new Promise(r=>release=r))
 const before=[...f.tabs.values()].map(t=>({...t})),updates=f.log.tabsUpdate.slice()
 await assert.rejects(f.run('chrome.tabs.activate',{tabId:b.id},{caller:'chat',deadlineMs:Date.now()+350}),{code:'DEADLINE_EXCEEDED'})
 assert.deepEqual([...f.tabs.values()],before);assert.deepEqual(f.log.tabsUpdate,updates);assert.deepEqual(f.log.tabsRemove,[])
 release();await owner;await tick()
 assert.deepEqual([...f.tabs.values()],before);assert.deepEqual(f.log.tabsUpdate,updates)
})
test('R7 three-profile screenshot round-robin, queued C is not starved by A/B backlog',async()=>{
 const f=await workerFixture({links:['moderation','other','third']});const ws=f.context.getAgentWorkspace()
 const profiles=['moderation','other','third'],tabs=[]
 for(const p of profiles) tabs.push((await ws.openTab(p,R+'/'+p)).tab)
 const outcomes=[]
 const jobs=[]
 for(let i=0;i<3;i++)for(let j=0;j<2;j++)jobs.push(f.run('chrome.screenshot',{tabId:tabs[j].id},{profile:profiles[j],deadlineMs:Date.now()+6000}).then(()=>outcomes.push(profiles[j])).catch(e=>e.code))
 await new Promise(r=>setTimeout(r,20))
 await f.run('chrome.screenshot',{tabId:tabs[2].id},{profile:'third',deadlineMs:Date.now()+2200})
 assert.ok(f.log.captured.indexOf(tabs[2].windowId)<=3,JSON.stringify(f.log.captured));await Promise.all(jobs)
})
