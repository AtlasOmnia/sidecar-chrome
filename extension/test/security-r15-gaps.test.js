// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const {workerFixture, restartWorker, PANEL} = require('./fixtures/fake-chrome')
const R = 'https://www.reddit.com'
const tick = () => new Promise(resolve => setImmediate(resolve))
async function card(f) {
  for(let i=0;i<100 && !f.gate.view().pending.length;i++) await tick()
  assert.equal(f.gate.view().pending.length,1)
  return f.gate.view().pending[0]
}
function coherentDocuments(f) {
  let version = 1
  f.chrome.scripting.executeScript = (d, cb) => {
    const tab = f.tabs.get(d.target.tabId)
    cb([{frameId:0,documentId:`document-${tab.id}-${version}`,result:d.target.allFrames ? {active:false,children:0,url:tab.url,title:tab.title,depth:0} : tab.url}])
  }
  return () => version++
}
async function markUsed(f, tab) {
  if (f.context.tabUseState) await f.context.tabUseState(f.chrome, tab, {used:true})
  else {
    const execute=f.chrome.scripting.executeScript
    f.chrome.scripting.executeScript=(d,cb)=>d.target.allFrames && !d.args ? cb([{frameId:0,documentId:'activation',result:{active:true,children:0}}]) : execute(d,cb)
  }
}
test('R15 session loss quarantines group-only members without reclaiming ownership', async () => {
  let f=await workerFixture({mayUseMyTabs:true})
  const owned=(await f.context.getAgentWorkspace().openTab('moderation',R)).tab
  const extra=f.addTab({windowId:owned.windowId,groupId:f.tabs.get(owned.id).groupId,url:R+'/group-only'})
  for(const key of Object.keys(f.session)) delete f.session[key]
  f=await restartWorker(f)
  assert.equal(await f.context.getAgentWorkspace().contains('moderation',extra.id),false)
  await assert.rejects(f.run('chrome.dom.snapshot',{tabId:extra.id}),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'})
})
test('R15 pending attended list refuses a newly added clean member', async () => {
  const f=await workerFixture({mode:'yolo'}); coherentDocuments(f)
  const owned=(await f.context.getAgentWorkspace().openTab('moderation',R)).tab
  await markUsed(f,owned)
  const run=f.run('chrome.tabs.list',{includeDetails:true},{caller:'chat'}); run.catch(()=>{})
  const request=await card(f)
  await f.context.getAgentWorkspace().openTab('moderation',R+'/new-member')
  await f.gate.decide(request.id,'approve',PANEL)
  await assert.rejects(run,{code:'LOCAL_ACTION_TARGET_CHANGED'})
})
test('R15 same URL replacement during approved metadata serialization refuses', async () => {
  const f=await workerFixture({mode:'yolo'}); const replace=coherentDocuments(f)
  const owned=(await f.context.getAgentWorkspace().openTab('moderation',R)).tab
  await markUsed(f,owned)
  const run=f.run('chrome.tabs.list',{includeDetails:true},{caller:'chat'}); run.catch(()=>{})
  const request=await card(f)
  const execute=f.chrome.scripting.executeScript
  let replaced=false
  f.chrome.scripting.executeScript=(d,cb)=>{
    if(d.target.allFrames && d.args && !replaced){replaced=true;replace()}
    return execute(d,cb)
  }
  await f.gate.decide(request.id,'approve',PANEL)
  await assert.rejects(run,{code:'LOCAL_ACTION_TARGET_CHANGED'})
  assert.equal(replaced,true)
})
test('R15 download wait keeps approval for the same ID across state-only polling', async () => {
  const f=await workerFixture({mode:'yolo'})
  const item={id:91,url:R+'/report',filename:'/private/report.txt',state:'in_progress'}
  f.downloads.push(item)
  const run=f.run('chrome.downloads.wait',{timeoutMs:1500,pollMs:100},{caller:'chat'}); run.catch(()=>{})
  const request=await card(f)
  await f.gate.decide(request.id,'approve',PANEL)
  await new Promise(resolve=>setTimeout(resolve,220))
  item.state='complete'
  const outcome=await Promise.race([run,new Promise(resolve=>setTimeout(()=>resolve('blocked'),400))])
  f.gate.cancelAll()
  assert.notEqual(outcome,'blocked','same download must not ask again on each poll')
  assert.equal(outcome.downloads[0].id,91)
})
