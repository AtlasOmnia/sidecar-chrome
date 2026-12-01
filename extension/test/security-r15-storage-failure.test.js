// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test=require('node:test')
const assert=require('node:assert/strict')
const {workerFixture,restartWorker}=require('./fixtures/fake-chrome')
for(const restart of [false,true]) for(const removeFailure of [false,true]) test(`R15 failed activation-mark persistence invalidates prior unused epoch, restart=${restart}, removeFailure=${removeFailure}`,async()=>{
 let f=await workerFixture()
 const tab=(await f.context.getAgentWorkspace().openTab('moderation','https://www.reddit.com')).tab
 let active=true
 const execute=f.chrome.scripting.executeScript
 f.chrome.scripting.executeScript=(d,cb)=>d.target.allFrames&&!d.args?cb([{frameId:0,documentId:'activation',result:{active,children:0}}]):execute(d,cb)
 const set=f.chrome.storage.session.set, remove=f.chrome.storage.session.remove, epoch=f.session.sidecarTabEpoch
 if(removeFailure)f.chrome.storage.session.remove=async()=>{throw Error('session unavailable')}
 f.chrome.storage.session.set=async values=>{if(Object.values(values).some(v=>v?.used===true))throw Error('quota');return set(values)}
 await assert.rejects(f.run('chrome.dom.snapshot',{tabId:tab.id}),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'})
 assert.equal(f.stored['sidecarPendingTabUse:'+tab.id]?.used,true,'the tab latch must remain durable independent of epoch')
 assert.equal(f.session.sidecarTabEpoch,epoch,'failure is scoped to this tab, not all profiles')
 f.chrome.storage.session.set=set;f.chrome.storage.session.remove=remove;active=false
 if(restart){f={...f,chrome:{...f.chrome}};f=await restartWorker(f)}
 await assert.rejects(f.run('chrome.dom.snapshot',{tabId:tab.id}),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'})
 assert.equal(f.log.sent.filter(x=>x.message.type==='hermes-command').length,0)
})
