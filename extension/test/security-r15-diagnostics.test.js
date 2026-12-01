// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test=require('node:test')
const assert=require('node:assert/strict')
const {workerFixture,restartWorker}=require('./fixtures/fake-chrome')
test('R15 lost-session own tab reports unverifiable before restricted workspace scope',async()=>{
 let f=await workerFixture()
 const tab=(await f.context.getAgentWorkspace().openTab('moderation','https://www.reddit.com')).tab
 for(const key of Object.keys(f.session))delete f.session[key]
 f=await restartWorker(f)
 await assert.rejects(f.run('chrome.dom.snapshot',{tabId:tab.id}),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'})
 assert.equal(await f.context.getAgentWorkspace().contains('moderation',tab.id),false,'unknown provenance does not reclaim ownership')
})
test('R15 native screenshot readback failure is unverifiable, not an unclassified error',async()=>{
 const f=await workerFixture()
 const tab=(await f.context.getAgentWorkspace().openTab('moderation','https://www.reddit.com')).tab
 f.chrome.tabs.captureVisibleTab=(_window,_options,cb)=>{f.chrome.runtime.lastError={message:'image readback failed'};cb();f.chrome.runtime.lastError=null}
 await assert.rejects(f.run('chrome.screenshot',{tabId:tab.id}),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'})
})
