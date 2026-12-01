// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test=require('node:test')
const assert=require('node:assert/strict')
const {workerFixture,restartWorker}=require('./fixtures/fake-chrome')

async function unknownRead(f,tool,args,id){
 const result=await f.run(tool,args).catch(error=>error)
 // 0.3.0 workspace recovery: a cron navigation naming an unverifiable own tab leaves it alone and opens a fresh agent tab.
 if(tool==='chrome.navigate'&&!result.code){assert.equal(result.replacedTabId,id);assert.equal(result.recovery,'fresh_tab');assert.notEqual(result.tab.id,id);return}
 if(result.code){assert.ok(['LOCAL_ACTION_TAB_UNVERIFIABLE','LOCAL_ACTION_USER_USED_TAB'].includes(result.code));return}
 assert.ok(['chrome.tabs.list','chrome.tabs.query','chrome.windows.list'].includes(tool))
 const tabs=result.tabs||result.windows?.flatMap(w=>w.tabs||[])||[]
 const notes=result.notes||result.windows?.flatMap(w=>w.notes||[])||[]
 assert.ok(!tabs.some(t=>t.id===id));assert.ok(notes.some(n=>n.tabId===id&&n.code==='tab_unverifiable'))
}

for(const restart of [false,true])test(`R15 actual trusted-frame runtime marker rejection remains quarantined, restart=${restart}`,async()=>{
 let f=await workerFixture({mayUseMyTabs:true})
 const tab=(await f.context.getAgentWorkspace().openTab('moderation','https://www.reddit.com')).tab
 const set=f.chrome.storage.session.set
 f.chrome.storage.session.set=values=>Object.values(values).some(v=>v?.used===true)?Promise.reject(Error('used-mark rejected')):set(values)
 const reply=await f.hooks.message({type:'sidecar:tab-user-used'},{id:f.chrome.runtime.id,frameId:2,tab:{id:tab.id,windowId:tab.windowId}})
 assert.equal(reply.ok,false)
 f.chrome.storage.session.set=set
 Object.assign(f.tabs.get(tab.id),{url:'https://www.reddit.com/PRIVATE_MARKER',title:'PRIVATE_MARKER'})
 if(restart){f={...f,chrome:{...f.chrome}};f=await restartWorker(f)}
 for(const [tool,args]of [['chrome.tabs.list',{includeDetails:true}],['chrome.dom.snapshot',{tabId:tab.id}],['chrome.frames.list',{tabId:tab.id}],['chrome.screenshot',{tabId:tab.id}],['chrome.navigate',{tabId:tab.id,url:'https://www.reddit.com/next'}]])await unknownRead(f,tool,args,tab.id)
 assert.equal(f.log.sent.filter(x=>x.message.type==='hermes-command').length,0)
 assert.equal(f.log.captured.length,0)
 assert.equal(f.log.tabsUpdate.length,0)
})
