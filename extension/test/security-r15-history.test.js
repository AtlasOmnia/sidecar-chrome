// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test=require('node:test')
const assert=require('node:assert/strict')
const {workerFixture,restartWorker}=require('./fixtures/fake-chrome')
const R='https://www.reddit.com'

async function unknownRead(f,tool,args,id){
 const result=await f.run(tool,args).catch(error=>error)
 if(result.code){assert.ok(['LOCAL_ACTION_TAB_UNVERIFIABLE','LOCAL_ACTION_USER_USED_TAB'].includes(result.code));return}
 assert.ok(['chrome.tabs.list','chrome.tabs.query','chrome.windows.list'].includes(tool))
 const tabs=result.tabs||result.windows?.flatMap(w=>w.tabs||[])||[]
 const notes=result.notes||result.windows?.flatMap(w=>w.notes||[])||[]
 assert.ok(!tabs.some(t=>t.id===id));assert.ok(notes.some(n=>n.tabId===id&&n.code==='tab_unverifiable'))
}

const readPlans=id=>[['chrome.tabs.list',{includeDetails:true}],['chrome.tabs.query',{includeDetails:true}],['chrome.windows.list',{populate:true,includeDetails:true}],['chrome.dom.snapshot',{tabId:id}],['chrome.accessibility.snapshot',{tabId:id}],['chrome.frames.list',{tabId:id}],['chrome.screenshot',{tabId:id}]]
for(const restart of [false,true])for(const fault of ['ungroup','move','tab-lookup','group-query'])test(`R15 protected history ${fault}, restart=${restart}`,async()=>{
 let f=await workerFixture({mayUseMyTabs:true})
 const owned=(await f.context.getAgentWorkspace().openTab('moderation',R)).tab
 const member=fault==='tab-lookup'?owned:f.addTab({windowId:owned.windowId,groupId:f.tabs.get(owned.id).groupId,url:R+'/PRIVATE_MARKER',title:'PRIVATE_MARKER'})
 await f.context.tabUseState(f.chrome,member,{used:true})
 await assert.rejects(f.run('chrome.tabs.list',{includeDetails:true}))
 if(fault==='ungroup'||fault==='tab-lookup')f.tabs.get(member.id).groupId=-1
 if(fault==='move'){f.tabs.get(member.id).groupId=-1;f.tabs.get(member.id).windowId=f.addWindow().id}
 if(fault==='tab-lookup'){const get=f.chrome.tabs.get;f.chrome.tabs.get=(id,...args)=>{if(id===member.id){const cb=args.at(-1);if(typeof cb==='function'){f.chrome.runtime.lastError={message:'temporary lookup failure'};cb();f.chrome.runtime.lastError=null;return}return Promise.reject(Error('temporary lookup failure'))};return get(id,...args)}}
 if(fault==='group-query'){const query=f.chrome.tabs.query;f.chrome.tabs.query=(q,...args)=>{if(q.groupId!==undefined)return Promise.reject(Error('temporary group failure'));return query(q,...args)}}
 if(restart)f=await restartWorker(f)
 for(const [tool,args]of readPlans(member.id))await assert.rejects(f.run(tool,args),e=>['tab-lookup','group-query'].includes(fault)||['LOCAL_ACTION_USER_USED_TAB','LOCAL_ACTION_TAB_UNVERIFIABLE'].includes(e.code),tool)
 assert.equal(f.log.sent.filter(x=>x.message.type==='hermes-command').length,0)
 assert.equal(f.log.captured.length,0)
})
test('R15 read history does not broaden ownership or quarantine ordinary user tabs',async()=>{
 const f=await workerFixture({mayUseMyTabs:true})
 const owned=(await f.context.getAgentWorkspace().openTab('moderation',R)).tab
 const member=f.addTab({windowId:owned.windowId,groupId:f.tabs.get(owned.id).groupId,url:R+'/member'})
 await f.run('chrome.tabs.list')
 f.tabs.get(member.id).groupId=-1
 assert.equal(await f.context.getAgentWorkspace().contains('moderation',member.id),false)
 f.tabs.get(f.userTab.id).url=R+'/ordinary'
 await f.context.tabUseState(f.chrome,f.tabs.get(f.userTab.id),{used:true})
 assert.ok(await f.run('chrome.dom.snapshot',{tabId:f.userTab.id}))
})
test('R15 a hung mark is unknown immediately and stale unused proof is rejected after worker restart',async()=>{
 let f=await workerFixture({mayUseMyTabs:true})
 const tab=(await f.context.getAgentWorkspace().openTab('moderation',R)).tab
 const set=f.chrome.storage.session.set
 f.chrome.storage.session.set=values=>Object.values(values).some(v=>v?.used===true)?new Promise(()=>{}):set(values)
 f.context.tabUseState(f.chrome,tab,{used:true}).catch(()=>{})
 await new Promise(r=>setImmediate(r))
 for(const [tool,args]of readPlans(tab.id))await unknownRead(f,tool,args,tab.id)
 f.chrome.storage.session.set=set
 f={...f,chrome:{...f.chrome}};f=await restartWorker(f)
 for(const [tool,args]of readPlans(tab.id))await unknownRead(f,tool,args,tab.id)
})
