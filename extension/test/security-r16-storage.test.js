// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test=require('node:test')
const assert=require('node:assert/strict')
const {workerFixture,restartWorker}=require('./fixtures/fake-chrome')
const R='https://www.reddit.com'
const tick=()=>new Promise(r=>setImmediate(r))
const reads=id=>[['chrome.dom.snapshot',{tabId:id}],['chrome.accessibility.snapshot',{tabId:id}],['chrome.tabs.list',{includeDetails:true}],['chrome.frames.list',{tabId:id}],['chrome.screenshot',{tabId:id}]]
function copies(f){for(const [area,data]of [[f.chrome.storage.local,f.stored],[f.chrome.storage.session,f.session]]){const set=area.set;area.set=values=>set(JSON.parse(JSON.stringify(values)));area.get=async()=>JSON.parse(JSON.stringify(data))}}
function documents(f){let doc='original',active=false;const execute=f.chrome.scripting.executeScript;f.chrome.scripting.executeScript=(d,cb)=>d.target.allFrames&&!d.args?cb([{frameId:0,documentId:doc,result:{active,children:0}}]):execute(d,cb);return (id,a=false)=>{doc=id;active=a}}
async function own(f,path=''){return (await f.context.getAgentWorkspace().openTab('moderation',R+path)).tab}
test('R16 observed-use first storage call is an epoch-independent local tab latch',async()=>{
 const f=await workerFixture(),t=await own(f);const calls=[]
 for(const name of ['local','session'])for(const op of ['get','set','remove']){const old=f.chrome.storage[name][op];f.chrome.storage[name][op]=(...args)=>{calls.push({name,op,args});return old(...args)}}
 assert.equal((await f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:t})).ok,true)
 assert.equal(calls[0].name,'local');assert.equal(calls[0].op,'get');assert.equal(calls[1].name,'local');assert.equal(calls[1].op,'set');assert.deepEqual(calls[1].args[0]['sidecarPendingTabUse:'+t.id],{used:true,workspace:true,profile:'moderation'})
})
for(const fault of ['hang-first-local','reject-local-and-session','hang-epoch'])test(`R16 ${fault}: interrupted notification plus new document and worker refuses all five reads`,async()=>{
 let f=await workerFixture();copies(f);const change=documents(f),t=await own(f)
 const set=f.chrome.storage.local.set,get=f.chrome.storage.session.get,remove=f.chrome.storage.session.remove
 if(fault==='hang-first-local')f.chrome.storage.local.set=()=>new Promise(()=>{})
 if(fault==='reject-local-and-session'){f.chrome.storage.local.set=async()=>{throw Error('local unavailable')};f.chrome.storage.session.remove=async()=>{throw Error('session unavailable')}}
 if(fault==='hang-epoch')f.chrome.storage.session.get=()=>new Promise(()=>{})
 f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:t}).catch(()=>{});await tick()
 assert.ok(['unknown','used'].includes(await f.context.tabUseState(f.chrome,t)))
 f.chrome.storage.local.set=set;f.chrome.storage.session.get=get;f.chrome.storage.session.remove=remove
 change('replacement');f.tabs.get(t.id).url=R+'/PRIVATE_MARKER';f.tabs.get(t.id).title='PRIVATE_MARKER'
 f=await restartWorker(f)
 for(const [tool,args]of reads(t.id)){if(tool==='chrome.tabs.list'){const v=await f.run(tool,args).catch(e=>e);if(v.code)assert.ok(['LOCAL_ACTION_TAB_UNVERIFIABLE','LOCAL_ACTION_USER_USED_TAB'].includes(v.code));else {assert.ok(!v.tabs.some(x=>x.id===t.id));assert.ok(v.notes.some(x=>x.tabId===t.id))}}else await assert.rejects(f.run(tool,args),e=>['LOCAL_ACTION_TAB_UNVERIFIABLE','LOCAL_ACTION_USER_USED_TAB'].includes(e.code))}
 assert.equal(f.log.sent.filter(x=>x.message.type==='hermes-command').length,0);assert.equal(f.log.captured.length,0)
})
test('R16 unused record stores and refreshes verified top document identity',async()=>{
 const f=await workerFixture();copies(f);const change=documents(f),t=await own(f),key=`sidecarTab:${t.id}:${t.windowId}`
 assert.equal(f.session[key].documentId,'original');change('next')
 assert.equal(await f.context.activationState(f.chrome,t.id),'unused');await new Promise(r=>setTimeout(r,20));assert.equal(f.session[key].documentId,'next')
})
test('R16 unchanged unused document survives restart with live inactive proof',async()=>{
 let f=await workerFixture();copies(f);documents(f);const t=await own(f);f=await restartWorker(f)
 assert.equal(await f.context.tabUseState(f.chrome,t),'unused');assert.ok(await f.run('chrome.dom.snapshot',{tabId:t.id}))
})
test('R16 changed unused document after restart is unknown even when inactive',async()=>{
 let f=await workerFixture();copies(f);const change=documents(f),t=await own(f);change('new');f=await restartWorker(f)
 assert.ok(['unknown','used'].includes(await f.context.tabUseState(f.chrome,t)))
})
for(const fault of ['reject','hang'])test(`R16 ${fault} used-record write is tab-scoped and bounded; second tab can mark`,async()=>{
 const f=await workerFixture();const a=await own(f,'/a'),b=await own(f,'/b');const set=f.chrome.storage.session.set
 f.chrome.storage.session.set=values=>Object.entries(values).some(([k,v])=>k.startsWith(`sidecarTab:${a.id}:`)&&v.used)?(fault==='hang'?new Promise(()=>{}):Promise.reject(Error('write failed'))):set(values)
 const started=Date.now();let timer;const answer=await Promise.race([f.context.tabUseState(f.chrome,a,{used:true}).then(()=> 'resolved',()=> 'rejected'),new Promise(r=>{timer=setTimeout(()=>r('hung'),1400)})]);clearTimeout(timer);assert.equal(answer,'rejected');assert.ok(Date.now()-started<1500)
 assert.equal(await f.context.tabUseState(f.chrome,b),'unused');assert.equal(await f.context.tabUseState(f.chrome,b,{used:true}),'used')
 assert.equal(f.session.sidecarTabEpoch!==undefined,true)
})
for(const retry of [false,true])test(`R16 newly discovered history remains dirty until commit, retry succeeds=${retry}`,async()=>{
 let f=await workerFixture({mayUseMyTabs:true});copies(f);const t=await own(f);await f.context.getAgentWorkspace().allMemberTabs()
 const member=f.addTab({windowId:t.windowId,groupId:f.tabs.get(t.id).groupId,url:R+'/member'});await f.context.tabUseState(f.chrome,member,{created:true})
 const sessionSet=f.chrome.storage.session.set;let journalFail=true;f.chrome.storage.session.set=v=>Object.hasOwn(v,'sidecarReadProtected:'+member.id)&&journalFail?Promise.reject(Error('journal rejected')):sessionSet(v)
 const set=f.chrome.storage.local.set;let attempts=0,fail=true
 f.chrome.storage.local.set=async values=>{if(values.sidecarAgentWorkspace?.readProtectedTabIds.includes(member.id)){attempts++;if(fail)throw Error('history write rejected')}return set(values)}
 await assert.rejects(f.run('chrome.tabs.list',{includeDetails:true}),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'});assert.equal(attempts,1)
 if(!retry){await assert.rejects(f.run('chrome.tabs.list',{includeDetails:true}),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'});assert.equal(attempts,2)}
 fail=false;journalFail=false;await f.run('chrome.tabs.list',{includeDetails:true});assert.ok(f.stored.sidecarAgentWorkspace.readProtectedTabIds.includes(member.id))
 await f.hooks.message({type:'sidecar:tab-user-used'},{id:'fixture',tab:member});f.tabs.get(member.id).groupId=-1;f=await restartWorker(f)
 for(const [tool,args]of reads(member.id))await assert.rejects(f.run(tool,args),{code:'LOCAL_ACTION_USER_USED_TAB'})
})
test('R16 lookup absence does not erase history before delayed replacement',async()=>{
 const f=await workerFixture({mayUseMyTabs:true});const t=await own(f);await f.context.tabUseState(f.chrome,t,{used:true});await f.context.getAgentWorkspace().allMemberTabs();f.tabs.delete(t.id)
 assert.equal((await f.context.getAgentWorkspace().memberTabs('moderation')).length,0)
 assert.ok(f.context.getAgentWorkspace().state().readProtectedTabIds.includes(t.id))
 const next=f.addTab({...t,id:t.id+10000,groupId:-1});await f.context.getAgentWorkspace().replaced(next.id,t.id)
 assert.ok(f.stored.sidecarAgentWorkspace.readProtectedTabIds.includes(next.id));assert.ok(f.stored.sidecarAgentWorkspace.profiles.moderation.tabIds.includes(next.id))
})
test('R16 replacement history save failure must retry before a guarded decision',async()=>{
 const f=await workerFixture();copies(f);const t=await own(f);await f.context.getAgentWorkspace().allMemberTabs();const next=f.addTab({...t,id:t.id+10000});f.tabs.delete(t.id)
 const sessionSet=f.chrome.storage.session.set;f.chrome.storage.session.set=v=>Object.hasOwn(v,'sidecarReadProtected:'+next.id)?Promise.reject(Error('journal rejected')):sessionSet(v)
 const set=f.chrome.storage.local.set;let attempts=0;f.chrome.storage.local.set=async values=>{if(values.sidecarAgentWorkspace){attempts++;throw Error('history rejected')}return set(values)}
 await assert.rejects(f.context.getAgentWorkspace().replaced(next.id,t.id),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'})
 await assert.rejects(f.context.getAgentWorkspace().allMemberTabs(),{code:'LOCAL_ACTION_TAB_UNVERIFIABLE'});assert.equal(attempts,2)
 f.chrome.storage.local.set=set;f.chrome.storage.session.set=sessionSet;await f.context.getAgentWorkspace().allMemberTabs();assert.ok(f.stored.sidecarAgentWorkspace.readProtectedTabIds.includes(next.id))
})
for(const usedBefore of [false,true])test(`R16 failed history save then ungroup/restart before retry, usedBefore=${usedBefore}`,async()=>{
 let f=await workerFixture({mayUseMyTabs:true});copies(f);const t=await own(f);await f.context.getAgentWorkspace().allMemberTabs()
 const member=f.addTab({windowId:t.windowId,groupId:f.tabs.get(t.id).groupId,url:R+'/PRIVATE_MARKER',title:'PRIVATE_MARKER'});await f.context.tabUseState(f.chrome,member,{created:true})
 if(usedBefore)await f.context.tabUseState(f.chrome,member,{used:true})
 const set=f.chrome.storage.local.set;f.chrome.storage.local.set=async values=>{if(values.sidecarAgentWorkspace?.readProtectedTabIds.includes(member.id))throw Error('history rejected');return set(values)}
 await f.run('chrome.tabs.list',{includeDetails:true}).catch(e=>{assert.equal(e.code,'LOCAL_ACTION_USER_USED_TAB')})
 if(!usedBefore)await f.context.tabUseState(f.chrome,member,{used:true})
 f.tabs.get(member.id).groupId=-1;f.chrome.storage.local.set=set;f=await restartWorker(f)
 for(const [tool,args]of reads(member.id))await assert.rejects(f.run(tool,args),{code:'LOCAL_ACTION_USER_USED_TAB'})
})
test('R16 restart availability: six operations on unchanged untouched own tabs',async()=>{
 let f=await workerFixture();copies(f);const ts=[];for(let i=0;i<5;i++)ts.push(await own(f,'/'+i));f=await restartWorker(f)
 assert.ok(await f.run('chrome.dom.snapshot',{tabId:ts[0].id}));assert.ok(await f.run('chrome.click',{tabId:ts[1].id,selector:'#target'}));assert.ok(await f.run('chrome.navigate',{tabId:ts[2].id,url:R+'/next'}));assert.ok(await f.run('chrome.tabs.close',{tabId:ts[3].id}));assert.ok(await f.run('chrome.tabs.create',{url:R+'/new'}));assert.ok(await f.run('chrome.tabs.list',{includeDetails:true}))
})
