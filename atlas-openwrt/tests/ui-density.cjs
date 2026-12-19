/* Exercise favorite and long intervals in an actual browser. */
const {chromium}=require('playwright');
const fs=require('fs'),path=require('path'),{spawnSync}=require('child_process');
const root=path.resolve(__dirname,'..');
const defaults=spawnSync(process.env.ATLAS_TEST_PYTHON||'python',['-c',"import json,sys;sys.path.insert(0,'root/usr/lib/atlas');import core;print(json.dumps(core.defaults()))"],{cwd:root,encoding:'utf8'});
if(defaults.status!==0)throw Error(defaults.stderr);
(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:process.env.ATLAS_BROWSER||undefined});
 const page=await browser.newPage({viewport:{width:390,height:900}}),errors=[];page.on('pageerror',e=>errors.push(e.message));
 try{
  await page.setContent('<html lang="ru"><meta charset="utf-8"><style>body{margin:0}#modal{background:white;color:#111;position:fixed;inset:8px;overflow:auto;z-index:20;padding:12px}#modal:empty{display:none}</style><div id="app"></div><div id="modal"></div>');
  await page.addStyleTag({content:fs.readFileSync(path.join(root,'root/www/luci-static/resources/atlas/atlas.css'),'utf8')});
  await page.evaluate(({source,data})=>{
   const key='a'.repeat(32);
   window.state={...data,ok:true,running:false,engine:'fixture',subscriptions:[],nodes:[{key,name:'Сервер тест',server:'example.org',port:443,type:'vless',subscription:'Тест',eligible:true}],runtime:{available:false,measurements:{}},checks:{},job:{},privacy:{checks:[]},version:'fixture',engine_features:[]};
   state.running=true;
   state.nodes=['Senko Германия','Финляндия','Германия #2 | Hysteria2'].map((name,i)=>({...state.nodes[0],name,server:['fox.example.com','helsinki.example.org','de2.example.net'][i],subscription:'Communiti',country:i===1?'FI':'DE',key:'abc'[i].repeat(32)}));
   state.settings.favorite_profile=state.nodes[2].key;state.settings.favorite_order=[state.nodes[1].key];
   state.runtime={available:true,selected:state.nodes[1].key,measurements:Object.fromEntries(state.nodes.map((n,i)=>[n.key,{checked_at:new Date().toISOString(),latency_ms:[106,79,115][i],ok:true,samples:3,rating:[75,92,81][i]}]))};
   const rpc={declare:({method})=>(...args)=>{if(method==='status')return Promise.resolve(structuredClone(state));if(method==='action')window.applied=true;
     if(method==='save_settings'){
       if('quick_favorite' in args[0]){window.quick=true;state.settings.favorite_profile=args[0].quick_favorite;return Promise.resolve({ok:true,switched:true});}
       Object.assign(state.settings,args[0]);
     }return Promise.resolve({ok:true});}};
   const E=(tag,attrs,children)=>{const e=document.createElement(tag);Object.entries(attrs||{}).forEach(([k,v])=>{if(typeof v==='function')e.addEventListener(k,v);else if(v!=null){if(k in e&&['value','checked','disabled','selected'].includes(k))e[k]=v;else e.setAttribute(k,String(v));}});const add=c=>{if(Array.isArray(c))c.forEach(add);else if(c!=null)e.append(c instanceof Node?c:document.createTextNode(String(c)));};add(children);return e;};
   const ui={showModal:(title,content)=>document.querySelector('#modal').replaceChildren(E('h2',{},title),...content),hideModal:()=>document.querySelector('#modal').replaceChildren(),addNotification(){}};
   window.app=new Function('view','rpc','poll','ui','L','E',source)({extend:x=>x},rpc,{add(){}},ui,{hasViewPermission:()=>true,resource:()=> 'data:text/css,'},E);
   app.tab='nodes';document.querySelector('#app').append(app.render(structuredClone(state)));app.navigate('nodes');
  },{source:fs.readFileSync(path.join(root,'root/www/luci-static/resources/view/atlas/overview.js'),'utf8'),data:JSON.parse(defaults.stdout)});
  for(const width of [320,390,540,640,760,900,1024,1440]){
   await page.setViewportSize({width,height:900});
   const box=page.locator('.at-profile-rows');
   const metrics=await box.evaluate(el=>[el.clientWidth,el.scrollWidth,...Array.from(el.querySelectorAll('tbody tr')).map(e=>e.offsetHeight)]);
   console.log(width,metrics);
   if(metrics[1]>metrics[0]+1 || metrics[2]>(metrics[0]>530?94:165))throw Error('profile size');
   if(process.env.ATLAS_PREVIEW && [390,760,1440].includes(width))await box.screenshot({path:'../profiles-'+width+'.png'});
  }
  const stars=page.locator('.at-priority-star');
  const first=page.locator('.at-profile-rows tbody tr').first();
  if(!await first.evaluate(e=>e.classList.contains('favorite'))||await stars.nth(1).getAttribute('aria-pressed')!=='true')throw Error('priority order');
  await stars.nth(2).click();
  await page.waitForFunction(()=>state.settings.favorite_order.length===2 && !app.switchingProfile,null,{timeout:2500});
  await stars.nth(1).click();
  await page.waitForFunction(()=>state.settings.favorite_order.join('')==='a'.repeat(32) && !app.switchingProfile,null,{timeout:2500});
  if(!await first.evaluate(e=>e.classList.contains('favorite'))||await stars.nth(1).getAttribute('aria-pressed')!=='true')throw Error('star removal');
  await page.locator('.at-profile-sort').selectOption('ping');
  if(!(await first.innerText()).includes('Финляндия'))throw Error('explicit ping sort');
  await page.evaluate(()=>{state.settings.favorite_order=Array.from({length:16},(_,i)=>String(i).padStart(32,'0'));return app.reload()});
  await stars.first().click();
  if(await page.evaluate(()=>state.settings.favorite_order.length!==16))throw Error('limit');
  if(errors.length)throw Error(errors.join(' '));
  console.log('PASS profile heights');
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
