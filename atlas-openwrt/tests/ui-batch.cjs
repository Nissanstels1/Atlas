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
   window.state={...data,ok:true,running:true,engine:'fixture',subscriptions:[],nodes:[{key,name:'Сервер тест',server:'example.org',port:443,type:'vless',subscription:'Тест',eligible:true}],runtime:{available:false,measurements:{}},checks:{},job:{},privacy:{checks:[]},version:'fixture',engine_features:[]};
   const rpc={declare:({method})=>(...args)=>{if(method==='insights'){
      if(args[0]==='yt-batch'){
         window.choice=args[1];window.started=true;
         return Promise.resolve({ok:true,batch:{uid:'1',running:true,total:1,step:0,done:0,phase:1,rows:{},used:0}});
      }
      if(args[0]==='yt-status')return Promise.resolve({ok:true,batch:window.started?{uid:'1',running:false,total:1,reason:'done',rows:{[key]:{score:89,rate:57.5,first:129,tests:3}},used:5373952}:{}});
      return Promise.resolve({ok:true,devices:['192.168.1.10'],token:'abc',ms:30000,bytes:30000000,peak:2000000});
     }if(method==='status')return Promise.resolve(structuredClone(state));if(method==='action')window.applied=true;
     if(method==='save_settings'){
       if('quick_favorite' in args[0]){window.quick=true;state.settings.favorite_profile=args[0].quick_favorite;return Promise.resolve({ok:true,switched:true});}
       state.settings=args[0];
     }return Promise.resolve({ok:true});}};
   const E=(tag,attrs,children)=>{const e=document.createElement(tag);Object.entries(attrs||{}).forEach(([k,v])=>{if(typeof v==='function')e.addEventListener(k,v);else if(v!=null){if(k in e&&['value','checked','disabled','selected'].includes(k))e[k]=v;else e.setAttribute(k,String(v));}});const add=c=>{if(Array.isArray(c))c.forEach(add);else if(c!=null)e.append(c instanceof Node?c:document.createTextNode(String(c)));};add(children);return e;};
   const ui={showModal:(title,content)=>document.querySelector('#modal').replaceChildren(E('h2',{},title),...content),hideModal:()=>document.querySelector('#modal').replaceChildren(),addNotification(){}};
   window.app=new Function('view','rpc','poll','ui','L','E',source)({extend:x=>x},rpc,{add(){}},ui,{hasViewPermission:()=>true,resource:()=> 'data:text/css,'},E);
   app.tab='nodes';document.querySelector('#app').append(app.render(structuredClone(state)));app.navigate('nodes');
  },{source:fs.readFileSync(path.join(root,'root/www/luci-static/resources/view/atlas/overview.js'),'utf8'),data:JSON.parse(defaults.stdout)});
  await page.getByRole('button',{name:'Рейтинг YouTube',exact:true}).click();
  await page.getByRole('button',{name:'Начать в фоне'}).click({timeout:3000});
  await page.getByText(/89.100 · 57.5 Мбит.*первый/).waitFor({timeout:8000});
  if(!await page.evaluate(()=>window.choice==='aqz-KE-bpKQ|all|256'))throw Error('wrong scope');
  await page.getByRole('button',{name:'Закрыть',exact:true}).click();
  await page.locator('tr').getByText(/YouTube · 89.100/).waitFor({timeout:3000});
  if(errors.length)throw Error(errors.join(' '));
  console.log('PASS batch video ranking, scope, result');
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
