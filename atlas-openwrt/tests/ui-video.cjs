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
  await page.setContent('<html lang="ru"><meta charset="utf-8"><style>header{position:fixed;inset:0;z-index:9999}body{margin:0}#modal{background:white;color:#111;position:fixed;inset:8px;overflow:auto;z-index:20;padding:12px}#modal:empty{display:none}</style><div id="app"></div><div id="modal"></div>');
  await page.addStyleTag({content:fs.readFileSync(path.join(root,'root/www/luci-static/resources/atlas/atlas.css'),'utf8')});
  await page.evaluate(({source,data})=>{
   const key='a'.repeat(32);
   window.state={...data,ok:true,running:true,engine:'fixture',subscriptions:[],nodes:[{key,name:'Сервер тест',server:'example.org',port:443,type:'vless',subscription:'Тест',eligible:true}],runtime:{available:false,measurements:{}},checks:{},job:{},privacy:{checks:[]},version:'fixture',engine_features:[]};
   const rpc={declare:({method})=>(...args)=>{if(method==='insights'){
      if(args[0]==='yt-single'){window.choice=args[1];return Promise.resolve(window.noVideo?{ok:true,issue:'partial'}:{ok:true,rate:8,first:120});}
      return Promise.resolve({ok:true,devices:['192.168.1.10'],token:'abc',ms:30000,bytes:window.noVideo?0:30000000,peak:2000000});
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
  await page.evaluate(()=>{window.open=()=>({location:{replace(v){window.link=v;}},close(){}})});
  await page.getByRole('button',{name:'YouTube',exact:true}).click();
  if(await page.getByLabel('IP устройства').count())throw Error('manual IP');
  await page.getByLabel('Ссылка YouTube').fill('https://youtu.be/abcdefghijk?test=1');
  await page.getByRole('button',{name:'Начать тест'}).click();
  await page.getByText(/8.00 Мбит.*120 мс/).waitFor({timeout:4000});
  if(!await page.evaluate(()=>!window.link&&window.choice==='a'.repeat(32)+'|abcdefghijk'))throw Error('wrong target');
  await page.getByRole('button',{name:'Закрыть',exact:true}).click();
  await page.getByRole('button',{name:'YouTube · 8.00 Мбит/с'}).waitFor({timeout:2000});
  await page.evaluate(()=>{window.noVideo=true;});
  await page.getByRole('button',{name:'YouTube · 8.00 Мбит/с'}).click();
  await page.getByRole('button',{name:'Начать тест'}).click();
  await page.getByText(/^Загрузка прервалась/).waitFor({timeout:3000});
  if(await page.locator('header.at-topbar').count())throw Error('LuCI header collision');
  await page.getByRole('button',{name:'Закрыть',exact:true}).click();
  await page.getByRole('button',{name:'YouTube',exact:true}).waitFor({timeout:2000});
  if(errors.length)throw Error(errors.join(' '));
  console.log('PASS profile video, source, measured rate, URL');
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
