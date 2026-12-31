// Exercise the shipped page and QR encoder without network access or a browser dependency.
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import vm from 'node:vm'

const read=name=>readFileSync(new URL('../vless/'+name,import.meta.url),'utf8')
const html=read('connect.html')
assert.match(html, /:root\{color-scheme:light;/)
assert.match(html, /@media\(prefers-color-scheme:dark\)\{:root\{color-scheme:dark;/)
const scripts=source=>[...source.matchAll(/<script(?: nonce="@NONCE@")?>([\s\S]*?)<\/script>/g)]
  .map(m=>m[1]).join('\n;\n').replace('/*@QR@*/',()=>read('lean-qr.js'))
class Element {
  children=[]
  getContext(){
    return {
      createImageData:(width,height)=>({width,height,data:new Uint8ClampedArray(width*height*4)}),
      putImageData:image=>{this.pixels=image.data},
      drawImage:()=>{}
    }
  }
  toDataURL(){
    assert.ok(this.pixels.includes(0) && this.pixels.includes(255))
    return 'data:image/png,canvas-stub'
  }
  hidden=true
  replaceChildren(...nodes){this.children=nodes; this.value=nodes[0]?.value||''}
  append(...nodes){this.children.push(...nodes)}
  select(){this.selected=true}
  setAttribute(k,v){this[k]=v}
  getAttribute(k){return this[k]??null}
  removeAttribute(k){delete this[k]}
}
const base='https://example.test/az/'
// Existing protocol/QR tests exercise the full manual picker. Pass '' for first-visit setup.
function render(page,fetch,agent='Android',storage=new Map(),signals={},source=html,hash='#azhub=manual'){
  const nodes=Object.fromEntries([...source.matchAll(/ id="([^"]+)"/g)].map(m=>[m[1],new Element()]))
  const listeners={}
  const document={documentElement:{},querySelector:id=>nodes[id.slice(1)],querySelectorAll:()=>[],getElementById:id=>nodes[id],createElement:()=>new Element(),
    addEventListener:(name,fn)=>{listeners[name]=fn}}
  class Option {constructor(text,value){this.text=text;this.value=value}}
  const observed=[]
  const script=scripts(source).replace(/qrLibrary\.generate\((scan|link\.href|text)\)/g,
    '(observed.push($1),qrLibrary.generate($1))')
  vm.runInNewContext(script.replace('/*@PAGE@*/null',()=>JSON.stringify(page)),
    {document,Option,URL,URLSearchParams,TextDecoder,TextEncoder,btoa,fetch,observed,navigator:{userAgent:agent,vibrate:ms=>nodes.pulse=ms,...signals},
     matchMedia:q=>({matches:agent==='Android'&&q==='(any-pointer: coarse)'}),
     localStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)},location:{href:base+'grant',hash}})
  nodes.observed=observed
  nodes.listeners=listeners
  return nodes
}
const vless={choices:[['happ','tcp','az',base+'sub']],files:{'happ-tcp-az':{az:'json'}}}
const installLabels=group=>Array.from(group.children,a=>a.textContent)
const legacy=render(vless)
assert.equal(legacy.support.hidden,true)
assert.match(legacy.install.children[0].href,/\/Happ\.apk$/)
assert.deepEqual(installLabels(legacy.install),['Скачать APK'])
for(const [format,installer] of [['wg',/\.exe$/],['ovpn',/\.msi$/]]){
  const native=render({bundles:[{format,mode:'az',file:'example'}]},null,'Windows')
  assert.deepEqual(installLabels(native.nativeInstall),['Скачать для Windows'])
  const href=native.nativeInstall.children[0].href
  assert.match(href,installer)
  native.language.onclick()
  assert.deepEqual(installLabels(native.nativeInstall),['Download for Windows'])
  assert.equal(native.nativeInstall.children[0].href,href)
}
for(const [format,id] of [['wg','1441195209'],['ovpn','590379981'],['awg','6478942365']]){
  const native=render({bundles:[{format,mode:'az',file:'example'}]},null,'iPhone')
  assert.deepEqual(installLabels(native.nativeInstall),['App Store'])
  const url=new URL(native.nativeInstall.children[0].href)
  assert.equal(url.origin,'https://apps.apple.com')
  assert(url.pathname.endsWith('/id'+id))
}
const branded=render({...vless,title:'Заголовок',support:'https://t.me/example_bot'},null,'iPhone')
assert.equal(branded.support.href,'https://t.me/example_bot')
assert.equal(branded.support.hidden,false)
assert.deepEqual(Array.from(branded.install.children,a=>new URL(a.href).pathname.split('/')[1]),['ru','us'])
assert.deepEqual(installLabels(branded.install),['App Store · RU (NetTrace Pro)','App Store · Global'])
const iosImport=branded.open.href
branded.language.onclick()
assert.equal(branded.langCode.textContent,'EN')
assert.equal(branded.open.textContent,'Open in Happ')
assert.equal(branded.open.href,iosImport)
assert.equal(branded.title.textContent,'Заголовок')
branded.device.value='Windows'
branded.device.onchange()
assert.deepEqual(Array.from(branded.install.children,a=>a.href.split('/').pop()),['setup-Happ.x64.exe','setup-Happ.arm64.exe'])
assert.deepEqual(installLabels(branded.install),['Download for Windows · x64','Download for Windows · ARM64'])
branded.device.value='macOS'
branded.device.onchange()
assert.deepEqual(Array.from(branded.install.children,a=>a.href),['https://www.happ.su/main'])
assert.equal(legacy.pulse,undefined)
legacy.listeners.change({target:{matches:q=>q==='select'}})
assert.equal(legacy.pulse,10)
assert.equal(legacy.panel.hidden,false)
assert.equal(legacy.picker.hidden,true)
assert.equal(legacy.open.href,'happ://add/'+base+'sub')
assert.equal(legacy.files.children[0].href,base+'json')
let finish
const nodes=render({title:'Example',client:'alex',bundles:[
  {label:'AWG',mode:'az',format:'awg',file:'original',issued:'testa',variants:{testb:'alternative'},amnezia:{'':'key1',testb:'key2'}},
  {label:'OpenVPN',mode:'vpn',format:'ovpn',file:'ovpn'},vless
]},async url=>({ok:true,text:()=>url.includes('/key')?'vpn://AbC_'+url.at(-1):url.endsWith('original')?'[Interface]\n':new Promise(r=>{finish=r})}))
assert.equal(nodes.picker.hidden,false)
assert.deepEqual(Array.from(nodes.variant.children,x=>x.text),['Имитация QUIC · выданный вариант','Имитация DNS'])
assert.equal(nodes.nativeFiles.children[0].href,base+'original')
await new Promise(resolve=>setImmediate(resolve))
assert.equal(nodes.nativeOpen.href,'vpn://AbC_1')
await nodes.nativeCopy.onclick()
assert.equal(nodes.nativeKey.value,'vpn://AbC_1')
assert.equal(nodes.nativeKey.selected,true)
await nodes.nativeToggle.onclick()
assert.equal(nodes.nativeQR.hidden,false,nodes.nativeHelp.textContent)
assert.equal(nodes.observed.at(-1),'vpn://AbC_1')
assert.match(nodes.nativeCode.src,/^data:image\//)
nodes.variant.value='alternative'
nodes.variant.onchange()
assert.equal(nodes.nativeOpen.href,undefined)
await new Promise(resolve=>setImmediate(resolve))
assert.equal(nodes.nativeOpen.href,'vpn://AbC_2')
assert.equal(nodes.nativeKey.value,'')
assert.equal(nodes.nativeKey.hidden,true)
assert.equal(nodes.nativeFiles.children[0].href,base+'alternative')
assert.equal(nodes.nativeChoices.hidden,false)
assert.equal(nodes.nativeSingle.hidden,true)
assert.deepEqual(installLabels(nodes.nativeInstall),['Google Play','Скачать APK · Android 11+ ARM64','Скачать APK · Android 9–10 ARM64'])
nodes.nativeChoices.children.find(b=>b.value==='AmneziaWG').onclick()
assert.deepEqual(installLabels(nodes.nativeInstall),['Google Play','Скачать APK'])
assert.equal(nodes.nativeChoices.children[1]['aria-pressed'],'true')
const late=nodes.nativeToggle.onclick()
await new Promise(resolve=>setImmediate(resolve))
nodes.bundle.value='1'
nodes.bundle.onchange()
assert.equal(nodes.nativeSingle.textContent,'OpenVPN Connect')
assert.equal(nodes.nativeSingle.hidden,false)
assert.equal(nodes.nativeChoices.hidden,true)
assert.equal(nodes.nativeChoices.children.length,0)
assert.equal(nodes.nativeOpen.href,undefined)
assert.equal(nodes.nativeApp.hidden,true)
finish('previous')
await late
assert.equal(nodes.nativeCode.src,undefined)
assert.equal(nodes.nativeToggle.textContent,'QR для скачивания .ovpn')
await nodes.nativeToggle.onclick()
assert.equal(nodes.nativeQR.hidden,false)
assert.equal(nodes.observed.at(-1),base+'ovpn')
assert.equal(nodes.nativeFiles.children[0].href,base+'ovpn')
nodes.bundle.value='2'
nodes.bundle.onchange()
assert.equal(nodes.native.hidden,true)
assert.equal(nodes.open.href,legacy.open.href)
console.log('Connection page, local QR, format switching and stale QR suppression OK')
const router=render({bundles:[
  {format:'ovpn',mode:'az',file:'normal',keenetic:'a'.repeat(64)},
  {format:'ovpn',mode:'vpn',file:'full',keenetic:'a'.repeat(64)},vless
]})
assert.equal(router.keenetic,undefined)
assert.equal(router.nativeFiles.children[0].href,base+'normal')
for(const i of ['1','2']){
 router.bundle.value=i
 router.bundle.onchange()
 assert.equal(router.routerPage.hidden,true)
 assert.equal(router.routerProfiles.children.length,0)
}
const dedicated={format:'keenetic',mode:'az',label:'Дом',keenetic:'b'.repeat(64)}
const only=render({bundles:[dedicated]})
assert.equal(only.device.value,'router')
assert.equal(only.vendorRow.hidden,true)
assert.equal(only.routerPage.hidden,false)
assert.equal(only.routerProfiles.children[0].children[2].href,base+dedicated.keenetic)
assert.equal(legacy.device.children.some(o=>o.value==='router'),false)
const mixed=render({bundles:[vless,{format:'ovpn',mode:'az',file:'normal',keenetic:'c'.repeat(64)},
  dedicated,{...dedicated,mode:'vpn'}, {...dedicated,keenetic:'invalid'}]})
assert.equal(mixed.bundle.children.length,2)
mixed.device.value='router'
mixed.device.onchange()
assert.equal(mixed.routerProfiles.children.length,2)
assert.equal(mixed.routerProfiles.children[0].children[0].textContent,'Дом')
assert.equal(mixed.routerProfiles.children[1].children[2].href,base+'c'.repeat(64))
mixed.language.onclick()
assert.equal(mixed.routerHeading.textContent,'Router · Keenetic / Netcraze')
mixed.device.value='Android'
mixed.device.onchange()
assert.equal(mixed.routerPage.hidden,true)
assert.equal(mixed.routerProfiles.children.length,0)
assert.equal(mixed.open.href,legacy.open.href)
const keyOnly=render({bundles:[{format:'awg',mode:'az',amnezia:{'':'k0',testa:'k1'},variants:{testa:'k1'}}]},
  async url=>({ok:true,text:async()=>'vpn://key'+url.at(-1)}))
assert.equal(keyOnly.nativeSingle.textContent,'AmneziaVPN')
assert.equal(keyOnly.nativeChoices.hidden,true)
assert.equal(keyOnly.nativeFiles.hidden,true)
assert.equal(keyOnly.nativeFiles.children.length,0)
keyOnly.variant.value='k1'
keyOnly.variant.onchange()
await new Promise(resolve=>setImmediate(resolve))
assert.equal(keyOnly.nativeOpen.href,'vpn://key1')
await keyOnly.nativeToggle.onclick()
assert.equal(keyOnly.observed.at(-1),'vpn://key1')
const noQR=render({bundles:[{format:'awg',mode:'az',amnezia:{'':'k0'},qr:false}]},
  async()=>({ok:true,text:async()=>'vpn://example'}))
await new Promise(resolve=>setImmediate(resolve))
assert.equal(noQR.nativeOpen.href,'vpn://example')
assert.equal(noQR.nativeFiles.hidden,true)
assert.equal(noQR.nativeToggle.hidden,true)
await noQR.nativeToggle.onclick()
assert.equal(noQR.observed.length,0)

const group=render({...vless,choices:[...vless.choices,['v2rayng','tcp','az',base+'old']],
 combined:[['happ','all','az',base+'all',[['tls','az','file1'],['tcp','az','file2']]],
           ['v2rayng','all','az',base+'ng#Example',[['tcp','az','file3']]]]})
assert.equal(group.open.href,'happ://add/'+base+'all')
assert.equal(group.scope.hidden,true)
assert.equal(group.transport.hidden,false)
assert.equal(group.transportLabel.hidden,false)
assert.equal(group.files.children.length,2)
assert.equal(group.files.children[0].href,base+'file1')
group.transport.value='tcp'
group.transport.onchange()
assert.equal(group.open.href,'happ://add/'+base+'sub')
group.apps.children[1].onclick()
assert.equal(group.url.value,base+'ng#Example')
assert.equal(group.files.children[0].href,base+'file3')
assert.ok(group.open.href.startsWith('v2rayng://install-config?'))
assert.equal(group.transport.hidden,true)
assert.equal(group.transportLabel.hidden,true)
assert.doesNotMatch(group.hint.textContent,/Выберите транспорт/)
group.toggle.onclick()
assert.equal(group.observed.at(-1),base+'ng#Example')
const onlyTLS=render({choices:[['happ','tls','both',base+'tls']],
 combined:[['happ','all','both',base+'combined',[['tls','az','file1'],['tls','vpn','file2']]]]})
assert.equal(onlyTLS.transport.hidden,true)
assert.equal(onlyTLS.open.href,'happ://add/'+base+'combined')
assert.equal(onlyTLS.files.children.length,2)

// A card-wide INCY subscription and the scoped VLESS group are distinct grants.
const hex=n=>n.toString(16).padStart(64,'0')
const appProfile={choices:[['happ','tcp','az',base+'legacy']],combined:[
  ['happ','all','both',base+'pair', [['tcp','az',hex(1)],['tls','az',hex(2)],['xhttp','vpn',hex(3)]]],
  ['happ','all','az',base+'limited', [['tcp','az',hex(4)]]],
  ['happ','all','vpn',base+'full', [['xhttp','vpn',hex(5)]]]
],amneziaFiles:{[hex(1)]:hex(11),[hex(2)]:hex(12),[hex(3)]:hex(13)}}
const appCard={incy:hex(10),incyVless:true,bundles:[appProfile,{format:'awg',file:hex(15),mode:'az',routerWG:'3.1',keenetic:hex(23)}]}
// An explicit card grant is independent of subscriptions, file access and router profiles.
const mtSecret=hex(90).slice(-32)
const mtLink='https://t.me/proxy?server=proxy.example.test&port=4443&secret=ee'+mtSecret+'746573742e6f7267'
const mtPage={...appCard,client:'alex',mtproxy:{name:'alex',link:mtLink}}
const mtCopies=[],mtPrefs=new Map()
const mt=render(mtPage,undefined,'Android',mtPrefs,{clipboard:{writeText:async text=>mtCopies.push(text)}})
assert.equal(mt.mtproxy.hidden,false)
assert.equal(mt.mtOpen.href,mtLink)
assert.equal(mt.incyUrl.value,base+hex(10))
assert.notEqual(mt.url.value,mtLink)
assert.equal(mt.bundle.children.length,2)
assert.equal(mt.mtCode.src,undefined)
await mt.mtCopy.onclick()
assert.deepEqual(mtCopies,[mtLink])
assert.equal(mt.mtStatus.textContent,'Ссылка скопирована')
mt.mtToggle.onclick()
assert.equal(mt.mtQR.hidden,false)
assert.equal(mt.mtToggle['aria-expanded'],'true')
assert.equal(mt.observed.at(-1),mtLink)
mt.bundle.value='1'
mt.bundle.onchange()
assert.equal(mt.mtOpen.href,mtLink)
assert.equal(mt.mtCode.src,undefined)
assert.equal(mt.mtStatus.textContent,'')
mt.language.onclick()
assert.equal(mt.mtCode.alt,'Telegram proxy QR code')
assert.equal(mt.mtCopy.textContent,'Copy link')
for(const device of ['Windows','Linux','macOS','iOS','Android']){
  mt.device.value=device
  mt.device.onchange()
  assert.equal(mt.mtproxy.hidden,false)
  assert.equal(mt.mtOpen.href,mtLink)
}
mt.mtToggle.onclick()
mt.mtproxy.open=true
mt.device.value='router'
mt.device.onchange()
assert.equal(mt.mtproxy.hidden,true)
assert.equal(mt.mtproxy.open,false)
assert.equal(mt.mtOpen.href,undefined)
assert.equal(mt.mtUrl.value,'')
assert.equal(mt.mtCode.src,undefined)
assert.equal(mt.mtCopy.onclick,null)
assert.equal(mt.mtToggle.onclick,null)
assert.ok(![...mtPrefs.values()].includes(mtLink))
mt.device.value='Android'
mt.device.onchange()
assert.equal(mt.mtOpen.href,mtLink)
assert.equal(mt.mtQR.hidden,true)
const mtOnly=link=>({...mtPage,bundles:[vless],incy:null,mtproxy:{name:'alex',link}})
for(const link of ['https://t.me/proxy?server=2001:db8::1&port=443&secret=dd'+mtSecret,
                   'https://t.me/proxy?server=192.0.2.1&port=65535&secret='+mtSecret]){
  const manual=render(mtOnly(link))
  assert.equal(manual.mtOpen.href,link)
  await manual.mtCopy.onclick()
  assert.equal(manual.mtManual.hidden,false)
  assert.equal(manual.mtUrl.selected,true)
  assert.equal(manual.mtUrl.value,link)
  manual.mtToggle.onclick()
  assert.equal(manual.observed.at(-1),link)
}
assert.equal(legacy.mtproxy.hidden,true)
const proxyAlone={client:'alex',bundles:[],mtproxy:{name:'alex',link:mtLink,only:true}}
const solitary=render(proxyAlone)
assert.equal(solitary.mtproxy.hidden,false)
assert.equal(solitary.mtproxy.open,true)
assert.equal(solitary.mtOpen.href,mtLink)
for(const id of ['empty','panel','picker','native','incy','platformRow','routerPage']){
  assert.equal(solitary[id].hidden,true,id)
}
solitary.mtToggle.onclick()
assert.equal(solitary.observed.at(-1),mtLink)
solitary.language.onclick()
assert.equal(solitary.mtOpen.href,mtLink)
assert.equal(solitary.empty.hidden,true)
for(const invalid of [appCard,{...mtPage,bundles:[]},{...mtPage,client:'bob'},
      {...proxyAlone,account:{until:1}},{...proxyAlone,client:'bob'},{...proxyAlone,incy:hex(9)},
      {...proxyAlone,mtproxy:{name:'alex',link:'javascript:alert(1)',only:true}},
      {...mtPage,account:{until:1}},{...vless,client:'alex',mtproxy:mtPage.mtproxy},
      ...[null,{},'javascript:alert(1)',mtLink.replace('t.me','t.me.evil.test'),mtLink+'&server=evil.test',
          mtLink.replace('4443','0'),mtLink.replace('4443','65536'),mtLink.replace('proxy.example.test','bad::ip'),
          mtLink.replace('ee'+mtSecret,'x'),mtLink+'#other'].map(mtOnly)]){
  const hidden=render(invalid)
  assert.equal(hidden.mtproxy.hidden,true)
  assert.equal(hidden.mtOpen.href,undefined)
  assert.equal(hidden.mtUrl.value,'')
  assert.equal(hidden.mtToggle.onclick,null)
}
const appButton=(page,value)=>page.apps.children.find(button=>button.value===value)
const settle=()=>new Promise(resolve=>setImmediate(resolve))
// INCY can be the only app allowed for an AWG profile. It uses the subscription
// endpoint without exposing a standalone file, AmneziaVPN key or router.
const awgIncy={label:'AWG 3.1 · AntiZapret',format:'awg',mode:'az',incyOnly:true}
const incyRequests=[]
const incyOnly=render({incy:hex(70),bundles:[awgIncy]},url=>incyRequests.push(url))
function checkSubscriptionOnly(page){
  assert.equal(page.incy.hidden,false)
  assert.equal(page.incyOpen.href,'incy://add/'+base+hex(70))
  assert.equal(page.incyUrl.value,base+hex(70))
  assert.equal(page.empty.hidden,true)
  assert.equal(page.picker.hidden,true)
  assert.equal(page.native.hidden,true)
  assert.equal(page.nativeOpen.href,undefined)
  assert.equal(page.nativeFiles.children.length,0)
  assert.equal(page.nativeChoices.children.length,0)
  assert.equal(page.device.children.some(o=>o.value==='router'),false)
}
assert.equal(incyOnly.incy.open,true)
assert.equal(incyOnly.platformRow.hidden,false)
for(const os of ['Android','iOS','Windows','macOS','Linux']){
  incyOnly.device.value=os
  incyOnly.device.onchange()
  checkSubscriptionOnly(incyOnly)
  assert.equal(incyOnly.panel.hidden,true)
  assert.ok(incyOnly.incyInstall.children.length)
  incyOnly.incyToggle.onclick()
  assert.equal(incyOnly.observed.at(-1),base+hex(70))
}
incyOnly.language.onclick()
checkSubscriptionOnly(incyOnly)
const oldAwg={format:'am',mode:'vpn',label:'AWG 1.5 · VPN',incyOnly:true}
checkSubscriptionOnly(render({incy:hex(70),bundles:[awgIncy,oldAwg]}))
const unavailableIncy=render({incy:'bad-token',bundles:[awgIncy]})
assert.equal(unavailableIncy.incy.hidden,true)
assert.equal(unavailableIncy.incyOpen.href,undefined)
assert.equal(unavailableIncy.empty.hidden,false)
// A mixed subscription retains its VLESS importer, in either profile order.
const incyVless={label:'VLESS · AntiZapret',combined:[['happ','all','az',base+hex(71),[]]]}
for(const bundles of [[awgIncy,incyVless],[incyVless,awgIncy]]){
  const pair=render({incy:hex(70),incyVless:true,bundles},url=>incyRequests.push(url))
  checkSubscriptionOnly(pair)
  assert.match(pair.incySummary.textContent,/VLESS/)
  assert.equal(pair.panel.hidden,false)
  appButton(pair,'incy').onclick()
  assert.equal(pair.open.href,'incy://add/'+base+hex(71))
  assert.equal(pair.files.children.length,0)
  assert.equal(pair.download.hidden,true)
  assert.equal(appButton(pair,'amnezia'),undefined)
}
assert.deepEqual(incyRequests,[])
const withKey=render({incy:hex(70),bundles:[{format:'awg',mode:'az',amnezia:{'':hex(72)},qr:false}]},
  async()=>({ok:true,text:async()=>'vpn://test'}))
await settle()
assert.equal(withKey.incy.hidden,false)
assert.equal(withKey.nativeSingle.textContent,'AmneziaVPN')
assert.equal(withKey.nativeOpen.href,'vpn://test')
assert.equal(withKey.nativeFiles.children.length,0)
assert.equal(withKey.device.children.some(o=>o.value==='router'),false)
// An AWG key alone does not grant INCY. The VLESS subscription remains
// selectable when Happ is enabled, even if raw JSON downloads are forbidden.
const restrictedCard=render({bundles:[
  {label:'AWG 3.1 · AntiZapret',format:'awg',mode:'az',amnezia:{'':hex(75)},qr:false},
  {label:'VLESS · AntiZapret',choices:[['happ','tls','az',base+'tls']],combined:[['happ','all','az',base+hex(76),[]]]}
]},async()=>({ok:true,text:async()=>'vpn://test'}))
assert.equal(restrictedCard.incy.hidden,true)
assert.equal(restrictedCard.nativeSingle.textContent,'AmneziaVPN')
assert.equal(restrictedCard.bundle.value,'0')
assert.equal(restrictedCard.incyHint.hidden,false)
assert.equal(restrictedCard.incyHint.textContent,'Для импорта в INCY выберите VLESS.')
assert.deepEqual(Array.from(restrictedCard.bundle.children,o=>o.text),['AWG 3.1 · AntiZapret','VLESS · AntiZapret · INCY'])
restrictedCard.language.onclick()
assert.equal(restrictedCard.incyHint.textContent,'To import into INCY, select VLESS.')
assert.equal(restrictedCard.bundle.value,'0')
assert.equal(restrictedCard.bundle.children[1].text,'VLESS · AntiZapret · INCY')
restrictedCard.bundle.value='1'
restrictedCard.bundle.onchange()
for(const platform of ['Android','iOS','Windows','macOS','Linux']){
  restrictedCard.device.value=platform
  restrictedCard.device.onchange()
  assert.equal(restrictedCard.incy.hidden,true)
  assert.equal(restrictedCard.incyHint.hidden,true)
  assert.equal(restrictedCard.bundle.children[1].text,'VLESS · AntiZapret')
  assert.equal(restrictedCard.panel.hidden,false)
  assert.equal(appButton(restrictedCard,'amnezia'),undefined)
  const incyButton=appButton(restrictedCard,'incy')
  assert.equal(incyButton.textContent,'INCY')
  incyButton.onclick()
  assert.equal(restrictedCard.open.href,'incy://add/'+base+hex(76))
  assert.equal(restrictedCard.files.children.length,0)
}
// Discovery only annotates the existing choices. It must not choose someone
// else's group or full VPN, fetch a key, or synthesize a combined link.
const firstNative={label:'WireGuard',format:'wg',mode:'az',file:hex(80),routerWG:'wg',keenetic:hex(81)}
const multiple={bundles:[firstNative,
  {label:'VLESS 1',combined:[['happ','all','vpn',base+'first']]},
  {label:'VLESS 2',combined:[['happ','all','az',base+'second']]},
  {label:'VLESS 3',...appProfile,hwid:true},
  {label:'VLESS 4',...vless}]}
const pickerRequests=[]
const pickerPage=render(multiple,url=>pickerRequests.push(url))
for(const platform of ['Android','iOS','Windows','macOS','Linux']){
  pickerPage.device.value=platform
  pickerPage.device.onchange()
  assert.equal(pickerPage.bundle.value,'0')
  assert.equal(pickerPage.incyHint.hidden,false)
  assert.deepEqual(Array.from(pickerPage.bundle.children,o=>o.text),
    ['WireGuard','VLESS 1 · INCY','VLESS 2 · INCY','VLESS 3','VLESS 4'])
  assert.equal(pickerPage.open.href,undefined)
}
assert.deepEqual(pickerRequests,[])
pickerPage.device.value='router'
pickerPage.device.onchange()
assert.equal(pickerPage.incyHint.hidden,true)
pickerPage.device.value='Android'
pickerPage.device.onchange()
pickerPage.bundle.value='2'
pickerPage.bundle.onchange()
assert.equal(pickerPage.incyHint.hidden,true)
appButton(pickerPage,'incy').onclick()
assert.equal(pickerPage.open.href,'incy://add/'+base+'second')
pickerPage.bundle.value='0'
pickerPage.bundle.onchange()
assert.equal(pickerPage.incyHint.hidden,false)
assert.equal(pickerPage.open.href,undefined)
for(const grant of [{...appProfile,hwid:true},vless,
  {combined:[['v2rayng','all','az',base+'group']]},
  {combined:[['happ','tls','az',base+'one']]},
  {combined:[['happ','all','az','vless://denied']]}]){
  const unavailable=render({bundles:[firstNative,{label:'VLESS',...grant}]})
  assert.equal(unavailable.incyHint.hidden,true)
  assert.equal(unavailable.bundle.children[1].text,'VLESS')
}
const unifiedPicker=render({...multiple,incy:hex(83),incyVless:true})
assert.equal(unifiedPicker.incy.hidden,false)
assert.equal(unifiedPicker.incyHint.hidden,true)
assert.equal(unifiedPicker.bundle.children[1].text,'VLESS 1')
assert.equal(render(appProfile).incyHint.hidden,true)
const copied=[],requested=[]
const appsPage=render(appCard,async (href,options)=>{
  requested.push(href)
  assert.equal(options.cache,'no-store')
  assert.equal(options.redirect,'error')
  assert.equal(options.referrerPolicy,'no-referrer')
  return {ok:true,text:async()=>'vpn://test_'+href.at(-1)}
},'Android',undefined,{clipboard:{writeText:async text=>copied.push(text)}})
assert.equal(appsPage.incy.hidden,false)
assert.match(appsPage.incySummary.textContent,/VLESS/)
assert.doesNotMatch(render({...appCard,incyVless:false}).incySummary.textContent,/VLESS/)
assert.equal(render({...appCard,bundles:[]}).incy.hidden,true)
assert.equal(render({...appCard,bundles:[dedicated]}).incy.hidden,true)
assert.equal(appsPage.incyOpen.href,'incy://add/'+base+hex(10))
assert.equal(appsPage.incyDesktop.hidden,true)
assert.equal(appsPage.incyInstall.children[0].href,'https://play.google.com/store/apps/details?id=llc.itdev.incy')
assert.deepEqual(installLabels(appsPage.incyInstall),['Google Play','Скачать APK'])
assert.equal(appsPage.open.href,'happ://add/'+base+'pair')
appsPage.incyToggle.onclick()
assert.equal(appsPage.observed.at(-1),base+hex(10))
assert.equal(appsPage.incyQR.hidden,false)
await appsPage.incyCopy.onclick()
assert.equal(copied.at(-1),base+hex(10))
appButton(appsPage,'incy').onclick()
assert.deepEqual(installLabels(appsPage.install),installLabels(appsPage.incyInstall))
assert.equal(appsPage.open.href,'incy://add/'+base+'pair')
assert.equal(appsPage.transport.hidden,true)
assert.equal(appsPage.download.hidden,true)
appsPage.scope.value='az'
appsPage.scope.onchange()
assert.equal(appsPage.open.href,'incy://add/'+base+'limited')
appsPage.toggle.onclick()
assert.equal(appsPage.observed.at(-1),base+'limited')
await appsPage.copy.onclick()
assert.equal(copied.at(-1),base+'limited')
assert.equal(appsPage.incyUrl.value,base+hex(10))
assert.equal(requested.length,0)
appButton(appsPage,'amnezia').onclick()
assert.equal(appsPage.qr.hidden,true)
assert.equal(appsPage.open.href,undefined)
assert.equal(appsPage.url.value,'')
assert.equal(appsPage.toggle.hidden,true)
assert.deepEqual(Array.from(appsPage.scope.children,o=>o.value),['az','vpn'])
assert.deepEqual(Array.from(appsPage.transport.children,o=>o.value),['tcp','tls'])
assert.equal(appsPage.download.hidden,true)
await settle()
assert.equal(appsPage.open.href,'vpn://test_b')
assert.equal(appsPage.install.children[0].href,'https://play.google.com/store/apps/details?id=org.amnezia.vpn')
assert.deepEqual(installLabels(appsPage.install),['Google Play','Скачать APK · Android 11+ ARM64','Скачать APK · Android 9–10 ARM64'])
assert.match(appsPage.help.textContent,/не обновляется/)
await appsPage.copy.onclick()
assert.equal(copied.at(-1),'vpn://test_b')
appsPage.toggle.onclick()
assert.equal(appsPage.observed.at(-1),'vpn://test_b')
appsPage.transport.value='tls'
await appsPage.transport.onchange()
assert.equal(appsPage.open.href,'vpn://test_c')
appsPage.scope.value='vpn'
appsPage.scope.onchange()
await settle()
assert.equal(appsPage.transport.value,'xhttp')
assert.equal(appsPage.open.href,'vpn://test_d')
assert.deepEqual(requested,[11,12,13].map(n=>base+hex(n)))
appsPage.language.onclick()
await settle()
assert.equal(appsPage.open.href,'vpn://test_d')
assert.equal(appsPage.copy.textContent,'Copy key')
assert.match(appsPage.help.textContent,/does not update/)
for(const name of ['Android','iOS','Windows','macOS','Linux']){
  appsPage.device.value=name
  appsPage.device.onchange()
  await settle()
  assert.equal(appsPage.incyDesktop.hidden,['Android','iOS'].includes(name))
  assert.ok(appsPage.incyInstall.children.length)
  assert.ok(appsPage.incyInstall.children.every(a=>a.href.startsWith('https://')))
  assert.ok(appsPage.install.children.every(a=>a.href.startsWith('https://')))
  assert.deepEqual(installLabels(appsPage.incyInstall),{
    Android:['Google Play','Download APK'],iOS:['App Store'],
    Windows:['Download for Windows · x64','Download for Windows · ARM64'],
    macOS:['Download for macOS · Apple Silicon','Download for macOS · Intel'],
    Linux:['Download DEB · x64','Download RPM · x64','Download DEB · ARM64','Download RPM · ARM64']
  }[name])
  if(name==='iOS'){
    assert.deepEqual(installLabels(appsPage.install),['App Store','Install in Russia (RU)'])
    assert(appsPage.install.children[0].href.endsWith('/id1600529900'))
    assert(appsPage.install.children[1].href.startsWith('https://docs.amnezia.org/ru/'))
  }else if(name!=='Android')assert.deepEqual(installLabels(appsPage.install),['Download for '+name])
  assert.equal(appsPage.open.href,'vpn://test_b')
  assert.equal(appsPage.incyUrl.value,base+hex(10))
}
appsPage.bundle.value='1'
appsPage.bundle.onchange()
assert.equal(appsPage.open.href,undefined)
assert.equal(appsPage.incyUrl.value,base+hex(10))
appsPage.device.value='router'
appsPage.device.onchange()
assert.equal(appsPage.incy.hidden,true)
assert.equal(appsPage.incyOpen.href,undefined)
assert.equal(appsPage.incyUrl.value,'')
assert.equal(appsPage.incyCode.src,undefined)
assert.equal(appsPage.incyCopy.onclick,null)
assert.equal(legacy.incy.hidden,true)
assert.equal(appButton(legacy,'incy'),undefined)
assert.equal(render({...appCard,incy:'https://other.invalid/'+hex(10)}).incy.hidden,true)
assert.equal(appButton(render({...appProfile,hwid:true}),'incy'),undefined)
assert.equal(appButton(render({...appProfile,hwid:true}),'amnezia'),undefined)
assert.equal(appButton(render({...appProfile,amneziaFiles:{}}),'amnezia'),undefined)
assert.equal(appButton(render({...appProfile,combined:[['happ','all','vpn','vless://denied']]}),'incy'),undefined)
const badGrant=render({...appProfile,combined:[['happ','all','az',base+'az',[['tcp','vpn',hex(1)]]]]})
assert.equal(appButton(badGrant,'amnezia'),undefined)
// After a refresh, a prior app preference must not bring back revoked modes.
const reissued=render({...appProfile,combined:[appProfile.combined[1]]},null,'Android',new Map([['az-page-app','incy']]))
assert.equal(reissued.open.href,'incy://add/'+base+'limited')
assert.deepEqual(Array.from(reissued.scope.children,o=>o.value),['az'])
assert.equal(appButton(reissued,'amnezia'),undefined)
console.log('INCY combined and scoped subscriptions, AmneziaVPN modes, platforms and permissions OK')

// Keep file tokens local unless the server explicitly issued a separate HTTPS URL.
const splitPage=url=>({...appProfile,combined:[['happ','all','az',base+'az',[['tcp','az',base+hex(1)]]]],
                       amneziaFiles:{[hex(1)]:url}})
for(const bad of ['http://other.invalid/'+hex(11),'//other.invalid/'+hex(11),'../'+hex(11),'vpn://unsafe','https://foo@example.test/'+hex(11)]){
  assert.equal(appButton(render(splitPage(bad)),'amnezia'),undefined)
}
const remote='https://other.example.test/az/'+hex(11)
let externalRequests=0
const remotePage=render(splitPage(remote),async()=>{externalRequests++})
appButton(remotePage,'amnezia').onclick()
assert.equal(remotePage.open.href,remote)
assert.equal(remotePage.open.textContent,'Скачать .vpn')
assert.equal(remotePage.url.value,'')
assert.equal(remotePage.copy.hidden,true)
assert.equal(remotePage.toggle.hidden,true)
assert.equal(externalRequests,0)
let lateKey
const delayed=render(splitPage(base+hex(11)),async()=>({ok:true,text:()=>new Promise(resolve=>{lateKey=resolve})}))
appButton(delayed,'amnezia').onclick()
await settle()
appButton(delayed,'incy').onclick()
lateKey('vpn://obsolete')
await settle()
assert.equal(delayed.open.href,'incy://add/'+base+'az')
assert.equal(delayed.url.value,base+'az')
for(const response of [{ok:false},{ok:true,text:async()=>'https://other.invalid/'},{ok:true,text:async()=>'<html>expired</html>'}]){
  const unavailable=render(splitPage(hex(11)),async()=>response)
  appButton(unavailable,'amnezia').onclick()
  await settle()
  assert.equal(unavailable.open.href,undefined)
  assert.equal(unavailable.copy.hidden,true)
  assert.equal(unavailable.url.value,'')
  assert.match(unavailable.status.textContent,/Не удалось/)
}
console.log('AmneziaVPN HTTPS grants, stale responses, invalid and revoked keys OK')

const sb='sing-box://import-remote-profile?url='+encodeURIComponent(base+'remote')+'#name'
const account={limit:8*1024**3,used:3*1024**3,until:2e9}
const nativeBundles=[{label:'WireGuard',format:'wg',mode:'az',file:'wg.conf'},
                     {label:'OpenVPN',format:'ovpn',mode:'az',file:'az.ovpn'}]
const afterQuota=render({bundles:nativeBundles,account:{limit:100,used:125,throttle:2,next_reset:2e9}})
assert.equal(afterQuota.quotaNotice.hidden,false)
assert.match(afterQuota.quotaNotice.textContent,/до 2 Мбит\/с.*Обновление квоты/)
assert.equal(afterQuota.balance.textContent,'0 Б')
const unlimitedCard=render({bundles:nativeBundles,account:{limit:0}})
assert.equal(unlimitedCard.balanceLabel.textContent,'Общий остаток')
assert.equal(unlimitedCard.balance.textContent,'Без лимита')
assert.equal(unlimitedCard.spentRow.hidden,true)
assert.equal(render({bundles:nativeBundles}).balance.textContent,'Нет данных')
const oldOpenVPN={...nativeBundles[1],expires:2114380800}
assert.equal(render({bundles:[oldOpenVPN]}).deadline.textContent,'')
assert.equal(render({bundles:[oldOpenVPN]}).nativeExpiry.textContent,'')
assert.match(render({bundles:[oldOpenVPN],account:{until:2e9,limit:0}}).deadline.textContent,/До /)
const grant={account,choices:[['v2rayng','tcp','az',base+'ng'],['singbox','tcp','az',sb]],
             expires:1.9e9,usage:{limit:1024,up:300,down:100}}
const storage=new Map()
const personal=render(grant,null,'Windows',storage)
assert.equal(personal.device.value,'Windows')
assert.equal(personal.apps.children.length,1)
assert.equal(personal.open.href,sb)
assert.equal(personal.url.value,base+'remote')
personal.toggle.onclick()
assert.equal(personal.observed.at(-1),sb)
assert.equal(personal.balance.textContent,'5 ГБ')
assert.equal(personal.totalMeter.max,account.limit)
assert.match(personal.profileRule.textContent,/624 Б/)
personal.device.value='Android'
personal.device.onchange()
assert.equal(personal.code.src,undefined)
personal.apps.children.find(b=>b.value==='v2rayng').onclick()
personal.toggle.onclick()
assert.equal(personal.observed.at(-1),base+'ng')
assert.equal(personal.balance.textContent,'5 ГБ')
const reopened=render(grant,null,'Linux',storage)
assert.equal(reopened.device.value,'Linux')
assert.equal(reopened.open.href,sb)
const savedOS=new Map([['az-page-os','Windows']])
for(const [agent,signals,os] of [
 ['Mozilla/5.0 (Linux; Android 15)',{},'Android'],
 ['Mozilla/5.0 (Macintosh; Intel Mac OS X)',{platform:'MacIntel',maxTouchPoints:5},'iOS'],
 ['Mozilla/5.0 (Macintosh; Intel Mac OS X)',{platform:'MacIntel',maxTouchPoints:0},'macOS'],
 ['Windows',{userAgentData:{platform:'Android'}},'Android'],
 ['Mystery',{platform:'Linux x86_64'},'Linux'],
 ['Mystery',{},'Windows']
])assert.equal(render(vless,null,agent,savedOS,signals).device.value,os)
assert.ok([...storage.values()].every(s=>!s.includes(':')))
const narrow=render({choices:[grant.choices[0]]},null,'Android')
narrow.device.value='iOS'
narrow.device.onchange()
assert.equal(narrow.panel.hidden,true)
assert.equal(narrow.empty.hidden,false)
assert.equal(narrow.open.href,undefined)
assert.equal(narrow.url.value,'')
const unknown=render(grant,null,'Mystery',new Map([['az-page-os','removed']]))
assert.equal(unknown.device.value,'Android')
assert.ok(Array.from(unknown.device.children).every(option=>option.value))
assert.equal(unknown.panel.hidden,false)
unknown.language.onclick()
assert.equal(unknown.device.value,'Android')
assert.equal(unknown.device.children[0].text,'Android')
assert.equal(render({...grant,account:{limit:0,used:730,until:0}}).spent.textContent,'730 Б')
assert.equal(render({...grant,account:{limit:0,until:0}}).totalMeter.hidden,true)
const bound=render({...vless,hwid:true,choices:[...vless.choices,...grant.choices]})
assert.deepEqual(Array.from(bound.apps.children,x=>x.value),['happ'])
console.log('Account balance, device selection, authorized import and QR payloads OK')

const wgRouter=(format,routerWG,id)=>({format,routerWG,label:routerWG,mode:'az',file:'normal',keenetic:id.repeat(64)})
const routes=render({bundles:[wgRouter('wg','wg','1'), wgRouter('am','1.5','2'),
  wgRouter('awg','2.0','3'), {...wgRouter('awg','3.1','4'),mode:'vpn'},
  {...wgRouter('awg','2.0','5'),qr:false},wgRouter('awg','3.0','6')]})
assert.equal(routes.device.children.find(o=>o.value==='router').text,'Keenetic / Netcraze')
const importOnly=render({bundles:[{format:'awg',mode:'az',amnezia:{'':'a'.repeat(64)},qr:false}]})
assert.equal(importOnly.device.children.some(o=>o.value==='router'),false)
routes.device.value='router'
routes.device.onchange()
assert.equal(routes.vendor.children.length,1)
assert.equal(routes.routerShared.hidden,false)
assert.equal(only.routerShared.hidden,true)
assert.equal(routes.routerProfiles.children[0].children[0]['data-app'],'WireGuard')
assert.equal(only.routerProfiles.children[0].children[0]['data-app'],'OpenVPN')
assert.equal(routes.routerProfiles.children.length,1)
assert.equal(routes.keeneticGuide.hidden,true)
assert.equal(routes.routerWGGuide.hidden,false)
for(const [level,count] of [['1',3],['2',4],['0',1]]){
 routes.firmware.value=level
 routes.firmware.onchange()
 assert.equal(routes.routerProfiles.children.length,count)
 assert.equal(routes.routerFull.hidden,level!=='2')
 assert.equal(routes.routerProfiles.children[count-1].children[2].href,base+String(count).repeat(64))
}
routes.firmware.value='2'
routes.firmware.onchange()
assert.equal(routes.routerProfiles.children[3].children[0]['data-app'],'AmneziaWG')
routes.language.onclick()
assert.equal(routes.firmware.value,'2')
assert.equal(routes.routerProfiles.children[3].children[2].textContent,'Download .conf')
console.log('Keenetic / Netcraze firmware and router grants OK')

const matrix=render({bundles:[
 {...wgRouter('wg','wg','1'),routers:{mikrotik:'d'.repeat(64),'mikrotik-routes':'7'.repeat(64),openwrt:'e'.repeat(64),tplink:'f'.repeat(64)}},
 {...wgRouter('awg','3.1','2'),routers:{openwrt:'a'.repeat(64),tplink:'a'.repeat(64)}},
 {...wgRouter('awg','2.0','3'),mode:'vpn',routers:{openwrt:'b'.repeat(64)}},
 {...wgRouter('am','1.5','4'),qr:false,routers:{openwrt:'c'.repeat(64)}},
 {format:'ovpn',mode:'vpn',file:'normal',label:'VPN',routers:{tplink:'9'.repeat(64),mikrotik:'8'.repeat(64)}}
]})
matrix.device.value='router'
matrix.device.onchange()
assert.deepEqual(Array.from(matrix.vendor.children,o=>o.value),['Keenetic / Netcraze','MikroTik / RouterOS','OpenWrt','TP-Link'])
const switchVendor=name=>{matrix.vendor.value=name;matrix.vendor.onchange()}
const files=()=>Array.from(matrix.routerProfiles.children,c=>c.children[2].href.slice(base.length))
switchVendor('OpenWrt')
assert.deepEqual(files(),['e'.repeat(64)])
assert.deepEqual(Array.from(matrix.firmware.children,o=>o.value),['0','2.0','3.1'])
for(const [v,id] of [['2.0','b'],['3.1','a']]){
 matrix.firmware.value=v
 matrix.firmware.onchange()
 assert.deepEqual(files(),['e'.repeat(64),id.repeat(64)])
}
matrix.language.onclick()
assert.equal(matrix.firmware.value,'3.1')
switchVendor('TP-Link')
assert.equal(matrix.firmwareRow.hidden,true)
assert.deepEqual(files(),['f'.repeat(64),'9'.repeat(64)])
assert.equal(matrix.vendorOVPN.hidden,false)
assert.equal(matrix.vendorFull.hidden,false)
switchVendor('MikroTik / RouterOS')
assert.deepEqual(files(),['d'.repeat(64),'8'.repeat(64)])
assert.equal(matrix.routerProfiles.children[0].children[3].href,base+'7'.repeat(64))
assert.equal(matrix.routerProfiles.children[1].children.length,3)
switchVendor('OpenWrt')
assert.equal(matrix.firmware.value,'0')
assert.equal(matrix.vendorOVPN.hidden,true)
assert.deepEqual(files(),['e'.repeat(64)])
console.log('Router platform, firmware, authorization and download routing OK')

// Real page controls are authoritative even if a recommendation has gone stale.
{
 const settings=new Map()
 const profile={label:'AmneziaWG 3.1 · AntiZapret',format:'awg',mode:'az',amnezia:{'':'c'.repeat(64)},qr:false}
 const multi={...vless,choices:[...vless.choices,['happ','tls','vpn',base+'only-full']]}
 const grant={support:'https://t.me/support',bundles:[multi,profile],guide:[
  {slot:0,proto:'vless',app:'happ',mode:'az',scope:'az',kind:'tcp',wifi:40,mobile:0},
  {slot:0,proto:'vless',app:'happ',mode:'vpn',scope:'vpn',kind:'tls',wifi:40,mobile:0},
  {slot:1,proto:'awg31',app:'amnezia',mode:'az',kind:'',wifi:21,mobile:21},
  {slot:1,proto:'awg31',app:'awg',mode:'az',kind:'',wifi:22,mobile:22}, // forbidden .conf
  {slot:0,proto:'vless',app:'v2rayng',mode:'az',kind:'tcp',wifi:0,mobile:0} // no matching grant
 ]}
 const assist=(page,os='Android')=>{
  const n=render(page,async()=>({ok:true,text:async()=>'vpn://DEMO'}),os,settings,{},html,'')
  return n
 }
 const a=assist(grant)
 assert.equal(a.connection['data-view'],'quick')
 assert.equal(a.nativeApp['aria-busy'],'true')
 a.listeners.click({target:{matches:q=>q.includes('#assistNetwork button')}})
 assert.equal(a.pulse,10)
 const launch=(g,hash)=>render(g,()=>assert.fail('unexpected import'), 'Android',new Map(),{},html,hash)
 const mobile=launch(grant,'#azhub=Android.az.m.0.vless.happ.tcp.az')
 assert.equal(mobile.assistMobile['aria-pressed'],'true')
 assert.equal(mobile.assistPick.textContent,'Happ')
 assert.equal(mobile.open.href,'happ://add/'+base+'sub')
 mobile.toManual.onclick()
 assert.equal(mobile.connection['data-view'],'manual')
 assert.equal(mobile.toGuide.hidden,false)
 mobile.toGuide.onclick()
 assert.equal(mobile.connection['data-view'],'quick')
 assert.equal(mobile.assistMode.value,'az')
 mobile.toManual.onclick()
 mobile.scope.value='vpn';mobile.scope.onchange()
 mobile.toGuide.onclick()
 assert.equal(mobile.assistMode.value,'vpn')
 assert.equal(mobile.open.href,'happ://add/'+base+'only-full')
 const restricted={bundles:[vless],guide:[grant.guide[0]]}
 const only=launch(restricted,'#azhub=Android.az.n.0.vless.happ.tcp.az')
 assert.equal(only.assistNetwork.hidden,true)
 assert.equal(only.changeNotice.hidden,true)
 const stale=launch(restricted,'#azhub=Android.vpn.m.0.vless.happ.tls.vpn')
 assert.equal(stale.connection['data-view'],'blocked')
 assert.equal(stale.open.href,undefined)
 stale.chooseAgain.onclick()
 assert.equal(stale.assistMode.value,'az')
 assert.equal(stale.open.href,'happ://add/'+base+'sub')
 const foreign=launch(restricted,'#azhub=Android.az.m.3.awg31.amnezia._.az')
 assert.equal(foreign.changeNotice.hidden,false)
 assert.equal(foreign.open.href,'happ://add/'+base+'sub')
 assert.equal(foreign.nativeOpen.href,undefined)
 assert.equal(launch(restricted,'#azhub=https://example.invalid/').open.href,foreign.open.href)
 const wg=launch({bundles:[{format:'wg',mode:'az',file:'download.conf'}]},'')
 assert.equal(wg.nativeInstallMore.hidden,false)
 assert.equal(wg.nativeInstall['data-fold'],'true')
 wg.nativeInstallMore.onclick()
 assert.equal(wg.nativeInstall['data-fold'],'false')
 wg.nativeInstallMore.onclick()
 assert.equal(wg.nativeInstall['data-fold'],'true')
 assert.equal(a.assistSupport.href,grant.support)
 assert.equal(a.assistMode.value,'az')
 assert.match(a.assistPick.textContent,/AmneziaVPN/)
 assert.equal(a.nativeFiles.hidden,true)
 assert.equal(a.bundle.value,'1')
 a.assistNext.onclick()
 assert.match(a.assistPick.textContent,/Happ/)
 assert.equal(a.open.href,'happ://add/'+base+'sub')
 assert.equal(a.bundle.value,'0')
 assert.equal(settings.has('az-page-guide-Android-az-wifi'),false)
 a.assistSave.onclick()
 const store=settings.get('az-page-guide-Android-az-wifi')
 assert.match(store,/^\d+\|vless\/happ\/tcp$/)
 assert.match(assist(grant).assistCaption.textContent,/Ранее получилось/)
 assert.equal(assist(grant).assistPick.textContent,"Happ")
 assert.doesNotMatch(assist(grant,'iPhone').assistCaption.textContent,/Ранее получилось/)
 a.assistMobile.onclick()
 assert.match(a.assistPick.textContent,/^Happ/)
 a.assistMode.value='vpn';a.assistMode.onchange()
 assert.equal(a.assistNext.hidden,true)
 assert.equal(a.open.href,'happ://add/'+base+'only-full')
 const old=assist({...grant,guide:grant.guide.slice(2)})
 assert.match(old.assistPick.textContent,/AmneziaVPN/)
 assert.equal(old.assistNext.hidden,true)
 assert.equal(old.assistModeRow.hidden,true)
 const forget=assist(grant)
 forget.assistSave.onclick()
 assert.equal(settings.get('az-page-guide-Android-az-wifi'),'')
 settings.set('az-page-guide-Android-az-wifi','1|vless/happ/tcp')
 assert.match(assist(grant).assistPick.textContent,/AmneziaVPN/)
 assert.equal(settings.has('az-page-guide-Android-az-wifi'),false)
 for(const account of [{until:1},{limit:4,used:4}]){
   assert.equal(assist({...grant,account}).assist.hidden,true)
 }
 assert.equal(assist({...grant,account:{limit:4,used:4,throttle:1}}).assist.hidden,false)
 const solo=assist({incy:'e'.repeat(64),bundles:[{...profile,amnezia:{},incyOnly:true}],
   guide:[{slot:0,proto:'awg31',app:'unified',mode:'az',scope:'az',kind:'',wifi:20,mobile:20}]})
 assert.match(solo.assistPick.textContent,/INCY/)
 assert.equal(solo.incy.open,true)
 assert.equal(solo.native.hidden,true)
 assert.equal(solo.assistNext.hidden,true)
 // An expanded INCY group is not consent to discard an explicit manual route.
 const manualGroup=()=>launch({...grant,incy:'e'.repeat(64),
   bundles:[multi,{...profile,incyGranted:true},{label:'OpenVPN',mode:'vpn',format:'ovpn',file:'f'.repeat(64)}],
   guide:[...grant.guide,{slot:1,proto:'awg31',app:'unified',mode:'az',scope:'az',kind:'',wifi:20,mobile:20},
          {slot:2,proto:'ovpn',app:'ovpn',mode:'vpn',scope:'vpn',kind:'',wifi:120,mobile:120}]},'')
 for(const choice of ['scope','bundle']){
   const flow=manualGroup()
   assert.equal(flow.connection['data-view'],'group')
   flow.toManual.onclick()
   assert.equal(flow.incy.open,true)
   flow[choice].value=choice==='scope'?'vpn':'2'
   flow[choice].onchange()
   flow.toGuide.onclick()
   assert.equal(flow.assistMode.value,'vpn')
   assert.equal(flow.open.href,'happ://add/'+base+'only-full')
 }
 const locked=assist({...vless,hwid:true,amneziaKeys:[['tls','az','c'.repeat(64)]]})
 assert.match(locked.assistPick.textContent,/Happ/)
 assert.equal(locked.assistNext.hidden,true)
 const android={choices:[['v2rayng','tls','az',base+'android']]}
 assert.equal(assist(android,'iPhone').assist.hidden,true)
 assert.equal(assist(android).assist.hidden,false)
 const am=assist({amneziaKeys:[['tls','az','c'.repeat(64)]]})
 assert.match(am.assistPick.textContent,/AmneziaVPN/)
 assert.equal(am.files.children.length,0)
 const r=assist({bundles:[{mode:'az',format:'keenetic',keenetic:'c'.repeat(64),routerWG:'3.1'}]})
 assert.equal(r.assist.hidden,true)
 assert.equal(r.routerProfiles.children.length,0)
 assert.equal(r.routerPage.hidden,false)
 const proxy=assist({client:'Anna',bundles:[],mtproxy:{name:'Anna',only:true,
    link:'https://t.me/proxy?server=demo.invalid&port=4443&secret='+'0'.repeat(32)}})
 assert.equal(proxy.assist.hidden,true)
 assert.equal(proxy.mtproxy.hidden,false)
 assert.equal(proxy.mtproxy.open,true)
}
console.log('Guided import, exact ACL, network, platform, saved choice, quota and expiry OK')

// Run the actual Pages demo, including its generated profile data.
const demoHTML=readFileSync(new URL('../docs/connect.html',import.meta.url),'utf8')
const demo=render(null,null,'Windows',undefined,{},demoHTML)
assert.equal(demo.incy.hidden,false)
assert.equal(demo.mtproxy.hidden,false)
demo.mtToggle.onclick()
assert.equal(demo.observed.at(-1),'https://demo.invalid/az-hub/telegram')
assert.equal(demo.mtOpen.href,demo.observed.at(-1))
assert.match(demo.incyUrl.value,/^https:\/\/demo\.invalid\/az-hub\/[a-f0-9]{64}$/)
demo.incyToggle.onclick()
assert.equal(demo.observed.at(-1),demo.incyUrl.value)
appButton(demo,'incy').onclick()
assert.match(demo.open.href,/^incy:\/\/add\/https:\/\/demo\.invalid\/az-hub\/happ-all-/)
appButton(demo,'amnezia').onclick()
await settle()
assert.equal(demo.open.href,'vpn://DEMO_ONLY_tcp_az')
demo.transport.value='tls'
await demo.transport.onchange()
assert.equal(demo.url.value,'vpn://DEMO_ONLY_tls_az')
for(const mode of ['az','vpn']){
  const hash=mode==='az'?'#vless=1&vpn=0':'#vless=1&az=0'
  const limited=render(null,null,'Android',undefined,{},demoHTML,hash)
  assert.equal(limited.incy.hidden,true)
  appButton(limited,'incy').onclick()
  assert.equal(limited.url.value,'https://demo.invalid/az-hub/happ-all-'+mode)
  appButton(limited,'amnezia').onclick()
  await settle()
  assert.deepEqual(Array.from(limited.scope.children,o=>o.value),[mode])
  assert.equal(limited.open.href,'vpn://DEMO_ONLY_tcp_'+mode)
}
console.log('Pages demo keeps INCY and AmneziaVPN local and respects VLESS-only links')
const catalogue=render(null,null,'Android',undefined,{},demoHTML)
for(const [app,scope,transports] of [
  ['happ','vpn',['all','tcp']],
  ['v2rayng','both',['all','xhttp','tls']],
  ['happ','az',['all','tcp','xhttp','tls']],
]){
  appButton(catalogue,app).onclick()
  catalogue.scope.value=scope
  catalogue.scope.onchange()
  assert.deepEqual(Array.from(catalogue.transport.children,o=>o.value),transports)
  catalogue.transport.value=transports.at(-1)
  catalogue.transport.onchange()
  assert.equal(catalogue.files.children.length,scope==='both'?2:1)
  assert(catalogue.files.children.every(a=>a.href.startsWith('https://demo.invalid/az-hub/')))
}
for(const vless of [0,1]){
  for(const grant of ['limited','full']){
    const shared=render(null,null,'Android',undefined,{},demoHTML,'#vless='+vless+'&az=0&vpn=1&awg31='+grant)
    if(!shared.toManual.hidden)shared.toManual.onclick()
    const restricted=grant==='limited'
    assert.equal(shared.incy.hidden,restricted)
    assert.equal(shared.device.children.some(o=>o.value==='router'),!restricted)
    if(!restricted)assert.equal(shared.incySummary.textContent,vless?'VLESS и AmneziaWG по одной ссылке':'Профили AmneziaWG')
    if(vless){
      shared.bundle.value='0'
      shared.bundle.onchange()
      assert.deepEqual(Array.from(shared.scope.children,o=>o.value),['vpn'])
      assert.equal(shared.bundle.children.length,2)
      shared.bundle.value=shared.bundle.children.find(o=>o.text==='AmneziaWG 3.1 · AntiZapret').value
      shared.bundle.onchange()
    }else assert.equal(shared.picker.hidden,true)
    await settle()
    assert.equal(shared.nativeOpen.href,'vpn://DEMO_ONLY_awg31_default')
    assert.equal(shared.nativeFiles.hidden,restricted)
    assert.equal(shared.nativeToggle.hidden,restricted)
    assert.equal(shared.nativeFiles.children.length,restricted?0:1)
    shared.variant.value=shared.variant.children[1].value
    shared.variant.onchange()
    await settle()
    assert.equal(shared.nativeOpen.href,'vpn://DEMO_ONLY_awg31_testa')
  }
}
console.log('Bot snapshots keep AWG keys, downloads and INCY grants separate from VLESS modes')
// The three AWG representations can be enabled in any non-empty combination.
for(const grant of ['incy','amnezia','awg','amnezia,incy','awg,incy','awg,amnezia','awg,amnezia,incy']){
  const allowed=grant.split(',')
  const shared=render(null,null,'Android',undefined,{},demoHTML,'#vless=0&awg31='+encodeURIComponent(grant))
  await settle()
  if(!shared.toManual.hidden)shared.toManual.onclick()
  await settle()
  const file=allowed.includes('awg'),key=allowed.includes('amnezia')
  assert.equal(shared.mtproxy.hidden,true)
  assert.equal(shared.empty.hidden,true)
  assert.equal(shared.incy.hidden,!allowed.includes('incy'))
  assert.equal(shared.native.hidden,!file&&!key)
  assert.equal(shared.nativeFiles.children.length,file?1:0)
  assert.equal(shared.nativeToggle.hidden,!file)
  assert.equal(shared.nativeOpen.href,key?'vpn://DEMO_ONLY_awg31_default':undefined)
  assert.equal(shared.device.children.some(o=>o.value==='router'),file)
  if(!file&&!key)assert.equal(shared.incy.open,true)
}
for(const version of ['3.1','2.0','1.5','3.1']){
  demo.bundle.value=demo.bundle.children.find(o=>o.text==='AmneziaWG '+version+' · AntiZapret').value
  demo.bundle.onchange()
  const selectable=version==='2.0'||version==='3.1'
  assert.equal(demo.variants.hidden,!selectable,'Demo variants for AWG '+version)
  assert.equal(demo.variant.children.length,selectable?4:1)
  assert.equal(demo.nativeFiles.children[0].href,'https://demo.invalid/az-hub/awg-'+version+'.conf')
  if(selectable){
    assert.equal(demo.variantLabel.textContent,'Вариант подключения AmneziaWG '+version)
    demo.variant.value=demo.variant.children[1].value
    demo.variant.onchange()
    assert.equal(demo.nativeFiles.children[0].href,'https://demo.invalid/az-hub/awg-'+version+'-quic.conf')
  }
}
console.log('Pages demo offers AWG 2.0 and 3.1 variants and resets the download on switch')
function checkRouterGuide(nodes, prefix) {
  for(const platform of ['Android','iOS','Windows','macOS','Linux']){
    nodes.device.value=platform
    nodes.device.onchange()
    for(const [mode,file] of [['AntiZapret','sample.ovpn'],['Полный VPN','full.ovpn']]){
      nodes.bundle.value=nodes.bundle.children.find(o=>o.text==='OpenVPN · '+mode).value
      nodes.bundle.onchange()
      assert.equal(nodes.native.hidden,false)
      assert.equal(nodes.nativeFiles.children[0].href,prefix+file)
      assert.equal(nodes.keenetic,undefined)
      assert.equal(nodes.routerPage.hidden,true)
      assert.equal(nodes.routerProfiles.children.length,0)
    }
    nodes.device.value='router'
    nodes.device.onchange()
    nodes.vendor.value='Keenetic / Netcraze'
    nodes.vendor.onchange()
    assert.equal(nodes.routerPage.hidden,false)
    assert.equal(nodes.keeneticGuide.hidden,false)
    assert.equal(nodes.native.hidden,true)
    assert.ok(nodes.routerProfiles.children.some(row=>row.children[2].href===prefix+'6'.padStart(64,'0')))
    nodes.vendor.value='OpenWrt'
    nodes.vendor.onchange()
    assert.equal(nodes.keeneticGuide.hidden,true)
  }
}
checkRouterGuide(demo,'https://demo.invalid/az-hub/')
checkRouterGuide(render({bundles:[
  {label:'OpenVPN · AntiZapret',format:'ovpn',mode:'az',file:'sample.ovpn',
    keenetic:'6'.padStart(64,'0'),routers:{openwrt:'7'.repeat(64)}},
  {label:'OpenVPN · Полный VPN',format:'ovpn',mode:'vpn',file:'full.ovpn'}
]}),base)
console.log('OpenVPN setup for Keenetic / Netcraze stays in Router on all five app platforms')
