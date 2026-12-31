"""Build the offline GitHub Pages example from the production connection template."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
src = ROOT / "vless"
demo = ROOT / "docs" / "connect.html"


def vless_catalogue():
    """Run the server's own builders offline. Export labels only, never feed URLs."""
    sys.path.insert(0, str(src))
    import profiles
    import subscription_links as links

    user = dict(expires=0, token="sample", az="demo-az", vpn="demo-vpn")
    config = dict(base="https://demo.invalid/az-hub", host="demo.invalid", sni="demo.invalid",
                  port=24443, xhttp_port=24444, tls_port=443, fake="198.18.0.0/15",
                  az="172.29.240.0/24", vpn="172.28.240.0/24", private="example",
                  public="example", sid="sample", users={"Anna": user})
    data = {"/sample": {}, links.mobile_path(config, user, "vpn"): {"target": "vpn"}}
    profile = profiles.client(config, {"az": ""}, "az", [config["fake"]])
    links.mobile_feed(config, profile, data)
    links.ng_xhttp_feed(config, data)
    links.app_groups(config, data)
    links.connection_pages(config, data)
    page = data["pages"][links.mobile_path(config, user, "page-both")]
    rows = [row[:3] for row in page["choices"]]
    rows.extend([app, kind, scope, [f[:2] for f in files]]
                for app, kind, scope, _, files in page["combined"])
    return json.dumps(rows, separators=(",", ":"))


fixture = r"""
 function demoChoice(){
  const raw=new URLSearchParams(location.hash.slice(1)).get('azhub')||''
  if(['manual','router','proxy'].includes(raw))return '#azhub='+raw
  const [os,mode,net,proto,label]=raw.split('.')
  const slot=allBundles.findIndex(b=>proto==='awg31'?b.version==='3.1':!b.format)
  const b=allBundles[slot]
  if(!b||!systems.includes(os))return ''
  const app=proto==='awg31'&&label==='INCY'?'unified':label==='AmneziaWG'?'awg':Object.keys(appNames).find(k=>appNames[k]===label)
  const methods=legacyMethods(b,b.format,b.format?[]:appChoices(b),os).filter(m=>m.app===app&&m.mode===mode)
  const pick=methods.find(o=>o.scope===mode)||methods[0]
  return pick?'#azhub='+[os,mode,net,slot,proto,app,pick.kind||'_',pick.scope].join('.'):''
 }
 const demoKeys=new Map()
 const page=(()=>{
 const input=new URLSearchParams(location.hash.slice(1))
 input.delete('azhub')
 const num=(key,lo,hi,d)=>{const raw=input.get(key),v=Number(raw);return raw&&Number.isFinite(v)&&v>=lo&&v<=hi?v:d}
 const vpn=input.get('vpn')!=='0',az=input.get('az')!=='0'
 const base='https://demo.invalid/az-hub/'
 const choices=[],combined=[],amneziaFiles={},amneziaKeys=[],files={}
 const apps=new Set((input.get('apps')??'happ,v2rayng,singbox,amnezia,files').split(','))
 const ticket=n=>n.toString(16).padStart(64,'0')
 let id=100
 for(const [app,kind,scope,group] of /*@CATALOGUE@*/){
   if((!az&&scope!=='vpn')||(!vpn&&scope!=='az'))continue
   if(!apps.has(app)&&!(group&&app==='happ'&&apps.has('amnezia')))continue
   const name=[app,kind,scope].join('-'),url=base+name
   if(!group){
     choices.push([app,kind,scope,app==='singbox'?'sing-box://import-remote-profile?url='+encodeURIComponent(url):url])
     const modes=scope==='both'?['az','vpn']:[scope]
     if(apps.has('files'))files[name]=Object.fromEntries(modes.map(mode=>[mode,ticket(id++)]))
     continue
   }
   const downloads=[]
   for(const [transport,mode] of group){
     const file=ticket(id++)
     const json=apps.has(app)&&apps.has('files')
     if(json)downloads.push([transport,mode,file])
     if(app==='happ'&&apps.has('amnezia')){
       const key=ticket(id++)
       if(json)amneziaFiles[file]=key
       else if(scope!=='both')amneziaKeys.push([transport,mode,key])
       demoKeys.set(base+key,'vpn://DEMO_ONLY_'+transport+'_'+mode)
     }
   }
   if(apps.has(app))combined.push([app,kind,scope,url,downloads])
 }
 // The bot and console pass a snapshot of the granted modes, never a secret or a real URL.
 // An unqualified visit to connect.html shows the full sample catalogue.
 const catalogue=!input.has('vless')
 document.querySelector('#sampleScope').textContent=catalogue?'Пример со всеми подключениями.':'Права Анны на момент открытия страницы.'
 const awg31=input.get('awg31')||''
 // Old snapshots used limited (key only) or full (all three grants).
 // New snapshots list only the representations actually available by this URL.
 const grants=new Set(catalogue||awg31==='full'?['amnezia','awg','incy']:
   awg31==='limited'?['amnezia']:awg31.split(',').filter(id=>['amnezia','awg','incy'].includes(id)))
 const vless=input.get('vless')!=='0'&&(az||vpn)&&(choices.length||combined.length||amneziaKeys.length)
 const bundles=vless?[{label:'VLESS',choices,combined,files,amneziaFiles,amneziaKeys}]:[]
 // Mirror the production grants. Router files need their own download tokens.
 const standard={mikrotik:ticket(2),'mikrotik-routes':ticket(3),openwrt:ticket(4),tplink:ticket(5)}
 const versions=catalogue?(az?['3.1','2.0','1.5']:[]):grants.size?['3.1']:[]
 for(const [i,version] of versions.entries()){
     const prefix=base+'awg-'+version
     const bundle={label:'AmneziaWG '+version+' · AntiZapret',format:version==='1.5'?'am':'awg',mode:'az',
       incyGranted:grants.has('incy')}
     bundles.push(bundle)
     if(!grants.has('awg')&&!grants.has('amnezia')){
       bundle.version=version
       bundle.incyOnly=true
       continue
     }
     if(grants.has('awg'))Object.assign(bundle,{routerWG:version,keenetic:ticket(10+i),routers:{openwrt:ticket(20+i)},file:prefix+'.conf'})
     else bundle.qr=false
     if(version==='3.1'||version==='2.0'){
       bundle.version=version
       bundle.issued='default'
       bundle.variants={testa:prefix+'-quic.conf',testb:prefix+'-dns.conf',testc:prefix+'-random.conf'}
     }
     if(!grants.has('amnezia'))continue
     bundle.amnezia={}
     for(const [j,preset] of ['',...Object.keys(bundle.variants||{})].entries()){
       const key=ticket(40+i*10+j)
       demoKeys.set(base+key,'vpn://DEMO_ONLY_awg'+version.replace('.','')+'_'+(preset||'default'))
       bundle.amnezia[preset]=key
       if(!bundle.file&&preset)bundle.variants[preset]=key
     }
 }
 if(az&&catalogue)bundles.push({label:'WireGuard · AntiZapret',format:'wg',routerWG:'wg',keenetic:ticket(1),
     routers:standard,mode:'az',file:base+'wireguard.conf'})
 if(!catalogue&&input.get('routerKey')==='1'&&input.get('router')!=='0')
   bundles.push({label:'Роутер · AWG 2.0 · AntiZapret',format:'keenetic',mode:'az',
     routerWG:'2.0',keenetic:ticket(35),routers:{openwrt:ticket(36)}})
 if(catalogue?az:input.get('openAz')==='1')
   bundles.push({label:'OpenVPN · AntiZapret',format:'ovpn',keenetic:ticket(6),mode:'az',
     routers:{mikrotik:ticket(7),openwrt:ticket(8),tplink:ticket(9)},file:base+'sample.ovpn'})
 if(catalogue?vpn:input.get('openVpn')==='1')bundles.push({label:'OpenVPN · Полный VPN',format:'ovpn',mode:'vpn',
    routers:{mikrotik:ticket(30),openwrt:ticket(31),tplink:ticket(32)},file:base+'full.ovpn'})
 if(input.get('router')==='0')for(const bundle of bundles){
   delete bundle.routerWG
   delete bundle.keenetic
   delete bundle.routers
 }
 const incy=versions.length&&grants.has('incy')
 return {title:'AZ Hub',client:'Anna',support:input.get('support')==='0'?null:base+'support',bundles,
  description:(input.get('note')||'').slice(0,400),
  incy:incy?ticket(90):null,incyVless:incy&&vless&&apps.has('happ'),
  mtproxy:input.size&&input.get('mt')!=='1'?null:{name:'Anna',only:!bundles.length,link:'https://t.me/proxy?server=demo.invalid&port=4443&secret='+'0'.repeat(32)},
  account:{limit:Math.floor(num('quota',0,2**23-1,100)*1024**3),used:Math.floor(num('used',0,38,38)*1024**3),
    throttle:num('throttle',0,10000,0),
    until:input.get('days')==='0'?0:Math.floor(Date.now()/1000)+86400*Math.floor(num('days',1,36500,30))}}
 })()
 const notice=document.querySelector('#demoNotice')
 let timer
 function message(text){
   notice.textContent=text;notice.hidden=false
   clearTimeout(timer);timer=setTimeout(()=>notice.hidden=true,4500)
 }
 function preventDemoDownload(event){
  const link=event.target.closest('main a')
  if(!link)return
  event.preventDefault()
  event.stopImmediatePropagation()
  message(document.documentElement.lang==='en'?'Demo only. No app will open or file will be downloaded.':'В демо приложения не запускаются и файлы не скачиваются.')
 }
 for(const event of ['click','auxclick'])document.addEventListener(event,preventDemoDownload,true)
 const fetch=async url=>({ok:true,text:async()=>demoKeys.get(url)||'AZ Hub · DEMO · '+el('bundle').value+' · '+el('variant').value})
"""
banner = """<aside class="sample"><div><a href="index.html">← AZ Hub</a>
<a href="demo.html">Бот</a><a href="console.html">Консоль</a><b>Демо · 1.8.0</b></div>
<span id="sampleScope"></span> Ссылки, ключи и QR учебные. Файлы и приложения не открываются.</aside>
<div id="demoNotice" role="status" hidden></div>
<main>"""
css = """
.sample{max-width:660px;margin:auto;padding:16px 15px 0;font-size:14px;color:var(--dim)}
.sample div{display:flex;align-items:center;gap:14px;margin-bottom:8px;flex-wrap:wrap}
.sample a{font-weight:600;color:var(--brand);text-decoration:none}
.sample a:first-child{margin-right:auto}.sample a:hover{text-decoration:underline}
.sample b{background:var(--soft);color:var(--brand);padding:3px 10px;border-radius:20px}
#demoNotice{position:fixed;z-index:5;bottom:18px;left:50%;transform:translateX(-50%);width:min(90vw,460px);background:#193e37;color:white;padding:14px 18px;border-radius:16px;box-shadow:0 6px 24px #0003}
"""
html = (src / "connect.html").read_text(encoding="utf-8")
html = html.replace(' nonce="@NONCE@"', '').replace('<title>Подключение VPN</title>',
    '''<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: 'self'; base-uri 'none'; form-action 'none'">
<link rel="icon" href="assets/az-hub.svg"><title>AZ Hub 1.8.0 · Демо страницы подключения</title>''')
html = html.replace('</style>',css+'</style>').replace('<main>',banner)
# Relative file URLs must never point to a real Pages path or to a reader's local filesystem.
html = html.replace("location.href", "'https://demo.invalid/az-hub/'")
# Keep the production grant validation, but even a scanned or copied QR must not open Telegram.
html = html.replace('data-en="Telegram proxy">Прокси для Telegram',
                    'data-en="Demo · Telegram proxy">Демо · Прокси для Telegram')
html = html.replace('proxy.show(grant.link,grant.link)',
                    "proxy.show('https://demo.invalid/az-hub/telegram','https://demo.invalid/az-hub/telegram')")
assert 'Демо · Прокси для Telegram' in html and "proxy.show('https://demo.invalid/" in html
html = html.replace('/*@QR@*/',(src / "lean-qr.js").read_text(encoding="utf-8"))
html = html.replace(' const page=/*@PAGE@*/null',fixture).replace('az-page-', 'az-demo-')
html = html.replace('/*@CATALOGUE@*/', vless_catalogue())
html = html.replace("const hash=location.hash||''", "const hash=demoChoice()")
assert "https://demo.invalid/" in html and "demo-az" not in html and "demo-vpn" not in html
assert '/*@' not in html and 'return {title:' in html
if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        if demo.read_text(encoding="utf-8") != html:
            raise SystemExit("Regenerate docs/connect.html with tests/render_connect_demo.py")
    else:
        demo.write_text(html, encoding="utf-8", newline="\n")
