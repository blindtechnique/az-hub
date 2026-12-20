"""Build the offline GitHub Pages example from the production connection template."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
src = ROOT / "vless"
demo = ROOT / "docs" / "connect.html"
fixture = r"""
 const page=(()=>{
 const input=new URLSearchParams(location.hash.slice(1))
 const num=(key,lo,hi,d)=>{const v=Number(input.get(key));return Number.isInteger(v)&&v>=lo&&v<=hi?v:d}
 const vpn=input.get('vpn')!=='0',az=!vpn||input.get('az')!=='0'
 const base='https://demo.invalid/az-hub/'
 const choices=[],combined=[]
 for(const app of ['happ','v2rayng','singbox']){
  for(const scope of [...(az?['az']:[]),...(vpn?['vpn']:[]),...(az&&vpn?['both']:[])]){
   if(app==='singbox'&&scope!=='az')continue
   const url=t=>base+[app,t,scope].join('-')
   const kinds=app==='singbox'?['tcp']:['tcp','xhttp','tls']
   const files=kinds.flatMap(t=>(scope==='both'?['az','vpn']:[scope]).map(m=>[t,m,url(t)+'-'+m+'.json']))
   for(const t of kinds)choices.push([app,t,scope,app==='singbox'?'sing-box://import-remote-profile?url='+encodeURIComponent(url(t)):url(t),files.filter(f=>f[0]===t)])
   if(kinds.length>1)combined.push([app,'all',scope,url('all'),files])
  }
 }
 const bundles=[{label:'VLESS',choices,combined}]
 // Mirror the production grants. Router files need their own download tokens.
 const ticket=n=>n.toString(16).padStart(64,'0')
 const standard={mikrotik:ticket(2),'mikrotik-routes':ticket(3),openwrt:ticket(4),tplink:ticket(5)}
 if(az&&input.get('vless')!=='1'){
   for(const [i,version] of ['3.1','2.0','1.5'].entries()){
     const prefix=base+'awg-'+version
     const bundle={label:'AmneziaWG '+version+' · AntiZapret',format:'awg',routerWG:version,
        keenetic:ticket(10+i),routers:{openwrt:ticket(20+i)},mode:'az',file:prefix+'.conf'}
     if(version==='3.1'){
       bundle.issued='default'
       bundle.variants={testa:prefix+'-quic.conf',testb:prefix+'-dns.conf',testc:prefix+'-random.conf'}
     }
     bundles.push(bundle)
   }
   bundles.push({label:'WireGuard · AntiZapret',format:'wg',routerWG:'wg',keenetic:ticket(1),
     routers:standard,mode:'az',file:base+'wireguard.conf'})
   bundles.push({label:'OpenVPN · AntiZapret',format:'ovpn',keenetic:ticket(6),mode:'az',
     routers:{mikrotik:ticket(7),openwrt:ticket(8),tplink:ticket(9)},file:base+'sample.ovpn'})
 }
 if(vpn&&input.get('vless')!=='1')bundles.push({label:'OpenVPN · Полный VPN',format:'ovpn',mode:'vpn',
    routers:{mikrotik:ticket(30),openwrt:ticket(31),tplink:ticket(32)},file:base+'full.ovpn'})
 return {title:'AZ Hub',client:'Анна',support:base+'support',bundles,
  account:{limit:input.get('quota')==='0'?0:num('quota',38,10000,100)*1024**3,used:38*1024**3,
    until:input.get('days')==='0'?0:Math.floor(Date.now()/1000)+86400*num('days',1,36500,30)}}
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
 const fetch=async()=>({ok:true,text:async()=> 'AZ Hub · DEMO · '+el('bundle').value+' · '+el('variant').value})
"""
banner = """<aside class="sample"><div><a href="index.html">← AZ Hub</a>
<a href="demo.html">Бот</a><a href="console.html">Консоль</a><b>Демо</b></div>
Пример 1.5.0 · Ссылки и QR не дают доступа к VPN.</aside>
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
# The stable template still repeats the router download inside the app guide.
# Keep the dedicated Router screen and its grant, including shared UDP keys.
if '<details id="keenetic"' in html:
    for start, end in (
        ('#keenetic{', '#native h2{'),
        ('<details id="keenetic"', '<div class="label" id="nativeLabel"'),
        ("  el('keenetic').open=false", "  el('nativeToggle').setAttribute"),
        ("   if(openvpn&&page.mode==='az'&&page.file&&", "   el('nativeExpiry').textContent"),
    ):
        begin = html.index(start)
        html = html[:begin] + html[html.index(end, begin):]
html = html.replace(' nonce="@NONCE@"', '').replace('<title>Подключение VPN</title>',
    '''<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: 'self'; base-uri 'none'; form-action 'none'">
<link rel="icon" href="assets/az-hub.svg"><title>AZ Hub · Демо страницы подключения</title>''')
html = html.replace('</style>',css+'</style>').replace('<main>',banner)
# Relative file URLs must never point to a real Pages path or to a reader's local filesystem.
html = html.replace(",location.href)", ",'https://demo.invalid/az-hub/')")
html = html.replace('/*@QR@*/',(src / "lean-qr.js").read_text(encoding="utf-8"))
html = html.replace(' const page=/*@PAGE@*/null',fixture).replace('az-page-', 'az-demo-')
assert '/*@' not in html and 'return {title:' in html
if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["--check"]:
        if demo.read_text(encoding="utf-8") != html:
            raise SystemExit("Regenerate docs/connect.html with tests/render_connect_demo.py")
    else:
        demo.write_text(html, encoding="utf-8", newline="\n")
