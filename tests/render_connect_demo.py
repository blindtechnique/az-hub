"""Build the offline GitHub Pages example from the production connection template."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
src = ROOT / "vless"
demo = ROOT / "docs" / "connect.html"
fixture = r"""
 const page=(()=>{
 const input=new URLSearchParams(location.hash.slice(1))
 const num=(key,lo,hi,d)=>{const v=Number(input.get(key));return Number.isInteger(v)&&v>=lo&&v<=hi?v:d}
 const az=input.get('az')!=='0',vpn=input.get('vpn')!=='0'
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
 if(az&&input.get('vless')!=='1')bundles.push(
   {label:'AmneziaWG 3.1 · AntiZapret',format:'awg',routerWG:'3.1',keenetic:'a'.repeat(64),mode:'az',file:base+'standard.conf',issued:'default',
    variants:{testa:base+'quic.conf',testb:base+'dns.conf',testc:base+'random.conf'}},
   {label:'WireGuard · AntiZapret',format:'wg',routerWG:'wg',keenetic:'b'.repeat(64),mode:'az',file:base+'wireguard.conf'},
   {label:'OpenVPN · AntiZapret',format:'ovpn',keenetic:'c'.repeat(64),mode:'az',file:base+'sample.ovpn'})
 return {title:'AZ Hub',client:'Анна',bundles,
  account:{limit:num('quota',38,10000,100)*1024**3,used:38*1024**3,until:Math.floor(Date.now()/1000)+86400*num('days',1,3650,30)}}
 })()
 const notice=document.querySelector('#demoNotice')
 let timer
 function message(text){
   notice.textContent=text;notice.hidden=false
   clearTimeout(timer);timer=setTimeout(()=>notice.hidden=true,4500)
 }
 document.addEventListener('click',event=>{
  const link=event.target.closest('main a')
  if(!link)return
  event.preventDefault()
  event.stopImmediatePropagation()
  message(document.documentElement.lang==='en'?'Demo only. No app will open or file will be downloaded.':'В демо приложения не запускаются и файлы не скачиваются.')
 },true)
 const fetch=async()=>({ok:true,text:async()=> 'AZ Hub · DEMO · '+el('bundle').value+' · '+el('variant').value})
"""
banner = """<aside class="sample"><div><a href="index.html">← AZ Hub</a>
<a href="demo.html">Бот</a><a href="console.html">Консоль</a><b>Демо</b></div>
Пример подключения. Ссылки и QR не дают доступа к VPN.</aside>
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
<link rel="icon" href="assets/az-hub.svg"><title>AZ Hub · Демо страницы подключения</title>''')
html = html.replace('</style>',css+'</style>').replace('<main>',banner)
html = html.replace('/*@QR@*/',(src / "lean-qr.js").read_text(encoding="utf-8"))
html = html.replace(' const page=/*@PAGE@*/null',fixture).replace('az-page-', 'az-demo-')
assert '/*@' not in html and 'return {title:' in html
demo.write_text(html, encoding="utf-8", newline="\n")
