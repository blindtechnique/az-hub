// Node 18+. Exercise the real browser encoder with synthetic TestA keys.
// --matrices exports only these fixtures for an independent QR reader.
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import vm from 'node:vm'
import {createHash} from 'node:crypto'

const read=name=>readFileSync(new URL('../vless/'+name,import.meta.url),'utf8')
const script=[...read('connect.html').matchAll(/<script nonce="@NONCE@">([\s\S]*?)<\/script>/g)]
  .map(m=>m[1]).join('\n;\n').replace('/*@QR@*/',()=>read('lean-qr.js'))
  .replace(' select(bundles[0])',' globalThis.api={configQR,compactConfig,qrLibrary}')
const env={document:{getElementById:()=>({})},TextEncoder,TextDecoder}
vm.runInNewContext(script.replace('/*@PAGE@*/null','{}'),env)
const {configQR,compactConfig,qrLibrary}=env.api
const hex=Array.from({length:38},(_,n)=>createHash('sha256').update('sample'+n).digest('hex')).join('').slice(0,2400)
const key=n=>createHash('sha256').update('demo'+n).digest('base64')
const rows=[]
for(const split of [false,true]){
  const routes=split?Array.from({length:40},(_,n)=>'192.0.2.'+n+'/32').join(', '):'0.0.0.0/0, ::/0'
  const conf=[
    '[Interface]','PrivateKey = '+key(1),'Address = 10.29.0.3/32','DNS = 10.29.0.1, 10.29.0.1',
    'MTU = 1280','# awg-client-preset = testa','Jc = 0','Jmin = 16','Jmax = 120',
    ...['S1','S2','S3','S4','H1','H2','H3','H4'].map(k=>k+' = 1234567'),
    'HeaderProtectionKey = '+key(2),'ContentPaddingAddition = 32','RekeyAfterTime = 120',
    'RekeyTimeout = 5','RejectAfterTime = 180','KeepaliveTimeout = 10',
    'MaxHandshakeAttempts = 90','RandomTrailers = true','DisableCookies = false',
    'I1 = <b 0x'+hex+'>','','[Peer]','PublicKey = '+key(3),'PresharedKey = '+key(4),
    'Endpoint = example.org:443','AllowedIPs = '+routes,'PersistentKeepalive = 25',''
  ].join('\n')
  const length=split?3815:3172
  // Match both original and compact lengths without storing client credentials.
  const extra=split?3691-compactConfig(conf).length:0
  const host=extra?'a'.repeat(40)+'.'+'b'.repeat(extra-42)+'.example.org':'example.org'
  const config=conf.replace('example.org',host)
  const payload=config.replace('[Peer]','#'+' '.repeat(length-config.length-2)+'\n[Peer]')
  if(split)assert.equal(compactConfig(payload).length,3691)
  assert.equal(payload.length,length)
  assert.throws(()=>qrLibrary.generate(payload))
  const matrix=configQR(payload)
  assert.ok(matrix.size<=177)
  const expected=(split?compactConfig(payload):payload).replace(hex,hex.toUpperCase())
  assert.ok(expected.includes('PrivateKey'+(split?'=':' = ')+key(1)))
  assert.ok(expected.includes('AllowedIPs = '+(split?routes.replaceAll(', ',','):routes)))
  assert.ok(expected.includes('I1 = <b 0x'+hex.toUpperCase()+'>'))
  const bits=Array.from({length:matrix.size},(_,y)=>
    Array.from({length:matrix.size},(_,x)=>matrix.get(x,y)?'1':'0').join(''))
  rows.push({bits,expected})
}
assert.equal(configQR('[Interface]\n[Peer]\nAllowedIPs = '+'192.0.2.1/32,'.repeat(900)),null)
console.log(process.argv.includes('--matrices')?JSON.stringify(rows):'TestA QR for 3172 and 3815 bytes OK')
