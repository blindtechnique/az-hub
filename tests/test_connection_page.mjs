// Exercise the shipped page and QR encoder without network access or a browser dependency.
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import vm from 'node:vm'

const read=name=>readFileSync(new URL('../vless/'+name,import.meta.url),'utf8')
const html=read('connect.html')
assert.match(html, /:root\{color-scheme:light;/)
assert.match(html, /@media\(prefers-color-scheme:dark\)\{:root\{color-scheme:dark;/)
const scripts=[...html.matchAll(/<script nonce="@NONCE@">([\s\S]*?)<\/script>/g)]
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
  append(node){this.children.push(node)}
  select(){this.selected=true}
  setAttribute(k,v){this[k]=v}
  removeAttribute(k){delete this[k]}
}
const base='https://example.test/az/'
function render(page,fetch){
  const nodes=Object.fromEntries([...html.matchAll(/ id="([^"]+)"/g)].map(m=>[m[1],new Element()]))
  const document={getElementById:id=>nodes[id],createElement:()=>new Element()}
  class Option {constructor(text,value){this.text=text;this.value=value}}
  vm.runInNewContext(scripts.replace('/*@PAGE@*/null',()=>JSON.stringify(page)),
    {document,Option,URL,TextDecoder,TextEncoder,btoa,fetch,location:{href:base+'grant'}})
  return nodes
}
const vless={choices:[['happ','tcp','az',base+'sub']],files:{'happ-tcp-az':{az:'json'}}}
const legacy=render(vless)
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
assert.match(nodes.nativeCode.src,/^data:image\//)
nodes.variant.value='alternative'
nodes.variant.onchange()
assert.equal(nodes.nativeOpen.href,undefined)
await new Promise(resolve=>setImmediate(resolve))
assert.equal(nodes.nativeOpen.href,'vpn://AbC_2')
assert.equal(nodes.nativeKey.value,'')
assert.equal(nodes.nativeKey.hidden,true)
assert.equal(nodes.nativeFiles.children[0].href,base+'alternative')
const late=nodes.nativeToggle.onclick()
await new Promise(resolve=>setImmediate(resolve))
nodes.bundle.value='1'
nodes.bundle.onchange()
assert.equal(nodes.nativeOpen.href,undefined)
assert.equal(nodes.nativeApp.hidden,true)
finish('previous')
await late
assert.equal(nodes.nativeCode.src,undefined)
assert.equal(nodes.nativeToggle.hidden,true)
assert.equal(nodes.nativeFiles.children[0].href,base+'ovpn')
nodes.bundle.value='2'
nodes.bundle.onchange()
assert.equal(nodes.native.hidden,true)
assert.equal(nodes.open.href,legacy.open.href)
console.log('Connection page, local QR, format switching and stale QR suppression OK')

const group=render({...vless,choices:[...vless.choices,['v2rayng','tcp','az',base+'old']],
 combined:[['happ','all','az',base+'all',[['tls','az','file1'],['tcp','az','file2']]],
           ['v2rayng','all','az',base+'ng#Example',[['tcp','az','file3']]]]})
assert.equal(group.open.href,'happ://add/'+base+'all')
assert.equal(group.scope.hidden,true)
assert.equal(group.files.children.length,2)
assert.equal(group.files.children[0].href,base+'file1')
group.transport.value='tcp'
group.transport.onchange()
assert.equal(group.open.href,'happ://add/'+base+'sub')
group.apps.children[1].onclick()
assert.equal(group.url.value,base+'ng#Example')
assert.equal(group.files.children[0].href,base+'file3')
assert.ok(group.open.href.startsWith('v2rayng://install-config?'))
