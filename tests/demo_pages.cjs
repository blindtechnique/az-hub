// Optional: node tests/demo_pages.cjs [--screenshots] [--menus-only] with Playwright and local Chrome.
// Only the files under docs/ are opened. Sample inputs contain no real keys or IPs.
const {chromium}=require('playwright');
const {pathToFileURL}=require('node:url');
const path=require('node:path');
const assert=require('node:assert/strict');
const docs=path.resolve(__dirname,'../docs');
const write=process.argv.includes('--screenshots');
const menusOnly=process.argv.includes('--menus-only');
async function check(browser){
  const errors=[];
  const page=await browser.newPage({viewport:{width:414,height:1080},deviceScaleFactor:2,
    locale:'ru-RU',timezoneId:'UTC',colorScheme:'dark',reducedMotion:'reduce'});
  page.setDefaultTimeout(4000);
  await page.clock.setFixedTime(new Date('2026-12-16T12:00:00Z'));
  page.on('pageerror',err=>errors.push(err.message));
  await page.route(/^https?:/,route=>{errors.push(route.request().url());return route.abort()});
  const go=name=>page.goto(pathToFileURL(path.join(docs,name+'.html')).href);
  const el=s=>page.locator(s);
  const button=label=>page.getByRole('button',{name:label,exact:true}).click();
  const key=k=>page.keyboard.press(k);
  async function shot(selector,name){
    if(!write)return;
    await page.mouse.move(0,0);
    await el(selector).screenshot({path:path.join(docs,'assets',name+'.png'),animations:'disabled'});
  }
  await go('demo');
  await shot('.phone','bot');
  await button('📅 Доступ и срок');
  await button('+7 дн.');
  await button('Подтвердить в течение 2 минут');
  await button('⬅️ Назад');
  await button('📦 Квота');
  await button('Пополнить');
  await page.getByLabel('Гигабайт').fill('20');
  await button('Отправить');
  await button('Подтвердить в течение 2 минут');
  assert.match(await el('#screen').innerText(),/осталось 82 ГБ/);
  await button('⬅️ Назад');
  await button('🔗 Страница подключения');
  assert.match(await el('#screen').innerText(),/Что видит клиент/);
  await button('📱 Приложения');await button('VLESS');
  assert.match(await el('#screen').innerText(),/Happ и INCY/);
  await button('⬅️ Назад');await button('⬅️ Назад');
  await button('Изменить подключения');
  await button('☐ VLESS · AntiZapret');
  await button('Проверить выбор · 1');
  await button('🔗 Сохранить прежнюю ссылку');
  await button('Подтвердить в течение 2 минут');
  const link=await el('#sampleLink').evaluate(a=>a.href);
  const params=new URLSearchParams(new URL(link).hash.slice(1));
  assert.equal(params.get('days'),'37');
  assert.equal(params.get('ref'),'1');
  assert.equal(params.get('vpn'),'0');
  await el('[data-go=modes]').click();
  assert.match(await el('#screen').innerText(),/✅ Полный VPN/);
  await button('Отключить AntiZapret');
  await button('Подтвердить в течение 2 минут');
  assert(await el('#sampleLink').isHidden());
  await el('[data-go=alerts]').click();
  await button('Изменить порог');await button('20%');
  await button('⬅️ Назад');await button('🖥 Сервер');
  await button('🔔 Доктор · критические ошибки');
  assert.match(await el('#screen').innerText(),/🔕 Доктор/);
  await button('🔕 Доктор · критические ошибки');
  await el('#reset').click();
  await el('[data-go=page]').click();
  await button('Изменить подключения');
  await button('Проверить выбор · 1');
  await button('🔄 Создать новую ссылку');
  await button('Подтвердить в течение 2 минут');
  assert.match(await el('#sampleLink').getAttribute('href'),/ref=2/);
  await button('Отозвать общую ссылку');
  await button('Подтвердить в течение 2 минут');
  assert(await el('#sampleLink').isHidden());
  await button('Создать страницу');
  assert.doesNotMatch(await el('#screen').innerText(),/Проверить выбор/);
  await button('☐ VLESS · Полный VPN');
  await button('Проверить выбор · 1');
  await button('Подтвердить в течение 2 минут');
  assert.match(await el('#sampleLink').getAttribute('href'),/az=0&vpn=1/);
  if(!menusOnly){
    await page.goto(link);
    assert.match(await el('#balance').innerText(),/82 ГБ/);
    assert.equal(await el('#scope option').count(),1);
    assert.equal(await el('#device option[value=router]').count(),0);
  }
  await go('console');
  await page.setViewportSize({width:862,height:1080});
  await key('Enter');await key('Enter');
  assert.match(await el('#name').innerText(),/Анна/);
  await key('9');await key('Enter');
  assert.match(await el('#name').innerText(),/Страница подключения/);
  await key('4');await key('Enter');
  assert.match(await el('#name').innerText(),/Приложения/);
  await key('Escape');
  await key('5');await key('Enter');
  assert.match(await el('#hint').innerText(),/скачивание \.conf и QR/);
  await key('Enter');
  assert.match(await el('#hint').innerText(),/пока только VLESS/);
  await key('5');await key('Enter');await key('ArrowUp');await key('Enter');
  assert.match(await el('#hint').innerText(),/VLESS и AWG в одной подписке/);
  assert.doesNotMatch(await el('#items').innerText(),/Подключить INCY/);
  await key('Escape');
  await key('5');await key('Enter');
  await key('ArrowDown');await key('End');await key('Home');
  await key('5');await key('Enter');
  await el('input').fill('12,5');await key('Enter');
  await key('Enter'); // cancel is selected by default
  assert.match(await el('#hint').innerText(),/38 ГБ из 100 ГБ · осталось 62 ГБ/);
  await shot('#terminal','console');
  await key('Enter');await key('5');await key('Enter');
  await el('input').fill('12,5');await key('Enter');await key('ArrowUp');await key('Enter');
  assert.match(await el('#hint').innerText(),/38 ГБ из 112,5 ГБ · осталось 74,5 ГБ/);
  await key('6');await key('Enter');await key('4');await key('Enter');
  await el('input').fill('20/5');await key('Enter');await key('ArrowUp');await key('Enter');
  assert.match(await el('#hint').innerText(),/↓ 20 +↑ 5 Мбит/);
  await key('3');await key('Enter');await key('2');await key('Enter');
  await key('ArrowUp');await key('Enter');await key('Escape');
  assert.match(await el('#hint').innerText(),/Доступ открыт частично/);
  await key('1');await key('2');await key('Enter');
  assert.match(await el('#name').innerText(),/Анна/);
  await key('ArrowLeft');await key('Escape');
  assert.match(await el('#name').innerText(),/1\.5\.0/);
  if(menusOnly){
    assert.deepEqual(errors,[]);
    console.log('OK: bot and console menus, page settings and INCY confirmation');
    return;
  }
  await page.setViewportSize({width:414,height:1800});
  await go('connect');
  await el('#device').selectOption('Android');
  await el('#apps button[value=happ]').click();
  if(write){
    // Show the first phone screen alongside the bot card in README.
    const box=await el('main').boundingBox();
    await page.screenshot({path:path.join(docs,'assets','connect.png'),
      clip:{x:box.x,y:box.y,width:box.width,height:Math.min(box.height,804)}});
  }
  const firstUrl=await el('#url').inputValue();
  await el('#apps button[value=v2rayng]').click();
  assert.notEqual(await el('#url').inputValue(),firstUrl);
  await el('#toggle').click();
  assert(await el('#qr').isVisible());
  await el('#device').selectOption('router');
  const names=await el('#vendor option').allTextContents();
  assert.deepEqual(names,['Keenetic / Netcraze','MikroTik / RouterOS','OpenWrt','TP-Link']);
  for(const name of names){
    await el('#vendor').selectOption({label:name});
    const files=await el('#routerProfiles').innerText();
    assert.match(files,/\.ovpn/);
    assert.match(files,/\.conf/);
    assert(!files.includes('3.1'));
    if(name.startsWith('MikroTik'))assert.match(files,/\.txt/);
    if(name==='OpenWrt'||name.startsWith('Keenetic')){
      await el('#firmware').selectOption(name==='OpenWrt'?'3.1':'2');
      assert.match(await el('#routerProfiles').innerText(),/3\.1/);
    }else assert(await el('#firmwareRow').isHidden());
  }
  await el('#routerProfiles a').first().click();
  assert(await el('#demoNotice').isVisible());
  await el('#language').click();
  assert.equal(await el('html').getAttribute('lang'),'en');
  for(const name of ['demo','console','connect','index']){
    await go(name);
    for(const width of [320,390,768,1280]){
      await page.emulateMedia({colorScheme:width===390||width===1280?'light':'dark'});
      await page.setViewportSize({width,height:900});
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),name+' overflow at '+width);
    }
  }
  for(const [i,name] of ['connect','demo','console'].entries()){
    await el('.switch button').nth(i).click();
    assert.equal(await el('.stage a:visible').getAttribute('href'),name+'.html');
    assert(await el('.stage a:visible img').evaluate(im=>im.complete&&im.naturalWidth>0));
  }
  const copied=[];
  await page.exposeFunction('saveDemoCommand',s=>copied.push(s));
  await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{value:{writeText:window.saveDemoCommand}}));
  for(const block of await el('.shell').all()){
    await block.evaluate(node=>node.closest('details').open=true);
    await block.locator('button').click();
    await block.getByText('Скопировано').waitFor();
    assert.equal(copied.at(-1),await block.locator('code').textContent());
  }
  const readme=require('node:fs').readFileSync(path.join(docs,'../README.md'),'utf8').replace(/\r\n/g,'\n');
  const quickStart=readme.split(/^### 1\. AntiZapret уже установлен$/m)[1].split(/^## /m)[0];
  const expected=[...quickStart.matchAll(/^```bash\n([\s\S]*?)\n```$/gm)]
    .map(([,command])=>command.replace(/^git clone --branch (alpha|beta) /m,'git clone --branch main '));
  assert(expected.some(cmd=>cmd.includes('--update --plan')));
  assert(expected.some(cmd=>cmd.includes('--safe-update')));
  assert.deepEqual(copied,expected,'Pages commands must match the stable quick start');
  assert.deepEqual(errors,[]);
  console.log('OK: bot, console, connection page, router grants and gallery');
}
(async()=>{
  const browser=await chromium.launch({channel:'chrome',headless:true});
  try{await check(browser)}finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
