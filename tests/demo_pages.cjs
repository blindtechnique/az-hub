// Optional: node tests/demo_pages.cjs [--screenshots] [--menus-only] with Playwright and local Chrome.
// --amnezia-only renders the server template locally with synthetic grants and no network.
const {chromium}=require('playwright');
const {pathToFileURL}=require('node:url');
const path=require('node:path');
const assert=require('node:assert/strict');
const docs=path.resolve(__dirname,'../docs');
const write=process.argv.includes('--screenshots');
const menusOnly=process.argv.includes('--menus-only');
async function checkVlessAmnezia(browser){
  const file=name=>require('node:fs').readFileSync(path.resolve(__dirname,'../vless',name),'utf8');
  const template=file('connect.html').replaceAll('@NONCE@','offline').replace('/*@QR@*/',()=>file('lean-qr.js'));
  const page=await browser.newPage({locale:'ru-RU',serviceWorkers:'block',viewport:{width:390,height:900}});
  const base='https://offline.invalid/connect/';
  const url=base+'0'.repeat(64), az='a'.repeat(64), tls='b'.repeat(64), vpn='c'.repeat(64);
  const keys=new Map([[base+az,'vpn://TEST_TCP_AZ'],[base+tls,'vpn://TEST_TLS_AZ'],[base+vpn,'vpn://TEST_XHTTP_VPN']]);
  const errors=[],requested=[];
  let grant;
  page.setDefaultTimeout(4000);
  page.on('pageerror',err=>errors.push(err.message));
  await page.route('**/*',route=>{
    const request=route.request().url();
    if(request===url)return route.fulfill({contentType:'text/html; charset=utf-8',
      body:template.replace('/*@PAGE@*/null',()=>JSON.stringify(grant))});
    if(keys.has(request)){
      requested.push(request);
      return route.fulfill({contentType:'text/plain',body:keys.get(request)});
    }
    errors.push(request);
    return route.abort();
  });
  const el=selector=>page.locator(selector);
  const onlyKey=async token=>{
    await el('#open').waitFor();
    assert.deepEqual(await el('#apps button').allTextContents(),['AmneziaVPN']);
    assert.equal(await el('#open').getAttribute('href'),keys.get(base+token));
    assert.equal(await el('#url').inputValue(),keys.get(base+token));
    assert(await el('#download').isHidden());
    assert.equal(await el('#files a').count(),0);
    assert(await el('#incy').isHidden());
  };
  // Neither Happ, combined subscriptions nor downloadable JSON are granted.
  grant={title:'AZ Hub',client:'Demo',amneziaKeys:[['tcp','az',az]]};
  await page.goto(url);
  await onlyKey(az);
  await el('#toggle').click();
  assert(await el('#qr').isVisible());
  const bundle={label:'VLESS',amneziaKeys:[['tcp','az',az],['tls','az',base+tls],['xhttp','vpn',vpn]]};
  grant={title:'AZ Hub',bundles:[bundle]};
  await page.goto(url);
  await el('#device').selectOption('Android');
  await onlyKey(az);
  await el('#transport').selectOption('tls');
  await onlyKey(tls);
  await el('#scope').selectOption('vpn');
  await onlyKey(vpn);
  const count=requested.length;
  grant={title:'AZ Hub',bundles:[{...bundle,hwid:true}]};
  await page.goto(url);
  assert(await el('#empty').isVisible());
  assert.equal(await el('#apps button').count(),0);
  assert.equal(requested.length,count);
  assert.deepEqual(errors,[]);
  await page.close();
  console.log('OK: AmneziaVPN-only VLESS page, QR, transports, scopes and HWID');
}
async function check(browser){
  const errors=[];
  const page=await browser.newPage({viewport:{width:414,height:1080},deviceScaleFactor:2,
    locale:'ru-RU',timezoneId:'UTC',colorScheme:'dark',reducedMotion:'reduce'});
  page.setDefaultTimeout(4000);
  await page.clock.setFixedTime(new Date('2026-12-21T12:00:00Z'));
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
  const myMenu=()=>el('.commands [data-go=mine]').click();
  const startMenu=()=>el('.commands [data-go=main]').click();
  const chat=()=>el('#screen').innerText();
  await myMenu();await button('Anna');
  assert.doesNotMatch(await chat(),/Последний IP|💬 Telegram|Доступ и срок|📨 Заявки/);
  await button('🔗 Страница подключения');
  assert.equal(await el('#screen a').getAttribute('href'),await el('#sampleLink').getAttribute('href'));
  await button('📝 Заявки');await button('Увеличить квоту');
  await button('Квота · +5 ГБ');await button('Отправить заявку');
  assert.match(await chat(),/Ожидает решения/);
  assert.doesNotMatch(await chat(),/Увеличить квоту/);
  await startMenu();
  assert.deepEqual((await el('#screen .row').allTextContents()).slice(0,2),['👥 Клиенты','📨 Заявки']);
  await button('📨 Заявки');await button('⏳ 000001 · Квота · +5 ГБ');
  await button('👤 Карточка клиента');assert.match(await chat(),/осталось 62 ГБ/);
  await button('📨 К заявке');assert.match(await chat(),/Квота · \+5 ГБ/);
  await button('Проверить изменение');
  assert.match(await chat(),/Новая квота · 105 ГБ/);
  await button('✅ Подтвердить');
  assert.match(await chat(),/Выполнена/);
  assert.match(await el('#sampleLink').getAttribute('href'),/quota=105&/);
  await button('⬅️ Назад');
  assert.match(await chat(),/Нет открытых заявок/);
  await myMenu();await button('Anna');assert.match(await chat(),/осталось 67 ГБ/);
  await button('📝 Заявки');assert.match(await chat(),/Выполнена/);
  await button('Продлить срок');await button('Продлить на 7 дней');await button('Отправить заявку');
  await button('Отменить · Продлить на 7 дней');assert.match(await chat(),/Отменена/);
  await startMenu();await button('📨 Заявки');assert.match(await chat(),/Нет открытых заявок/);
  await button('⬅️ Назад');await button('🧩 Компоненты');await button('👤 Клиентское меню');
  await button('Выключить');
  assert(await el('[data-go=mine]').isDisabled());
  await startMenu();assert.doesNotMatch(await chat(),/📨 Заявки/);
  await button('🧩 Компоненты');await button('👤 Клиентское меню');await button('Включить');
  await startMenu();await button('👥 Клиенты');await button('🟢 Anna');await button('💬 Telegram');
  await button('⬜ Сброс HWID · запрещён');await button('Разрешить сброс HWID');
  await myMenu();await button('Anna');await button('📱 Устройства');await button('📱 Телефон');
  await button('Сообщить о потере устройства');
  assert.match(await chat(),/До отзыва старые ключи продолжают работать/);
  await button('Отправить заявку');
  await myMenu();await button('Anna');await button('📱 Устройства');await button('📱 Телефон');
  assert.match(await chat(),/Сброс HWID закрыт/);
  assert.doesNotMatch(await chat(),/Сбросить HWID/);
  await button('Отменить заявку о потере');
  await myMenu();await button('Anna');await button('📱 Устройства');await button('📱 Телефон');
  await button('Сбросить HWID');await button('Подтвердить сброс');
  assert.match(await chat(),/ожидает привязки HWID/);
  assert.doesNotMatch(await chat(),/Сбросить HWID/);
  await button('Сообщить о потере устройства');await button('Отправить заявку');
  await startMenu();await button('📨 Заявки');await button('⏳ 000001 · Потеря устройства · Телефон');
  await button('Проверить отзыв');assert.match(await chat(),/Будут отозваны · VLESS/);
  await button('Отозвать ключи устройства');assert.match(await chat(),/Ключи потерянного устройства отозваны/);
  await button('👤 Карточка клиента');await button('📱 Устройства · 1');
  assert.doesNotMatch(await chat(),/Телефон/);assert.match(await chat(),/Ноутбук/);
  await myMenu();await button('Anna');await button('📱 Устройства');
  assert.doesNotMatch(await chat(),/Телефон/);assert.match(await chat(),/Ноутбук/);
  await el('#reset').click();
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
  await button('🔗 Выдать доступ');
  await button('📥 Скачать из профиля');await button('⬅️ Назад');
  assert.doesNotMatch(await chat(),/💬 Telegram|MTProxyL/);
  await button('🔗 Страница подключения');
  assert.match(await el('#screen').innerText(),/Что видит клиент/);
  const limited=await el('#sampleLink').evaluate(a=>a.href);
  assert.match(limited,/awg31=limited/);
  await button('Подключить INCY');
  assert.match(await chat(),/скачивание \.conf и QR/);
  await button('⬅️ Назад');
  assert.equal(await el('#sampleLink').evaluate(a=>a.href),limited);
  await button('Подключить INCY');await button('Подтвердить в течение 2 минут');
  assert.match(await chat(),/VLESS и AWG в одной подписке/);
  const mixed=await el('#sampleLink').evaluate(a=>a.href);
  assert.match(mixed,/ref=1&.*awg31=full/);
  await myMenu();await button('Anna');
  assert.doesNotMatch(await chat(),/Страница подключения/);
  await el('[data-go=home]').click();await button('💬 Telegram');
  await button('Открыть доступ к ссылке');await button('Разрешить выдачу');
  await myMenu();await button('Anna');await button('🔗 Страница подключения');
  assert.equal(await el('#screen a').evaluate(a=>a.href),mixed);
  await el('[data-go=page]').click();
  await button('📱 Приложения');await button('VLESS');
  assert.match(await el('#screen').innerText(),/Happ и INCY/);
  await button('⬅️ Назад');await button('⬅️ Назад');
  await button('Изменить подключения');
  await button('☑ AWG 3.1 · AntiZapret');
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
  await myMenu();await button('Anna');await button('📝 Заявки');
  await button('Открыть доступ');await button('Отправить заявку');
  await startMenu();await button('📨 Заявки');await button('⏳ 000001 · Включить AntiZapret');
  await button('Проверить изменение');await button('✅ Подтвердить');
  assert(await el('#sampleLink').isVisible());
  await el('[data-go=alerts]').click();
  await button('Изменить порог');await button('20%');
  await button('⬅️ Назад');await button('🖥 Сервер');
  await button('🔔 Доктор · критические ошибки');
  assert.match(await el('#screen').innerText(),/🔕 Доктор/);
  await button('🔕 Доктор · критические ошибки');
  await el('#reset').click();
  await el('[data-go=page]').click();
  await button('Изменить подключения');
  await button('Проверить выбор · 2');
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
  await button('⬅️ Назад');await button('⬅️ Назад');
  await button('📱 Приложения');await button('VLESS');
  for(const name of ['Happ и INCY','v2rayNG','sing-box','Скачивание JSON'])await button('✅ '+name);
  await button('Сохранить');await button('Подтвердить в течение 2 минут');await button('⬅️ Назад');
  assert.match(await chat(),/Выдать доступ/);
  const amnezia=await el('#sampleLink').evaluate(a=>a.href);
  assert.match(amnezia,/apps=amnezia$/);
  if(!menusOnly){
    await page.goto(amnezia);await el('#device').selectOption('Android');
    assert.deepEqual(await el('#apps button').allTextContents(),['AmneziaVPN']);
    await page.goto('about:blank');
    await page.goto(limited);
    await el('#device').selectOption('Android');
    assert(await el('#incy').isHidden());
    assert.equal(await el('#device option[value=router]').count(),0);
    // The snapshots differ only by their fragment. Open each as a new document.
    await page.goto('about:blank');await page.goto(mixed);
    await el('#device').selectOption('Android');
    assert(await el('#incy').isVisible());
    assert.match(await el('#incySummary').innerText(),/VLESS и AmneziaWG/);
    assert.equal(await el('#device option[value=router]').count(),1);
    await page.goto('about:blank');await page.goto(link);
    assert.match(await el('#balance').innerText(),/82 ГБ/);
    assert.equal(await el('#scope option').count(),1);
    assert.equal(await el('#device option[value=router]').count(),0);
  }
  await go('console');
  await page.setViewportSize({width:862,height:1080});
  const cli=async n=>{for(const digit of String(n))await key(digit);await key('Enter')};
  const approveCli=async()=>{await key('ArrowUp');await key('Enter')};
  assert.match(await el('#name').innerText(),/\d{12} UTC · alpha/);
  assert.match(await el('.bar').innerText(),/1\.6\.0 alpha/);
  await cli(4);await cli(9);
  assert.match(await el('#name').innerText(),/Клиентское меню/);
  assert.doesNotMatch(await el('#items').innerText(),/приём заявок/);
  await cli(1);await key('Enter'); // cancel by default
  assert.match(await el('#hint').innerText(),/Выключено/);
  await cli(1);await approveCli();
  assert.match(await el('#hint').innerText(),/без приглашения · выключен/);
  await cli(2);
  assert.match(await el('#hint').innerText(),/Решение принимает администратор/);
  await approveCli();
  assert.match(await el('#hint').innerText(),/без приглашения · включён/);
  await cli(1);await approveCli();await cli(1);
  assert.match(await el('#hint').innerText(),/Возобновится приём/);
  await key('Escape');await key('q');
  await cli(6);await cli(2);
  assert.match(await el('#hint').innerText(),/Happ и INCY/);
  await key('Escape');await key('Escape');await key('Escape');
  await key('Home');
  await key('Enter');await key('Enter');
  assert.match(await el('#name').innerText(),/Anna/);
  await cli(10);await cli(2);
  assert.match(await el('#items').innerText(),/AmneziaVPN/);
  await key('Escape');await key('Escape');await cli(9);await cli(2);await key('Escape');
  assert.match(await el('#name').innerText(),/Выдать доступ/);
  await cli(1);
  assert.match(await el('#name').innerText(),/Страница подключения/);
  await cli(2);
  assert.match(await el('#items').innerText(),/✓\s+Anna · VLESS · AntiZapret/);
  await cli(6); // a VLESS scope replaces the previous selection in the draft
  assert.match(await el('#items').innerText(),/✓\s+Anna · VLESS · Полный VPN/);
  assert.doesNotMatch(await el('#items').innerText(),/✓\s+Anna · VLESS · AntiZapret/);
  await key('Escape');
  assert.match(await el('#hint').innerText(),/Anna · VLESS · AntiZapret/);
  await key('4');await key('Enter');
  assert.match(await el('#name').innerText(),/Приложения/);
  await cli(2);
  assert.match(await el('#items').innerText(),/Happ и INCY/);
  await key('Escape');
  await key('Escape');
  await key('5');await key('Enter');
  assert.match(await el('#hint').innerText(),/скачивание \.conf и QR/);
  await key('Enter');
  assert.match(await el('#hint').innerText(),/пока только VLESS/);
  await key('5');await key('Enter');await key('ArrowUp');await key('Enter');
  assert.match(await el('#hint').innerText(),/INCY подключён. Адрес страницы сохранён/);
  await key('Enter'); // CLI returns to the card, with its previous entry selected
  await cli(1);
  assert.match(await el('#hint').innerText(),/VLESS и AWG в одной подписке/);
  assert.doesNotMatch(await el('#items').innerText(),/Подключить INCY/);
  await cli(2);await cli(6);await cli(8);await cli(1);
  assert.match(await el('#hint').innerText(),/Все, у кого есть ссылка/);
  await key('Enter');
  assert.match(await el('#hint').innerText(),/VLESS · AntiZapret/);
  await key('ArrowDown');
  await shot('#terminal','console');
  await cli(4);await cli(3); // narrow the link to AmneziaVPN only for AWG
  assert.match(await el('#hint').innerText(),/Права профилей и адрес сохранятся/);
  await approveCli();await key('Escape');
  assert.match(await el('#hint').innerText(),/пока только VLESS/);
  await cli(4);await cli(3);
  assert.match(await el('#hint').innerText(),/Права ссылки расширятся/);
  await approveCli();await key('Escape');
  assert.match(await el('#hint').innerText(),/VLESS и AWG в одной подписке/);
  await key('Escape');await key('Escape');
  await key('5');await key('Enter');
  await key('ArrowDown');await key('End');await key('Home');
  await key('5');await key('Enter');
  await el('input').fill('12,5');await key('Enter');
  await key('Enter'); // cancel is selected by default
  assert.match(await el('#hint').innerText(),/38 ГБ из 100 ГБ · осталось 62 ГБ/);
  await key('Enter');await key('5');await key('Enter');
  await el('input').fill('12,5');await key('Enter');await key('ArrowUp');await key('Enter');
  assert.match(await el('#hint').innerText(),/38 ГБ из 112,5 ГБ · осталось 74,5 ГБ/);
  await key('6');await key('Enter');await key('4');await key('Enter');
  await el('input').fill('20/5');await key('Enter');await key('ArrowUp');await key('Enter');
  assert.match(await el('#hint').innerText(),/↓ 20 +↑ 5 Мбит/);
  await key('3');await key('Enter');await key('2');await key('Enter');
  await key('ArrowUp');await key('Enter');
  assert.match(await el('#hint').innerText(),/Доступ открыт частично/);
  await key('1');await key('3');await key('Enter');
  assert.match(await el('#name').innerText(),/Anna/);
  await cli(9);await cli(1);await cli(2);
  assert.doesNotMatch(await el('#items').innerText(),/Полный VPN|полный VPN/);
  await key('Escape');await cli(3);await approveCli();
  assert.match(await el('#hint').innerText(),/Ссылка отозвана/);
  await cli(9);await cli(1);
  assert.match(await el('#items').innerText(),/Создать страницу/);
  await cli(1);await cli(4);await cli(5);await approveCli();
  assert.match(await el('#hint').innerText(),/Демо · ссылки и QR не выдаются/);
  await cli(0);await cli(9);await cli(1);
  assert.match(await el('#hint').innerText(),/INCY · подписка VLESS/);
  assert.doesNotMatch(await el('#hint').innerText(),/AWG/);
  await key('Escape');await key('Escape');
  await key('ArrowLeft');await key('Escape');
  assert.match(await el('#name').innerText(),/UTC · alpha/);
  await el('#reset').click();await cli(4);await cli(9);
  assert.match(await el('#hint').innerText(),/Выключено/);
  if(menusOnly){
    assert.deepEqual(errors,[]);
    console.log('OK: bot and console menus, page settings and INCY confirmation');
    return;
  }
  await page.setViewportSize({width:414,height:1800});
  await go('connect');
  await el('#device').selectOption('Android');
  await el('#incy summary').click();
  assert.match(await el('#incySummary').innerText(),/VLESS и AmneziaWG/);
  assert.match(await el('#incyOpen').getAttribute('href'),/^incy:\/\/add\/https:\/\/demo\.invalid\//);
  if(write){
    // Include all three steps. Leave the sample navigation outside the phone.
    await page.mouse.move(0,0);
    const box=await el('main').boundingBox();
    const guide=await el('#incy').boundingBox();
    await page.screenshot({path:path.join(docs,'assets','connect.png'),
      clip:{x:box.x,y:box.y,width:box.width,height:guide.y+guide.height-box.y+10}});
  }
  await el('#incyToggle').click();
  assert(await el('#incyQR').isVisible());
  await el('#incyOpen').click();
  assert(await el('#demoNotice').isVisible());
  await el('#incy summary').click();
  await el('#bundle').selectOption({label:'AmneziaWG 3.1 · AntiZapret'});
  await el('#nativeChoices button[value=AmneziaVPN]').click();
  await el('#nativeOpen').waitFor();
  assert.equal(await el('#nativeOpen').getAttribute('href'),'vpn://DEMO_ONLY_awg31_default');
  await el('#nativeToggle').click();
  assert(await el('#nativeQR').isVisible());
  await el('#bundle').selectOption({label:'VLESS'});
  await el('#apps button[value=happ]').click();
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
    assert.equal(await el('figcaption a').evaluate(a=>a.href),await el('.stage a:visible').evaluate(a=>a.href));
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
  const browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
  try{
    if(!menusOnly)await checkVlessAmnezia(browser);
    if(!process.argv.includes('--amnezia-only'))await check(browser);
  }finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
