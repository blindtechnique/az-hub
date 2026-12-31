// Both examples run locally. Only simulated events are kept, until the example is reset.
function demoServer(){
  return {page:false,dns:false,failProbe:true,calls:false,support:true,events:[]};
}

// Store only the event label. Never copy descriptions, conversation text or URLs into the log.
function demoCardChanges(card){
  const server=card.server;
  const fields={
    'изменена квота':[card.quota,card.period,card.slow],
    'изменён срок':card.days,
    'изменена скорость':card.speed,
    'изменён статус доступа':card.paused,
    'изменена видимость описания':card.notePublic,
    'изменены подключения':[card.access,card.az,card.vpn,card.awg,card.proxy,card.proxyPaused],
    'изменены приложения':[card.apps,card.awgApps,card.routers],
    'изменены права страницы':[card.page,card.linked,card.revoked]
  };
  const snapshot={};
  for(const [name,value] of Object.entries(fields)){
    snapshot[name]=JSON.stringify(value);
    if(server.snapshot&&snapshot[name]!==server.snapshot[name])demoRecord(server,'Anna · '+name,true);
  }
  server.snapshot=snapshot;
}

function demoRecord(server,label,card=false){
  server.events.unshift({label,card,time:Date.now()});
  server.events.length=Math.min(24,server.events.length);
}

function demoTools(server,{bot,screen,exit,profiles,paused,linked}){
  const show=(title,body,items,back,confirm=false)=>screen(title,body,items,back,confirm);
  const info=(title,text,back)=>show(title,text,[],back);
  const record=label=>demoRecord(server,label);
  function confirm(title,text,accept,cancel,button='Подтвердить'){
    const until=Date.now()+120000;
    let used=false;
    const run=()=>{
      if(used||Date.now()>=until)return info(title,'План устарел. Откройте его заново.',cancel);
      used=true;
      accept();
    };
    show(title,text+'\nПлан действует 2 минуты.',[[button,run]],()=>{used=true;cancel()},true);
  }
  const units=[
    ['dns','DNS полного VPN','kresd@2.service'],
    ['page','Страница подключения','az-hub-page.socket']
  ];
  const inventory=()=>[
    'DNS AntiZapret · работает',
    'DNS полного VPN · '+(server.dns?'работает':'остановлен'),
    'Xray · работает. Запуском управляет таймер az-vless-sync.timer.',
    'Страница подключения · '+(server.page?'работает':'остановлена'),
    'Служба подписок VLESS · работает'
  ].join('\n');

  function doctor(){
    show('Доктор','Проверки не меняют настройки. Для запуска службы потребуется подтверждение.',[
      ['Общая диагностика',overview],['Службы сервера',services],
      ['Проверить подключение',questions],['Смена IP сервера',ip]
    ],exit);
  }
  function overview(){
    const problems=units.filter(([key])=>!server[key]).length;
    show('Диагностика',(problems?'🔴 Проблемы · '+problems:'🟢 Всё в порядке')+
      '\n\n'+inventory()+'\n\nWG и AWG · интерфейсы доступны\nOpenVPN UDP · DCO включён\n'+
      'Звонки WhatsApp · '+(server.calls?'включены':'выключены')+'\nДемо · результаты учебные.',
      [['Ещё раз',overview]],doctor);
  }
  function services(){
    const choices=units.filter(([key])=>!server[key]).map(unit=>['План запуска · '+unit[1],()=>preview(...unit)]);
    const note=choices.length?'Запуск общей службы затронет всех, кто ей пользуется.':'Все службы работают.';
    show('Службы сервера',inventory()+'\n\n'+note,[...choices,[bot?'🔄 Проверить ещё раз':'Проверить ещё раз',services]],doctor);
  }
  function preview(key,title,unit){
    const text='Запустить '+unit+' · сейчас остановлена, автозапуск включён.\n\n'+
      'Служба общая для сервера. Сохраним исходное состояние, запустим службу и повторим проверку. '+
      'При ошибке остановим только запущенный экземпляр.\nПрава, настройки, ключи и маршруты не изменятся.';
    confirm(bot?'Службы сервера · '+title:'Запустить службу · предпросмотр',text,()=>{
      if(server[key])return info(title,'Состояние изменилось. Повторите диагностику.',services);
      if(key==='dns'&&server.failProbe){
        server.failProbe=false;
        record(unit+' · откат');
        return info(title,'Демо · DNS не ответил. Откат подтверждён, '+unit+' снова остановлена.\n'+
          'В учебном примере при повторном запуске DNS ответит.',services);
      }
      server[key]=true;
      record(unit+' · запуск');
      info(title,unit+' · '+(key==='dns'?'DNS отвечает':'сокет слушает')+'. Повторная проверка службы прошла.',services);
    },services,bot?'Подтвердить запуск':'Подтвердить');
  }
  function ip(){
    info('Смена IP сервера · карточек 1 · стр. 1','Anna · адрес сервера в профилях · домен\n'+
      'При сохранении домена обновите DNS и проверьте HTTPS. Если остались профили со старым IP, импортируйте их заново.\n'+
      'Копии на устройствах проверить с сервера нельзя.',doctor);
  }
  const cases=['Куда идёт адрес?','Не открывается сайт','Не работают звонки WhatsApp','Подключено, но нет интернета','Связь прерывается','Не обновляется подписка'];
  function questions(){
    show('Проверить подключение','Выберите вопрос для конкретного профиля клиента.',
      cases.map((name,i)=>[name,()=>client(i)]),doctor);
  }
  function client(i){
    show(cases[i],profiles.length?'Выберите клиента':'Нет доступных подключений.',profiles.length?[['Anna',()=>pick(i)]]:[],questions);
  }
  function pick(i){
    show('Anna','Выберите профиль и режим',profiles.map(([label,enabled])=>[(enabled?'':'⛔ ')+label,()=>{
      if(i>1)return report(i,label,enabled);
      show(cases[i],'В демо можно проверить только учебное имя или адрес. Запросов в сеть нет.',
        ['video.example','192.0.2.10'].map(target=>[target,()=>report(i,label,enabled,target)]),()=>pick(i));
    }]),()=>client(i));
  }
  function report(i,label,enabled,target){
    const vpn=label.includes('Полный VPN'),dns=vpn?server.dns:true;
    const reason=paused?'Доступ приостановлен.':!enabled?'Режим выключен в карточке.':'';
    const route=vpn?'Через туннель · полный VPN':target==='video.example'?'Через туннель · домен в списке AntiZapret, адрес Fake IP':'Напрямую · адрес вне маршрутов AntiZapret';
    const result=[
      route, route+'\nДоступность сайта на телефоне сервер не проверяет.',
      server.calls?'Звонки WhatsApp включены. Проверьте маршрут к ретранслятору.':'Компонент «Звонки WhatsApp» выключен.',
      'Проверьте DNS и маршруты на устройстве.',
      'Ограничение скорости действует на все подключения карточки. Проверьте «Срок и лимиты».',
      linked?'Проверьте права на подписку и обновите группу в приложении.':'Общая ссылка недоступна.'
    ][i];
    info(cases[i],['Anna · '+label,target,reason,
      !dns&&target!=='192.0.2.10'?'DNS полного VPN остановлен. Проверьте «Службы сервера».':'',
      reason?'':result,'Демо · проверка без изменения доступа.'].filter(Boolean).join('\n'),()=>pick(i));
  }
  function calls(){
    const action=server.calls?'Отключить':'Включить';
    show('Звонки WhatsApp','Состояние · '+(server.calls?'включено':'выключено')+
      '\nДемо · пакет calls-4 подготовлен.\nWG / AWG, OpenVPN UDP с DCO и VLESS.',[
      [action,()=>confirm(action+' звонки WhatsApp?',
        'Возможен разрыв подключений. Выберите время с минимальной нагрузкой.\n'+
        'Ключи, ссылки, маршруты и режим DCO сохранятся. Обработка действует только для разрешённых ретрансляторов внутри туннеля. '+
        'Звонки не гарантированы. При ошибке AZ Hub попытается вернуть прежнее состояние.',
        ()=>{server.calls=!server.calls;record('Звонки WhatsApp · '+(server.calls?'включены':'выключены'));calls()},calls)],
      ['Обновить статус',calls]
    ],exit);
  }
  function contact(){
    const value=server.support?'https://demo.invalid/az-hub/support':'не задан';
    const next=server.support?'не задан':'https://demo.invalid/az-hub/support';
    show('Поддержка','Контакт на странице · '+value+'\nДемо · адрес вымышленный.',[
      [server.support?'Удалить':'Задать ссылку',()=>confirm('Поддержка','Сейчас · '+value+'\nБудет · '+next+
        '\nИзменение коснётся всех страниц. Обращения через /my сохранятся.',()=>{
          server.support=!server.support;record('Контакт поддержки · изменён');contact();
        },contact)]
    ],page);
  }
  function page(){
    show('Страница подключения','Общий контакт поддержки для всех клиентов.',[['Поддержка',contact]],exit);
  }
  function history(card=false){
    const title=card?'История изменений · Anna':'Журнал действий';
    const day=86400000;
    const rows=[...server.events.filter(event=>!card||event.card),
      {label:'Anna · изменена квота',time:Date.now()-60000},
      {label:'Anna · создана ссылка',time:Date.now()-2*day}];
    const stamp=e=>new Date(e.time).toISOString().slice(0,16).replace('T',' ');
    function ranges(){
      const options=[1,7,30].map(days=>[days===1?'Сегодня':days+' дней',()=>{
        const start=(Math.floor(Date.now()/day)-days+1)*day;
        const lines=rows.filter(e=>e.time>=start).map(e=>stamp(e)+','+e.label);
        info('Экспорт за период · CSV','Демо · фрагмент за выбранный период. Файл не создаётся.\n\nВремя UTC,Действие\n'+
          lines.slice(0,7).join('\n'),ranges);
      }]);
      show('Экспорт за период','Выберите период по UTC.',options,()=>history(card));
    }
    show(title,'Демо · время UTC\n'+rows.slice(0,7).map(e=>stamp(e)+' · '+e.label).join('\n'),[
      [bot?'📥 Экспорт за период':'Экспорт за период · CSV',ranges]
    ],exit);
  }
  return {doctor,services,calls,page,history};
}
