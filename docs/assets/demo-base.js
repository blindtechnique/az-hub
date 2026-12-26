// Local fixtures for the bot and the console. No account data, requests or real backup paths.
function createDemoBase(){
  const installed=new URLSearchParams(location.search).get('base')!=='adopt';
  const target='52666ec85665';
  const activation='Новые правила IPv6 вступят в силу при следующем запуске OpenVPN.';
  const warning='⚠️ Ручное обновление AntiZapret может нарушить маршрутизацию. Сохраните прежние подсети CLIENT IP и FAKE IP, DNS клиентов и настройки WARP.';
  const demo={
    installed,updated:false,reconnect:false,
    get origin(){
      return installed?'В примере AntiZapret установлен через AZ Hub.':'В примере базу приняли под управление через adopt. Списки обновляются штатно, без управления переподключением WARP.';
    },
    get mode(){return demo.reconnect?'вкл.':'выкл.'},
    get result(){
      return demo.updated?'AntiZapret · '+target+' · установлено. '+activation+'\nДемо · два зашифрованных архива проверены.':
        'AntiZapret · 9e3a6261e2b4 · установлено.';
    },
    plan(){
      const lines=['AntiZapret · '+target,'CLIENT IP / FAKE IP · стандартный / альтернативный',
        'MTU WARP · 1280','DNS · профилей WG/AWG 6 · внутренних адресов 3 · внешних 2'];
      if(demo.updated)lines.push('Проверенное обновление уже применено.');
      else{
        const files=['antizapret-tcp.conf','antizapret-udp.conf'];
        // This older AZ Hub installation already protects downloads, but lacks staged DNS loading.
        if(installed){
          lines.push('Защита DNS · проверка и поэтапная загрузка правил без перезапуска Knot Resolver.');
          files.unshift('parse.sh');
        }
        lines.push('Файлы · '+files.join(', '),'Сначала проверим два зашифрованных архива. Клиенты и настройки сохранятся.',
          'Списки продолжат обновляться. Код скриптов будет обновляться отдельно через AZ Hub.',
          'Без перезапуска туннелей. '+activation);
      }
      return [...lines,warning];
    }
  };
  return demo;
}
