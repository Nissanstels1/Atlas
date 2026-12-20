'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

var api = {
    status: rpc.declare({ object: 'atlas', method: 'status', params:['revision','view'], expect: {} }),
    saveSubscription: rpc.declare({ object: 'atlas', method: 'save_subscription', params: ['id', 'name', 'url', 'enabled', 'headers', 'clear_headers'], expect: {} }),
    saveSubscriptionFilters: rpc.declare({ object: 'atlas', method: 'save_subscription_filters', params: ['id', 'countries', 'exclude_names'], expect: {} }),
    importProfiles: rpc.declare({ object: 'atlas', method: 'import_profiles', params: ['name', 'content', 'id'], expect: {} }),
    importSubscriptions: rpc.declare({ object: 'atlas', method: 'import_subscriptions', params: ['items'], expect: {} }),
    exportBackup: rpc.declare({ object: 'atlas', method: 'export_backup', expect: {} }),
    restoreBackup: rpc.declare({ object: 'atlas', method: 'restore_backup', params: ['content'], expect: {} }),
    insights:rpc.declare({object:'atlas',method:'insights',params:['kind','key'],expect:{}}),
    diagnosticReport: rpc.declare({ object: 'atlas', method: 'diagnostic_report', expect: {} }),
    getProfiles: rpc.declare({ object: 'atlas', method: 'get_profiles', params: ['id'], expect: {} }),
    sectionDetails: rpc.declare({ object: 'atlas', method: 'section_details', params: ['id'], expect: {} }),
    deleteSubscription: rpc.declare({ object: 'atlas', method: 'delete_subscription', params: ['id'], expect: {} }),
    saveSettings: rpc.declare({ object: 'atlas', method: 'save_settings', params: ['settings'], expect: {} }),
    importRules: rpc.declare({ object: 'atlas', method: 'import_rules', params: ['content', 'target'], expect: {} }),
    action: rpc.declare({ object: 'atlas', method: 'action', params: ['operation', 'id'], expect: {} }),
    dashboardAccess: rpc.declare({object:'atlas',method:'dashboard_access',expect:{}}),
    sectionDashboard: rpc.declare({ object: 'atlas', method: 'section_dashboard', expect: {} }),
    sectionSelect: rpc.declare({ object: 'atlas', method: 'section_select', params: ['id','group','member'], expect: {} }),
    monitor: rpc.declare({ object: 'atlas', method: 'monitor', expect: {} }),
    connectionRule: rpc.declare({object:'atlas',method:'connection_rule',params:['operation','section','id','target'],expect:{}}),
    adaptiveRule: rpc.declare({object:'atlas',method:'adaptive_rule',params:['operation','host'],expect:{}}),
    adaptiveSettings: rpc.declare({object:'atlas',method:'adaptive_settings',params:['enabled','section','limit'],expect:{}}),
    adaptiveList: rpc.declare({object:'atlas',method:'adaptive_list',expect:{}}),
    configPreview: rpc.declare({object:'atlas',method:'config_preview',params:['validate'],expect:{}}),
    routeExplain: rpc.declare({object:'atlas',method:'route_explain',params:['query'],expect:{}}),
    sectionClone: rpc.declare({object:'atlas',method:'section_clone',params:['id','name'],expect:{}}),
    setAutostart: rpc.declare({object:'atlas',method:'set_autostart',params:['enabled'],expect:{}}),
    serviceLogs: rpc.declare({object:'atlas',method:'service_logs',expect:{}}),
    securityCompare: rpc.declare({object:'atlas',method:'security_compare',params:['observations'],expect:{}}),
    nftDiagnostics: rpc.declare({object:'atlas',method:'nft_diagnostics',expect:{}})
};

function atlasElement(tag, attrs, children) {
    var attributes = Object.assign({}, attrs || {});
    // LuCI serializes false as an attribute value; HTML boolean attributes
    // remain enabled whenever present, even when their value is "false".
    ['disabled', 'checked', 'selected', 'readonly', 'multiple', 'required', 'autofocus', 'hidden', 'open'].forEach(function(key) {
        if (attributes[key] === false) delete attributes[key];
    });
    // LuCI E() accepts a flat child list. Nested arrays otherwise become
    // literal "[object HTMLDivElement]" text and their controls disappear.
    var flattened=[];
    function append(child){if(Array.isArray(child))child.forEach(append);else if(child!=null)flattened.push(child);}
    append(children);
    return E(tag, attributes, flattened);
}
function node(tag, cls, children, attrs) {
    if(tag==='textarea')cls=(cls || '')+' at-auto-grow';
    var element=atlasElement(tag, Object.assign({ 'class': cls || '' }, attrs || {}), children);
    if(tag==='textarea'){
        element.addEventListener('input',function(){atlasResizeTextArea(element);});
        if(typeof requestAnimationFrame==='function')requestAnimationFrame(function(){atlasResizeTextArea(element);});
    }
    if(tag==='table' && cls==='at-table') {
        var headings=Array.from(element.querySelectorAll('thead th')).map(function(x){return x.textContent;});
        Array.from(element.querySelectorAll('tbody tr')).forEach(function(row){Array.from(row.children).forEach(function(cell,i){cell.setAttribute('data-label',headings[i] || '');});});
    }
    if(tag==='label' && cls==='at-checkbox') {
        var title=element.textContent;
        var control=Array.from(element.children || []).find(function(x){return (x.tagName || x.tag || '').toLowerCase()==='input';});
        var help=atlasHelpBox(title,null,control);
        // Keep interactive disclosures outside labels: opening help must not
        // accidentally toggle the checkbox, and help needs its own full row.
        return atlasElement('div',{'class':'at-checkbox-field'},[element,help]);
    }
    return element;
}
function atlasResizeTextArea(element){
    if(!element.isConnected || !element.style)return;
    element.style.height='auto';
    element.style.height=(element.scrollHeight+2)+'px';
}
if(typeof window!=='undefined' && window.addEventListener)window.addEventListener('resize',function(){
    document.querySelectorAll('.atlas textarea.at-auto-grow,.at-modal textarea.at-auto-grow').forEach(atlasResizeTextArea);
});
function atlasLinkInput(cls,value,placeholder){
    return node('textarea','at-input at-link-input '+(cls || ''),label(value || ''),{rows:1,autocomplete:'off',autocapitalize:'off',spellcheck:'false',placeholder:placeholder || ''});
}
function atlasAdblockMatch(item,preset) {
    return item.policy==='dnsblock' && !item.section && !item.interface && (item.adblock_preset===preset.key || item.url===preset.url);
}
function categoryAdsStatsText(data) {
    var item=((data.settings || {}).remote_lists || []).find(function(x){return x.name==='Реклама: category-ads-all' && x.policy==='dnsblock' && x.format==='srs' && !x.section;});
    var stat=item && (data.srs_stats || {})[item.id];
    return stat ? 'В скачанном списке: доменные записи — '+stat.domains+' · шаблоны — '+stat.patterns+'. Записи могут включать поддомены.' : item && item.srs_cached ? 'Количество записей вычисляется или недоступно.' : 'Количество записей появится после загрузки списка.';
}
function atlasRouteName(tag,data) {
    var labels={direct:'Напрямую','policy-block':'Заблокировано',proxy:'Общий прокси',auto:'Общий автовыбор'};
    if(labels[tag])return labels[tag];
    var profile=(data.nodes || []).find(function(n){return n.key===tag;});
    if(profile)return profile.name;
    var pool=(data.subscriptions || []).find(function(s){return tag==='pool_'+s.id || tag==='auto_'+s.id;});
    if(pool)return (tag.indexOf('auto_')===0 ? 'Автовыбор: ' : 'Подписка: ')+pool.name;
    var section=(data.settings.sections || []).find(function(s){return tag.indexOf('section_'+s.id+'_')===0;});
    if(section){var member=(data.nodes || []).find(function(n){return tag==='section_'+section.id+'_'+n.key;});return member ? member.name+' · '+section.name : 'Секция: '+section.name;}
    return tag;
}
function atlasRouteChain(tags,data) {
    return (tags || []).map(function(tag){return atlasRouteName(tag,data);}).filter(function(name,index,names){return !index || name!==names[index-1];}).join(' → ') || 'неизвестно';
}
function atlasActiveProfiles(data,sections) {
    var active=Object.create(null),runtime=data.runtime || {};
    if(runtime.available===false)return active;
    function use(key,section,source){if(!active[key])active[key]={sections:[],sources:[]};var list=section ? active[key].sections : active[key].sources;var name=section || source;if(name && list.indexOf(name)<0)list.push(name);}
    if(runtime.selected)use(runtime.selected,'','Общий профиль');
    (runtime.groups || []).forEach(function(g){if(g.selected){var sub=(data.subscriptions || []).find(function(x){return g.group==='pool_'+x.id;});use(g.selected,'',sub ? 'Пул: '+sub.name : 'Общий пул подписки');}});
    (sections || []).forEach(function(section){
        var groups=section.groups || [],byTag=Object.create(null);
        groups.forEach(function(g){byTag[g.tag]=g;});
        var root=groups.find(function(g){return g.type==='selector';}) || groups[0];
        var tag=root && root.selected,seen=Object.create(null);
        while(tag && byTag[tag] && !seen[tag]){seen[tag]=true;tag=byTag[tag].selected;}
        if(!tag || byTag[tag])return;
        var prefix='section_'+section.id+'_';
        if(tag.indexOf(prefix)===0)tag=tag.slice(prefix.length);
        if((data.nodes || []).some(function(n){return n.key===tag;}))use(tag,section.name || 'Секция');
    });
    return active;
}
function atlasMergeSectionLists(lists,overrides) {
    var original=lists || [],owners=Object.create(null),result=[];
    Object.keys(overrides || {}).forEach(function(id){owners[id]={rows:overrides[id],ids:Object.create(null),updated:Object.create(null),added:[],last:-1};});
    original.forEach(function(item,index){
        if(!Object.prototype.hasOwnProperty.call(owners,item.section))return;
        var owner=owners[item.section];owner.last=index;if(item.id)owner.ids[item.id]=true;
    });
    Object.keys(owners).forEach(function(id){
        var owner=owners[id];
        owner.rows.forEach(function(item){if(item.id && owner.ids[item.id])owner.updated[item.id]=item;else owner.added.push(item);});
    });
    function append(item){result.push(Object.assign({},item));}
    original.forEach(function(item,index){
        if(!Object.prototype.hasOwnProperty.call(owners,item.section)){append(item);return;}
        var owner=owners[item.section];
        // Editing a source replaces it in place: moving a broad list ahead of
        // a specific site list would change routing even after a name edit.
        if(item.id && Object.prototype.hasOwnProperty.call(owner.updated,item.id))append(owner.updated[item.id]);
        if(index===owner.last)owner.added.forEach(append);
    });
    Object.keys(owners).forEach(function(id){if(owners[id].last<0)owners[id].rows.forEach(append);});
    return result;
}
function atlasSectionChoice(section,data,staged) {
    var settings=data.settings || {},choices=settings.section_choices || {},prefix='section_'+section.id+'_';
    var oldTag=Array.isArray(section.pools) || !section.name ? '' : section.pool ? 'pool_'+section.pool : 'proxy';
    var choice=staged || choices[prefix+'control'] || choices[oldTag] || (oldTag==='proxy' ? settings.selected : 'auto') || 'auto';
    if(choice==='auto' || /^auto_/.test(choice) || choice===prefix+'auto')return 'auto';
    return choice.indexOf(prefix)===0 ? choice.slice(prefix.length) : choice;
}
function atlasSectionConnection(section,data,staged) {
    if(section.policy!=='proxy')return '';
    if(section.outbound_config_set || (section.outbound_config || []).length)return 'Свой JSON выход';
    var choice=atlasSectionChoice(section,data,staged),profile=(data.nodes || []).find(function(n){return n.key===choice;});
    var source='Общий пул';
    if(Array.isArray(section.pools))source=section.pools.length ? 'Подписок: '+section.pools.length : 'Все подписки';
    else if(section.pool){var subscription=(data.subscriptions || []).find(function(s){return s.id===section.pool;});source=subscription ? subscription.name : 'Подписка недоступна';}
    return (choice==='auto' ? 'Автовыбор' : 'Закреплён: '+(profile ? profile.name : 'сохранённый профиль'))+' · '+source;
}

function atlasConnectionRules(data) {
    var result=[];
    ((data.settings || {}).sections || []).forEach(function(section){(section.connection_rules || []).forEach(function(rule){result.push({section:section,rule:rule});});});
    return result;
}
function atlasConnectionRuleMatches(rule,connection) {
    var host=String(connection.host || '').toLowerCase(),ip=String(connection.destination || '').toLowerCase();
    return (rule.domains || []).some(function(d){return host===d || host.endsWith('.'+d);}) || (rule.cidrs || []).some(function(c){return c.replace(/\/(32|128)$/,'').toLowerCase()===ip;});
}

function label(t) { return document.createTextNode(String(t)); }
function pill(t, cls) { return node('span', 'at-pill ' + (cls || ''), label(t)); }
function date(t) { return t ? new Date(t * 1000).toLocaleString('ru-RU') : 'Ещё не обновлялась'; }
function liveDate(t) { return t ? new Date(t).toLocaleString('ru-RU') : 'Нет замера'; }
function liveMeasurementFresh(measurement, interval) {
    var stamp=Date.parse(measurement && measurement.checked_at),age=(Date.now()-stamp)/1000;
    return Number.isFinite(stamp) && age>=-60 && age<=Math.max(180,(Number(interval)||60)*3);
}
function atlasProfileHealth(data) {
    var runtime=data.runtime || {},nodes=data.nodes || [],measurements=runtime.measurements || {};
    var counts={passed:0,failed:0,stale:0,missing:0,excluded:0};
    nodes.forEach(function(n){
        if(n.eligible===false){counts.excluded++;return;}
        var live=measurements[n.key];
        if(!live){counts.missing++;return;}
        if(!liveMeasurementFresh(live,(data.settings || {}).auto_interval_seconds)){counts.stale++;return;}
        if(live.ok && Number(live.latency_ms)>0)counts.passed++;else counts.failed++;
    });
    if(!data.running)counts.summary='Автопроверка: Atlas остановлен';
    else if(!runtime.available)counts.summary='Автопроверка: нет данных от движка';
    else {
        var parts=[];
        if(counts.passed)parts.push('отвечают '+counts.passed);
        if(counts.failed)parts.push('не ответили '+counts.failed);
        if(counts.stale)parts.push('устаревших замеров '+counts.stale);
        if(counts.missing)parts.push('без замера '+counts.missing);
        if(counts.excluded)parts.push('исключены фильтром '+counts.excluded);
        counts.summary='Автопроверка: '+(parts.length ? parts.join(' · ') : 'нет профилей');
    }
    return counts;
}
function bytes(n) {
    n = Number(n || 0);
    return n >= 1073741824 ? (n / 1073741824).toFixed(1) + ' ГиБ' : (n / 1048576).toFixed(1) + ' МиБ';
}
function result(promise) {
    return promise.then(function(r) { if (!r || !r.ok) throw new Error(r && r.error || 'Нет ответа от Atlas'); return r; });
}
function error(e) { ui.addNotification(null, node('p', '', label(e.message || String(e))), 'error'); }
function lines(value) { return value.split(/[\n,]+/).map(function(s) { return s.trim(); }).filter(Boolean); }

function atlasDisclosures(root) {
    var occurrences={};
    return Array.from(root.querySelectorAll('details')).map(function(element){
        var summary=Array.from(element.children || []).find(function(child){return (child.tagName || child.tag || '').toLowerCase()==='summary';});
        var name=summary ? (summary.getAttribute ? summary.getAttribute('aria-label') : (summary.attributes || {})['aria-label']) || summary.textContent : '';
        var occurrence=occurrences[name] || 0;occurrences[name]=occurrence+1;
        return {key:name+'#'+occurrence,element:element};
    });
}

function atlasCommunityLists() {
    // All three pickers use the same verified allow-domains SRS catalogue.
    return [['youtube','YouTube'],['hdrezka','HDRezka'],['discord','Discord'],['telegram','Telegram'],
        ['google_ai','Google AI'],['google_meet','Google Meet'],['google_play','Google Play'],['meta','Meta'],
        ['twitter','Twitter / X'],['tiktok','TikTok'],['roblox','Roblox'],
        ['russia_inside','Россия: блокировки внутри страны'],['russia_outside','Россия: доступ из-за границы'],['ukraine_inside','Украина: блокировки внутри страны'],
        ['geoblock','Геоблокировки'],['block','Заблокированные ресурсы'],['news','Новости'],['anime','Аниме'],['porn','Сайты для взрослых'],
        ['hodca','Облачные платформы HODCA'],['cloudflare','Cloudflare'],['cloudfront','CloudFront'],['digitalocean','DigitalOcean'],['hetzner','Hetzner'],['ovh','OVH']];
}

function atlasSelectableLists(settings) {
    return atlasCommunityLists().concat((settings.list_catalogue || []).map(function(x){return ['my_'+x.id,'Мой список: '+x.name,x];}));
}

function atlasHelp(title,hint) {
    // Each switch explains its actual enabled/disabled behavior; never infer
    // that disabling an unrelated setting sends traffic directly.
    var entries=[
        [/^Как добавить свой список$/,'Ссылка — Atlas берёт файл из интернета или с роутера. Свой текст — вы сами вводите домены или IP. Источник появится в Моих списках после сохранения библиотеки. Само сохранение ещё не меняет маршруты.','','','Один источник можно добавлять в разные секции.'],
        [/^Домены или IP моего списка$/,'Содержимое вашего собственного списка. Введите домены или IP по одному на строку и выберите формат. После сохранения источник можно использовать в мастере и секциях.','','','example.org для домена; 203.0.113.0/24 для сети.'],
        [/^Списки сообщества и мои списки$/,'Выбирает готовый общественный список или ваш сохранённый источник. Кнопка добавления назначает его этой секции. В другой секции тот же источник может использовать другое подключение.','','','Мои видео → секция Видео → её серверы.'],
        [/^Сайты всегда напрямую$/,'Общее исключение для всех секций: эти сайты идут через интернет провайдера, без прокси и VPN секций. Сайт увидит ваш IP провайдера. Если убрать домен, его маршрут снова определяют секции и основной режим. Поддомены включаются.','','','bank.example включает www.bank.example.'],
        [/^IP и сети всегда напрямую$/,'Общее исключение по адресу назначения. Соединения с этими IP обходят прокси и VPN секций. Если убрать адрес, снова действуют обычные правила. Это IP сайтов и серверов, а не ваших домашних устройств.','','','203.0.113.5 или 203.0.113.0/24.'],
        [/^Устройства всегда напрямую$/,'Выводит домашнее устройство из всех прокси-секций. Его интернет-соединения идут напрямую, и сайты видят ваш IP провайдера. Если убрать устройство, оно снова обслуживается обычными секциями. Общая защита от прямого выхода не отключается этим полем.','','','192.0.2.25 — IP устройства в вашей домашней сети.'],
        [/^Старые .* общего прокси$/,'Сохранённое общее правило без своей секции. При совпадении используется общий прокси, если раньше не подошло правило секции или исключение. Если убрать запись, снова действуют остальные правила. Для новых маршрутов проще создать секцию.','','','Старые правила сохранены для совместимости.'],
        [/^Готовый список для всех секций$/,'Выбирает готовый набор сайтов, чтобы не перечислять их вручную. Он будет общим исключением или блокировкой — в зависимости от выбранного действия. Сначала выберите список, затем нажмите «Добавить список в общие правила». Один выбор в меню ничего не меняет.','','','Готовый список Telegram содержит связанные с сервисом домены.'],
        [/^Что делать с сайтами списка$/,'«Всегда напрямую» — все адреса этого списка обходят прокси-секции. «Блокировать» — доступ запрещается по правилам списка; блокировка доменов через DNS требует DNS Atlas. Выбор применяется к списку, который вы добавите следующей кнопкой.','','','Чтобы один список работал через сервер конкретной секции, добавьте его внутри этой секции.'],
        [/^(Группа|Секция) включена$/,'Включает правила этой секции: её сайты, списки и устройства будут использовать выбранное подключение.','Секция участвует в выборе маршрута. Если для неё выбран прокси, её трафик идёт через прокси.','Секция пропускается. Трафик проверяется по другим правилам. Если они не подходят, в режиме «По правилам» он идёт напрямую: сайт увидит ваш IP провайдера.','Секция «Видео» может отправлять YouTube через прокси, а остальные сайты оставить напрямую.'],
        [/^Использовать список$/,'Добавляет сайты или IP из этого списка к правилам секции.','Адреса из списка используют подключение секции после обновления и применения.','Список хранится, но его правила не действуют. При отсутствии другого подходящего правила в режиме «По правилам» эти сайты идут напрямую и видят ваш IP провайдера.','Отключите список, чтобы временно не использовать его, не удаляя адрес файла.'],
        [/^Использовать подписку$/,'Разрешает Atlas брать серверы из этой подписки.','Её профили доступны для выбора, а подписка обновляется по расписанию.','Подписка остаётся сохранённой, но её серверы не используются после применения. Если других рабочих серверов нет, прокси-секция не сможет открыть сайты.','Можно отключить старую подписку, сохранив её на будущее.'],
        [/^Как направлять трафик$|^Действие$|^Действие для правил$|^Маршрут каталога$/,'Выбирает, как будут открываться адреса, подходящие под это правило. «Прокси» — через выбранный сервер, сайт видит его IP. «Напрямую» — через интернет провайдера, сайт видит ваш IP провайдера. «Блокировать» — не открывать. «Исключение» — прямой доступ раньше остальных правил. «VPN-интерфейс» — через уже настроенное VPN-подключение.','','','Прокси скрывает ваш IP от сайта, но провайдер всё равно видит подключение к прокси-серверу.'],
        [/^Способ выбора сервера$|^Выбор сервера$|^Режим и профиль секции$/,'Выбирает, кто будет менять сервер. «Автоматически» — Atlas проверяет разрешённые профили и подбирает подходящий; при отказе ищет другой рабочий. «Один профиль» — всегда использует выбранный сервер, без автоматической замены. Если рабочих кандидатов нет, прокси-секция не переходит напрямую.','','','Автовыбор из нескольких серверов даёт запасной вариант, но смена сервера может прервать звонок или скачивание.'],
        [/^Профиль$|^Профиль этой секции$|Профиль для ручного/,'Закрепляет один сервер за секцией при ручном выборе. Если он перестанет работать, Atlas не заменит его автоматически. Чтобы программа сама выбирала рабочий сервер, выберите автоматический режим.','','','Для разных сайтов можно создать секции с разными профилями.'],
        [/^Подписки с профилями$|^Источник профилей$/,'Выбирает, откуда брать серверы для секции. «Все» — из всех включённых источников. «Несколько подписок» — только из отмеченных. «Добавить» — из новой ссылки. Общие фильтры, например исключение LTE, продолжают действовать. Сайты задаются ниже и не зависят от названия подписки.','','','Подписка даёт серверы; список доменов определяет, какие сайты через них открывать.'],
        [/^Полностью маршрутизированные IP-адреса$/,'Направляет интернет-соединения указанных домашних устройств через эту секцию, даже если сайты не перечислены в её списках. Пустое поле не добавляет маршрут для устройства целиком: действуют обычные правила сайтов. Локальная сеть и приоритетные исключения остаются доступными напрямую.','','','192.0.2.25 — одно устройство; 192.0.2.0/24 — вся домашняя подсеть.'],
        [/Fail-closed|Блокировать защищаемый трафик при отказе Atlas/,'Не даёт домашним устройствам выйти в интернет напрямую при отказе Atlas.','Прямой выход из домашней сети в интернет заблокирован. При сбое интернет может пропасть, чтобы сайт не увидел ваш IP провайдера. Доступ к роутеру сохраняется.','Этой блокировки нет. Прямой доступ возможен по настройкам маршрутов; при таком доступе сайт увидит ваш IP провайдера.','Это защита IP ценой доступности интернета при сбое.'],
        [/^Автоматически направлять DNS dnsmasq в Atlas$/,'Передаёт запросы устройств к DNS роутера в Atlas. DNS узнаёт IP по имени сайта, например youtube.com.','Для устройств с DNS роутера Atlas обрабатывает имена сайтов и применяет свой DNS-фильтр.','Роутер использует прежний DNS. Доменные правила и блокировка рекламы могут перестать действовать; выбранный DNS-сервис может видеть запрашиваемые имена.','Собственный защищённый DNS браузера может обходить DNS роутера.'],
        [/^Использовать FakeIP/,'Помогает Atlas узнавать имя сайта при выборе секции: вместо настоящего адреса сайт временно получает служебный IP.','Atlas связывает служебный IP с именем сайта и использует доменные правила.','Выдаются настоящие IP сайтов. Это может помочь несовместимому приложению, но сайты с одним общим IP сложнее различать.','FakeIP сам по себе не скрывает внешний IP; его определяет выбранный маршрут.'],
        [/^Весь внешний трафик/,'Меняет основной маршрут для сайтов, которые не попали в отдельные правила.','Остальной внешний трафик идёт через общий прокси; прямые исключения сохраняются.','Прокси используется по отдельным правилам. Остальные сайты идут напрямую и видят ваш IP провайдера.','Если нужен прокси только для YouTube, используйте секцию и оставьте этот пункт выключенным.'],
        [/^Режим маршрутизации$/,'«По правилам» — через прокси идут только выбранные сайты и устройства; остальные идут напрямую и видят ваш IP провайдера. «Весь трафик» — основной маршрут через общий прокси, кроме прямых исключений.','','','Отдельные секции могут задавать свой маршрут в обоих режимах.'],
        [/групп.*поряд|поряд.*групп/i,'Определяет, в каком порядке Atlas ищет подходящее правило.','Каждая секция проверяется вместе со своими списками, сверху вниз. Первое совпадение выбирает маршрут.','Сохраняется прежняя схема: сначала отдельные правила секций, затем списки. Прямые исключения и блокировки сохраняют приоритет.','Узкую секцию для одного сайта поставьте выше общей секции.'],
        [/^Блокировать известные DoH/,'Мешает приложениям обходить DNS роутера через известные внешние службы защищённого DNS.','Известные службы блокируются. Это помогает DNS-фильтру рекламы, но приложение с принудительным внешним DNS может перестать открывать сайты.','Приложения могут обращаться к таким службам и обходить DNS-фильтр Atlas.','Это не блокирует все возможные службы DNS.'],
        [/^Блокировать QUIC/,'Отключает один из способов передачи видео и сайтов: QUIC через UDP-порт 443.','Совместимые приложения пробуют обычное TCP-соединение. Это может помочь прокси, который плохо передаёт UDP.','QUIC не блокируется этим пунктом. Приложения используют его, если сервер и сеть поддерживают.','Если видео и сайты работают нормально, включать блокировку не требуется.'],
        [/^Направлять NTP/,'Выбирает маршрут для синхронизации часов роутера и устройств.','Запросы времени идут напрямую. Сервер времени видит внешний IP вашего подключения.','Запросы времени следуют обычным правилам маршрутизации.','Неверные часы могут мешать защищённым HTTPS-соединениям.'],
        [/^Разрывать текущие/,'Определяет, что делать с уже открытыми соединениями при смене сервера.','Старые соединения закрываются, новые идут через выбранный сервер. Видео, звонок или скачивание могут прерваться.','Старые соединения могут работать через прежний сервер до завершения; новые используют выбранный сервер.','Выключенный пункт помогает избежать лишних обрывов при переключении.'],
        [/Загружать.*списки.*прокси/i,'Выбирает, как скачивать внешние списки сайтов и IP.','Списки скачиваются через выбранный прокси. При его отказе обновление не идёт напрямую; предыдущая рабочая копия сохраняется.','Списки скачиваются напрямую. Их сервер видит внешний IP вашего подключения.','Это меняет загрузку списков, а не маршрут перечисленных в них сайтов.'],
        [/^Для фильтров стран/,'Уточняет, можно ли доверять стране, указанной в названии профиля.','Для фильтра нужна проверенная страна выходного IP. Непроверенные профили могут быть исключены.','Допускается страна из названия профиля; название может быть неточным.','Страна в названии DE не гарантирует выход из Германии.'],
        [/^Дополнительно проверить WebRTC/,'Проверяет, какой адрес браузер сообщает при интернет-звонках через WebRTC.','При запуске проверки браузер отправит запрос серверу stun.l.google.com, который увидит адрес этого запроса.','Этот дополнительный запрос не выполняется; адрес WebRTC останется непроверенным.','Переключатель запускает диагностику, а не защиту. Камера и микрофон не нужны.'],
        [/^Включить YACD$/,'Открывает дополнительную панель просмотра соединений.','Панель доступна по настроенному адресу роутера.','Дополнительная панель недоступна; Atlas продолжает направлять трафик.','Для обычной настройки достаточно интерфейса Atlas.'],
        [/^Отдельный HTTP|^Включить listener/,'Даёт приложению отдельный адрес HTTP/SOCKS-прокси на роутере.','После применения открывается настроенный порт. Приложение использует его, только если этот адрес указан в настройках самого приложения.','Дополнительный порт не открывается. Обычные правила устройств продолжают работать.','Можно настроить отдельный прокси в браузере, не меняя маршрут других приложений.'],
        [/^Разрешить адрес WAN/,'Разрешает указать для прокси или панели адрес вне обычной домашней сети.','Разрешён такой адрес, но фактический доступ зависит от адреса, пароля и межсетевого экрана. Панель или прокси могут стать доступны другим сетям.','Остаётся ограничение на безопасные локальные адреса.','Для домашнего использования оставьте выключенным.'],
        [/Доступ к частным адресам|URL списка из локальной|Скачивать список из локальной/,'Разрешает скачивать список с сервера внутри вашей локальной сети.','Atlas может загрузить список с частного адреса. Содержимое этого списка будет влиять на маршрутизацию.','Скачивание с таких адресов запрещено; обычные публичные списки доступны.','Нужно только для собственного доверенного сервера, например 192.0.2.10.'],
        [/символьн.*ссыл|Следовать ссылкам/,'Разрешает читать локальный список, если вместо файла указана ссылка на другой файл.','Atlas может открыть файл, на который ведёт ссылка.','Такие ссылки отклоняются; обычные файлы можно использовать.','Если список находится прямо в файле, этот пункт не нужен.'],
        [/^Перезапускать sing-box/,'Помогает восстановить Atlas после возвращения сетевого подключения.','После восстановления выбранной сети движок перезапускается. Уже открытые соединения могут прерваться.','Возвращение этой сети само по себе не вызывает перезапуск. Защита запуска продолжает работать отдельно.','Нужно, если после обрыва сети помогает только ручной перезапуск.'],
        [/^UDP over TCP|^UDP-over-TCP/,'Передаёт UDP-данные внутри TCP-соединения для серверов SOCKS или Shadowsocks с такой поддержкой.','Используется выбранная версия этого способа. Если сервер её не поддерживает, UDP-приложения могут перестать работать.','Используется обычная передача UDP, если она поддерживается профилем.','Включайте только для сервера, где провайдер подтвердил такую поддержку.'],
        [/^Повторно разрешать реальные IP|^Разрешение реального IP$/,'Помогает проверить правила по настоящим IP сайтов при использовании FakeIP.','Atlas дополнительно узнаёт настоящий IP. Это добавляет DNS-запрос и небольшую задержку.','Дополнительного запроса нет. Некоторые правила по настоящим IP при FakeIP могут не совпасть.','Для обычных правил по именам сайтов эта настройка не нужна.'],
        [/HaGeZi|Peter Lowe/,'Блокирует рекламные и отслеживающие домены из этого списка через DNS Atlas.','Список участвует в блокировке после загрузки и применения.','Этот список не используется; другие включённые фильтры продолжают работать.','DNS-фильтр не может убрать рекламу, которая приходит с того же домена, что и само видео.'],
        [/^Удалить сохранённые заголовки$/,'Удаляет дополнительные данные, которые провайдер требует для скачивания подписки.','При сохранении старые заголовки будут удалены. Если провайдер требует их для доступа, обновление подписки перестанет работать.','Сохранённые заголовки остаются, даже если поле ввода пустое.','Используйте удаление, только если эти данные больше не нужны.'],
        [/^HTTP-заголовки/,'Дополнительные данные для доступа к подписке. Заполняйте по инструкции её провайдера. Пустое поле сохраняет прежние данные; отдельная отметка удаления их стирает.','','','Обычная подписка часто не требует заголовков.'],
        [/^Исключить по названию$/,'Убирает из автоматического выбора профили, в названиях которых есть указанные слова. Пустое поле никого не исключает по названию. Другие фильтры продолжают действовать.','','','LTE исключит профили с LTE в названии; несколько слов разделяйте запятыми.'],
        [/^Название содержит$/,'Оставляет для выбора только профили с указанными словами в названии. Пустое поле разрешает любые названия, с учётом других фильтров.','','','Example оставит профили, в названии которых есть Example.'],
        [/^Исключить страны$/,'Убирает профили указанных стран из выбора. Пустое поле не исключает страны. Код страны берётся из названия или проверенного выходного IP — в зависимости от настройки проверки страны.','','','RU исключает Россию.'],
        [/^Предпочесть страны$/,'Даёт приоритет профилям этих стран в указанном порядке. Если подходящего рабочего сервера там нет, можно выбрать сервер другой разрешённой страны. Пустое поле не задаёт приоритет стран.','','','EE, DE — сначала Эстония, затем Германия.'],
        [/^Страны$/,'Ограничивает выбор указанными странами. Пустое поле допускает все страны, кроме отдельно исключённых. Если после фильтров нет рабочих серверов, прокси-секция не сможет работать.','','','DE, NL — Германия и Нидерланды.'],
        [/^Протоколы$/,'Ограничивает выбор типами прокси. Пустое поле не исключает профили по типу. Неподдерживаемый роутером тип всё равно не сможет работать.','','','vless, trojan — использовать только эти два типа.'],
        [/^Критерий пинга$/,'Определяет, как сравнивать рабочие серверы. Минимальный пинг — меньшая задержка ответа; стабильный — меньше колебаний; максимальный — большая задержка. Пинг здесь измеряется запросом через прокси, а не обычной командой ping.','','','Для обычного автовыбора подходит минимальный пинг.'],
        [/^Минимальный пинг/,'Отбрасывает слишком маленькие измеренные задержки. 0 отключает нижний предел. Это не ускоряет серверы, а только ограничивает выбор.','','','100 означает не выбирать сервер с задержкой меньше 100 мс.'],
        [/^Максимальный пинг/,'Отбрасывает серверы с задержкой больше указанной. 0 отключает верхний предел. Если все серверы превышают предел, прокси-секция не переходит напрямую.','','','500 означает не выбирать сервер с задержкой больше 500 мс.'],
        [/Допустимая разница|Порог улучшения/,'Задаёт, насколько быстрее должен быть новый сервер, чтобы заменить работающий. Это разница между двумя задержками, а не максимальный разрешённый пинг. Если улучшение меньше или равно порогу, текущий сервер остаётся. При отказе текущего сервера порог не мешает выбрать рабочую замену.','','','Текущий сервер: 151 мс, новый: 73 мс. Улучшение 78 мс: при пороге 150 мс переключения не будет; при пороге 20 мс новый сервер подходит.'],
        [/^Проверять каждые|^Интервал, секунд$/,'Задаёт, как часто повторять автоматические проверки серверов. Меньшее число — больше проверочных запросов. Проверка может занять дольше интервала, если серверы не отвечают или их много.','','','60 — проверять примерно раз в минуту; это не скорость скачивания.'],
        [/^Обновлять подписки|^Проверять обновления/,'Задаёт интервал скачивания новых профилей и внешних списков, в часах. Это отдельное расписание: оно не меняет частоту проверки серверов. При ошибке загрузки сохраняется прежняя рабочая копия.','','','24 — обновлять примерно раз в сутки.'],
        [/^Активный пул профилей$/,'Ограничивает число профилей, которые загружаются в работающий движок, чтобы уменьшить расход памяти. Остальные остаются сохранёнными, но могут не участвовать в фоновой проверке.','','','512 — предел активных профилей, а не числа добавленных подписок.'],
        [/^Адрес файла для проверки$/,'Адрес небольшого HTTPS-файла для проверки передачи данных через сервер. Нужен только при включённой проверке скачивания. Ошибка этого адреса может исключить рабочий прокси из выбора.','','','Укажите доступный файл размером не менее 64 КиБ.'],
        [/^Проверка скачивания/,'Дополнительно проверяет, может ли сервер передать данные, а не только ответить на короткий запрос. «Выключено» убирает этот критерий; «Свой адрес» использует заданный файл; «Настройка движка» сохраняет его обычное поведение.','','','Проверяется передача 64 КиБ; это не полноценный тест скорости.'],
        [/^Адрес сайта для проверки$|^HTTPS URL проверки$|^HTTPS адрес для проверки пинга$/,'Сайт, к которому Atlas обращается через проверяемый профиль. Ответ нужен для оценки доступности и задержки. Если сам сайт недоступен или блокирует тесты, рабочий прокси может не пройти эту проверку. Укажите конечный HTTPS-адрес страницы.','','','https://www.youtube.com/ — проверка страницы; её успех не гарантирует воспроизведение видео.'],
        [/^Успешные HTTP ответы$/,'Определяет, какие ответы сайта считать успешной проверкой. 200 означает обычную страницу, 204 — успешный пустой ответ. Если сайт возвращает другой код, кандидат не проходит этот тест.','','','Для страницы обычно 200; для тестового generate_204 — 204.'],
        [/^Текст, который должен/,'Проверяет, есть ли указанная строка в начале ответа сайта. Это помогает отличить настоящую страницу от заглушки. Пустое поле не проверяет содержимое. Если сайт изменит текст, профиль может перестать проходить тест.','','','Для своей тестовой страницы можно использовать постоянную строку atlas-ok.'],
        [/^Готовый список сайтов$|^Каталог community lists$/,'Выбирает готовый набор доменов сервиса. Сначала выберите список, затем добавьте его в секцию и примените настройки. Один выбор в меню ещё не меняет маршруты.','','','Список YouTube добавляет связанные домены, которые трудно перечислить вручную.'],
        [/^Список пользовательских доменов$|^Домены$/,'Сайты, которые должна обслуживать эта секция. Введите только имена, без https:// и пути страницы. Поддомены включаются. Пустое поле не добавляет доменных правил; списки и IP секции продолжают действовать.','','','youtube.com включает www.youtube.com.'],
        [/^Домены-исключения$/,'Даёт указанным сайтам прямой доступ раньше прокси-правил. Эти сайты увидят ваш IP провайдера. Пустое поле не добавляет таких исключений.','','','Можно направить банковский сайт напрямую.'],
        [/^Исключить домены$/,'Пропускает указанные сайты при проверке этой секции. Затем применяются другие правила или основной маршрут; это не обязательно прямой доступ. Пустое поле не исключает сайты из секции.','','','Исключите сайт из общей секции, чтобы его могла обслужить следующая.'],
        [/^IP сети-исключения$/,'Направляет указанные IP и сети напрямую раньше прокси-правил. Внешний сервер по такому адресу увидит ваш IP провайдера. Пустое поле не добавляет прямых исключений.','','','Указывайте адрес или диапазон, например 203.0.113.0/24.'],
        [/^Исключить IP назначения|^Исключить устройства/,'Пропускает совпавший трафик в этой секции. Дальше действуют другие правила или основной маршрут. Пустое поле не добавляет исключений.','','','Исключение устройства не меняет правила других секций.'],
        [/^IP устройств/,'Ограничивает правило устройством, от которого пришёл запрос. При наличии доменов должны совпасть и устройство, и сайт. Пустое поле не ограничивает устройства. Для всех сайтов устройства используйте «Полностью маршрутизированные IP-адреса».','','','example.org и 192.0.2.25 — правило только для этого сайта на этом устройстве.'],
        [/^IP назначения|^IP сети$/,'Выбирает сайты или серверы по их IP, а не по имени. Можно указать один адрес или диапазон сети. Пустое поле не добавляет таких правил; доменные списки действуют отдельно.','','','203.0.113.5 — один адрес; 203.0.113.0/24 — диапазон.'],
        [/^Адрес списка или file:/,'Откуда взять файл с доменами или IP. HTTPS-адрес скачивается из интернета; file:/// указывает на уже существующий файл роутера. Содержимое используется в этой секции после обновления и применения.','','','https://example.org/domains.txt или file:///etc/atlas/domains.txt.'],
        [/^По одному адресу файла/,'Добавляет несколько файлов: один адрес на строку. Интернет-файлы обновляются по общему расписанию, локальные должны уже быть на роутере. Все их адреса используют подключение этой секции. Пустое поле ничего не добавляет.','','','Можно добавить два независимых списка в одну секцию.'],
        [/^Формат файла$/,'Говорит Atlas, как читать содержимое списка. domains — имена сайтов; cidrs — IP и сети; hosts — файл адресов и имён; adguard — доменные правила фильтра; json и srs — правила sing-box. auto пытается определить текстовый формат. Неверный формат может помешать загрузке.','','','domains.txt обычно читается как domains, cidr_ipv4.txt — как cidrs.'],
        [/^Секция для обновления$|^Подписка для обновления$/,'Выбирает серверы для скачивания внешних списков, когда включена загрузка через прокси. Выбор секции имеет приоритет над подпиской. Без отдельного выбора используется общий набор серверов. Маршрут сайтов из списка задаётся самой секцией.','','','Выберите рабочую секцию, если источник списка недоступен напрямую.'],
        [/^Максимальный размер файла/,'Не даёт скачивать слишком большой список и занимать лишнюю память. Файл больше указанного размера отклоняется; прежняя рабочая копия сохраняется. 0 снимает ограничение.','','','4 МиБ — предел одного файла, а не всех списков вместе.'],
        [/^DNS-провайдер$/,'Выбирает службу, которая узнаёт IP по имени сайта. Вариант с фильтром AdGuard DNS дополнительно блокирует рекламные домены. Эта служба видит ваши DNS-запросы; выбор DNS сам по себе не заменяет прокси.','','','Для настройки вручную используйте данные своего DNS-сервиса.'],
        [/^DNS resolver для доменов$/,'Назначает отдельный DNS-сервер для доменов секции. Пустое поле использует общий DNS Atlas. Этот выбор узнаёт адрес сайта, а подключение секции определяет, через какой сервер пойдёт трафик.','','','Обычно оставьте пустым, если нет требования использовать другой DNS.'],
        [/^Протокол.*DNS$/,'Выбирает способ обращения к DNS. UDP — обычный незашифрованный запрос; TLS или HTTPS — защищённое соединение с выбранным DNS-сервисом. Неподдерживаемый этим сервисом способ не будет работать.','','','Шифрование скрывает содержимое DNS-запроса в пути, но сам DNS-сервис его видит.'],
        [/^Адрес DNS$|^IP DNS сервера$/,'Адрес службы, которая узнаёт IP по имени сайта. Возьмите его из настроек выбранного DNS-провайдера. Ошибочный адрес может привести к тому, что сайты перестанут открываться.','','','1.1.1.1 — пример IPv4-адреса DNS.'],
        [/^Путь DoH$/,'Часть адреса защищённого DNS после имени сервера. Для большинства служб подходит /dns-query. Меняйте только если служба требует другой путь; ошибка помешает открытию сайтов.','','','Имя dns.example и путь /dns-query дают https://dns.example/dns-query.'],
        [/^TLS SNI|^TLS имя/,'Имя, по которому проверяется подлинность DNS- или прокси-сервера. Должно совпадать с данными провайдера. Неверное имя приводит к отказу соединения.','','','Для своего сервера используйте имя из инструкции его владельца.'],
        [/^DNS для приложений$/,'Настройка DNS, который используют приложения через подключение Atlas. Меняйте по данным выбранной службы; ошибочный DNS может помешать открытию сайтов.','','','Маршрут через прокси и выбор DNS — разные настройки.'],
        [/^TTL FakeIP/,'Срок, на который устройство может запомнить служебный IP сайта, в секундах. Более короткий срок чаще обновляет адреса, более длинный уменьшает DNS-запросы. Это не срок жизни прокси-соединения.','','','60 — устройство может запомнить ответ примерно на минуту.'],
        [/^Рабочая конфигурация$/,'Выбирает, где хранить текущую конфигурацию: в памяти роутера или на постоянном диске. Память очищается после перезагрузки, диск сохраняет файл. Доступность выбранного диска важна для запуска.','','','Внешний диск должен быть подключён и доступен после перезагрузки.'],
        [/^Кеш DNS\/FakeIP$/,'Выбирает место хранения запомненных DNS-ответов и служебных IP. Память уменьшает записи на диск, но очищается при перезагрузке. Постоянное хранилище сохраняет данные между загрузками.','','','Не удаляйте активный кеш: устройства могут ещё использовать выданные адреса.'],
        [/^Путь кеша$|^Внешний каталог/,'Папка или файл на роутере для выбранного способа хранения. Она должна быть доступна Atlas, в том числе после перезагрузки. Ошибочный путь может помешать сохранению или запуску.','','','Обычно оставьте установленный путь, если не переносите данные на другой диск.'],
        [/^Уровень журнала$/,'Определяет, сколько событий записывать в журнал. Error — ошибки; Warn — ошибки и предупреждения; Info — больше событий; Debug — подробности, в том числе посещаемые адреса. Это не улучшает скорость соединения.','','','Подробный Debug удобен на время поиска ошибки, но создаёт больше записей.'],
        [/^LAN или loopback IP$|^Частный LAN IP|^Адрес панели/,'Адрес роутера, на котором будет доступна панель или отдельный прокси. Домашний IP позволяет обращаться с устройств сети; 127.0.0.1 — только с самого роутера. Ошибка в адресе сделает этот вход недоступным.','','','192.0.2.1 — домашний адрес; 127.0.0.1 — только роутер.'],
        [/^Входные интерфейсы LAN$|^Входящие интерфейсы$/,'Ограничивает трафик указанными домашними сетями роутера. Указывайте существующие интерфейсы OpenWrt. Ошибка может исключить нужные устройства из правила.','','','br-lan — обычная домашняя сеть.'],
        [/^VPN интерфейс|^Исходящий VPN|^Сетевой интерфейс$/,'Направляет трафик через уже настроенное сетевое подключение. Atlas не создаёт VPN по имени: оно должно существовать и работать в OpenWrt. Ошибочное имя сделает маршрут недоступным.','','','wg0 — пример заранее настроенного WireGuard.'],
        [/^Логические интерфейсы OpenWrt$/,'Указывает сети OpenWrt, за восстановлением которых следить для выбранного автоматического перезапуска. Используется только при включённом перезапуске по сети.','','','wan — обычное подключение к провайдеру.'],
        [/^Задержка после подъёма WAN/,'Даёт сети время получить адрес перед автоматическим перезапуском Atlas. Значение указано в миллисекундах; используется только при включённом перезапуске после восстановления сети.','','','1000 — ждать одну секунду.'],
        [/^Порт$/,'Номер входа отдельного прокси или панели на роутере. Он должен быть свободен; другой сервис на том же адресе и порту помешает запуску этого входа.','','','В приложении укажите IP роутера и этот порт.'],
        [/^Порты/,'Ограничивает правило портами назначения. Пустое поле не ограничивает порты. Если указать 443, правило относится только к соединениям на этот порт, даже при совпадении сайта.','','','443 — обычно HTTPS; 10000-20000 — диапазон.'],
        [/^Транспорт/,'Ограничивает правило типом соединения: TCP, UDP или обоими. Пустое поле не ограничивает тип. Исключённый тип обрабатывается другими правилами.','','','UDP используется, например, для части игр и звонков.'],
        [/^Версия|^Распознанный протокол$/,'Версия или тип способа подключения. Значение должно поддерживаться сервером. Если провайдер не требует изменения, оставьте определённое Atlas значение.','','','Неподходящая версия может нарушить подключение.'],
        [/^Ссылка подписки или профиль$|^Ссылка подписки$/,'Источник серверов. Ссылка HTTPS позволяет получать обновления подписки; ссылка vless:// или другого поддерживаемого типа добавляет профиль с данными подключения. Без источника прокси-секция не получит серверы.','','','Несколько ссылок профилей можно вставить по одной на строку в поле импорта.'],
        [/^Профили или конфигурация$/,'Добавляет серверы из ссылок или файла конфигурации. Поддерживаются ссылки профилей, Base64, Clash YAML и sing-box JSON. Импорт сам по себе не заменяет маршруты существующих секций.','','','Вставьте vless:// ссылку, которую выдал провайдер.'],
        [/^Имя пользователя$|^Пароль$/,'Данные доступа к отдельному прокси или серверу. Они должны совпадать с данными другой стороны подключения. Пустое значение допустимо только там, где доступ без пароля разрешён.','','','Данные сохраняются на роутере и могут войти в резервную копию.'],
        [/^Название|^Новое название$/,'Имя для вашего удобства. Оно помогает различать секции, списки и подключения, но само по себе не задаёт маршрут.','','','Видео, Работа, Игры.'],
        [/^Секция на строку$|^Один список на строку/,'Дополнительный способ редактировать много записей текстом. Поля разделяются символом | в указанном порядке. Ошибка формата мешает сохранению. Для обычной настройки проще использовать секцию и её списки.','','','Если не нужен массовый ввод, этот раздел можно не открывать.'],
        [/^JSON|^Или вставьте JSON$|^Объект, список/,'Дополнительный формат для резервной копии или сложной настройки. Следуйте назначению этого поля: конфигурация прокси и резервная копия не взаимозаменяемы. Для обычного добавления секции JSON не нужен.','','','При восстановлении используется копия, ранее экспортированная Atlas.'],
        [/^Файл доменов/,'Загружает ваши домены и IP из выбранного файла в форму. Просмотрите результат, затем сохраните и примените правила. Один выбор файла ещё не меняет работающую сеть.','','','Текстовый файл может содержать по одному домену на строку.'],
        [/^Реклама, трекеры/,'Домены, которые нужно запретить глобально. После применения запросы к ним блокируются вместо прямого или прокси-доступа. Пустое поле не добавляет своих блокировок; другие фильтры продолжают действовать.','','','Блокировка нужного сайту домена может нарушить его работу.']
    ];
    var entry=entries.find(function(e){return e[0].test(title);});
    return {body:entry ? entry[1] : hint || '',enabled:entry ? entry[2] : '',disabled:entry ? entry[3] : '',example:entry ? entry[4] : ''};
}
function atlasHelpBox(title,hint,control) {
    var help=atlasHelp(title,hint);
    if(!help.body)return label('');
    var current=node('p','at-help-current'),alternative=node('p','at-help-alternative');
    function describe(){
        if(!control)return;
        var type=(control.type || (control.getAttribute && control.getAttribute('type')) || '').toLowerCase();
        if(type==='password'){current.textContent='Данные доступа скрыты.';return;}
        if(type==='checkbox'){
            current.textContent=(control.checked ? 'Сейчас в форме включено: ' : 'Сейчас в форме выключено: ')+(control.checked ? help.enabled : help.disabled);
            alternative.textContent=(control.checked ? 'Если выключить: ' : 'Если включить: ')+(control.checked ? help.disabled : help.enabled);
            if(!help.enabled || !help.disabled){current.textContent='Сейчас: '+(control.checked ? 'включено' : 'выключено');alternative.textContent='';}
            return;
        }
        var value=control.options && control.selectedIndex>=0 ? control.options[control.selectedIndex].textContent : String(control.value || '');
        var tag=(control.tagName || control.tag || '').toLowerCase();
        current.textContent=tag==='select' ? 'Сейчас выбрано: '+value : tag==='textarea' ? (value.trim() ? 'Записи добавлены.' : 'Поле пустое.') : type==='number' && value ? 'Сейчас установлено: '+value : value ? 'Поле заполнено.' : 'Поле пустое.';
    }
    describe();if(control && control.addEventListener){control.addEventListener('change',describe);control.addEventListener('input',describe);}
    return atlasElement('details',{'class':'at-help'},[atlasElement('summary',{'aria-label':'Пояснение: '+title},'Пояснение'),node('p','',label(help.body)),current,alternative,help.example ? node('p','at-help-example',label('Пример: '+help.example)) : label('')]);
}


function atlasVideoLink(input) {
    var u;
    try { u=new URL(String(input).trim()); } catch(e){return '';}
    if(u.protocol!=='https:'||u.port||u.username||u.password)return '';
    var id='';
    if(u.hostname==='youtu.be')id=u.pathname.slice(1);
    else if(['youtube.com','www.youtube.com','m.youtube.com','music.youtube.com'].indexOf(u.hostname)>=0){
        if(u.pathname==='/watch')id=u.searchParams.get('v');
        else id=(u.pathname.match(/^\/(?:shorts|embed|live)\/([\w-]{11})\/?$/)||[])[1];
    }
    return /^[\w-]{11}$/.test(id||'')?'https://www.youtube.com/watch?v='+id:'';
}
function ytRanking(batch) {
    var rows=(batch||{}).rows||{};
    return Object.keys(rows).filter(function(k){return Number.isFinite(rows[k].score);}).sort(function(a,b){return rows[b].score-rows[a].score;});
}
function ytTitle(self,k){
    var n=self.data.nodes.find(function(row){return row.key===k;});
    return n?n.name:'Профиль удалён';
}
function ytWatch(self){
    if(self.readonly || self.ytLoading || self.ytTimer)return;
    self.ytLoading=true;
    var active=self.ytBatch&&self.ytBatch.running;
    result(api.insights('yt-status',active&&!self.ytDraw?'brief':'')).then(function(reply){
        var b=reply.batch||{};
        if((!b.running||self.ytDraw)&&!b.rows&&b.uid)return result(api.insights('yt-status','')).then(function(v){return v.batch;});
        return b;
    }).then(function(b){
        self.ytBatch=b;
        var keys=ytRanking(b);
        if(self.ytDraw)self.ytDraw(b);
        if(b.running){
            self.ytTimer=setTimeout(function(){self.ytTimer=null;ytWatch(self);},self.ytDraw?2500:6000);
        } else {
            if(self.updateNodeTable)self.updateNodeTable();
            if(active)ui.addNotification(null,node('p','',label('YouTube · '+(b.reason==='done'?'Тест завершён':'Тест остановлен')+(keys.length?' · '+keys.slice(0,3).map(function(k,i){return (i+1)+'. '+ytTitle(self,k)+' · '+b.rows[k].rate+' Мбит/с';}).join(' / '):' · нет подтверждённых результатов'))));
        }
    }).catch(function(e){
        if(self.ytDraw)self.ytDraw({message:e.message});
        if(active)self.ytTimer=setTimeout(function(){self.ytTimer=null;ytWatch(self);},8000);
    }).finally(function(){self.ytLoading=false;});
}
var ytErrors={busy:'Движок занят',login:'Требуется вход',unavailable:'Видео недоступно',format:'Нет открытого потока',player:'Нет ответа проигрывателя',cdn:'Видео не загрузилось',partial:'Загрузка прервалась',denied:'YouTube отказал в доступе',limit:'Лимит запросов YouTube',different:'Сменился формат',timeout:'Время ожидания истекло'};
function ytBatchDialog(self){
    var url=node('input','at-input',[],{type:'url','aria-label':'Ролик для сравнения',placeholder:'Ссылка YouTube'});
    url.value=self.batchUrl||'https://www.youtube.com/watch?v=aqz-KE-bpKQ';
    var choices=[['all','Все доступные'],['ping','Только прошедшие пинг'],['fav','Любимый и избранные']];
    (self.data.subscriptions||[]).forEach(function(s){choices.push(['sub:'+s.id,'Подписка · '+s.name]);});
    Array.from(new Set(self.data.nodes.map(function(n){return n.country;}))).sort().forEach(function(c){if(/^[A-Z]{2}$/.test(c))choices.push(['cc:'+c,'Страна · '+c]);});
    function select(opts,title){return node('select','at-input',opts.map(function(x){return node('option','',label(x[1]),{value:x[0]});}),{'aria-label':title});}
    var scope=select(choices,'Профили для теста'),budget=select(['64','256','1024','4096'].map(function(x){return [x,'Лимит видео · '+x+' МиБ'];}),'Лимит видео');
    var needed=self.data.nodes.filter(function(n){return n.eligible!==false;}).length*1.125+40;
    budget.value=needed<=256?'256':needed<=1024?'1024':'4096';
    var status=node('p','at-footnote',[],{role:'status'}), list=node('div','at-content'),message=node('p','at-inline-error');
    var stages=['Доступность','Скорость','Проверка лидеров'];
    var reasons={busy:'Движок занят другими проверками',done:'Готово',interrupted:'Проверка прервана',cancel:'Остановлено',budget:'Достигнут лимит видео',changed:'Настройки изменились',wan:'Нет интернета',limit:'YouTube ограничил запросы'};

    var start=self.button('Начать в фоне',function(){
        var safe=atlasVideoLink(url.value);
        if(!safe){message.textContent='Укажите ссылку на открытый ролик YouTube.';return;}
        start.disabled=true;message.textContent='';
        return result(api.insights('yt-batch',safe.split('v=')[1]+'|'+scope.value+'|'+budget.value)).then(function(v){
            self.batchUrl=safe;self.ytBatch=v.batch;draw(v.batch);ytWatch(self);
        }).catch(function(e){message.textContent=e.message;start.disabled=false;});
    },'primary');
    start.disabled=true;
    var stop=self.button('Остановить',function(){
        return result(api.insights('yt-cancel',self.ytBatch.uid)).then(function(){message.textContent='Остановка после текущего запроса…';stop.disabled=true;}).catch(function(e){message.textContent=e.message;});
    },'danger');
    function draw(b){
        if(!status.isConnected){if(self.ytDraw===draw)self.ytDraw=null;return;}
        if(b.message){message.textContent=b.message;return;}
        if(b.running&&b.budget)budget.value=String(b.budget);
        start.disabled=!!b.running||!self.data.running;
        start.hidden=!!b.running;stop.hidden=!b.running;
        url.disabled=scope.disabled=budget.disabled=!!b.running;
        if(!b.running){stop.disabled=false;message.textContent='';}
        var rows=b.rows||{},keys=ytRanking(b);
        status.textContent=b.uid?(b.running?stages[b.step]+' · '+b.done+' из '+b.phase+(b.key?' · '+ytTitle(self,b.key):''):reasons[b.reason]||'Завершено')+' · в рейтинге '+keys.length+' из '+b.total+' · видео '+bytes(b.used)+' · ответы проигрывателя '+bytes(b.metadata||0):'Результатов пока нет';
        var names={};self.data.nodes.forEach(function(n){names[n.key]=n.name+' · '+n.subscription;});
        function line(k,i){
            var v=rows[k];
            return node('div','at-yt-line',[node('strong','',label((v.tests>=2?(i+1)+'. ':'')+(names[k]||'Удалён'))),node('span','',label(v.error?ytErrors[v.error]||'Без результата':v.tests===1?'Доступен':v.score+'/100 · '+v.rate+' Мбит/с · первый ответ '+v.first+' мс'+(v.tests===3?' · проверен повторно':'')))]);
        }
        var shown=keys.slice(0,10).map(line);
        var rest=keys.slice(10).concat(Object.keys(rows).filter(function(k){return !Number.isFinite(rows[k].score);}));
        if(rest.length){
            var more=node('details','',[node('summary','',label('Остальные · '+rest.length))]);
            more.addEventListener('toggle',function(){if(more.open&&more.children.length===1)rest.forEach(function(k,i){more.appendChild(line(k,i+10));});});
            shown.push(more);
        }
        list.replaceChildren.apply(list,shown);
    }
    ui.showModal('Рейтинг YouTube',[url,scope,budget,node('p','at-footnote',label('По одному профилю. До 1,125 МиБ видео на профиль и по 4 МиБ для 10 лидеров. Служебные запросы сверх лимита. Можно закрыть страницу.')),
        node('div','at-actions',[start,stop,self.button('Закрыть',function(){self.ytDraw=null;ui.hideModal();},'ghost')]),status,message,list,
        node('details','',[node('summary','',label('Как считается рейтинг')),node('p','at-footnote',label('Скорость передачи — 50%, стабильность — 25%, первый ответ видеосервера — 15%, пинг — 10%. Без пинга начисляется 5 из 10. Учитываются только полные фрагменты. Это оценка загрузки, без запуска плеера. Результаты заменяются при новом тесте и действуют час.'))])]);
    self.ytDraw=draw;
    if(self.ytBatch)draw(self.ytBatch);
    clearTimeout(self.ytTimer);self.ytTimer=null;ytWatch(self);
}
function profileAction(view,title,short,handler,kind,disabled){
    var btn=view.button(title,handler,kind,disabled);
    btn.setAttribute('aria-label',title);
    btn.setAttribute('title',title);
    btn.replaceChildren(node('span','at-full-caption',label(title)),node('span','at-short-caption',[],{'aria-hidden':'true','data-caption':short}));
    return btn;
}
function videoRate(self,n){
    var v=(self.videoRates||{})[n.key];
    return v && Date.now()-v.at<1800000 ? v.rate : 0;
}
function atlasVideoDialog(self,n){
    var url=node('input','at-input',[],{placeholder:'https://youtu.be/…',type:'url','aria-label':'Ссылка YouTube'});
    var output=node('p','at-footnote',[],{role:'status'});
    url.value=self.videoUrl||'';
    var start=self.button('Начать тест',function(){
        if(self.videoTesting){output.textContent='Дождитесь окончания текущей проверки.';return;}
        var safe=atlasVideoLink(url.value);
        if(!safe){output.textContent='Укажите ссылку на ролик YouTube.';return;}
        self.videoUrl=safe;
        self.videoTesting=true;
        start.disabled=url.disabled=true;
        output.textContent='Загружаем фрагмент через выбранный профиль…';
        self.videoRates=self.videoRates||{};
        delete self.videoRates[n.key];
        return result(api.insights('yt-single',n.key+'|'+safe.split('v=')[1])).then(function(v){
            if(v.issue||!Number.isFinite(v.rate)||v.rate<=0){
                output.textContent=(ytErrors[v.issue]||'Скорость не измерена')+(['format','denied','unavailable','login'].includes(v.issue)?'. Попробуйте другой открытый ролик.':'.');
                return;
            }
            self.videoRates[n.key]={rate:v.rate,at:Date.now()};
            output.textContent=v.rate.toFixed(2)+' Мбит/с · первый ответ '+v.first+' мс';
        }).catch(function(e){output.textContent=e.message||'Ошибка замера';}).finally(function(){
            self.videoTesting=false;
            start.disabled=url.disabled=false;
            if(self.updateNodeTable)self.updateNodeTable();
        });
    },'primary');
    if(self.videoTesting)output.textContent='Идёт проверка. Результат появится в списке профилей.';
    ui.showModal('YouTube · '+n.name,[
        node('p','at-footnote',label('Роутер загрузит 1 МиБ видео через этот профиль. Открывать ролик не нужно.')),
        url,output,node('div','at-actions',[start,self.button('Закрыть',function(){ui.hideModal();},'at-video-close')])]);
}
function atlasRating(self,n,live) {
    var q=live.detail||{},rows=[
        'Автозамеры · '+(q.delays||[live.latency_ms]).join(', ')+' мс',
        'Недавние пропуски · '+(q.misses||0),
        q.mbps?'Наблюдаемая скорость · '+q.mbps+' Мбит/с':'Скорость пока неизвестна',
        q.youtube?'Видеотрафик YouTube · '+q.youtube+' Мбит/с':'',
        q.stall?'Зафиксировано зависание на нескольких сайтах':'',
        live.samples<2?'Предварительная оценка по одному замеру':''
    ].filter(Boolean);
    ui.showModal('Качество · '+live.rating+'/100',[node('strong','',label(n.name)),node('div','',rows.map(function(x){return node('p','at-footnote',label(x));})),node('p','at-footnote',label('Оценку снижают высокая задержка, её разброс, ошибки и недостаток замеров. Успешная передача данных повышает оценку.')),self.button('Закрыть',function(){ui.hideModal();},'ghost')]);
}
function atlasSpeed(self,n){
    var info=node('p','at-footnote',label('До 4 МиБ с speed.cloudflare.com через этот профиль. Измеряется средняя скорость вместе с подключением. Маршруты не изменятся.'));
    var start=self.button('Измерить',function(){
        start.disabled=true;info.textContent='Проверяем…';
        return result(api.insights('speed',n.key)).then(function(v){
            self.speeds=self.speeds||{};self.speeds[n.key]={rate:v.mbps,at:Date.now()};
            info.textContent=v.mbps+' Мбит/с · '+bytes(v.size)+' · '+v.ms+' мс';
            if(self.updateNodeTable)self.updateNodeTable();
        }).catch(function(e){info.textContent=e.message;}).finally(function(){start.disabled=false;});
    },'primary');
    ui.showModal('Скорость · '+n.name,[info,node('div','at-actions',[start,self.button('Закрыть',function(){ui.hideModal();},'ghost')])]);
}
function priorityStar(self,n) {
    var order=self.data.settings.favorite_order||[], index=order.indexOf(n.key), marked=index>=0;
    var limit=!marked && order.length>=16, excluded=!marked && n.eligible===false;
    var title=marked?'Убрать из избранных · место '+(index+1):limit?'Уже 16 избранных. Сначала уберите один профиль.':excluded?'Профиль исключён фильтрами':'Добавить в избранные';
    return node('button','at-priority-star',label(marked?'★':'☆'),{
        type:'button',title:title,'aria-label':title+' · '+n.name,'aria-pressed':String(marked),
        disabled:!!(self.readonly||self.busy()||excluded),
        click:function(event){
            if(self.switchingProfile)return;
            if(limit){error(new Error(title));return;}
            var next=order.slice(),button=event.currentTarget;
            if(marked)next.splice(index,1);else next.push(n.key);
            button.disabled=true;self.switchingProfile=true;
            result(api.saveSettings({favorite_order:next})).then(function(reply){
                self.data.settings.favorite_order=next;
                if(reply.needs_apply && self.data.running)return self.action('apply');
                return self.reload();
            }).catch(error).finally(function(){self.switchingProfile=false;button.disabled=false;});
        }
    });
}
function atlasPriorities(self){
    var data=self.data, order=(data.settings.favorite_order||[]).slice(),list=node('div','at-content'),box=node('select','at-input',[]),notice=node('p','at-footnote');
    function draw(){
        var available=data.nodes.filter(function(n){return n.eligible!==false && order.indexOf(n.key)<0;});
        box.replaceChildren.apply(box,available.map(function(n){return atlasElement('option',{value:n.key},n.name+' · '+n.subscription);}));
        list.replaceChildren.apply(list,order.map(function(key,i){
            var n=data.nodes.find(function(x){return x.key===key;});
            return node('div','at-actions',[node('strong','',label((i+1)+'. '+(n?n.name+' · '+n.subscription:'Нет в подписке'))),self.button('↑',function(){order.splice(i,1);order.splice(i-1,0,key);draw();},'small',!i),self.button('Убрать',function(){order.splice(i,1);draw();},'small')]);
        }));
        notice.textContent=order.length+' из 16';
    }
    draw();
    ui.showModal('Избранные по приоритету',[node('p','at-footnote',label('В авторежиме первым проверяется любимый профиль, затем доступные избранные по порядку, затем остальные. Сохраняются фильтры секций.')),list,notice,box,node('div','at-actions',[self.button('Добавить',function(){if(box.value&&order.length<16&&order.indexOf(box.value)<0){order.push(box.value);draw();}},'small'),self.button('Отмена',function(){ui.hideModal();},'ghost'),self.button('Сохранить',function(){return result(api.saveSettings({favorite_order:order})).then(function(v){ui.hideModal();return v.needs_apply?self.action('apply'):self.reload();}).catch(error);},'primary')])]);
}
function atlasListReview(self){
    var response=node('div','at-footnote');
    var check=self.button('Проверить со скачанными списками',function(){
        check.disabled=true;response.textContent='Сравнение…';
        return result(api.insights('lists','')).then(function(v){
            response.replaceChildren(node('strong','',label('Списков · '+v.count+' · пересечений '+v.issues.length+(v.issues.length===30?'+':'')+(v.partial?' · неполная проверка':''))),node('div','',v.issues.map(function(t){return node('p','',label(t));})));
        }).catch(function(e){response.textContent=e.message;}).finally(function(){check.disabled=false;});
    },'small');
    return node('div','',[check,response]);
}
function atlasSummary(d){
    var rt=d.runtime||{},st=d.selftest||{},checks=st.checks||[],mem=((d.resources||{}).system||{}).available_bytes;
    function tested(id){var v=checks.find(function(x){return x.id===id;});return !v?'нет теста':v.ok?'ОК':'ошибка';}
    var backup=(d.nodes||[]).filter(function(n){var m=(rt.measurements||{})[n.key];return n.key!==rt.selected&&n.eligible!==false&&m&&m.ok&&liveMeasurementFresh(m,d.settings.auto_interval_seconds);}).length;
    return node('div','at-actions at-summary35',[rt.wan_down?pill('WAN отключён','danger'):label(''),pill('DNS · '+tested('router_dns'),'neutral'),pill('Прокси · '+tested('outbound_https'),'neutral'),pill('Запасных с пингом · '+backup,'neutral'),mem?pill('Свободно · '+bytes(mem),'neutral'):label(''),st.checked?node('small','at-footnote',label('Проверено '+date(st.checked))):label('')]);
}

return view.extend({
    tab: 'overview',
    search: '',
    monitor: null,
    load: function() { return result(api.status()); },
    handleSave: null,
    handleSaveApply: null,
    handleReset: null,
    render: function(data) {
        this.data = data;
        this.lastFullAt=Date.now();
        this.readonly = !L.hasViewPermission();
        this.root = node('div', 'atlas');
        this.draw();
        var self = this;
        poll.add(function() {
            if(document.hidden)return Promise.resolve();
            if(!self.busy() && self.lastStatusAt && Date.now()-self.lastStatusAt<8000)return Promise.resolve();
            var start=self.data,view=self.tab;
            var partial=!self.busy() && start.revision && Date.now()-self.lastFullAt<60000;
            var status=partial ? result(api.status(start.revision,view)).then(function(d){
                if(!d.partial){self.lastFullAt=Date.now();return d;}
                if(d.running!==start.running || (d.job || {}).status!==(start.job || {}).status)return self.requestStatus(true);
                self.lastStatusAt=Date.now();
                return Object.assign({},start,d);
            }) : self.requestStatus();
            var monitor = self.tab === 'monitor' && !self.readonly && (!self.monitor || Array.from(self.root.querySelectorAll('details')).some(function(el){return el.open;})) ? self.requestMonitor().catch(function(e) {
                return { ok: true, available: false, message: e.message || 'Монитор недоступен', connections: [], rules: [] };
            }) : Promise.resolve(null);
            var sections=self.tab==='nodes' && !self.readonly ? self.requestLiveSections() : Promise.resolve(null);
            return Promise.all([status, monitor, sections]).then(function(values) {
                if(self.data!==start || self.tab!==view)return;
                var d = values[0];
                if(d.partial && !self.offline && !values[1] && !values[2] &&
                    JSON.stringify([start.job,start.runtime,start.auto_selection])===JSON.stringify([d.job,d.runtime,d.auto_selection]))return;
                if (values[1]) self.monitor = values[1];
                if (values[2]) self.liveSections=values[2].sections || [];
                var previous = self.data.job || {};
                self.data = d;
                if (self.tab === 'routing') {
                    var statsLabel=self.root.querySelector('.at-srs-category-stats');
                    if(statsLabel)statsLabel.textContent=categoryAdsStatsText(d);
                }
                self.offline = false;
                if (d.job && d.job.id && (d.job.status === 'done' || d.job.status === 'error') &&
                    (previous.id !== d.job.id || previous.status !== d.job.status)) {
                    if(self.tab==='settings' && (d.job.operation==='check_update'||d.job.operation==='install_update')){
                        var controls=self.root.querySelector('.at-upgrade-panel');
                        if(controls)controls.replaceWith(self.upgradeControls(d));
                    }
                    ui.addNotification(null, node('p', '', label(d.job.message)), d.job.status === 'error' ? 'error' : 'info');
                }
                if (self.tab === 'nodes' && self.searchFocused && self.updateNodeTable) self.updateNodeTable();
                else if (self.tab !== 'routing' && self.tab !== 'settings' && !self.searchFocused) self.draw();
            }).catch(function() {
                self.offline = true;
                if (self.tab !== 'routing' && self.tab !== 'settings') self.draw();
            });
        }, 4);
        return node('div', '', [atlasElement('link', { rel: 'stylesheet', href: L.resource('atlas/atlas.css') + '?v=priority-0375' }), this.root]);
    },
    busy: function() { return this.offline || ['queued', 'running'].indexOf((this.data.job || {}).status) >= 0; },
    button: function(title, callback, kind, disabled) {
        var self = this;
        return node('button', 'at-btn ' + (kind || ''), label(title), {
            type: 'button', disabled: !!disabled || self.readonly,
            click: function(event) {
                var button = event.currentTarget;
                button.disabled = true;
                Promise.resolve().then(callback).catch(error).finally(function() { button.disabled = !!disabled || self.readonly; });
            }
        });
    },
    reload: function() {
        var self = this;
        return self.requestStatus(true).then(function(d) { self.data = d; self.draw(); });
    },
    upgradeControls: function(d) {
        var self=this, info=d.upgrade_info || {}, next=info.version && info.version!==d.version && Date.now()/1000-info.at<3600;
        return node('div','at-section-head at-upgrade-panel',[
            node('strong','',label('Atlas '+d.version+(next?' → '+info.version:''))),
            self.button('Проверить обновления',function(){return self.action('check_update');},'',self.busy()),
            next?self.button('Обновить Atlas',function(){
                ui.showModal('Установить Atlas '+info.version+'?',[
                    node('p','',label('Настройки сохранятся. Возможен краткий перерыв связи. При ошибке запуска Atlas попробует вернуть прежнюю версию.')),
                    self.button('Отмена',function(){ui.hideModal();},'ghost'),
                    self.button('Установить',function(){ui.hideModal();return self.action('install_update');},'primary')
                ]);
            },'primary',self.busy()):node('span','',[])
        ]);
    },
    action: function(operation, id) {
        var self = this;
        return result(api.action(operation, id || '')).then(function() { return self.reload(); });
    },
    requestStatus: function(fresh){var self=this;if(fresh && self.statusRequest)return self.statusRequest.catch(function(){}).then(function(){return self.requestStatus();});if(!self.statusRequest)self.statusRequest=result(api.status()).then(function(d){self.lastFullAt=self.lastStatusAt=Date.now();return d;}).finally(function(){self.statusRequest=null;});return self.statusRequest;},
    requestMonitor: function() {
        var self = this;
        if (!self.monitorRequest) self.monitorRequest = result(api.monitor()).finally(function() { self.monitorRequest = null; });
        return self.monitorRequest;
    },
    requestLiveSections: function() {
        var self=this;
        if(!self.liveSectionsRequest)self.liveSectionsRequest=result(api.sectionDashboard()).catch(function(){return {sections:[]};}).finally(function(){self.liveSectionsRequest=null;});
        return self.liveSectionsRequest;
    },
    formSnapshot: function() {
        var root=this.root, values=[];
        ['input','textarea','select'].forEach(function(tag){
            Array.from(root.querySelectorAll(tag)).forEach(function(el){
                if(el.type==='file')return;
                values.push([tag,el.type==='checkbox' || el.type==='radio' ? !!el.checked : el.value]);
            });
        });
        return JSON.stringify([values,this.tab==='routing' && this.routingDraftState ? this.routingDraftState() : null]);
    },
    navigate: function(tab, discard) {
        var self=this;
        if(tab === self.tab && (tab==='routing' || tab==='settings'))return;
        if(!discard && !self.readonly && (self.tab==='routing' || self.tab==='settings') && self.formBaseline !== self.formSnapshot()) {
            ui.showModal('Есть несохранённые изменения',[
                node('p','',label('При переходе в другой раздел введённые изменения будут потеряны.')),
                node('div','at-actions',[
                    self.button('Продолжить редактирование',function(){ui.hideModal();},'primary'),
                    self.button('Уйти без сохранения',function(){ui.hideModal();self.navigate(tab,true);},'ghost')
                ])
            ]);
            return;
        }
        if (tab !== this.tab) this.sectionDashboardPanel = null;
        if (tab !== 'nodes') this.updateNodeTable = null;
        this.tab = tab;
        if(tab==='nodes' && !this.readonly){var page=this;page.liveSections=[];page.requestLiveSections().then(function(r){page.liveSections=r.sections || [];if(page.tab==='nodes' && page.updateNodeTable)page.updateNodeTable();});}
        if (tab === 'monitor' && !this.readonly) {
            var self = this;
            self.requestMonitor().then(function(m) { self.monitor = m; if (self.tab === 'monitor') self.draw(); })
                .catch(function(e) { self.monitor = { available: false, message: e.message || 'Монитор недоступен', connections: [], rules: [] }; self.draw(); });
        }
        this.draw();
    },
    draw: function() {
        var self = this, d = self.data;
        self.disclosureState=self.disclosureState || {};
        if(self.renderedTab){var previous={};atlasDisclosures(self.root).forEach(function(x){previous[x.key]=!!x.element.open;});self.disclosureState[self.renderedTab]=previous;}
        var navigation = [ ['overview', '◈', 'Обзор'], ['subscriptions', '▤', 'Подключения'], ['nodes', '◎', 'Профили'], ['routing', '⇄', 'Маршрутизация'], ['lists', '≡', 'Мои списки'], ['privacy', '◉', 'Безопасность'] ];
        if (!self.readonly) navigation.push(['monitor', '⌁', 'Монитор соединений']);
        navigation.push(['settings', '⚙', 'Настройки']);
        var menuToggle=node('button','at-menu-toggle',label(self.menuOpen?'× Закрыть':'☰ Меню'),{
            type:'button','aria-label':'Меню Atlas','aria-expanded':String(!!self.menuOpen),
            click:function(){
                self.menuOpen=!self.menuOpen;
                sidebar.classList.toggle('at-expanded',self.menuOpen);
                menuToggle.textContent=self.menuOpen?'× Закрыть':'☰ Меню';
                menuToggle.setAttribute('aria-expanded',String(self.menuOpen));
            }
        });
        var sidebar = node('aside', 'at-sidebar'+(self.menuOpen?' at-expanded':''), [
            menuToggle,
            node('div', 'at-brand', [node('span', 'at-logo', label('a')), node('div', '', [node('strong', '', label('atlas')), node('small', '', label('OPENWRT · ROUTING'))])]),
            
            node('nav', 'at-nav', navigation.map(function(n) {
                return node('button', self.tab === n[0] ? 'active' : '', [node('span', 'at-nav-icon', label(n[1])), node('span', 'at-nav-text', label(n[2])), n[0] === 'subscriptions' ? node('small', '', label(d.subscriptions.length)) : label('')], {
                    type: 'button', 'aria-current': self.tab === n[0] ? 'page' : null,
                    click: function() { if(self.menuOpen){self.menuOpen=false;sidebar.classList.remove('at-expanded');menuToggle.textContent='☰ Меню';menuToggle.setAttribute('aria-expanded','false');}self.navigate(n[0]); }
                });
            })),
            node('div', 'at-sidebar-bottom', [node('span', 'at-dot ' + (d.running && !self.offline ? 'on' : '')), label(self.offline ? 'Связь потеряна' : d.running ? 'Движок запущен' : 'Движок остановлен'), node('small', '', label('Atlas ' + d.version + ' · beta'))])
        ]);
        var title = navigation.filter(function(n) { return n[0] === self.tab; })[0][2];
        var content = node('main', 'at-main', [
            node('div', 'at-topbar', [node('div', '', [node('h1', '', label(title))]),self.tab==='routing' ? self.button('Создать секцию по вопросам',function(){self.setupWizard();},'primary at-wizard-launch',self.busy()) : label('')]),
            self.readonly ? node('div', 'at-notice', label('Режим чтения: изменения доступны администратору.')) : label(''),
            self.offline ? node('div', 'at-notice error', label('Нет связи с роутером. Показаны последние полученные данные.')) : label(''),
            !d.engine ? node('div', 'at-notice error', label('sing-box не найден. Установите движок версии 1.12 или новее.')) : label(''),
            ['queued','running'].indexOf((d.job || {}).status) >= 0 ? node('div', 'at-notice', [node('span', 'at-spinner'), label(d.job.message || 'Выполняется операция…')]) : label(''),
            self[self.tab + 'Page']()
        ]);
        self.root.replaceChildren(sidebar, content);
        var saved=self.disclosureState[self.tab] || {};
        atlasDisclosures(self.root).forEach(function(x){if(Object.prototype.hasOwnProperty.call(saved,x.key))x.element.open=saved[x.key];});
        self.renderedTab=self.tab;
        if(self.tab==='routing' || self.tab==='settings')self.formBaseline=self.formSnapshot();
    },
    sectionDashboard: function() {
        // Status polling redraws the overview. Keep its expanded section panel
        // and unsaved server selection until the user leaves this page.
        if (this.sectionDashboardPanel) {
            var disabled=this.busy() || this.readonly;
            this.sectionDashboardPanel.querySelectorAll('button').forEach(function(button){button.disabled=disabled;});
            return this.sectionDashboardPanel;
        }
        var self = this, panel = node('section', 'at-card at-padded', []);
        function load() { return result(api.sectionDashboard()).then(function(r) {
            panel.replaceChildren(node('h3', '', label('Серверы секций')), self.button('Обновить секции', load, 'ghost', self.busy()));
            (r.sections || []).forEach(function(section) {
                var card = node('div', 'at-padded', [node('h4', '', label(section.name))]);
                section.groups.forEach(function(group) {
                    var selection = node('select', 'at-input', group.members.map(function(m) { return atlasElement('option', {value:m.tag, selected:m.tag === group.selected}, (m.tag==='auto' || m.tag.indexOf('auto_')===0 || /_auto$/.test(m.tag) ? 'Автоматически — выбирать подходящий профиль' : m.tag==='policy-block' ? 'Защитная блокировка — трафик остановлен' : m.name + (m.delay ? ' · ' + m.delay + ' мс' : ''))); }));
                    if(group.type==='selector')card.appendChild(self.field('Режим и профиль секции', selection, group.shared ? 'Этот пул общий: ручной выбор влияет на все использующие его секции. Выберите «Автоматически», чтобы разрешить переключение между его профилями.' : 'Выберите «Автоматически» для независимого подбора в этой секции. Конкретное имя закрепляет один профиль вручную.'));
                    else {var member=group.members.find(function(x){return x.tag===group.selected;});card.appendChild(node('p','at-footnote',label('Результат автовыбора: '+(member ? member.name+(member.delay ? ' · '+member.delay+' мс' : '') : 'ожидается проверка'))));}
                    if (group.type === 'selector') card.appendChild(self.button('Выбрать сервер', function() { return result(api.sectionSelect(section.id, group.tag, selection.value)).then(load); }, 'ghost', self.busy()));
                    else selection.disabled = true;
                });
                if (section.groups.length) card.appendChild(self.button('Проверить задержки секции', function() { return self.action('section_test', section.id); }, 'ghost', self.busy()));
                else card.appendChild(node('p', 'at-footnote', label('В этой секции нет группы серверов.')));
                panel.appendChild(card);
            });
            if (r.message) panel.appendChild(node('p', 'at-footnote', label(r.message)));
        }); }
        panel.appendChild(node('h3','',label('Серверы секций')));
        panel.appendChild(self.button('Показать секции и серверы', load, 'ghost', self.busy()));
        self.sectionDashboardPanel = panel;
        return panel;
    },
    startupCard: function() {
        var d=this.data,launch=d.startup || {},failure=d.last_start_failure || {};
        if(!launch.stage && !failure.stage)return label('');
        var names={'restoring-dns':'Восстанавливается обычный DNS перед запуском','starting':'Ожидается готовность движка','waiting-clock':'Ожидается восстановление времени роутера','supervisor-lost':'Наблюдатель запуска аварийно завершился','connecting-dns':'Подключается DNS домашней сети','ready':'Движок и подключение DNS готовы','stopped':'Atlas остановлен; выполнено восстановление DNS','ready-timeout':'Движок не подтвердил готовность вовремя','engine-exited':'Движок завершился','engine-unresponsive':'Движок перестал отвечать','dns-integration-failed':'Не удалось подключить DNS','restore-failed':'Не удалось полностью восстановить DNS и служебные правила','prepare-failed':'Не удалось подготовить конфигурацию','supervisor-failed':'Ошибка наблюдения за запуском'};
        return node('section','at-card at-padded',[node('h3','',label('Защита запуска')),node('p','',label(names[launch.stage] || 'Ожидается запуск Atlas')),node('p','at-footnote',label(launch.stage==='ready' ? 'Локальная готовность подтверждена. Доступность сайтов зависит от интернета провайдера и серверов; её показывают проверки профилей. При зависании движка Atlas восстановит прежний DNS и попробует перезапуск. Защита от прямого выхода, если включена, останется действовать.' : 'DNS устройств подключается к Atlas только после готовности движка. При ошибке сохраняется доступ к настройкам роутера; повторные попытки ограничены.')),failure.stage ? node('p','at-footnote',label('Последний сбой: '+(names[failure.stage] || failure.stage)+' · '+date(failure.at)+'. Это сохранённая запись, а не обязательно текущая ошибка.')) : label('')]);
    },
    overviewPage: function() {
        var self = this, d = self.data, health = atlasProfileHealth(d);
        var selected = d.runtime && d.runtime.blocked ? (d.runtime.reason === 'no-main-pool' ? d.runtime.message : 'Заблокирован критериями выбора') : d.runtime && d.runtime.available && d.runtime.selected ? d.runtime.name : 'Выбор движка пока неизвестен';
        var autostart=self.button('Автозапуск: '+(d.autostart ? 'включён' : 'выключен'),function(){return result(api.setAutostart(!d.autostart)).then(function(){return self.reload();});},'small at-autostart-toggle',self.busy());
        autostart.setAttribute('aria-pressed',String(!!d.autostart));
        autostart.setAttribute('title',d.autostart ? 'После перезагрузки Atlas запускается сам. Нажмите, чтобы выключить автозапуск.' : 'После перезагрузки Atlas сам не запускается. Нажмите, чтобы включить автозапуск.');
        return node('div', 'at-content', [


            node('section', 'at-hero at-service-summary', [
                node('div', 'at-hero-copy', [node('h2', '', label(d.running && d.startup && ['restoring-dns','starting','waiting-clock','connecting-dns'].indexOf(d.startup.stage)>=0 ? 'Atlas запускается' : d.running ? 'Atlas запущен' : 'Atlas остановлен')),
                    node('div', 'at-actions', [d.running && !d.needs_apply ? null : self.button(d.running ? 'Применить изменения' : 'Запустить Atlas', function() { return self.action(d.running ? 'apply' : 'start'); }, 'primary', self.busy() || (!d.nodes.length && !(d.settings.remote_lists || []).some(function(x){return x.enabled !== false;}) && !(d.settings.sections || []).some(function(x) { return x.enabled !== false && (x.outbound_config_set || x.policy !== 'proxy'); }))),
                        d.running ? self.button('Остановить', function() { return self.action('stop'); }, 'ghost', self.busy()) : self.button('Добавить подписку', function() { self.subscriptionDialog(); }, 'ghost', self.busy()),autostart])])
            ]),
            node('section','at-card at-quick-check',[
                atlasSummary(d),self.button('Проверить Atlas',function(){self.navigate('privacy');return self.action('selftest');},'small',self.busy() || !d.nodes.length)]),
            node('section','at-wizard-start at-setup-line',[
                node('span','at-start-label',label('БЫСТРАЯ НАСТРОЙКА')),
                node('div','at-actions',[self.button('Открыть секции',function(){self.navigate('routing');},'small',self.busy()),
                    self.button('Создать секцию по вопросам',function(){self.setupWizard();},'primary at-wizard-launch',self.busy())])]),

            d.runtime && d.runtime.blocked ? node('div','at-notice error',label('Пул заблокирован')) : label(''),
            node('div', 'at-stats at-overview-stats', [

                self.stat('ПОДПИСКИ', String(d.subscriptions.length).padStart(2, '0'), d.subscriptions.filter(function(s) { return s.enabled; }).length + ' включено'),
                self.stat('СЕРВЕРЫ', String(d.nodes.length).padStart(2, '0'), health.summary),
                self.stat('МАРШРУТИЗАЦИЯ', d.settings.mode === 'rules' ? 'По правилам' : 'Весь трафик', 'Секции: ' + (d.settings.sections || []).filter(function(x){return x.enabled !== false;}).length + ' · Списки: ' + (d.settings.remote_lists || []).filter(function(x){return x.enabled !== false;}).length)
            ]),
            node('div', 'at-grid-2', [
                node('section', 'at-card', [self.sectionHead('Ваши подписки', '', self.button('+ Добавить', function() { self.subscriptionDialog(); }, 'small', self.busy())),
                    d.subscriptions.length ? node('div', 'at-sub-list at-subscription-scroll', d.subscriptions.map(function(s) { return self.subscriptionRow(s); }),{tabindex:0,role:'region','aria-label':'Все подписки — прокручиваемый список'}) : self.empty('Начните с подписки', 'Добавьте ссылку провайдера и нажмите «Обновить».', function() { self.subscriptionDialog(); }, 'Добавить подписку')]),
                node('section', 'at-card', [self.sectionHead('Путь трафика', ''),
                    node('div', 'at-route-visual', [node('div', 'at-route-step', [node('span', 'at-route-icon', label('⌂')), node('div', '', [node('strong', '', label('Ваша сеть')), node('small', '', label('Устройства за роутером'))])]),
                        node('div', 'at-route-line'), node('div', 'at-route-step', [node('span', 'at-route-icon purple', label('a')), node('div', '', [node('strong', '', label('Atlas')), node('small', '', label(d.settings.mode === 'rules' ? 'Проверка доменов и IP' : 'Все внешние назначения'))])]),
                        node('div', 'at-route-branches', [node('div', '', [pill('ТУННЕЛЬ', 'purple'), node('small', '', label(selected))]), node('div', '', [pill('НАПРЯМУЮ', 'neutral'), node('small', '', label('Локальная сеть и исключения'))])])]),
                    label('')])
            ]),
            node('div', 'at-bottom-note', [node('span','',label('Применено · ' + (d.applied.at ? date(d.applied.at) : 'ещё нет'))),node('span','',label('Автообновление · каждые ' + d.settings.interval_hours + ' ч'))])
        ]);
    },
    stat: function(title, value, sub, cls) { return node('article', 'at-stat ' + (cls || ''), [node('span', 'at-stat-title', label(title)), node('strong', '', label(value)), node('small', '', label(sub))]); },
    sectionHead: function(title, subtitle, action) { return node('div', 'at-section-head', [node('div', '', [title ? node('h3', '', label(title)) : label(''), subtitle ? node('p', '', label(subtitle)) : label('')]), action || label('')]); },
    empty: function(title, desc, cb, button) { return node('div', 'at-empty', [node('span', 'at-empty-icon', label('◈')), node('h3', '', label(title)), node('p', '', label(desc)), cb ? this.button(button, cb, 'primary', this.busy()) : label('')]); },
    subscriptionRow: function(s) {
        var self = this;
        return node('div', 'at-sub-row', [node('div', 'at-sub-icon', label('▤')), node('div', 'at-grow', [node('strong', '', label(s.name)), node('small', '', label(s.host + ' · Серверы: ' + s.count))]),
            pill(s.error ? 'Ошибка' : !s.enabled ? 'Выключена' : s.updated ? 'Обновлена' : 'Новая', s.error ? 'danger' : s.enabled && s.updated ? 'success' : 'neutral'),
            self.button('↻', function() { return self.action('refresh', s.id); }, 'icon', self.busy() || !s.enabled || s.source === 'local')]);
    },
    subscriptionsPage: function() {
        var self = this, d = self.data;
        return node('div', 'at-content', [self.sectionHead('', 'Ссылки хранятся на роутере и не передаются сторонним конвертерам.', node('div', 'at-actions', [self.button('Обновить все', function() { return self.action('refresh'); }, '', self.busy() || !(d.subscriptions.some(function(s) { return s.enabled && s.source !== 'local'; }) || (d.settings.remote_lists || []).some(function(x) { return x.enabled; }))), self.button('Импорт текста/JSON', function() { self.localProfilesDialog(); }, 'ghost', self.busy()), self.button('Массовый импорт', function() { self.bulkSubscriptionDialog(); }, 'ghost', self.busy()), self.button('+ Подписка', function() { self.subscriptionDialog(); }, 'primary', self.busy())])),
            d.subscriptions.length ? node('div', 'at-sub-grid', d.subscriptions.map(function(s) {
                var meta = s.metadata || {}, used = (meta.download || 0) + (meta.upload || 0);
                return node('article', 'at-card at-sub-card', [self.subscriptionRow(s),
                    node('dl', 'at-details', [node('dt', '', label('Обновлено')), node('dd', '', label(date(s.updated))), node('dt', '', label('Трафик')), node('dd', '', label(bytes(used) + (meta.total > 0 ? ' / ' + bytes(meta.total) : ' · лимит не указан'))), node('dt', '', label('Срок действия')), node('dd', '', label(meta.expire > 0 ? date(meta.expire) : 'Провайдер не указал'))]),
                    atlasElement('details', {'class':'at-sub-technical'}, [atlasElement('summary', {}, 'Технические данные'), node('dl','at-details',[node('dt','',label('ID пула')),node('dd','',label(s.id)),node('dt','',label('Формат')),node('dd','',label(s.format || 'Не определён'))]), s.headers_set ? node('p', 'at-footnote', label('Для запроса настроены приватные HTTP-заголовки.')) : label('')]),
                    s.change && !s.change.unchanged && Number.isFinite(s.change.added) && Number.isFinite(s.change.removed) && Number.isFinite(s.change.total) ? node('p', 'at-footnote', label('Изменение: +' + s.change.added + ' / −' + s.change.removed + ' профилей; всего ' + s.change.total + (s.change.unchanged ? ' · без изменений' : ''))) : label(''),
                    s.change && s.change.review_required ? node('p', 'at-inline-error', label('Большая подписка загружена. Настройте фильтры и примените изменения.')) : label(''),
                    s.error ? node('p', 'at-inline-error', label(s.error)) : label(''),
                    (s.warnings || []).length ? node('p', 'at-inline-error', label((s.warnings || []).slice(0, 3).join(' · '))) : label(''),
                    node('div', 'at-actions at-card-footer', [s.source === 'local' ? self.button('Редактировать JSON', function() { return result(api.getProfiles(s.id)).then(function(r) { self.localProfilesDialog(s, r.content); }); }, '', self.busy()) : label(''), s.source === 'local' ? self.button(s.enabled ? 'Выключить' : 'Включить', function() { return result(api.saveSubscription(s.id, s.name, '', !s.enabled, '', false)).then(function() { return self.reload(); }); }, '', self.busy()) : self.button('Изменить', function() { self.subscriptionDialog(s); }, '', self.busy()), self.button('Фильтр', function() { self.subscriptionFiltersDialog(s); }, '', self.busy()), self.button('Удалить', function() { self.deleteDialog(s); }, 'danger-link', self.busy())])]);
            })) : self.empty('Все ваши подписки — здесь', 'Поддерживаются URI, Base64, Clash/Mihomo YAML и sing-box JSON.', function() { self.subscriptionDialog(); }, 'Добавить первую подписку'),
            node('p', 'at-footnote', label('До 64 источников, 2048 профилей на источник и 4096 всего. Размер активного пула задаётся в настройках. Поддерживаются URI, Clash/Mihomo YAML и sing-box JSON.'))]);
    },
    subscriptionFiltersDialog: function(sub) {
        var self=this, countries=node('textarea','at-input at-textarea',label((sub.source_countries || []).join(', ')),{rows:3,placeholder:'DE, FI, NL — пусто: все страны'});
        var names=node('input','at-input',[],{value:(sub.source_exclude_names || []).join(', '),placeholder:'LTE, RUS'}), msg=node('p','at-inline-error');
        function split(value){return value.split(',').map(function(x){return x.trim();}).filter(Boolean);}
        ui.showModal('Фильтр подписки: '+sub.name,[node('div','at-modal',[self.field('Разрешённые страны (коды)',countries),self.field('Исключить по названию',names),node('p','at-footnote',label('Страна определяется по названию или последней проверке. Пустой список стран разрешает все. Фильтр действует только на эту подписку.')),msg]),node('div','right',[atlasElement('button',{'class':'btn',click:ui.hideModal},'Отмена'),self.button('Сохранить',function(){return result(api.saveSubscriptionFilters(sub.id,split(countries.value.toUpperCase()),split(names.value))).then(function(){ui.hideModal();return self.reload();}).catch(function(e){msg.textContent=e.message;});},'primary')])]);
    },
    subscriptionDialog: function(sub) {
        var self = this; sub = sub || {};
        var name = node('input', 'at-input', [], { value: sub.name || '', placeholder: 'Например, основная подписка', maxlength: 80 });
        var url = atlasLinkInput('at-subscription-url','',sub.id ? 'Оставьте пустым, чтобы сохранить ссылку' : 'https://… или happ://crypt5/…');
        var headers = node('textarea', 'at-input at-textarea', [], { rows: 4, autocomplete: 'off', spellcheck: 'false', placeholder: 'Authorization: Bearer …\nUser-Agent: …' });
        var clearHeaders = node('input', '', [], { type: 'checkbox' });
        var enabled = node('input', '', [], { type: 'checkbox', checked: sub.enabled !== false });
        var msg = node('p', 'at-inline-error');
        var advanced=atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Дополнительно: заголовки провайдера'),self.field('HTTP-заголовки провайдера',headers),sub.headers_set ? node('p','at-footnote',label('Пустое поле сохраняет прежние заголовки; новые строки заменяют их.')) : label(''),node('label','at-checkbox',[clearHeaders,label('Удалить сохранённые заголовки')])]);
        ui.showModal(sub.id ? 'Изменить подписку' : 'Новая подписка', [node('div', 'at-modal', [self.field('Название', name), self.field('Ссылка подписки', url), node('label', 'at-checkbox', [enabled, label('Использовать подписку')]),advanced,msg,
            node('p', 'at-footnote', label('После сохранения нажмите «Обновить», чтобы загрузить профили.'))]), node('div', 'right', [atlasElement('button', { 'class': 'btn', click: ui.hideModal }, 'Отмена'), self.button('Сохранить', function() {
                return result(api.saveSubscription(sub.id || '', name.value, url.value, enabled.checked, headers.value, clearHeaders.checked)).then(function() { ui.hideModal(); return self.reload(); }).catch(function(e) { msg.textContent = e.message; });
            }, 'primary')])]);
    },
    bulkSubscriptionDialog: function() {
        var self = this;
        var content = node('textarea', 'at-input at-textarea', [], { rows: 10, spellcheck: 'false', placeholder: 'https://provider.example/sub/…\nРезерв | https://backup.example/sub/…\nhttps://provider.example/another' });
        var msg = node('div', 'at-bulk-results');
        ui.showModal('Массовый импорт подписок', [node('div', 'at-modal', [self.field('Одна HTTPS или Happ-ссылка на строку; можно «название | ссылка»', content), msg,
            node('p', 'at-footnote', label('Atlas сохранит до 64 источников, проверит URL и удалит дубликаты. Профили будут загружены после «Обновить все». Для авторизованных источников добавьте заголовки отдельно в настройках каждой подписки.'))]),
            node('div', 'right', [atlasElement('button', { 'class': 'btn', click: ui.hideModal }, 'Отмена'), self.button('Добавить источники', function() {
                var items = [];
                try {
                    items = content.value.split(/\r?\n/).map(function(line) { return line.trim(); }).filter(Boolean).map(function(line, index) {
                        var parts = line.split('|');
                        if (parts.length > 2) throw new Error('Строка ' + (index + 1) + ': используйте формат «название | ссылка»');
                        return parts.length === 2 ? { name: parts[0].trim(), url: parts[1].trim() } : { name: '', url: line.trim() };
                    });
                    if (!items.length || items.length > 64) throw new Error('Укажите от 1 до 64 строк');
                } catch (e) { msg.textContent = e.message; return Promise.resolve(); }
                return result(api.importSubscriptions(items)).then(function(r) {
                    msg.replaceChildren(node('p', '', label('Добавлено: ' + r.added + ' · дубликаты: ' + r.duplicates + ' · ошибки: ' + r.errors)));
                    if (r.items && r.items.length) msg.appendChild(node('ul', 'at-bulk-list', r.items.map(function(x) { return node('li', '', label(x.line + '. ' + x.name + ' — ' + (x.status === 'added' ? 'добавлено' : x.status === 'duplicate' ? 'уже есть' : x.message))); })));
                    return self.reload();
                }).catch(function(e) { msg.textContent = e.message; });
            }, 'primary')])]);
    },
    localProfilesDialog: function(source, initialContent) {
        var self = this; source = source || {};
        var name = node('input', 'at-input at-local-name', [], { value: source.name || 'Локальные профили', maxlength: 80 });
        var content = node('textarea', 'at-input at-textarea at-local-profiles', label(initialContent || ''), { rows: 12, spellcheck: 'false', placeholder: 'vless://…\nИли вставьте Base64, Clash/Mihomo YAML, sing-box JSON' });
        var msg = node('p', 'at-inline-error');
        ui.showModal(source.id ? 'Редактирование локальных профилей' : 'Импорт профилей из текста', [node('div', 'at-modal', [self.field('Название источника', name), self.field('Профили или конфигурация', content), msg,
            node('p', 'at-footnote', label('До 256 КиБ и 2048 профилей. Atlas проверит конфигурацию до сохранения. Чтобы обновить рабочий туннель, примените настройки.'))]),
            node('div', 'right', [atlasElement('button', { 'class': 'btn', click: ui.hideModal }, 'Отмена'), self.button('Импортировать профили', function() {
                return result(api.importProfiles(name.value.trim(), content.value, source.id || '')).then(function(r) {
                    ui.hideModal();
                    ui.addNotification(null, node('p', '', label('Импортировано профилей: ' + r.count + ((r.warnings || []).length ? ' · пропущено: ' + r.warnings.length : ''))), 'info');
                    return self.reload();
                }).catch(function(e) { msg.textContent = e.message; });
            }, 'primary')])]);
    },
    deleteDialog: function(sub) {
        var self = this;
        ui.showModal('Удалить подписку?', [node('p', '', label('«' + sub.name + '» и её сохранённые серверы будут удалены. Для изменения работающего туннеля примените настройки.')),
            node('div', 'right', [atlasElement('button', { 'class': 'btn', click: ui.hideModal }, 'Отмена'), self.button('Удалить', function() { return result(api.deleteSubscription(sub.id)).then(function() { ui.hideModal(); return self.reload(); }); }, 'danger')])]);
    },
    nodesPage: function() {
        var self = this, d = self.data, checks = d.checks || {}, measured = (d.runtime || {}).measurements || {};
        var search = node('input', 'at-input at-search', [], { placeholder: 'Поиск сервера или подписки…', value: self.search, 'aria-label': 'Поиск сервера', focus: function() { self.searchFocused = true; }, blur: function() { self.searchFocused = false; } });
        var container = node('div', 'at-table-wrap at-profile-rows');
        var pages = node('div', 'at-actions at-profile-pages', [], { 'aria-label': 'Страницы профилей' });
        var syncNote=node('p','at-footnote at-profile-sync-note',[],{hidden:true});
        var filterSummary = node('div', 'at-profile-filter-summary', [], { role: 'status', 'aria-live': 'polite' });
        var showAll = node('input', '', [], { type: 'checkbox', checked: !!self.showExcludedProfiles });
        function rate(n){var recent=(self.speeds||{})[n.key],m=measured[n.key]||{};return recent && Date.now()-recent.at<600000 ? recent.rate : (m.detail||{}).mbps||0;}
        var sort=node('select','at-input at-profile-sort',[['priority','По приоритету'],['base','Исходный порядок'],['ping','Пинг ↑'],['rating','Рейтинг ↓'],['ytRank','Рейтинг YouTube ↓'],['speed','Загрузка ↓'],['youtube','YouTube ↓'],['country','Страна'],['subscription','Подписка']].map(function(x){return atlasElement('option',{value:x[0],selected:x[0]===(self.sortBy||'priority')},x[1]);}),{'aria-label':'Сортировка профилей',style:'width:auto;max-width:100%'});
        sort.addEventListener('change',function(){self.sortBy=sort.value;self.nodePage=0;table();});
        var pingOnly=node('input','at-ping-only',[],{type:'checkbox',checked:!!self.pingOnly});
        var filterBar = node('div', 'at-profile-filter-bar', [filterSummary,atlasElement('label',{'class':'at-checkbox',title:'Только свежие успешные автоматические замеры'},[pingOnly,label('Только прошедшие пинг')]), atlasElement('label', { 'class': 'at-checkbox' }, [showAll, label('Показать все профили')])]);
        function table() {
            d = self.data; checks = d.checks || {}; measured = (d.runtime || {}).measurements || {};
            var query = self.search.toLowerCase();
            var allowed = d.nodes.filter(function(n) { return n.eligible !== false; });
            var excluded = d.nodes.length - allowed.length;
            var visible = self.showExcludedProfiles ? d.nodes : allowed;
            if(self.pingOnly)visible=visible.filter(function(n){var v=measured[n.key];return !!(d.running && v && v.ok && v.latency_ms>0 && liveMeasurementFresh(v,d.settings.auto_interval_seconds));});
            showAll.checked = !!self.showExcludedProfiles;
            filterSummary.replaceChildren(node('strong', '', label(self.showExcludedProfiles ? 'Показаны все профили' : excluded ? 'Список отфильтрован' : 'Все профили проходят фильтры')),
                node('small', '', label('Прошли фильтры: ' + allowed.length + ' из ' + d.nodes.length + '. ' + (self.showExcludedProfiles ? 'Исключены из выбора: ' : 'Скрыто из списка: ') + excluded + '.')));
            var activeProfiles=atlasActiveProfiles(d,self.liveSections);
            var known=Object.create(null),oldMembers=Object.create(null);d.nodes.forEach(function(n){known[n.key]=true;});
            (self.liveSections || []).forEach(function(section){(section.groups || []).forEach(function(group){(group.members || []).forEach(function(m){var match=String(m.tag || '').match(/(?:^|_)([a-f0-9]{32})$/);if(match && !known[match[1]])oldMembers[match[1]]=true;});});});
            var oldCount=Object.keys(oldMembers).length;syncNote.hidden=!oldCount;syncNote.textContent=oldCount ? 'Каталог изменён: в работающем движке осталось старых профилей — '+oldCount+'. Чтобы синхронизировать состав, нажмите «Применить изменения» в обзоре.' : '';
            if(self.pingOnly)filterSummary.replaceChildren(label('Свежий успешный пинг · '+visible.length+' из '+d.nodes.length));
            var matches = visible.filter(function(n) { return (n.name + ' ' + n.subscription).toLowerCase().indexOf(query) >= 0; });
            if(!self.sortBy || self.sortBy==='priority'){
                var preferred=[d.settings.favorite_profile].concat(d.settings.favorite_order||[]);
                function rank(n){var i=preferred.indexOf(n.key);return i<0?preferred.length:i;}
                matches.sort(function(a,b){return rank(a)-rank(b);});
            }else if(self.sortBy!=='base'){
                var metric=function(n){
                    var v=measured[n.key];
                    if(self.sortBy==='ytRank'){var test=((self.ytBatch||{}).rows||{})[n.key];return test&&Number.isFinite(test.score)?-test.score:Infinity;}
                    if(self.sortBy==='youtube')return -videoRate(self,n);
                    if(self.sortBy==='speed')return -rate(n);
                    if(!v||!v.ok||!liveMeasurementFresh(v,d.settings.auto_interval_seconds))return Infinity;
                    return self.sortBy==='ping'?v.latency_ms:-(v.rating||0);
                };
                matches.sort(function(a,b){return ['country','subscription'].indexOf(self.sortBy)>=0?String(a[self.sortBy]||'яя').localeCompare(String(b[self.sortBy]||'яя'),'ru'):metric(a)-metric(b);});
            }
            var size = 50, last = Math.max(0, Math.ceil(matches.length / size) - 1);
            self.nodePage = Math.max(0, Math.min(self.nodePage || 0, last));
            var offset = self.nodePage * size, list = matches.slice(offset, offset + size);
            function pageButton(title, step, disabled) { return node('button', 'at-btn small', label(title), {type: 'button', disabled: disabled, click: function() { self.nodePage += step; table(); }}); }
            pages.replaceChildren(node('span', 'at-footnote', label(matches.length ? 'Показаны ' + (offset + 1) + '–' + (offset + list.length) + ' из ' + matches.length : 'Найдено: 0')));
            if (matches.length > size) {
                pages.appendChild(pageButton('Назад', -1, self.nodePage === 0));
                pages.appendChild(pageButton('Далее', 1, self.nodePage === last));
            }
            container.replaceChildren(node('table', 'at-table', [node('thead', '', node('tr', '', ['Сервер', 'Протокол', 'Страна выхода', 'Подписка', 'HTTPS проверка', 'Настройка'].map(function(t) { return node('th', '', label(t)); }))),
                node('tbody', '', list.map(function(n) {
                    var c = checks[n.key], live=measured[n.key],fresh=liveMeasurementFresh(live,d.settings.auto_interval_seconds);
                    var usage=activeProfiles[n.key],active=!!usage,favorite=d.settings.favorite_profile===n.key;
                    var yt=((self.ytBatch||{}).rows||{})[n.key];
                    var speeds=[rate(n)?'↓ '+rate(n)+' Мбит/с':'',videoRate(self,n)?'YouTube '+videoRate(self,n).toFixed(2)+' Мбит/с':''].filter(Boolean);
                    var measurement=node('div','at-measurement',[speeds.length?node('small','at-speed-note',label(speeds.join(' · '))):label(''),yt&&Number.isFinite(yt.score)?node('small','',label('YouTube · '+yt.score+'/100 · '+yt.rate+' Мбит/с')):label(''),live && fresh && live.ok && Number.isFinite(live.rating) ? node('button','at-pill '+(live.rating>=80?'success':live.rating>=50?'warning':'danger'),label(live.rating+'/100'),{type:'button',title:'Рейтинг · замеров: '+live.samples+' · Подробнее',click:function(){atlasRating(self,n,live);}}) : label(''),pill(live ? !fresh ? 'Замер устарел' : live.ok ? live.latency_ms+' мс' : 'Не прошёл' : 'Нет замера',live && fresh ? live.ok ? 'success at-latency' : 'danger' : 'neutral'),node('small','',label(live ? liveDate(live.checked_at) : n.eligible === false ? 'Профиль исключён фильтрами' : 'Ожидается успешный замер')),c ? node('small','',label('Вручную: '+(c.ok ? c.latency_ms+' мс' : 'не прошёл')+' · '+date(c.checked)),{'title':c.error || ''}) : label('')]);
                    return node('tr', (active ? 'selected ' : '')+(favorite ? 'favorite' : ''), [node('td', '', [node('div','at-profile-title',[node('strong', '', label(n.name)),active ? pill('Активен','success') : label(''),favorite ? pill('Любимый','purple') : (d.settings.favorite_order||[]).indexOf(n.key)>=0 ? pill('№'+(d.settings.favorite_order.indexOf(n.key)+1),'purple'): label('')]), node('small', '', label(n.server + ':' + n.port)), node('small','at-profile-meta',label(n.type.toUpperCase()+' · '+(n.country || '—')+' · '+n.subscription+(n.country_source==='exit-ip'?' · IP ✓':'')),{title:n.country_source==='exit-ip'?'Проверена по IP · '+date(n.country_verified_at):''}), active ? node('small','at-profile-usage',label(usage.sections.length ? 'Секции: '+usage.sections.join(', ') : usage.sources.join(' · '))) : label(''), n.eligible === false ? pill('Исключён фильтром', 'neutral') : label('')]), node('td', '', pill(n.type.toUpperCase(), 'neutral')), node('td', '', [node('strong', '', label(n.country || 'Неизвестна')), node('small', '', label(n.country_source === 'exit-ip' ? 'Проверена по IP · ' + date(n.country_verified_at) : '')), self.button('Проверить IP выхода', function() { return self.action('geo_check', n.key); }, 'small', self.busy())]), node('td', '', label(n.subscription)), node('td', '', measurement), node('td', 'at-profile-tools', [priorityStar(self,n),node('div','at-actions at-profile-actions',[node('div','at-compact-only',profileAction(self,'IP выхода','IP',function(){return self.action('geo_check',n.key);},'small',self.busy())),profileAction(self,favorite ? 'Убрать любимый' : 'Любимый',favorite?'♥':'♡',function(){
                        if(self.switchingProfile)return;
                        self.switchingProfile=true;
                        var key=favorite ? '' : n.key;
                        var request=self.data.running ? {quick_favorite:key} : Object.assign({},self.data.settings,{selected:key ? 'auto' : self.data.settings.selected,favorite_profile:key});
                        return result(api.saveSettings(request)).then(function(reply){
                            if(reply.needs_apply)return self.action('apply');
                            if(!reply.switched || self.tab!=='nodes')return self.reload();
                            var selections=reply.selections || {};
                            self.data.settings.favorite_profile=key;
                            if(key)self.data.settings.selected='auto';
                            (self.liveSections || []).forEach(function(section){
                                (section.groups || []).forEach(function(group){
                                    if(selections[group.tag])group.selected=selections[group.tag];
                                });
                            });
                            if(key && selections.proxy===key && self.data.runtime){
                                self.data.runtime.selected=key;
                                self.data.runtime.name=n.name;
                                self.data.runtime.available=true;
                            }
                            if(self.updateNodeTable)self.updateNodeTable();
                            var pending=self.liveSectionsRequest || Promise.resolve();
                            return Promise.all([self.requestStatus(true),pending.then(function(){return self.requestLiveSections();})]).then(function(values){
                                if(self.tab!=='nodes')return;
                                self.data=values[0];self.liveSections=values[1].sections || [];self.draw();
                            });
                        }).finally(function(){self.switchingProfile=false;});
                    },'small',self.busy() || (!favorite && n.eligible===false)),profileAction(self,rate(n)?rate(n)+' Мбит/с':'Скорость','Скорость',function(){atlasSpeed(self,n);},'small',!d.running||n.eligible===false),profileAction(self,videoRate(self,n)?'YouTube · '+videoRate(self,n).toFixed(2)+' Мбит/с':'YouTube','YouTube',function(){atlasVideoDialog(self,n);},'small',!d.running||n.eligible===false)])])]);
                }))]));
            if (!list.length) container.appendChild(!d.nodes.length ? self.empty('Серверов нет', 'Добавьте и обновите подписку.') : !self.showExcludedProfiles && !allowed.length ? self.empty('Все профили исключены фильтрами', 'Измените общие фильтры или включите «Показать все профили».') : self.pingOnly && !visible.length ? self.empty('Нет свежих успешных замеров', 'Дождитесь автопроверки или снимите флажок «Только прошедшие пинг».') : self.empty('Ничего не найдено', 'Измените запрос. Поиск идёт среди показанных профилей.'));
        }
        self.updateNodeTable = table;
        if(!self.ytChecked || Date.now()-self.ytChecked>60000){self.ytChecked=Date.now();ytWatch(self);}
        pingOnly.addEventListener('change',function(){self.pingOnly=pingOnly.checked;self.nodePage=0;table();});
        showAll.addEventListener('change', function() { self.showExcludedProfiles = showAll.checked; self.nodePage = 0; table(); });
        search.addEventListener('input', function() { self.search = search.value; self.nodePage = 0; table(); }); table();
        var eligible = d.nodes.filter(function(n) { return n.eligible !== false; }).length;
        var runtime = d.runtime || {};
        var waiting=runtime.favorite_wait||[];
        var waitNote=waiting.length?node('div','at-actions at-favorite-wait',[
            node('span','at-footnote',label('Резерв после сбоя любимого · '+waiting.map(function(row){
                return row.name+' ('+row.count+'/2, '+(row.seconds?'проверка через ≈'+row.seconds+' с':'ожидается проверка')+')';
            }).join(' · '))),
            self.button('Проверить и вернуть',function(){
                if(self.switchingProfile)return;
                self.switchingProfile=true;
                return result(api.saveSettings({quick_favorite:d.settings.favorite_profile})).then(function(reply){
                    if(reply.needs_apply)return self.action('apply');
                    return self.requestLiveSections().then(function(v){self.liveSections=v.sections||[];return self.reload();});
                }).finally(function(){self.switchingProfile=false;});
            },'small',self.busy()||runtime.wan_down)
        ]):label('');
        return node('div', 'at-content', [self.sectionHead('Доступные серверы', '', self.button('Ручная HTTPS-проверка', function() { return self.action('probe'); }, 'primary', self.busy() || !eligible)),
            atlasElement('details',{'class':'at-profile-help'},[atlasElement('summary',{},'О проверках'),node('p','at-footnote',label('Движок проверяет профили с заданным интервалом. Atlas раз в минуту смотрит готовые результаты, а действующий профиль может проверить отдельно перед общей очередью или при пропавшем замере. Ручной тест показан отдельно. Любимый профиль переключается для новых соединений в автоматических секциях, где проходит фильтры. Если нет свежего замера, Atlas сначала проверяет этот профиль. При отказе выбирается запасной. Ручной выбор в отдельной секции сохраняется.')),node('p','at-footnote',label('Проверка страны выполняет HTTPS запрос через выбранный профиль к ipapi.co. Сервис видит выходной IP; Atlas сохраняет только код страны и время. При изменении страны фильтры применяются заново; если допустимых серверов нет, туннель останавливается с fail-closed.'))]),
            node('div','at-auto-card at-runtime-summary',[
                node('div','',[
                    node('h3','',label('Текущий общий профиль')),
                    node('strong','at-runtime-name',label(runtime.available && runtime.selected ? runtime.name+(runtime.last_delay_ms?' · '+runtime.last_delay_ms+' мс':'') : runtime.message || 'Данные движка недоступны')),
                    node('p','',label((d.settings.selected==='auto'?'Авто · '+({fastest:'минимальный пинг',slowest:'максимальный пинг',stable:'стабильный',smart:'умный выбор'}[d.settings.auto_strategy]||'по задержке'):'Ручной выбор')+' · допущено '+eligible+' из '+d.nodes.length+(runtime.selected?' · в группе '+runtime.candidate_count:''))),
                    (d.settings.countries||[]).length || (d.settings.excluded_countries||[]).length ? node('p','',label('Страны: '+((d.settings.countries||[]).join(', ')||'все')+((d.settings.excluded_countries||[]).length?' · исключены '+d.settings.excluded_countries.join(', '):''))) : label('')
                ]),self.button('Общие фильтры профилей',function(){self.autoDialog();},'small',self.busy())]),
            waitNote,
            (runtime.groups || []).length ? node('section', 'at-card at-padded', [node('h3', '', label('Пулы подписок')), node('div', '', (runtime.groups || []).map(function(g) { var sub = d.subscriptions.find(function(x) { return 'pool_' + x.id === g.group; }); return node('p', 'at-footnote', label((sub ? sub.name : g.group) + ': ' + g.name)); }))]) : label(''),
            eligible === 1 ? node('p', 'at-inline-error', label('Фильтры оставили один узел. При его отказе переключаться не на что; другая страна автоматически не добавится.')) : label(''),
            runtime.wan_down ? node('p','at-inline-error',label('Нет внешнего подключения WAN. Автовыбор Atlas приостановлен.')) : label(''),filterBar, syncNote, search,node('div','at-actions',[sort,self.button('Рейтинг YouTube',function(){ytBatchDialog(self);},'small',self.readonly),self.button('К секциям',function(){self.navigate('routing');},'small',self.busy()),self.button('Избранные · '+(d.settings.favorite_order||[]).length+'/16',function(){if(!self.switchingProfile)atlasPriorities(self);},'small')]), pages, container]);
    },
    autoDialog: function() {
        var self = this, s = self.data.settings;
        var countries = node('input', 'at-input', [], { value: (s.countries || []).join(', '), placeholder: 'EE, DE — пусто означает все страны' });
        var excludedCountries = node('input', 'at-input', [], { value: (s.excluded_countries || []).join(', '), placeholder: 'RU — исключить профили из России' });
        var preferredCountries = node('input', 'at-input', [], { value: (s.preferred_countries || []).join(', '), placeholder: 'EE, DE — приоритет по порядку' });
        var warmReserve=node('input','',[],{type:'checkbox',checked:!!s.warm_reserve});
        var verifiedCountries = node('input', 'at-verified-countries', [], { type: 'checkbox', checked: !!s.require_verified_countries });
        var protocols = node('input', 'at-input', [], { value: (s.protocols || []).join(', '), placeholder: 'vless, trojan — пусто означает все протоколы' });
        var include = node('input', 'at-input', [], { value: (s.include_names || []).join(', '), placeholder: 'Например: Example' });
        var exclude = node('input', 'at-input', [], { value: (s.exclude_names || []).join(', '), placeholder: 'Например: test, backup' });
        var interval = node('input', 'at-input at-auto-interval', [], { type: 'number', min: 0.01, step:'any', value: s.auto_interval_seconds || 60 });
        var intervalUnit=node('select','at-input at-auto-interval-unit',[atlasElement('option',{value:'1',selected:true},'Секунды'),atlasElement('option',{value:'60'},'Минуты')]);
        var previousUnit=1;
        intervalUnit.addEventListener('change',function(){var next=Number(intervalUnit.value);interval.value=String(Math.round(Number(interval.value)*previousUnit)/next);previousUnit=next;});
        var tolerance = node('input', 'at-input', [], { type: 'number', min: 1, max: 2000, value: s.auto_tolerance_ms || 80 });
        var minPing = node('input', 'at-input', [], { type: 'number', min: 0, max: 60000, value: s.min_ping_ms || 0 });
        var maxPing = node('input', 'at-input', [], { type: 'number', min: 0, max: 60000, value: s.max_ping_ms || 0 });
        var strategy = node('select', 'at-input', [atlasElement('option', { value: 'fastest', selected: (s.auto_strategy || 'fastest') === 'fastest' }, 'Минимальный пинг'), atlasElement('option', { value: 'slowest', selected: s.auto_strategy === 'slowest' }, 'Максимальный пинг'), atlasElement('option', { value: 'stable', selected: s.auto_strategy === 'stable' }, 'Наиболее стабильный пинг'), atlasElement('option', { value: 'smart', selected: s.auto_strategy === 'smart' }, 'Умный выбор · видео и стабильность')]);
        var extensions = self.urltestExtensions(s);
        var testUrl = atlasLinkInput('',s.urltest_url || 'https://www.gstatic.com/generate_204','https://www.gstatic.com/generate_204');
        var interrupt = node('input', '', [], { type: 'checkbox', checked: !!s.interrupt_connections });
        var msg = node('p', 'at-inline-error');
        ui.showModal('Общие фильтры и проверка профилей', [node('div', 'at-modal', [
            node('div', 'at-actions', [self.button('Все страны', function() { countries.value = ''; })]),
            self.field('Страны', countries, 'Коды стран: EE — Эстония. Проверенная страна IP имеет приоритет над названием провайдера.'),
            self.field('Исключить страны', excludedCountries, 'Например RU. Исключённые страны никогда не попадают в auto пул.'),
            self.field('Предпочесть страны', preferredCountries, 'Порядок важен: EE, DE сначала выберет Эстонию, затем Германию.'),
            node('label', 'at-checkbox', [warmReserve,label('Готовить два резервных профиля · до двух фоновых проверок за 20 секунд')]), node('label','at-checkbox',[verifiedCountries, label('Для фильтров стран использовать только проверенный IP выхода')]),
            node('p', 'at-footnote', label('Проверьте нужные серверы в таблице перед включением. Результат действует 30 дней. Непроверенные страны исключаются при заданном фильтре.')),
            self.field('Критерий пинга', strategy, 'Учитывает стабильность и загрузки. Нестабильные профили временно уступают место исправным. Любимый профиль имеет приоритет среди исправных.'),
            node('div', 'at-grid-2', [self.field('Минимальный пинг, мс', minPing, '0 — без минимума.'), self.field('Максимальный пинг, мс', maxPing, '0 — без максимума; профили выше порога исключаются.')]),
            self.field('HTTPS адрес для проверки пинга', testUrl, 'Измеряется TLS/HTTP ответ через каждый прокси.'), extensions.element,
            self.field('Протоколы', protocols, 'vless, vmess, trojan, shadowsocks, hysteria2, tuic, socks, http'),
            self.field('Название содержит', include, 'Оставить только профили с указанным текстом в названии. Например LTE — останутся только LTE. Несколько значений через запятую: достаточно любого совпадения. Регистр не важен. Пусто — разрешить все названия.'),
            self.field('Исключить по названию', exclude, 'Например LTE — все профили с LTE в названии исключаются из доступного пула и автовыбора, остальные остаются. Регистр не важен; ищется часть названия, без регулярных выражений. Исключение имеет приоритет над полем «Название содержит». Пусто — никого не исключать.'),
            self.field('Проверять каждые', interval), self.field('Единица времени',intervalUnit,'Обход при отказе может проверить действующий профиль раньше.'), self.field('Порог улучшения задержки, мс', tolerance, 'Новый сервер должен быть быстрее текущего более чем на указанное число. Например, 151 → 73 мс — улучшение только 78 мс: порог 150 мс удержит текущий сервер. Для более частого выбора быстрого сервера можно задать 20 мс. Максимальный допустимый пинг задаётся отдельным полем выше.'),
            node('label', 'at-checkbox', [interrupt, label('Разрывать текущие соединения при переключении')]),
            node('p', 'at-footnote', label('Если выключено, новые соединения идут через выбранный сервер, текущие сохраняются. Если включено, переключение может прервать звонки и загрузки.')),
            node('p', 'at-footnote', label('Эти фильтры ограничивают профили во всех использующих их секциях. Они не включают автовыбор вместо ручного режима: режим каждой секции задаётся в её настройках. При нестандартных критериях трафик группы блокируется, пока нет свежего подходящего замера. Atlas Engine r2 и новее продолжает фоновые проверки без трафика; обычный sing-box приостанавливает их после 30 минут простоя.')), msg]),
            node('div', 'right', [atlasElement('button', { 'class': 'btn', click: ui.hideModal }, 'Отмена'), self.button(self.data.running ? 'Сохранить фильтры и применить' : 'Сохранить фильтры', function() {
                var seconds=Number(interval.value)*Number(intervalUnit.value);
                if(!Number.isFinite(seconds) || seconds<1 || seconds>9223372036 || Math.abs(seconds-Math.round(seconds))>0.000001){msg.textContent='Укажите интервал с точностью до секунды.';return Promise.resolve();}
                var settings = Object.assign({}, s, { selected: s.selected, countries: lines(countries.value), excluded_countries: lines(excludedCountries.value), preferred_countries: lines(preferredCountries.value), require_verified_countries: verifiedCountries.checked, warm_reserve:warmReserve.checked,auto_strategy: strategy.value, min_ping_ms: Number(minPing.value), max_ping_ms: Number(maxPing.value), urltest_url: testUrl.value.trim(), protocols: lines(protocols.value), include_names: lines(include.value), exclude_names: lines(exclude.value), auto_interval_seconds: Math.round(seconds), auto_tolerance_ms: Number(tolerance.value), interrupt_connections: interrupt.checked }, extensions.values());
                return result(api.saveSettings(settings)).then(function() { ui.hideModal(); return self.data.running ? self.action('apply') : self.reload(); }).catch(function(e) { msg.textContent = e.message; error(e); });
            }, 'primary')])]);
    },
    urltestExtensions: function(settings) {
        var self=this, features=self.data.engine_features || [], reserves=(settings.urltest_fallbacks || []).slice(), list=node('div','at-urltest-reserves',[]);
        function redraw() {
            list.replaceChildren();
            reserves.forEach(function(key,index) {
                var select=node('select','at-input',[]);
                function compact() {
                    var selected=reserves[index], member=(self.data.nodes || []).find(function(n){return n.key===selected;});
                    select.replaceChildren(atlasElement('option',{value:selected,selected:true},member ? member.name : 'Сохранённый профиль недоступен'));
                }
                compact();
                select.addEventListener('focus',function(){select.replaceChildren();(self.data.nodes || []).forEach(function(n){select.appendChild(atlasElement('option',{value:n.key,selected:n.key===reserves[index]},n.name));});if (!(self.data.nodes || []).some(function(n){return n.key===reserves[index];})) select.appendChild(atlasElement('option',{value:reserves[index],selected:true},'Сохранённый профиль недоступен'));});
                select.addEventListener('blur',compact);
                select.addEventListener('change',function(){reserves[index]=select.value;});
                list.appendChild(node('div','at-actions',[select,self.button('Выше',function(){if(index){var value=reserves[index-1];reserves[index-1]=reserves[index];reserves[index]=value;redraw();}},'ghost',index===0),self.button('Убрать',function(){reserves.splice(index,1);redraw();},'ghost')]));
            });
        }
        redraw();
        var mode=node('select','at-input at-download-mode',[atlasElement('option',{value:'default'},'Настройка движка'),atlasElement('option',{value:'off',disabled:features.indexOf('urltest.download_url')<0},'Выключено'),atlasElement('option',{value:'custom',disabled:features.indexOf('urltest.download_url')<0},'Свой адрес')]);
        mode.value=settings.urltest_download_check || 'default';
        var url=atlasLinkInput('at-download-url',settings.urltest_download_url || '','https://example.com/test.bin');
        var element=atlasElement('details',{},[atlasElement('summary',{},'Резервные серверы и проверка скачивания'),node('p','at-footnote',label('Резерв используется по порядку, когда нет основного сервера, подходящего по свежим замерам и вашим критериям. После восстановления группа возвращается к основным. Резервные серверы совместимы с приоритетом стран и порогами пинга. Проверка скачивания совместно с критериями Atlas требует Atlas Engine r3; перед переключением проверяется передача 64 КиБ через выбранный сервер. Для расширений нужен Atlas Engine.')),list,self.button('Добавить резервный сервер',function(){var available=(self.data.nodes || []).find(function(n){return reserves.indexOf(n.key)<0;});if(available){reserves.push(available.key);redraw();}},'ghost',features.indexOf('urltest.fallbacks')<0),self.field('Проверка скачивания 64 КиБ перед переключением',mode),self.field('Адрес файла для проверки',url),node('p','at-footnote',label('Расширения установленного движка: '+(features.join(', ') || 'не обнаружены')+'. Штатный sing-box сохраняет прежнее поведение. Сохранённые неподдерживаемые настройки требуют совместимого движка или очистки.'))]);
        return {element:element,values:function(){return {urltest_fallbacks:reserves.slice(),urltest_download_check:mode.value,urltest_download_url:mode.value==='custom' ? url.value.trim() : ''};}};
    },
    field: function(title,input,hint) { var help=atlasHelpBox(title,hint,input);if(input.setAttribute)input.setAttribute('aria-label',title);return node('div','at-field',[node('span','',label(title)),input,hint ? node('small','',label(hint)) : label(''),help]); },

    cloneSectionDialog: function(section) {
        var self=this,name=node('input','at-input at-clone-name',[],{value:(section.name+' копия').slice(0,48),maxlength:48});
        ui.showModal('Копировать сохранённую секцию',[atlasElement('button',{class:'btn',click:ui.hideModal},'Отмена'),self.field('Новое название',name),node('p','at-footnote',label('Будет скопирована последняя сохранённая версия. Копия выключена, имеет новый ID и не открывает прокси-порт. Несохранённые изменения формы не входят в копию.')),self.button('Создать копию',function(){return result(api.sectionClone(section.id,name.value.trim())).then(function(){ui.hideModal();return self.reload();});},'primary',self.busy())]);
    },
    plannerCard: function() {
        var self=this;
        function preview(validate){return result(api.configPreview(validate)).then(function(r){self.jsonDownloadDialog(validate?'Конфигурация проверена движком':'Предпросмотр конфигурации','atlas-config-preview.json',r.config,'Показаны сохранённые настройки. Секреты и произвольные поля протоколов скрыты. Служба и настройки не изменены. '+(r.conflicts.length ? 'Найдены перекрытия: '+r.conflicts.map(function(x){return x.section+' → '+x.earlier+' ('+x.domain+')';}).join('; ') : 'Перекрытия не найдены в первых 1000 простых доменных правил. Сложные правила и SRS требуют отдельной проверки.'));});}
        return node('section','at-card at-padded',[node('h3','',label('Проверка до применения')),node('p','at-footnote',label('Работает с сохранёнными настройками. Просмотрите конфигурацию, проверьте её установленным sing-box или объясните маршрут без сетевых запросов и перезапуска.')),node('div','at-actions',[self.button('Предпросмотр конфигурации',function(){return preview(false);},'ghost',self.busy()),self.button('Проверить без применения',function(){return preview(true);},'ghost',self.busy()),self.button('Объяснить маршрут',function(){self.routeExplainDialog();},'primary',self.busy())])]);
    },
    routeExplainDialog: function() {
        var self=this,fields={};
        [['domain','Домен','example.org'],['ip','Известный IP назначения','1.1.1.1'],['source_ip','IP устройства','192.0.2.25'],['port','Порт','443'],['inbound','Вход sing-box','tun']].forEach(function(x){fields[x[0]]=node('input','at-input at-explain-'+x[0],[],{value:x[0]==='port'?'443':x[0]==='inbound'?'tun':'',placeholder:x[2]});});
        var network=node('select','at-input at-explain-network',[atlasElement('option',{value:'tcp'},'TCP'),atlasElement('option',{value:'udp'},'UDP')]);
        var protocol=node('select','at-input at-explain-protocol',['tls','http','dns','quic',''].map(function(x){return atlasElement('option',{value:x},x||'Неизвестен');}));
        var output=node('div','at-explain-result');
        ui.showModal('Объяснение маршрута',[atlasElement('button',{class:'btn',click:ui.hideModal},'Закрыть'),node('div','at-grid-2',Object.keys(fields).map(function(k){return self.field({domain:'Домен',ip:'IP назначения',source_ip:'IP устройства',port:'Порт',inbound:'Вход'}[k],fields[k]);}).concat([self.field('Транспорт',network),self.field('Распознанный протокол',protocol)])),node('p','at-footnote',label('Это разбор правил, а не сетевой тест. Для точного результата укажите известные IP и протокол. Без них и при бинарном SRS ответ может быть неопределённым.')),output,self.button('Показать маршрут',function(){var query={network:network.value,protocol:protocol.value};Object.keys(fields).forEach(function(k){if(fields[k].value.trim())query[k]=k==='port'?Number(fields[k].value):fields[k].value.trim();});return result(api.routeExplain(query)).then(function(r){output.replaceChildren(node('strong','',label(r.certain ? 'Маршрут: '+(r.action==='reject'?'Блокировать':r.outbound) : 'Неопределённо: не хватает данных для предыдущих правил')),node('pre','',label(JSON.stringify(r.trace,null,2))));});},'primary',self.busy())]);
    },

    siteCheckFields: function(section) {
        var self=this, rows=(section.site_checks || []).map(function(c){return Object.assign({},c);}), holder=node('div','at-site-checks');
        function redraw(){holder.replaceChildren.apply(holder,rows.map(function(c,index){
            var url=atlasLinkInput('at-site-url',c.url || '','https://www.youtube.com/');
            var statuses=node('input','at-input at-site-statuses',[],{value:(c.statuses || [200]).join(', '),placeholder:'200'});
            var marker=node('input','at-input at-site-marker',[],{value:c.contains || '',placeholder:'Необязательно: название сайта на странице'});
            url.addEventListener('input',function(){c.url=url.value;});statuses.addEventListener('input',function(){c.statuses=lines(statuses.value).map(Number);});marker.addEventListener('input',function(){c.contains=marker.value;});
            return node('div','at-site-row',[self.field('Адрес сайта для проверки',url,'Откройте этот адрес в браузере и скопируйте окончательный HTTPS URL после перенаправления.'),node('div','at-grid-2',[self.field('Успешные HTTP ответы',statuses,'Обычно 200; для пустого тестового ответа — 204. Ответ 403 не считается успехом.'),self.field('Текст, который должен быть на странице',marker,'Дополнительная проверка в первых 64 КиБ. Помогает отличить сайт от заглушки. Проверка страницы не доказывает воспроизведение видео.')]),self.button('Убрать проверку',function(){rows.splice(index,1);redraw();},'danger-link')]);
        }));}
        redraw();
        return {element:node('section','at-site-editor',[node('h3','',label('Какие сайты должны работать через этот профиль?')),node('p','at-footnote',label('Atlas проверяет каждый кандидат отдельно. Для группы YouTube укажите страницу YouTube; для другой группы — её сайт. Все заданные проверки должны пройти. Если подходящего профиля нет, эта группа блокируется, а не переходит напрямую. До трёх сайтов; периодический перебор выполняется ограниченными порциями.')),holder,self.button('+ Проверка сайта',function(){if(rows.length<3){rows.push({url:'',statuses:[200],contains:''});redraw();}},'ghost')]),values:function(){return rows.map(function(c){return {url:(c.url || '').trim(),statuses:c.statuses || [200],contains:c.contains || ''};});}};
    },
    sectionLayout: function(content) {
        var connection=[],targets=[],sources=[],exceptions=[],checks=[],extras=[],errors=[];
        Array.from(content.children).forEach(function(child){
            var text=child.textContent || '',cls=child.getAttribute ? child.getAttribute('class') || '' : child.attributes && child.attributes.class || '';
            if(cls.indexOf('at-inline-error')>=0)errors.push(child);
            else if(cls.indexOf('at-section-sources-editor')>=0)sources.push(child);
            else if(cls.indexOf('at-section-connection-rules')>=0)targets.push(child);
            else if(cls.indexOf('at-site-editor')>=0 || text.indexOf('Автопроверка серверов этой секции')===0)checks.push(child);
            else if(text.indexOf('Исключения только из этой секции')===0)exceptions.push(child);
            else if(cls.indexOf('at-grid-2')>=0 && text.indexOf('Домены')===0){var primary=[],extra=[];Array.from(child.children).forEach(function(field,index){(index<3 ? primary : extra).push(field);});targets.push(node('div','at-grid-2',primary));extras.push(node('div','at-grid-2',extra));}
            else if(cls.indexOf('at-pool-choices')>=0 || cls.indexOf('at-section-choice-box')>=0 || /^(Название|Группа включена|Действие|Подключение для группы|Подписки с профилями|Исходящий VPN-интерфейс)/.test(text))connection.push(child);
            else extras.push(child);
        });
        content.replaceChildren.apply(content,[node('section','at-section-step',[node('h3','',label('1. Подключение и профили')),node('p','at-footnote',label('Эта секция объединяет подключение и его сайты. Все домены, IP и списки ниже используют выбранное здесь подключение. При автовыборе сервер может меняться, а списки остаются у секции.')),node('div','',connection)]),node('section','at-section-step',[node('h3','',label('2. Домены и IP этой секции')),node('p','at-footnote',label('Домены и IP назначения выбирают адреса сайтов. Полностью маршрутизированные IP выбирают устройства целиком — независимо от сайтов. Дополнительные ограничения доступны в технических параметрах.')),node('div','',targets)]),node('section','at-section-step',sources),node('section','at-section-step',exceptions),node('section','at-section-step',[node('h3','',label('4. Проверка работоспособности')),checks]),atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Технические параметры секции'),node('div','',extras)])].concat(errors));
        return content;
    },
    routingLayout: function(content) {
        var self=this,basic=[],common=[],actions=[],diagnostics=[],lists=[],network=[],legacy=[],other=[];
        Array.from(content.children).forEach(function(child){
            var text=child.textContent || '',cls=child.getAttribute ? child.getAttribute('class') || '' : child.attributes && child.attributes.class || '';
            if(cls.indexOf('at-global-direct')>=0 || cls.indexOf('at-global-block')>=0)common.push(child);
            else if(cls==='at-actions')actions.push(child);
            else if(cls.indexOf('at-adaptive-card')>=0 || text.indexOf('Куда направлять трафик')===0 || text.indexOf('Режим маршрутизации')===0 || text.indexOf('Секции: подключение')===0)basic.push(child);
            else if(cls.indexOf('at-legacy-tunnel')>=0)legacy.push(child);
            else if(text.indexOf('Проверка до применения')===0 || text.indexOf('Журнал службы')===0)diagnostics.push(child);
            else if(text.indexOf('Импорт локального списка')===0 || text.indexOf('Удалённые списки правил')===0)lists.push(child);
            else if(text.indexOf('Транспорт и синхронизация')===0)network.push(child);
            else other.push(child);
        });
        function fold(name,items){return items.length ? atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},name),node('div','at-content at-advanced-content',items)]) : label('');}
        var guide=node('section','at-card at-padded at-guide',[node('p','at-footnote',label('У каждой секции свои серверы и сайты. Исключения действуют для всех секций.')),self.button('Мои списки · '+(self.data.settings.list_catalogue || []).length,function(){self.listCatalogueDialog();},'ghost at-library-launch',self.busy())]);
        content.replaceChildren.apply(content,[guide].concat(basic,common,actions,[atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Общие списки и дополнительные инструменты'),node('div','at-content at-advanced-content',[fold('Общие списки: прямой доступ и блокировка',lists),fold('Сетевые ограничения для всех секций',network),fold('Проверка правил и журнал',diagnostics),fold('Общий прокси без секции — старый формат',legacy)].concat(other))])]));
        return content;
    },
    wizardWait: function() {
        var self=this,deadline=Date.now()+120000;
        function wait(){return self.requestStatus(true).then(function(d){self.data=d;var job=d.job || {};if(job.status==='error')throw new Error(job.message || 'Операция не завершилась');if(['queued','running'].indexOf(job.status)<0)return d;if(Date.now()>deadline)throw new Error('Обновление ещё выполняется. Дождитесь его завершения и повторите сохранение группы.');return new Promise(function(resolve){setTimeout(resolve,1500);}).then(wait);});}
        return wait();
    },
    listsPage: function() {
        var self=this,items=self.data.settings.list_catalogue || [],sources=self.data.settings.remote_lists || [];
        return node('div','at-content',[
            self.sectionHead('','',self.button('+ Создать список',function(){self.listCatalogueDialog(function(){self.draw();});},'primary',self.busy())),
            node('section','at-card at-padded',[node('h3','',label('Подключённые списки')),node('p','at-footnote',label('Автообновление: каждые '+self.data.settings.interval_hours+' ч. Обновляются включённые списки; для применения обновлённых правил нажмите «Применить изменения» в обзоре.')),self.button('Обновить списки сейчас',function(){return self.action('refresh_lists');},'ghost',self.busy() || !sources.some(function(x){return x.enabled;})),
                sources.length ? node('div','at-privacy-list',sources.map(function(x){var section=(self.data.settings.sections || []).find(function(g){return g.id===x.section;});var state=!x.enabled ? 'Выключен' : x.error ? 'Ошибка' : x.updated ? 'Обновлён' : 'Ожидает загрузки';return node('div','at-privacy-row',[pill(state,!x.enabled ? 'neutral' : x.error ? 'danger' : x.updated ? 'success' : 'neutral'),node('span','',label(x.name+' · '+(section ? 'Секция: '+section.name : x.section ? 'Секция недоступна' : 'Общие правила')+' · '+(x.updated ? date(x.updated) : 'ещё не обновлялся')+(x.error ? ' · '+x.error : '')))]);})) : node('p','at-footnote',label('Подключённых списков пока нет.'))]),
            node('h3','',label('Сохранённые шаблоны')),
            items.length ? node('div','at-library-rows',items.map(function(item){
                var sections=(self.data.settings.remote_lists || []).filter(function(x){return x.source_catalogue_id===item.id;}).map(function(x){var group=(self.data.settings.sections || []).find(function(g){return g.id===x.section;});return group ? group.name : 'Общие правила';}).filter(function(x,i,a){return a.indexOf(x)===i;});
                return node('article','at-library-row',[node('strong','',label(item.name)),node('small','',label((item.content || item.content_set ? 'Домены / IP вручную' : 'Файл по ссылке')+' · '+(sections.length ? 'Используется: '+sections.join(', ') : 'Ещё не добавлен в секции'))),node('div','at-actions',[self.button('Изменить',function(){self.listCatalogueDialog(function(){self.draw();},item.id);},'small',self.busy())])]);
            })) : self.empty('Своих списков пока нет','Можно сохранить несколько ссылок или создать список доменов и IP вручную.',function(){self.listCatalogueDialog(function(){self.draw();});},'Создать первый список'),
            node('p','at-footnote',label('Создание списка само по себе не меняет маршруты. В настройке секции выберите его в «Мои списки». Уже добавленные копии редактируются в своей секции.'))
        ]);
    },
    listCatalogueDialog: function(done,initialId) {
        var self=this,items=JSON.parse(JSON.stringify(self.data.settings.list_catalogue || [])),editing='',mode='url',busy=false,message='',title='',url='',content='',format='auto',privateAccess=false,symlinks=false;
        function finish(){ui.hideModal();if(done)done();}
        function reset(){editing='';title='';url='';content='';mode='url';format='auto';privateAccess=false;symlinks=false;}
        function stageCurrent(required){
            if(!required && !title.trim() && !(mode==='url' ? url.trim() : content.trim()))return;
            if(!title.trim() || (mode==='url' ? !url.trim() : !content.trim()))throw new Error('Введите название и ссылку или содержимое списка');
            if(items.some(function(x){return x.id!==editing && x.name.toLowerCase()===title.trim().toLowerCase();}))throw new Error('Такое название уже есть в библиотеке');
            var item={id:editing || self.newGroupId(),name:title.trim(),url:mode==='url' ? url.trim() : '',content:mode==='text' ? content.trim() : '',format:format,allow_private:privateAccess,allow_symlinks:symlinks};
            items=items.filter(function(x){return x.id!==item.id;}).concat([item]);reset();
        }

        function editSource(item){return (Object.prototype.hasOwnProperty.call(item,'content') ? Promise.resolve({ok:true,source:item}) : result(api.saveSettings({catalogue_read:item.id}))).then(function(r){var value=r.source;editing=value.id;title=value.name;url=value.url || '';content=value.content || '';mode=content ? 'text' : 'url';format=value.format;privateAccess=!!value.allow_private;symlinks=!!value.allow_symlinks;draw();}).catch(function(e){message=e.message;draw();});}
        function draw(){
            var name=node('input','at-input at-library-name',[],{value:title,placeholder:'Например, Мои видео'});name.addEventListener('input',function(){title=name.value;});
            var kind=node('select','at-input at-library-kind',[atlasElement('option',{value:'url',selected:mode==='url'},'Ссылка на файл или файл роутера'),atlasElement('option',{value:'text',selected:mode==='text'},'Ввести домены или IP вручную')]);kind.addEventListener('change',function(){mode=kind.value;draw();});
            var savedAddress=/\/\[saved\]$/.test(url) ? url : '';
            var address=atlasLinkInput('at-library-url',savedAddress ? '' : url,savedAddress ? 'Ссылка сохранена · '+savedAddress.split('/')[2]+' — введите новую для замены' : 'https://example.org/domains.txt или file:///etc/atlas/list.txt');address.addEventListener('input',function(){url=address.value.trim() || savedAddress;});
            var text=node('textarea','at-input at-library-content',label(content),{rows:5,placeholder:'example.org\nexample.net',spellcheck:'false'});text.addEventListener('input',function(){content=text.value;});
            var formats=mode==='text' ? ['auto','domains','cidrs'] : ['auto','domains','cidrs','hosts','adguard','json','srs'];if(formats.indexOf(format)<0)format='auto';
            var select=node('select','at-input at-library-format',formats.map(function(f){return atlasElement('option',{value:f,selected:format===f},{auto:'Определить автоматически',domains:'Домены',cidrs:'IP и подсети',hosts:'Файл hosts',adguard:'Доменные правила AdGuard',json:'Правила sing-box JSON',srs:'Готовый список sing-box SRS'}[f]);}));select.addEventListener('change',function(){format=select.value;});
            var allow=node('input','',[],{type:'checkbox',checked:privateAccess}),follow=node('input','',[],{type:'checkbox',checked:symlinks});allow.addEventListener('change',function(){privateAccess=allow.checked;});follow.addEventListener('change',function(){symlinks=follow.checked;});
            var rows=items.map(function(item){return node('div','at-library-row',[node('strong','',label(item.name)),node('small','',label(item.content || item.content_set ? 'Свой текст · '+item.format : 'Источник файла · '+item.format)),node('div','at-actions',[self.button('Изменить',function(){return editSource(item);},'small',busy),self.button('Убрать из библиотеки',function(){items=items.filter(function(x){return x.id!==item.id;});if(editing===item.id)reset();draw();},'danger-link',busy)])]);});
            ui.showModal('Мои списки',[node('div','at-modal',[node('p','at-footnote',label('Сохраните источник один раз и выбирайте его в мастере, секциях или общих правилах. Библиотека сама не направляет и не блокирует трафик. Уже добавленные в секции копии сохраняют свои настройки.')),node('div','at-library-rows',rows),node('h3','',label(editing ? 'Изменить источник' : 'Новый источник')),self.field('Название списка',name),self.field('Как добавить свой список',kind),mode==='text' ? self.field('Домены или IP моего списка',text,'По одному на строку. Можно использовать комментарии # и //.') : self.field('Адрес списка или file:///путь',address,'Для сохранённого источника пустое поле оставляет прежнюю ссылку. Чтобы заменить её, вставьте новый адрес.'),self.field('Формат файла',select),mode==='url' ? atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Особые разрешения источника'),node('label','at-checkbox',[allow,label('Скачивать список из локальной сети')]),node('label','at-checkbox',[follow,label('Следовать ссылкам на локальные файлы')])]) : label(''),self.button('Добавить ещё один список',function(){try{stageCurrent(true);message='Список подготовлен. Можно заполнить следующий или сохранить библиотеку.';draw();}catch(e){message=e.message;draw();}},'ghost',busy),node('p','at-footnote',label('Изменение или удаление источника здесь не переписывает списки уже настроенных секций.')),node('p','at-inline-error',label(message))]),node('div','at-actions',[self.button('Отмена',finish,'ghost',busy),self.button('Сохранить библиотеку',function(){try{stageCurrent(false);}catch(e){message=e.message;draw();return;}busy=true;draw();return result(api.saveSettings({list_catalogue:items})).then(function(){return self.requestStatus(true);}).then(function(d){self.data=d;Array.from(self.root.querySelectorAll('select')).forEach(function(el){var cls=el.getAttribute ? el.getAttribute('class') || '' : el.attributes.class || '';if(cls.indexOf('at-community-catalog')>=0){var value=el.value;el.replaceChildren.apply(el,atlasSelectableLists(d.settings).map(function(x){return atlasElement('option',{value:x[0],selected:x[0]===value},x[1]);}));}});Array.from(self.root.querySelectorAll('button')).forEach(function(el){var cls=el.getAttribute ? el.getAttribute('class') || '' : el.attributes.class || '';if(cls.indexOf('at-library-launch')>=0)el.textContent='Мои списки · '+(d.settings.list_catalogue || []).length;});finish();}).catch(function(e){busy=false;message=e.message;draw();});},'primary',busy)])]);
        }
        var initial=initialId && items.find(function(x){return x.id===initialId;});
        if(initial)return editSource(initial);
        draw();
    },

    setupWizard: function() {
        var self=this,step=0,busy=false,saved=false,sectionId=self.newGroupId(),sourceId='',message=node('p','at-inline-error');
        var draft={source:(self.data.subscriptions || []).some(function(x){return x.enabled;}) ? 'all' : 'new',sourceName:'Мои профили',sourceText:'',sources:[],name:'',policy:'proxy',selection:'auto',profile:'',domains:'',devices:'',community:[],library:[],localDomains:'',localCidrs:'',remoteDomains:'',remoteCidrs:''};
        var catalogue=atlasCommunityLists();
        function subscriptions(){return (self.data.subscriptions || []).filter(function(x){return x.enabled;});}
        function sourceIDs(){return draft.source==='multiple' ? draft.sources : draft.source==='new' ? (sourceId ? [sourceId] : []) : [];}
        function candidates(){var ids=sourceIDs();return (self.data.nodes || []).filter(function(n){return n.eligible!==false && (!ids.length || ids.indexOf(n.key.slice(0,16))>=0);});}
        function input(key,placeholder,area){var el=node(area ? 'textarea' : 'input','at-input at-wizard-'+key,area ? label(draft[key]) : [],area ? {rows:4,placeholder:placeholder} : {value:draft[key],placeholder:placeholder});el.addEventListener('input',function(){draft[key]=el.value;});return el;}
        function select(key,items){var el=node('select','at-input at-wizard-'+key,items.map(function(x){return atlasElement('option',{value:x[0],selected:x[0]===draft[key]},x[1]);}));el.addEventListener('change',function(){draft[key]=el.value;});return el;}
        function makeLists(){var lists=[];function add(name,url,format){lists.push({id:self.newGroupId(),name:draft.name+' / '+name,url:url,format:format,policy:draft.policy,enabled:true,section:sectionId});}
            draft.library.forEach(function(id){var source=(self.data.settings.list_catalogue || []).find(function(x){return x.id===id;});if(!source)throw new Error('Мой список не найден; выберите его заново');add(source.name,source.url,source.format);lists[lists.length-1].source_catalogue_id=source.id;lists[lists.length-1].allow_private=!!source.allow_private;lists[lists.length-1].allow_symlinks=!!source.allow_symlinks;});
            draft.community.forEach(function(key){var item=catalogue.find(function(x){return x[0]===key;});add(item[1],'https://github.com/itdoginfo/allow-domains/releases/latest/download/'+key+'.srs','srs');});
            [['localDomains','Локальные домены','domains',true],['localCidrs','Локальные подсети','cidrs',true],['remoteDomains','Внешние домены','domains',false],['remoteCidrs','Внешние подсети','cidrs',false]].forEach(function(spec){lines(draft[spec[0]]).forEach(function(url,i){add(spec[1]+' '+(i+1),spec[3] && url.indexOf('file:///')!==0 ? 'file://'+url : url,spec[2]);});});return lists;}
        function validate(){if(step===0){if(draft.source==='multiple' && !draft.sources.length)throw new Error('Отметьте подписки или выберите все профили');if(draft.source==='new' && (!draft.sourceName.trim() || !draft.sourceText.trim()))throw new Error('Введите название и ссылку подписки или профиль');}
            if(step===1){if(!draft.name.trim())throw new Error('Введите название секции');if((self.data.settings.sections || []).some(function(x){return x.name.toLowerCase()===draft.name.trim().toLowerCase();}))throw new Error('Такое название секции уже используется');if(draft.policy==='proxy' && draft.source==='none')throw new Error('Выберите подписку или профиль на первом шаге');if(draft.policy==='proxy' && !candidates().length)throw new Error('Нет подходящих профилей. Проверьте подключение и общие фильтры.');if(draft.policy==='proxy' && draft.selection==='manual' && !candidates().some(function(n){return n.key===draft.profile;}))throw new Error('Выберите профиль из доступных подписок');}
            if(step===2){if(!lines(draft.domains).length && !lines(draft.devices).length && !draft.community.length && !draft.library.length && !['localDomains','localCidrs','remoteDomains','remoteCidrs'].some(function(k){return lines(draft[k]).length;}))throw new Error('Добавьте домены, список или IP устройства');['localDomains','localCidrs'].forEach(function(k){if(lines(draft[k]).some(function(x){return !/^\//.test(x) && !/^file:\/\//.test(x);}))throw new Error('Локальный список: укажите полный путь, например /etc/atlas/domains.txt');});['remoteDomains','remoteCidrs'].forEach(function(k){if(lines(draft[k]).some(function(x){return !/^https?:\/\//.test(x);}))throw new Error('Внешний список: укажите ссылку http:// или https://');});}}
        function provision(){if(draft.source!=='new')return Promise.resolve();var text=draft.sourceText.trim(),promise;
            if(/^(?:https?:\/\/|happ:\/\/crypt5\/)\S+$/.test(text)){var known=(self.data.subscriptions || []).map(function(x){return x.id;});promise=result(api.saveSubscription(sourceId,draft.sourceName.trim(),text,true,'',false)).then(function(){return self.requestStatus(true);}).then(function(d){self.data=d;if(!sourceId){var created=d.subscriptions.find(function(x){return known.indexOf(x.id)<0 && x.name===draft.sourceName.trim();});if(!created)throw new Error('Не найден добавленный источник');sourceId=created.id;}return result(api.action('refresh',sourceId));}).then(function(){return self.wizardWait();});}
            else promise=result(api.importProfiles(draft.sourceName.trim(),text,sourceId)).then(function(r){sourceId=r.id;return self.requestStatus(true);}).then(function(d){self.data=d;});return promise.then(function(){if(!sourceId)throw new Error('Источник не найден после добавления');});}
        function draw(){message=node('p','at-inline-error');var body=[],title=['Откуда взять серверы?','Как будет работать секция?','Для каких сайтов?','Проверьте перед сохранением'][step];
            if(step===0){var source=select('source',[['all','Все сохранённые профили'],['multiple','Выбрать сохранённые подписки'],['new','Добавить подписку или профиль'],['none','Без прокси — напрямую или блокировать']]);source.addEventListener('change',draw);body.push(self.field('Источник профилей',source));if(draft.source==='multiple')body.push(node('div','at-wizard-sources',subscriptions().map(function(x){var on=node('input','',[],{type:'checkbox',checked:draft.sources.indexOf(x.id)>=0});on.addEventListener('change',function(){draft.sources=draft.sources.filter(function(id){return id!==x.id;});if(on.checked)draft.sources.push(x.id);});return node('label','at-checkbox',[on,label(x.name+' · '+x.count+' профилей')]);})));if(draft.source==='new')body.push(self.field('Название источника',input('sourceName','Моя подписка')),self.field('Ссылка подписки или профиль',input('sourceText','https://… или vless://…',true),'Можно вставить подписку, один профиль или несколько ссылок профилей — по одной на строку.'));body.push(node('p','at-footnote',label(draft.source==='new' ? 'При нажатии «Далее» источник сохранится и обновится. Если отменить мастер после этого, он останется в разделе «Подключения».' : 'Подписка содержит серверы. Далее можно включить автоматический выбор или выбрать один сервер.')));}
            if(step===1){var policy=select('policy',[['proxy','Через прокси'],['direct','Напрямую'],['block','Блокировать']]);policy.addEventListener('change',draw);body=[self.field('Название секции',input('name','Например, Видео')),self.field('Как направлять трафик',policy)];if(draft.policy==='proxy'){var mode=select('selection',[['auto','Автовыбор из подходящих профилей'],['manual','Один выбранный профиль']]);mode.addEventListener('change',draw);body.push(self.field('Выбор сервера',mode,'Автовыбор проверяет профили и меняет сервер этой секции. Один профиль закрепляет сервер без автоматической замены.'));if(draft.selection==='manual')body.push(self.field('Профиль',select('profile',[['','Выберите профиль']].concat(candidates().map(function(n){return [n.key,n.name+' · '+n.subscription];})))));}body.push(node('p','at-footnote',label(draft.policy==='direct' ? 'Сайты этой секции увидят IP вашего провайдера.' : draft.policy==='block' ? 'Соединения с адресами этой секции будут запрещены.' : 'Выбранные сайты и устройства пойдут через сервер секции. Остальные правила не меняются.')));}
            if(step===2){
                var checks=catalogue.map(function(x){
                    var on=node('input','',[],{type:'checkbox',checked:draft.community.indexOf(x[0])>=0});
                    on.addEventListener('change',function(){draft.community=draft.community.filter(function(k){return k!==x[0];});if(on.checked)draft.community.push(x[0]);});
                    return node('label','at-checkbox',[on,label(x[1])]);
                });
                var library=atlasElement('details',{'class':'at-wizard-category',open:!!draft.library.length},[
                    atlasElement('summary',{},'Мои сохранённые списки'),
                    node('div','at-grid-2',(self.data.settings.list_catalogue || []).map(function(item){
                        var on=node('input','',[],{type:'checkbox',checked:draft.library.indexOf(item.id)>=0});
                        on.addEventListener('change',function(){draft.library=draft.library.filter(function(id){return id!==item.id;});if(on.checked)draft.library.push(item.id);});
                        return node('label','at-checkbox',[on,label(item.name)]);
                    })),
                    self.button('Создать или изменить мой список',function(){self.listCatalogueDialog(draw);},'ghost')
                ]);
                var extra=[self.field('Полностью маршрутизированные IP-адреса',input('devices','192.0.2.25\n192.0.2.0/24',true),'IP устройств вашей сети. Их интернет-соединения используют действие секции независимо от списка сайтов; локальная сеть и исключения сохраняются.')];
                [['localDomains','Локальные списки доменов','/etc/atlas/domains.txt'],['localCidrs','Локальные списки подсетей','/etc/atlas/subnets.txt'],['remoteDomains','Внешние списки доменов','https://example.org/domains.txt'],['remoteCidrs','Внешние списки подсетей','https://example.org/subnets.txt']].forEach(function(x){
                    extra.push(atlasElement('details',{'class':'at-wizard-category',open:!!draft[x[0]]},[
                        atlasElement('summary',{},x[1]),
                        self.field('По одному адресу файла на строку',input(x[0],x[2],true),x[0].indexOf('local')===0 ? 'Файл должен уже существовать на роутере.' : 'Atlas скачивает файл и обновляет его по общему расписанию.')
                    ]));
                });
                body=[
                    node('p','at-footnote',label('Укажите сайты или выберите готовый список. Можно использовать и то и другое.')),
                    self.field('Список пользовательских доменов',input('domains','youtube.com\nexample.org',true),'По одному домену на строку, без https://. Поддомены включены.'),
                    atlasElement('details',{'class':'at-wizard-category',open:!!draft.community.length},[
                        atlasElement('summary',{},'Списки сообщества'),
                        node('p','at-footnote',label('Выбранные списки используют действие этой секции.')),
                        node('div','at-grid-2',checks)
                    ]),
                    library,
                    atlasElement('details',{'class':'at-wizard-category at-wizard-advanced',open:!!draft.devices || ['localDomains','localCidrs','remoteDomains','remoteCidrs'].some(function(k){return !!draft[k];})},[
                        atlasElement('summary',{},'Дополнительно: устройства и ссылки на списки'),
                        node('div','',extra)
                    ])
                ];
            }
            if(step===3){body=[node('dl','at-details',[node('dt','',label('Секция')),node('dd','',label(draft.name)),node('dt','',label('Маршрут')),node('dd','',label(draft.policy==='proxy' ? draft.selection==='auto' ? 'Прокси · автовыбор' : 'Прокси · '+(candidates().find(function(x){return x.key===draft.profile;}) || {}).name : draft.policy==='direct' ? 'Напрямую' : 'Блокировка')),node('dt','',label('Правила')),node('dd','',label(lines(draft.domains).length+' доменов · '+makeLists().length+' списков · '+lines(draft.devices).length+' устройств/сетей'))]),node('p','at-footnote',label('Секция будет добавлена в конец. Существующие правила сохранятся; исключения остаются в приоритете. «Сохранить без применения» откладывает включение. «Сохранить и применить» запускает изменения и может ненадолго прервать соединение.'))];}
            var buttons=[self.button('Отмена',function(){self.wizardActive=false;ui.hideModal();},'ghost',busy)];if(step>0)buttons.push(self.button('Назад',function(){step--;draw();},'ghost',busy || saved));if(step<3)buttons.push(self.button('Далее',function(){try{validate();if(step===0){busy=true;draw();return provision().then(function(){if(draft.source==='none')draft.policy='direct';step++;busy=false;draw();}).catch(function(e){busy=false;draw();message.textContent=e.message;});}step++;draw();}catch(e){message.textContent=e.message;}},'primary',busy));else{buttons.push(self.button('Сохранить без применения',function(){return save(false);},'ghost',busy));buttons.push(self.button('Сохранить и применить',function(){return save(true);},'primary',busy));}ui.showModal('Новая секция · '+(step+1)+' из 4',[node('div','at-modal at-wizard',[node('h2','',label(title)),node('div','at-wizard-body',body),message]),node('div','at-actions at-wizard-actions',buttons)]);
        }
        function save(apply){if(busy)return Promise.resolve();busy=true;draw();return Promise.resolve().then(function(){if(saved)return;var current=self.data.settings,group={id:sectionId,name:draft.name.trim(),enabled:true,policy:draft.policy,domains:lines(draft.domains),cidrs:[],source_ips:[],routed_source_ips:lines(draft.devices),pool:'',pools:draft.policy==='proxy' ? sourceIDs() : null};var choices=Object.assign({},current.section_choices || {});if(draft.policy==='proxy' && draft.selection==='manual')choices['section_'+sectionId+'_control']=draft.profile;var settings=Object.assign({},current,{sections:(current.sections || []).concat([group]),remote_lists:(current.remote_lists || []).concat(makeLists()),section_choices:choices});return result(api.saveSettings(settings)).then(function(){saved=true;});}).then(function(){if(apply)return (makeLists().length ? result(api.action('refresh_lists','')).then(function(){return self.wizardWait();}) : Promise.resolve()).then(function(){return result(api.action('apply',''));}).then(function(){return self.wizardWait();});}).then(function(){self.wizardActive=false;ui.hideModal();return self.reload();}).catch(function(e){busy=false;draw();message.textContent=(saved ? 'Секция сохранена. Повторите применение; вторая секция не добавится. ' : '')+e.message;});}
        self.wizardActive=true;draw();
    },
    newGroupId: function(){var bytes=new Uint8Array(8);crypto.getRandomValues(bytes);return Array.from(bytes).map(function(x){return ('0'+x.toString(16)).slice(-2);}).join('');},

    privacyLayout: function(content) {
        var basic=[],advanced=[];
        Array.from(content.children).forEach(function(child){var text=child.textContent || '';if(text.indexOf('Проверка безопасности с этого устройства')===0 || text.indexOf('Проверка приватности')===0 || text.indexOf('Функциональная самопроверка')===0)basic.push(child);else advanced.push(child);});
        content.replaceChildren.apply(content,basic.concat([atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Подробный аудит, FakeIP и сетевые инструменты'),node('div','at-content at-advanced-content',advanced)])]));return content;
    },
    securityCard: function() {
        var self=this,stun=node('input','at-security-stun',[],{type:'checkbox',checked:!!self.securityStun}),report=self.clientSecurity || {};
        stun.addEventListener('change',function(){self.securityStun=stun.checked;});
        var names={ipv4:'Выход IPv4',ipv6:'Выход IPv6',webrtc:'WebRTC',dns:'Внешняя утечка DNS'},states={match:'Совпадает',leak:'Утечка подтверждена',direct:'Прямой маршрут',different:'Другой выход',unknown:'Не подтверждено',unchecked:'Не проверено'};
        return node('section','at-card at-padded at-security-card',[node('h3','',label('Проверка безопасности с этого устройства')),node('p','at-footnote',label('Сравните выход роутера и браузера. Секции могут использовать разные серверы.')),
            node('div','at-actions',[self.button('Рекомендации и настройка защиты',function(){self.securityRecommendations();},'ghost',self.busy()),self.button('Блокировка рекламы',function(){self.adblockDialog();},'ghost',self.busy())]),
            node('div','at-security-steps',[self.button('1. Измерить выходы роутера',function(){return self.action('privacy');},'ghost',self.busy() || !self.data.nodes.length),self.button('2. Проверить браузер и сравнить',function(){return self.clientPrivacyTest({compare:true,stun:!!self.securityStun});},'primary',self.busy())]),
            node('label','at-checkbox',[stun,label('Дополнительно проверить WebRTC через внешний STUN')]),node('p','at-footnote',label('Внешние сервисы проверки увидят ваш IP-адрес.')),atlasElement('details',{},[atlasElement('summary',{},'Как проходит проверка'),node('p','at-footnote',label('По нажатию IP-сервисы api.ipify.org и api6.ipify.org увидят ваш выходной адрес. При включённом STUN запрос получает stun.l.google.com. Камера и микрофон не используются. Адреса браузера передаются вашему роутеру для сравнения, но не записываются в журнал или состояние. Измеренные выходы сохраняются только как отпечатки на время работы Atlas.'))]),
            node('div','at-privacy-list',(report.checks || []).map(function(c){return node('div','at-security-result',[pill(states[c.state] || c.state,c.state==='leak' ? 'danger' : c.state==='match' ? 'success' : 'neutral'),node('div','',[node('strong','',label(names[c.id] || c.id)),node('p','at-footnote',label(c.message))])]);})),
            node('p','at-footnote',label(report.notice || 'Недоступный тест получает статус «Не подтверждено», а не «Защита работает». IPv6 без измеренного выхода прокси остаётся неопределённым.')),
            node('div','at-actions',[atlasElement('a',{'class':'at-btn ghost',href:'https://www.dnsleaktest.com/',target:'_blank',rel:'noopener noreferrer'},'3. Внешняя проверка DNS'),atlasElement('a',{'class':'at-btn ghost',href:'https://browserleaks.com/webrtc',target:'_blank',rel:'noopener noreferrer'},'Проверка WebRTC другим сервисом'),self.button('Показать признаки браузера',function(){self.browserFingerprintDialog();},'ghost')]),atlasElement('details',{},[atlasElement('summary',{},'Что не охватывает проверка'),node('p','at-footnote',label('Внешние страницы увидят IP и диагностические запросы. DNS-тест проводится на самом устройстве: аудит роутера не определяет DNS-over-HTTPS браузера. Atlas не обещает неотслеживаемость: вход в аккаунт, cookies и отпечаток браузера могут идентифицировать пользователя при смене IP. Прямой маршрут в режиме групп не считается автоматическим доказательством утечки.'))])]);
    },
    browserFingerprintDialog: function() {
        var items=['Языки: '+(navigator.languages || [navigator.language]).join(', '),'Платформа: '+navigator.platform,'Часовой пояс: '+Intl.DateTimeFormat().resolvedOptions().timeZone,'Размер экрана: '+screen.width+' × '+screen.height,'Cookies: '+(navigator.cookieEnabled ? 'разрешены' : 'выключены')];
        ui.showModal('Признаки, доступные сайтам',[node('p','at-footnote',label('Эти сведения считываются локально и не отправляются внешнему сервису. Это примеры признаков отпечатка, а не оценка уникальности вашего браузера.')),node('div','',items.map(function(t){return node('p','',label(t));})),atlasElement('button',{'class':'btn',click:ui.hideModal},'Закрыть')]);
    },

    securityRecommendations: function() {
        var self=this,s=self.data.settings,msg=node('p','at-inline-error');
        var choices=[
            {key:'dhcp_dns_enabled',title:'Направлять DNS устройств через Atlas',hint:'Устройства, использующие DNS роутера, получат его защищённый DNS. Собственный DoH браузера проверяется отдельно.',checked:s.dhcp_dns_enabled!==false},
            {key:'block_known_doh',title:'Блокировать известные обходные DoH-сервисы',hint:'Снижает обход DNS-фильтра. Может нарушить работу браузера с принудительным защищённым DNS. Не блокирует все возможные DoH адреса.',checked:!!s.block_known_doh},
            {key:'kill_switch',title:'Блокировать защищаемый трафик при отказе Atlas',hint:'При сбое туннеля защищаемые устройства могут остаться без интернета. Сначала проверьте прокси; сохраните локальный доступ к роутеру.',checked:!!s.kill_switch}
        ];
        choices.forEach(function(x){x.input=node('input','at-security-fix-'+x.key,[],{type:'checkbox',checked:x.checked});});
        var global=node('input','at-security-fix-global',[],{type:'checkbox',checked:s.mode==='global'});
        var checks=(self.data.privacy || {}).checks || [];
        ui.showModal('Где защита ограничена и что изменить',[node('div','at-modal',[
            node('div','at-privacy-list',checks.filter(function(x){return !x.ok;}).map(function(x){return node('p','at-footnote',label('Проверить: '+x.label));})),
            node('label','at-checkbox',[global,label('Весь внешний трафик через общий прокси')]),node('p','at-footnote',label('В режиме групп другие сайты идут напрямую. Глобальный режим меняет основной маршрут, но сохраняет явные прямые группы и исключения: удалите ненужные исключения в маршрутизации после проверки.')),
            choices.map(function(x){return node('div','',[node('label','at-checkbox',[x.input,label(x.title)]),node('p','at-footnote',label(x.hint))]);}),
            node('p','at-footnote',label('Atlas не может исправить вход в аккаунты, cookies, отпечаток браузера или настройки расширений. FlClash меняет выход этого компьютера: отдельно проверяйте устройство, которое использует только роутер. Сначала сохраните рекомендации, затем проверьте конфигурацию и примените в обзоре.')),
            msg]),node('div','right',[self.button('Сохранить рекомендации',function(){var settings=Object.assign({},s,{mode:global.checked ? 'global' : 'rules'});choices.forEach(function(x){settings[x.key]=x.input.checked;});return result(api.saveSettings(settings)).then(function(){ui.hideModal();return self.reload();}).catch(function(e){msg.textContent=e.message;});},'primary'),self.button('Отмена',function(){ui.hideModal();},'ghost')])]);
    },

    adblockDialog: function() {
        var self=this,s=self.data.settings,msg=node('p','at-inline-error');
        var presets=[{key:'peter',name:'Peter Lowe — лёгкий список',url:'https://pgl.yoyo.org/as/serverlist.php?hostformat=nohtml&showintro=0',format:'domains'},
            {key:'hagezi',name:'HaGeZi Light — реклама и трекеры',url:'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt',format:'adguard'}];
        presets.forEach(function(x){x.input=node('input','at-adblock-preset',[],{type:'checkbox',checked:(s.remote_lists || []).some(function(y){return atlasAdblockMatch(y,x) && y.enabled!==false;})});});
        var dns=node('select','at-adblock-dns',[atlasElement('option',{value:'keep'},'Сохранить текущий DNS'),atlasElement('option',{value:'adguard'},'AdGuard DNS — фильтрация рекламы'),atlasElement('option',{value:'cloudflare'},'Cloudflare DNS — без рекламного фильтра')]);
        function choose(kind){if(saving)return Promise.resolve();presets.forEach(function(x,index){x.input.checked=(kind==='peter' && index===0) || (kind==='hagezi' && index===1);});dns.value=kind==='adguard' ? 'adguard' : s.dns_filter==='adguard' ? 'cloudflare' : 'keep';return save(true);}
        var services=[
            {key:'adguard',title:'AdGuard DNS — простой старт',description:'Использует защищённый DNS AdGuard с блокировкой рекламы и известных трекеров. Списки вручную добавлять не нужно. DNS-провайдер изменится на AdGuard; он будет обрабатывать запросы доменных имён.',button:'Включить AdGuard DNS'},
            {key:'hagezi',title:'HaGeZi Light — фильтр на роутере',description:'Atlas скачает список рекламных и отслеживающих доменов и заблокирует их на роутере. Список обновляется по расписанию Atlas. Сохраняется ваш текущий DNS; если был выбран AdGuard DNS, он заменится Cloudflare, чтобы не складывать два готовых фильтра.',button:'Включить HaGeZi Light'},
            {key:'peter',title:'Peter Lowe — небольшой список',description:'Atlas скачает небольшой список рекламных и отслеживающих доменов. Подходит для лёгкой фильтрации и требует меньше памяти, чем большой список. Используется текущий DNS; выбранный AdGuard заменится Cloudflare.',button:'Включить Peter Lowe'}
        ];
        var cards=node('div','at-service-grid',services.map(function(service){return node('section','at-service-card',[node('h3','',label(service.title)),node('p','',label(service.description)),self.button(service.button,function(){return choose(service.key);},'primary',self.busy())]);}));
        var custom=atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Совместить фильтры или только сохранить настройки'),presets.map(function(x){return node('label','at-checkbox',[x.input,label(x.name)]);}),self.field('DNS-провайдер',dns),node('div','at-actions',[self.button('Сохранить без применения',function(){return save(false);},'ghost'),self.button('Сохранить и включить',function(){return save(true);},'primary')])]);
        var saving=false;function save(apply){if(saving)return Promise.resolve();var saved=false;saving=true;msg.textContent='Сохранение настроек…';var lists=(s.remote_lists || []).map(function(x){return Object.assign({},x);});presets.forEach(function(x){var found=lists.filter(function(y){return atlasAdblockMatch(y,x);});found.forEach(function(y,i){y.enabled=x.input.checked && i===0;});if(!found.length && x.input.checked)lists.push({name:x.name,url:x.url,format:x.format,policy:'dnsblock',enabled:true,section:''});});var settings=Object.assign({},s,{remote_lists:lists});if(dns.value!=='keep')settings.dns_filter=dns.value;return result(api.saveSettings(settings)).then(function(){saved=true;if(!apply){ui.hideModal();return self.reload();}return (presets.some(function(x){return x.input.checked;}) ? result(api.action('refresh_lists','')).then(function(){return self.wizardWait();}) : Promise.resolve()).then(function(){return result(api.action('apply',''));}).then(function(){return self.wizardWait();}).then(function(){ui.hideModal();return self.reload();});}).catch(function(e){msg.textContent=(saved ? 'Настройки сохранены, но применение не завершилось: ' : 'Не удалось сохранить настройки: ')+e.message;}).finally(function(){saving=false;});}
        var selected=presets.filter(function(x){return x.input.checked;}).map(function(x){return x.name;});
        if(s.dns_filter==='adguard')selected.unshift('AdGuard DNS');
        var category=(s.remote_lists || []).find(function(x){return x.name==='Реклама: category-ads-all' && x.policy==='dnsblock' && x.format==='srs' && !x.section;});
        if(category && category.enabled)selected.push('category-ads-all');
        selected=selected.join(', ') || 'готовый фильтр не выбран';
        var active=((self.data.privacy || {}).checks || []).some(function(x){return x.id==='adblock' && x.ok;});
        ui.showModal('Выберите блокировку рекламы',[node('div','at-modal',[node('p','at-footnote',label('Сохранено: '+selected+'. В работающей конфигурации '+(active ? 'обнаружен DNS-фильтр.' : 'DNS-фильтр не подтверждён.'))),node('p','at-footnote',label('Свои домены и category-ads-all настраиваются отдельно. Кнопки сервисов ниже их не меняют.')),self.button('Свои домены и category-ads-all',function(){ui.hideModal();self.navigate('routing');var target=self.root.querySelector && self.root.querySelector('.at-global-block');if(target && target.scrollIntoView)target.scrollIntoView({block:'start'});},'ghost'),node('p','at-footnote',label('Нажмите кнопку выбранного сервиса: Atlas сохранит настройку, при необходимости скачает список и применит фильтрацию. Обычно достаточно одного варианта. Применение перезапускает Atlas; возможен короткий перерыв соединений.')),cards,node('p','at-footnote',label('Блокируются домены рекламы и трекеров на устройствах, использующих DNS Atlas. Собственный DoH браузера может обходить фильтр. Баннерные места на странице и реклама YouTube могут остаться: для их удаления нужно браузерное расширение. Ваши дополнительные списки и группы сохраняются.')),custom,msg]),node('div','right',[self.button('Выключить AdGuard, HaGeZi и Peter Lowe',function(){return choose('none');},'ghost'),self.button('Закрыть',function(){ui.hideModal();},'ghost')])]);
    },

    sectionDialog: function(section, commit, listContext) {
        var self = this, original = Object.assign({}, section || {});
        original.id=original.id || self.newGroupId();
        function show(config) {
            var name = node('input', 'at-input at-section-name', [], { value: original.name || '', maxlength: 48 });
            var enabled = node('input', '', [], { type: 'checkbox', checked: original.enabled !== false });
            var policy = node('select', 'at-input at-section-policy', ['proxy','direct','exclude','block','interface'].map(function(x) { return atlasElement('option', { value: x, selected: x === (original.policy || 'proxy') }, {proxy:'Прокси',direct:'Напрямую',exclude:'Исключение',block:'Блокировать',interface:'VPN-интерфейс'}[x]); }));
            var pool=node('select','at-input at-section-pool',[
                atlasElement('option',{value:'all',selected:(!Array.isArray(original.pools) && !original.pool) || (Array.isArray(original.pools) && !original.pools.length)},'Все включённые подписки'),
                atlasElement('option',{value:'multiple',selected:Array.isArray(original.pools) && !!original.pools.length},'Несколько выбранных подписок')
            ].concat((self.data.subscriptions || []).filter(function(x){return x.enabled;}).map(function(x){return atlasElement('option',{value:x.id,selected:original.pool===x.id},x.name);})));
            var poolChecks=(self.data.subscriptions || []).filter(function(x){return x.enabled;}).map(function(x){return {id:x.id,input:node('input','',[],{type:'checkbox',checked:(original.pools || []).indexOf(x.id)>=0}),name:x.name};});
            var poolChoices=node('div','at-pool-choices',poolChecks.map(function(x){return node('label','at-checkbox',[x.input,label(x.name)]);}));
            function poolVisibility(){poolChoices.hidden=policy.value!=='proxy' || pool.value!=='multiple';}pool.addEventListener('change',poolVisibility);poolVisibility();

            var prior=atlasSectionChoice(original,self.data,listContext && listContext.choice ? listContext.choice(original.id) : undefined);
            var choiceMode=node('select','at-input at-section-choice-mode',[atlasElement('option',{value:'auto',selected:prior==='auto'},'Автоматически'),atlasElement('option',{value:'manual',selected:prior!=='auto'},'Один выбранный профиль')]);
            var chosen=node('select','at-input at-section-chosen',[]),chooseBox=node('div','at-section-choice-box');
            function redrawChoice(){var selected=chosen.value || prior,ids=pool.value==='multiple' ? poolChecks.filter(function(x){return x.input.checked;}).map(function(x){return x.id;}) : pool.value && pool.value!=='all' ? [pool.value] : [];var candidates=(self.data.nodes || []).filter(function(n){return n.eligible!==false && (!ids.length || ids.indexOf(n.key.slice(0,16))>=0);});chosen.replaceChildren.apply(chosen,[atlasElement('option',{value:'',selected:!candidates.some(function(n){return n.key===selected;})},'Выберите профиль')].concat(candidates.map(function(n){return atlasElement('option',{value:n.key,selected:n.key===selected},n.name+' · '+n.subscription);})));chosen.value=candidates.some(function(n){return n.key===selected;}) ? selected : '';chooseBox.replaceChildren(self.field('Способ выбора сервера',choiceMode,'Автоматически — Atlas проверяет кандидатов и меняет сервер этой секции. Один профиль — фиксированный сервер, автоматической замены нет.'));if(choiceMode.value==='manual')chooseBox.appendChild(self.field('Профиль этой секции',chosen));}
            choiceMode.addEventListener('change',redrawChoice);pool.addEventListener('change',redrawChoice);poolChecks.forEach(function(x){x.input.addEventListener('change',redrawChoice);});redrawChoice();
            var iface = node('input', 'at-input at-section-interface', [], { value: original.interface || '', placeholder: 'wg0' });
            var resolver = node('input', 'at-input at-section-resolver', [], { value: original.resolver || '', placeholder: 'https://dns.example/dns-query' });
            var resolveIp = node('select','at-input at-section-resolve-ip',[atlasElement('option',{value:'inherit',selected:original.resolve_real_ip == null},'Наследовать общую настройку'),atlasElement('option',{value:'on',selected:original.resolve_real_ip === true},'Включить для этой секции'),atlasElement('option',{value:'off',selected:original.resolve_real_ip === false},'Выключить для этой секции')]);
            var videoChoice=node('input','',[],{type:'checkbox',checked:!!original.youtube_quality});
            var autoInterval = node('input','at-input at-section-auto-interval',[],{type:'number',min:0.01,step:'any',value:original.auto_interval_seconds == null ? '' : original.auto_interval_seconds,placeholder:'Наследовать'});
            var sectionIntervalUnit=node('select','at-input at-section-interval-unit',[atlasElement('option',{value:'1',selected:true},'Секунды'),atlasElement('option',{value:'60'},'Минуты')]);
            var previousSectionUnit=1;sectionIntervalUnit.addEventListener('change',function(){var next=Number(sectionIntervalUnit.value);if(autoInterval.value.trim())autoInterval.value=String(Math.round(Number(autoInterval.value)*previousSectionUnit)/next);previousSectionUnit=next;});
            var autoTolerance = node('input','at-input at-section-auto-tolerance',[],{type:'number',min:1,max:2000,value:original.auto_tolerance_ms == null ? '' : original.auto_tolerance_ms,placeholder:'Наследовать'});
            var extensions = self.urltestExtensions(original);
            var sites = self.siteCheckFields(original);
            var autoUrl = atlasLinkInput('at-section-auto-url',original.urltest_url || '','Наследовать общий HTTPS URL');
            var sectionUot = node('select','at-input at-section-uot',[atlasElement('option',{value:'inherit',selected:original.udp_over_tcp == null},'Наследовать общую настройку'),atlasElement('option',{value:'on',selected:original.udp_over_tcp === true},'Включить'),atlasElement('option',{value:'off',selected:original.udp_over_tcp === false},'Выключить')]);
            var sectionUotVersion = node('select','at-input at-section-uot-version',[atlasElement('option',{value:'inherit',selected:original.udp_over_tcp_version == null},'Наследовать общую версию'),atlasElement('option',{value:'1',selected:original.udp_over_tcp_version === 1},'1'),atlasElement('option',{value:'2',selected:original.udp_over_tcp_version === 2},'2')]);
            var ownedRules=self.connectionRulesFields(original.connection_rules || []);
            var fields = {};
            ['domains','cidrs','source_ips','routed_source_ips','source_interfaces','ports','networks','exclude_domains','exclude_cidrs','exclude_source_ips'].forEach(function(k) { fields[k] = node('textarea', 'at-input at-textarea at-section-' + k, label((original[k] || []).join('\n')), { rows: 3, spellcheck: 'false' }); });
            var json = node('textarea', 'at-input at-textarea at-section-json', label(JSON.stringify(config || [], null, 2)), { rows: 12, spellcheck: 'false', autocomplete: 'off' });
            var listener = original.mixed_proxy || {};
            var mixed = node('input', 'at-section-mixed', [], { type: 'checkbox', checked: !!listener.enabled });
            var bind = node('input', 'at-input at-section-listen', [], { value: listener.listen || '127.0.0.1', placeholder: '192.0.2.1' });
            var port = node('input', 'at-input at-section-port', [], { type: 'number', min: 1024, max: 65535, value: listener.port || 2081 });
            var username = node('input', 'at-input at-section-username', [], { value: listener.username || '', autocomplete: 'off' });
            var password = node('input', 'at-input at-section-password', [], { type: 'password', autocomplete: 'new-password', placeholder: original.id ? 'Пусто — сохранить прежний пароль' : 'Не менее 12 символов' });
            var listRows=(listContext ? listContext.get() : self.data.settings.remote_lists || []).filter(function(x){return x.section===original.id;}).map(function(x){return Object.assign({},x);});
            var listHolder=node('div','at-section-sources');
            function renderSources(){listHolder.replaceChildren.apply(listHolder,listRows.map(function(item,index){
                var title=node('input','at-input',[],{value:item.name || '',placeholder:'Название списка'});
                var savedUrl=/\/\[saved\]$/.test(item.url || '') ? item.url : '';
                var url=atlasLinkInput('',savedUrl ? '' : item.url || '',savedUrl ? 'Ссылка сохранена · '+savedUrl.split('/')[2]+' — новая ссылка для замены' : item.format==='cidrs' ? 'https://example.org/ip.txt' : 'https://example.org/domains.txt');
                var inlineSource=!!item.source_catalogue_id && (self.data.settings.list_catalogue || []).some(function(t){return t.id===item.source_catalogue_id && (t.content || t.content_set);});
                var format=node('select','at-input',['auto','domains','cidrs','srs','json','hosts','adguard'].map(function(f){return atlasElement('option',{value:f,selected:f===(item.format || 'auto')},{auto:'Определить автоматически',domains:'Домены — текстовый файл',cidrs:'IP и подсети — текстовый файл',srs:'Готовый список sing-box (.srs)',json:'Правила sing-box (.json)',hosts:'Файл hosts',adguard:'Доменные фильтры AdGuard'}[f]);}));
                var on=node('input','',[],{type:'checkbox',checked:item.enabled!==false});
                var privateFlag=node('input','',[],{type:'checkbox',checked:!!item.allow_private}),linkFlag=node('input','',[],{type:'checkbox',checked:!!item.allow_symlinks});privateFlag.addEventListener('change',function(){item.allow_private=privateFlag.checked;});linkFlag.addEventListener('change',function(){item.allow_symlinks=linkFlag.checked;});
                var permissions=atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Дополнительно: загрузка из локальной сети и файлов'),node('label','at-checkbox',[privateFlag,label('Разрешить URL списка из локальной сети')]),node('p','at-footnote',label('Нужно только если адрес скачивания списка находится внутри вашей сети, например http://192.0.2.10/domains.txt. Это не настройка маршрутизации устройств. Для обычных ссылок в интернете оставьте выключенным.')),node('label','at-checkbox',[linkFlag,label('Разрешить локальному файлу быть символьной ссылкой')]),node('p','at-footnote',label('Нужно только для file:/// списка, если файл является ссылкой на другой файл. Обычным спискам не требуется.'))]);
                title.addEventListener('input',function(){item.name=title.value;});url.addEventListener('input',function(){item.url=url.value.trim() || savedUrl;if(url.value.trim())delete item.source_catalogue_id;});format.addEventListener('change',function(){item.format=format.value;});on.addEventListener('change',function(){item.enabled=on.checked;});
                return atlasElement('details',{'class':'at-source-row',open:!item.url || item.name==='Новый список'},[atlasElement('summary',{},(item.name || 'Новый список')+' · '+(item.enabled===false ? 'выключен' : 'включён')),node('div','at-grid-2',[self.field('Название списка',title),inlineSource ? node('p','at-footnote',label('Свой текст из библиотеки. При сохранении для секции создаётся отдельная копия.')) : self.field('Адрес списка или file:///путь',url)]),node('div','at-actions',[node('label','at-checkbox',[on,label('Использовать список')]),self.field('Формат файла',format),self.button('Удалить список',function(){listRows.splice(index,1);renderSources();},'danger-link')]),permissions]);
            }));}
            function addSource(format,url,name,template){var item={id:self.newGroupId(),name:name || 'Новый список',url:url || '',format:format,enabled:true,policy:policy.value==='interface' ? 'proxy' : policy.value,section:original.id};if(template){item.source_catalogue_id=template.id;item.allow_private=!!template.allow_private;item.allow_symlinks=!!template.allow_symlinks;}listRows.push(item);renderSources();}
            var catalogue=node('select','at-input',atlasSelectableLists(self.data.settings).map(function(x){return atlasElement('option',{value:x[0]},x[1]);}));
            renderSources();
            var sourceEditor=node('section','at-section-sources-editor',[node('h3','',label('3. Списки этой секции')),node('p','at-footnote',label('Все добавленные здесь списки используют подключение этой секции. Ссылка — файл в интернете; file:/// — существующий файл на роутере. Пустой список ничего не добавляет. Сохранённую ссылку заменяют только при вводе нового адреса.')),self.field('Списки сообщества и мои списки',catalogue),self.button('Добавить выбранный список',function(){var item=atlasSelectableLists(self.data.settings).find(function(x){return x[0]===catalogue.value;});if(!item)throw new Error('Выберите список');addSource(item[2] ? item[2].format : 'srs',item[2] ? item[2].url : 'https://github.com/itdoginfo/allow-domains/releases/latest/download/'+item[0]+'.srs',item[1],item[2]);},'ghost'),listHolder,node('div','at-actions',[self.button('+ Внешний список доменов',function(){addSource('domains');},'ghost'),self.button('+ Внешний список IP / подсетей',function(){addSource('cidrs');},'ghost'),self.button('+ Локальный список доменов',function(){addSource('domains','file:///');},'ghost'),self.button('+ Локальный список подсетей',function(){addSource('cidrs','file:///');},'ghost')])]);
            var msg = node('p', 'at-inline-error');
            var poolField=self.field('Подписки с профилями',pool,'Все подписки — секция использует все доступные профили. Несколько подписок — только отмеченные источники. Сайты и списки ниже определяют, какой трафик пойдёт через эту секцию.');
            var ifaceField=self.field('Исходящий VPN-интерфейс',iface);
            function connectionVisibility(){poolField.hidden=policy.value!=='proxy';chooseBox.hidden=policy.value!=='proxy';ifaceField.hidden=policy.value!=='interface';poolVisibility();}
            policy.addEventListener('change',connectionVisibility);connectionVisibility();
            ui.showModal(original.name ? 'Секция «'+original.name+'»' : 'Новая секция', [self.sectionLayout(node('div', 'at-modal', [
                self.field('Название', name), node('label', 'at-checkbox', [enabled, label('Группа включена')]), self.field('Действие', policy), poolField, poolChoices, chooseBox, sourceEditor, ifaceField,
                node('div', 'at-grid-2', [self.field('Домены', fields.domains), self.field('IP назначения / CIDR', fields.cidrs), self.field('Полностью маршрутизированные IP-адреса',fields.routed_source_ips,'Интернет-соединения этих устройств идут через секцию независимо от доменов.'),atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Ограничить правила секции устройствами'),self.field('IP устройств / CIDR',fields.source_ips,'Это дополнительное условие: устройство И домен. Для всех сайтов устройства используйте поле выше.')]), self.field('Входящие интерфейсы', fields.source_interfaces), self.field('Порты: 443,10000-20000', fields.ports), self.field('Транспорт: tcp,udp', fields.networks)]),
                self.field('DNS resolver для доменов', resolver), self.field('Разрешение реального IP',resolveIp),
                node('p','at-footnote',label('Отдельный DNS применяется к доменам секции независимо от портов и TCP/UDP соединений. Устройства и входящие интерфейсы учитываются, когда DNS-запрос сохраняет эти признаки. DNS-запрос не содержит порт будущего соединения.')),
                node('p','at-footnote',label('ID секций для экспертных связей: '+(self.data.settings.sections || []).map(function(x){return x.name+': '+x.id;}).join(' · '))),
                sites.element, extensions.element,
                atlasElement('details',{},[atlasElement('summary',{},'UDP через TCP для этой секции'),self.field('UDP-over-TCP',sectionUot),self.field('Версия',sectionUotVersion),node('p','at-footnote',label('Для SOCKS и Shadowsocks обычного пула. Сервер должен поддерживать выбранную версию. Секция получает отдельные копии выходов; соседние секции сохраняют свои настройки. В экспертном JSON параметр задаётся в самом outbound.'))]),
                atlasElement('details',{},[atlasElement('summary',{},'Автопроверка серверов этой секции'),node('label','at-checkbox',[videoChoice,label('Учитывать рейтинг YouTube в этой секции · после любимых и избранных')]),self.field('Интервал',autoInterval),self.field('Единица времени',sectionIntervalUnit),self.field('Допустимая разница задержки, мс',autoTolerance),self.field('HTTPS URL проверки',autoUrl),node('p','at-footnote',label('Пустые поля наследуют общие значения. Для обычного прокси-пула заполненные поля создают независимый selector и URLTest. В экспертном JSON параметры URLTest задаются самим JSON.'))]),
                atlasElement('details',{},[atlasElement('summary',{},'Исключения только из этой секции'),node('div','at-grid-2',[self.field('Исключить домены',fields.exclude_domains),self.field('Исключить IP назначения / CIDR',fields.exclude_cidrs),self.field('Исключить устройства / CIDR',fields.exclude_source_ips)]),node('p','at-footnote',label('Исключённый трафик проверяется следующими правилами. Это не глобальный прямой маршрут. IP назначения проверяется по известному движку адресу; для доменов с FakeIP используйте доменные исключения.'))]),
                atlasElement('details',{'class':'at-section-connection-rules'},[atlasElement('summary',{},'Добавлено из соединений · '+(original.connection_rules || []).length),ownedRules.element]),
                atlasElement('details', {}, [atlasElement('summary', {}, 'JSON outbound — расширенная конфигурация'), self.field('Объект, список или {"outbounds": […]}', json), node('p', 'at-footnote', label('Первый outbound — выход секции. Можно указать selector/urltest и связанные узлы с уникальными tag. Для связи с другой экспертной секцией используйте section_<ID секции>_<tag узла>. Несуществующие или выключенные выходы и циклы отвергаются при проверке конфигурации. Параметры протоколов проверяет установленный sing-box. Фильтры подписочного автовыбора к этому JSON не применяются. [] возвращает подписочный пул. Этот JSON может содержать пароли; доступен только администратору.'))]),
                node('label', 'at-checkbox', [mixed, label('Отдельный HTTP/SOCKS-прокси этой секции')]), node('div', 'at-grid-2', [self.field('LAN или loopback IP', bind), self.field('Порт', port), self.field('Имя пользователя', username), self.field('Пароль', password)]),
                node('p', 'at-footnote', label('Весь трафик этого HTTP/SOCKS-прокси использует выход секции. Порт должен быть уникальным. Изменения пока остаются в форме; затем сохраните правила и примените их.')), msg
            ])), node('div', 'right', [atlasElement('button', { 'class': 'btn', click: ui.hideModal }, 'Отмена'), self.button('Добавить в форму', function() {
                try {
                    var value = JSON.parse(json.value || '[]');
                    if (value && !Array.isArray(value) && value.outbounds && Object.keys(value).length === 1) value = value.outbounds;
                    if (!Array.isArray(value)) value = [value];
                    if(policy.value==='proxy' && !value.length && pool.value==='multiple' && !poolChecks.some(function(x){return x.input.checked;}))throw new Error('Выберите хотя бы одну подписку или режим «Все подписки»');
                    var updated = Object.assign({}, original, { id:original.id || self.newGroupId(), name: name.value.trim(), enabled: enabled.checked, policy: policy.value, pool:'', pools:policy.value==='proxy' && !value.length ? pool.value==='multiple' ? poolChecks.filter(function(x){return x.input.checked;}).map(function(x){return x.id;}) : pool.value && pool.value!=='all' ? [pool.value] : [] : null, interface:policy.value==='interface' ? iface.value.trim() : '', resolver: resolver.value.trim(), outbound_config: value, mixed_proxy: {enabled:mixed.checked,listen:bind.value.trim(),port:Number(port.value),username:username.value.trim(),password:password.value || listener.password || ''} });
                    updated.resolve_real_ip=resolveIp.value==='inherit' ? null : resolveIp.value==='on';
                    updated.udp_over_tcp=sectionUot.value==='inherit' ? null : sectionUot.value==='on';
                    updated.udp_over_tcp_version=sectionUotVersion.value==='inherit' ? null : Number(sectionUotVersion.value);
                    var sectionSeconds=autoInterval.value.trim() ? Number(autoInterval.value)*Number(sectionIntervalUnit.value) : null;
                    if(sectionSeconds!==null && (!Number.isFinite(sectionSeconds) || sectionSeconds<1 || sectionSeconds>9223372036 || Math.abs(sectionSeconds-Math.round(sectionSeconds))>0.000001))throw new Error('Укажите интервал секции с точностью до секунды.');
                    updated.auto_interval_seconds=sectionSeconds===null ? null : Math.round(sectionSeconds);
                    updated.auto_tolerance_ms=autoTolerance.value.trim() ? Number(autoTolerance.value) : null;
                    updated.urltest_url=autoUrl.value.trim();
                    updated.connection_rules=ownedRules.values();
                    if(updated.connection_rules.length && policy.value!=='proxy')throw new Error('Сначала уберите правила из соединений или оставьте тип «Прокси».');
                    updated.youtube_quality=policy.value==='proxy' && videoChoice.checked;
                    updated.site_checks=policy.value==='proxy' ? sites.values() : [];
                    Object.assign(updated,extensions.values());
                    delete updated.outbound_config_set;
                    Object.keys(fields).forEach(function(k) { updated[k] = lines(fields[k].value); });
                    if (!updated.name) throw new Error('Введите название секции');
                    if(listRows.some(function(x){return !x.name.trim() || (!x.url.trim() && !x.source_catalogue_id);}))throw new Error('Заполните название и адрес каждого списка либо удалите пустую строку');
                    listRows.forEach(function(x){x.policy=updated.policy==='interface' ? 'proxy' : updated.policy;});
                    if(updated.policy==='proxy' && !value.length && choiceMode.value==='manual' && !chosen.value)throw new Error('Выберите профиль секции');commit(updated);if(listContext && listContext.select && updated.policy==='proxy' && !value.length)listContext.select(updated.id,choiceMode.value==='auto' ? 'auto' : (updated.udp_over_tcp!==null || updated.udp_over_tcp_version!==null || (updated.urltest_url && updated.urltest_url!==self.data.settings.urltest_url) ? 'section_'+updated.id+'_' : '')+chosen.value); if(listContext)listContext.set(updated.id,listRows); ui.hideModal();
                } catch (e) { msg.textContent = e.message || 'Проверьте JSON'; }
            }, 'primary')])]);
        }
        if (original.outbound_config_set && !original.outbound_config) return result(api.sectionDetails(original.id)).then(function(r) { show(r.outbound_config); });
        show(original.outbound_config || []);
        return Promise.resolve();
    },

    listScheduleDialog: function() {
        var self=this,s=self.data.settings;
        var hours=node('input','at-input',[],{type:'number',min:1,max:168,value:s.interval_hours});
        ui.showModal('Обновление пользовательских списков',[node('div','at-modal',[
            self.field('Проверять обновления каждые, часов',hours,'Сейчас все включённые внешние списки и подписки проверяются каждые '+s.interval_hours+' ч. Меньше число — изменения приходят быстрее, но роутер чаще скачивает данные. Это общее расписание: оно также действует на подписки профилей. Введённые вручную домены скачивать не нужно.'),
            node('p','at-footnote',label('Можно добавлять несколько списков в каждую секцию: отдельные URL доменов, IP/подсетей, hosts, AdGuard, JSON или SRS. Жёсткого ограничения числа источников нет; фактический объём ограничивают память и место роутера. Ошибка загрузки сохраняет предыдущую рабочую копию.')),
            node('div','at-actions',[self.button('Отмена',function(){ui.hideModal();},'ghost'),self.button('Сохранить расписание',function(){return result(api.saveSettings(Object.assign({},s,{interval_hours:Number(hours.value)}))).then(function(){ui.hideModal();return self.reload();});},'primary',self.busy())])
        ])]);
    },
    adaptiveDialog: function(status) {
        var self=this;
        if (!status) return result(api.adaptiveList()).then(function(r){return self.adaptiveDialog(r);}).catch(error);
        var s=self.data.settings,message=node('p','at-inline-error');
        var enabled=node('input','',[],{type:'checkbox',checked:!!s.adaptive_proxy_enabled});
        var sections=(s.sections || []).filter(function(x){return x.enabled!==false && x.policy==='proxy' && !x.outbound_config_set;});
        var select=node('select','at-input',[atlasElement('option',{value:'',selected:!s.adaptive_proxy_section},'Общий прокси')].concat(sections.map(function(x){return atlasElement('option',{value:x.id,selected:s.adaptive_proxy_section===x.id},x.name);})));
        var limit=node('input','at-input',[],{type:'number',min:1,max:1000,step:1,value:s.adaptive_domain_limit || 1000});
        var list=node('div','at-privacy-list'),offset=0;
        function more(){
            (status.domains || []).slice(offset,offset+25).forEach(function(host){list.appendChild(row(host));});
            offset+=25;
            next.hidden=offset>=(status.domains || []).length;
        }
        var next=self.button('Показать ещё',more,'ghost');
        function row(host){return node('div','at-privacy-row',[node('span','',label(host)),node('div','at-actions',[
            self.button('В секцию',function(){if(!select.value){message.textContent='Выберите секцию для постоянного правила.';return;}return result(api.connectionRule('save',select.value,'',{name:host,domains:[host],cidrs:[]})).then(function(){message.textContent='Добавлено в секцию. Примените изменения для постоянного правила.';}).catch(function(e){message.textContent=e.message;});},'ghost',self.busy()),
            self.button('Убрать',function(){return result(api.adaptiveRule('remove',host)).then(function(){message.textContent='Убрано. Atlas не будет снова добавлять этот адрес 24 часа.';return new Promise(function(resolve){setTimeout(resolve,1200);});}).then(function(){return self.requestStatus(true);}).then(function(d){self.data=d;ui.hideModal();self.adaptiveDialog();}).catch(function(e){message.textContent=e.message;});},'ghost',self.busy())])]);}
        more();
        ui.showModal('Если сайт не открылся',[node('div','at-modal',[
            node('label','at-checkbox',[enabled,label('Пробовать через прокси после ошибки соединения')]),
            self.field('Какой прокси использовать',select),
            self.field('Лимит доменов',limit,'От 1 до 1000. При заполнении Atlas заменяет самый старый домен. Фоновая проверка — до одного домена в минуту.'),
            node('p','at-footnote',label('При ошибке HTTPS Atlas сразу проверяет прокси. Если сайт завис, Atlas также повторяет прямую проверку. Если прокси работает, Atlas запоминает домен на сутки. Через 6 часов проверяет прямое соединение. При повторном отказе и рабочем прокси срок увеличивается до недели. При восстановлении прямого доступа правило удаляется.')),
            node('p','at-footnote',label('Домены хранятся в памяти до перезагрузки роутера. При прямой проверке провайдер может увидеть имя сайта. Для проверки они передаются выбранному DNS через прокси; дополнительная обработка может увеличить нагрузку. Для DNS, которому нужен HTTP/2, требуется curl с поддержкой HTTP/2.')),
            node('p','at-footnote',label('Автоматический обход не проверяет домены .ru и .рф. Явные маршруты и прямые исключения сохраняются. Российские сайты в других зонах можно добавить в прямые исключения. Некоторые списки и исключения по устройствам приостанавливают автоматическую проверку; поддерживаемые списки блокировки доменов работают вместе с ней.')),
            status.active && !status.healthy ? node('p','at-inline-error',label('Проверка запускается или недоступна.')) : status.suspended ? node('p','at-inline-error',label('Проверка приостановлена: текущие правила нельзя безопасно определить по журналу.')) : label(''),
            node('h3','',label('Временно через прокси · '+(status.domains || []).length+' / '+(s.adaptive_domain_limit || 1000))),
            (status.domains || []).length ? list : node('p','at-footnote',label(status.active ? 'Пока нет адресов.' : 'Режим не запущен.')),next,message
        ]),node('div','at-actions',[self.button('Сохранить и применить',function(){var n=Number(limit.value);if(!Number.isInteger(n) || n<1 || n>1000){message.textContent='Укажите от 1 до 1000 доменов.';return;}return result(api.adaptiveSettings(enabled.checked,select.value,n)).then(function(){ui.hideModal();return self.data.running ? self.action('apply') : self.reload();}).catch(function(e){message.textContent=e.message;});},'primary',self.busy()),atlasElement('button',{'class':'btn',click:ui.hideModal},'Закрыть')])]);
    },
    routingPage: function() {
        var self = this, d = self.data, s = d.settings;
        var mode = node('select', 'at-input', [atlasElement('option', { value: 'rules', selected: s.mode === 'rules' }, 'По правилам — остальное напрямую'), atlasElement('option', { value: 'global', selected: s.mode === 'global' }, 'Весь трафик — кроме исключений')]);
        var inputs = {};
        ['domains', 'cidrs', 'bypass_domains', 'bypass_cidrs'].forEach(function(k) { inputs[k] = node('textarea', 'at-input at-textarea at-route-' + k, label(s[k].join('\n')), { rows: 6, spellcheck: 'false', placeholder: k.indexOf('domains') >= 0 ? 'example.org\nexample.net' : '203.0.113.0/24\n2001:db8::/32' }); });
        ['routed_source_ips', 'routing_excluded_ips'].forEach(function(k) { inputs[k] = node('textarea', 'at-input at-textarea at-route-' + k, label((s[k] || []).join('\n')), { rows: 4, spellcheck: 'false', placeholder: '192.0.2.25/32\n2001:db8::25/128' }); });
        var blocked = node('textarea', 'at-input at-textarea at-blocked-domains', label((s.blocked_domains || []).join('\n')), { rows: 3, spellcheck: 'false', placeholder: 'ads.example\ntracker.example' });
        var sections = node('textarea', 'at-input at-textarea', label((s.sections || []).map(function(x) { return [x.name, x.policy, x.domains.join(','), x.cidrs.join(','), x.source_ips.join(','), x.pool || '', x.interface || '', x.resolver || '', (x.source_interfaces || []).join(','), (x.ports || []).join(','), (x.networks || []).join(',')].join(' | '); }).join('\n')), { rows: 7, spellcheck: 'false', placeholder: 'Работа | proxy | corp.example | | 192.0.2.25/32 | <ID подписки или пусто> | | | br-lan\nVPN intranet | interface | intranet.example | | | | wg0 | https://dns.example/dns-query |\nИсключить | exclude | local.example | | | | | |' });

        var sectionDraft = JSON.parse(JSON.stringify(s.sections || []));
        var sectionListOverrides={},sectionSelections={};
        self.routingDraftState=function(){return {sections:sectionDraft,lists:sectionListOverrides,choices:sectionSelections};};
        var sectionSources={choice:function(id){return sectionSelections[id];},select:function(id,choice){sectionSelections[id]=choice;},get:function(){return atlasMergeSectionLists(s.remote_lists || [],sectionListOverrides);},set:function(id,items){sectionListOverrides[id]=items;syncSections();}};
        var sectionList = node('div', 'at-section-list');
        var serializedSections = '';
        function syncSections() {
            sections.value = sectionDraft.map(function(x) { return [x.name,x.policy,(x.domains || []).join(','),(x.cidrs || []).join(','),(x.source_ips || []).join(','),x.pool || '',x.interface || '',x.resolver || '',(x.source_interfaces || []).join(','),(x.ports || []).join(','),(x.networks || []).join(',')].join(' | '); }).join('\n');
            serializedSections = sections.value;
            sectionList.replaceChildren.apply(sectionList, sectionDraft.map(function(x, index) {
                function move(delta) { var other = index + delta; if (other < 0 || other >= sectionDraft.length) return; var saved=sectionDraft[index];sectionDraft[index]=sectionDraft[other];sectionDraft[other]=saved;syncSections(); }
                var connection=atlasSectionConnection(x,d,sectionSelections[x.id]);
                return node('article', 'at-card at-padded at-section-summary', [node('strong', '', label(x.name)), node('p', 'at-footnote', label((x.enabled === false ? 'Выключена · ' : '') + ({proxy:'Прокси',direct:'Напрямую',exclude:'Исключение',block:'Блокировать',interface:'VPN'}[x.policy] || x.policy) + (connection ? ' · '+connection : '') + (x.mixed_proxy && x.mixed_proxy.enabled ? ' · HTTP/SOCKS ' + x.mixed_proxy.listen + ':' + x.mixed_proxy.port : ''))), node('p','at-footnote',label((x.domains || []).slice(0,4).join(', ')+(x.domains && x.domains.length>4 ? ' и ещё '+(x.domains.length-4) : '')+((x.connection_rules || []).length ? ' · из соединений: '+x.connection_rules.length : '')+' · списков: '+sectionSources.get().filter(function(l){return l.section===x.id;}).length+' · '+(x.site_checks && x.site_checks.length ? 'Проверка сайтов: '+x.site_checks.length : x.policy==='proxy' ? 'HTTPS-проверка профилей' : 'Профиль не требуется'))),node('div','at-actions',[
                    self.button('Настроить секцию', function() { return self.sectionDialog(x, function(value) { if(sectionDraft.some(function(y,i){return i!==index&&y.name.toLowerCase()===value.name.toLowerCase();})) throw new Error('Название секции уже используется');sectionDraft[index]=value;syncSections(); },sectionSources); }, '', self.busy()),
                    self.button('Копировать',function(){self.cloneSectionDialog(x);},'ghost',self.busy()||!x.id),
                    self.button('↑',function(){move(-1);},'ghost',index===0||self.busy()),self.button('↓',function(){move(1);},'ghost',index===sectionDraft.length-1||self.busy()),
                    self.button('Удалить из формы',function(){sectionDraft.splice(index,1);syncSections();ui.addNotification(null,node('p','',label('Секция удалена из формы. При сохранении связанные списки будут выключены; их источники и кеш сохраняются.')),'info');},'danger-link',self.busy())
                ])]);
            }));
        }
        syncSections();
        var addSection = self.button('+ Секция', function() { return self.sectionDialog(null, function(value) { if(sectionDraft.some(function(x){return x.name.toLowerCase()===value.name.toLowerCase();})) throw new Error('Название секции уже используется');sectionDraft.push(value);syncSections(); },sectionSources); }, 'primary', self.busy());

        function saveRules(apply){ var parsedSections = sections.value === serializedSections ? JSON.parse(JSON.stringify(sectionDraft)) : sections.value.split(/\r?\n/).map(function(x) { return x.trim(); }).filter(Boolean).map(function(line, i) { var parts = line.split('|').map(function(x) { return x.trim(); }); if (parts.length < 8 || parts.length > 11) throw new Error('Секция в строке ' + (i + 1) + ': нужно от 8 до 11 полей, разделённых символом |'); return Object.assign({}, sectionDraft.filter(function(x) { return x.name === parts[0]; })[0] || {}, { name: parts[0], policy: parts[1], domains: parts[2] ? parts[2].split(',').map(function(x) { return x.trim(); }).filter(Boolean) : [], cidrs: parts[3] ? parts[3].split(',').map(function(x) { return x.trim(); }).filter(Boolean) : [], source_ips: parts[4] ? parts[4].split(',').map(function(x) { return x.trim(); }).filter(Boolean) : [], pool: parts[5], interface: parts[6], resolver: parts[7], source_interfaces: parts[8] ? parts[8].split(',').map(function(x) { return x.trim(); }).filter(Boolean) : [], ports: parts[9] ? parts[9].split(',').map(function(x) { return x.trim(); }).filter(Boolean) : [], networks: parts[10] ? parts[10].split(',').map(function(x) { return x.trim().toLowerCase(); }).filter(Boolean) : [] }); }); var parsedLists = remoteLists.value.split(/\r?\n/).map(function(x) { return x.trim(); }).filter(Boolean).map(function(line, i) { var parts = line.split('|').map(function(x) { return x.trim(); }); if (parts.length !== 6 && parts.length !== 7) throw new Error('Список в строке ' + (i + 1) + ': нужно 6 или 7 полей, разделённых символом |'); return { name: parts[0], url: parts[1], policy: parts[2], format: parts[3], enabled: parts[4] === 'on', id: parts[5] || undefined, interface: parts[6] || '', section: listSectionChoices[parts[5] || String(i)] ? listSectionChoices[parts[5] || String(i)].value : '', allow_private: !!(listPermissions[parts[5] || String(i)] && listPermissions[parts[5] || String(i)].privateAccess.checked), allow_symlinks: !!(listPermissions[parts[5] || String(i)] && listPermissions[parts[5] || String(i)].symlinks.checked) }; }); parsedLists=atlasMergeSectionLists(parsedLists,sectionListOverrides);parsedLists.forEach(function(item){if(pendingCatalogue[item.id]){item.source_catalogue_id=pendingCatalogue[item.id];var template=(self.data.settings.list_catalogue || []).find(function(x){return x.id===item.source_catalogue_id;});if(template){item.allow_private=!!template.allow_private;item.allow_symlinks=!!template.allow_symlinks;}}});parsedLists.forEach(function(item){if(item.section && !parsedSections.some(function(g){return g.id===item.section;})){item.section='';item.enabled=false;}});var choices=Object.assign({},s.section_choices || {});Object.keys(sectionSelections).forEach(function(id){if(!parsedSections.some(function(x){return x.id===id;}))return;var tag='section_'+id+'_control',choice=sectionSelections[id];if(choice==='auto')delete choices[tag];else choices[tag]=choice;});var settings = Object.assign({}, s, { section_choices:choices, group_order:groupOrder.checked, mode: mode.value, blocked_domains: lines(blocked.value), remote_lists: parsedLists, list_max_bytes:Math.round(Number(listMaxBytes.value)*1048576), fetch_lists_via_proxy: fetchListsViaProxy.checked, fetch_lists_subscription: fetchListsSection.value ? '' : fetchListsSubscription.value, fetch_lists_section: fetchListsSection.value, auto_quic:autoQuic.checked, disable_quic: disableQuic.checked, tcp_domains: lines(tcpDomains.value), tun_mtu: Number(tunMtu.value || 0), exclude_ntp: excludeNtp.checked, block_known_doh: blockDoh.checked, sections: parsedSections }); Object.keys(inputs).forEach(function(k) { settings[k] = lines(inputs[k].value); }); if(apply && Object.keys(sectionSelections).length && remoteLists.value===initialRemoteLists)settings.apply_selection=true;
            return result(api.saveSettings(settings)).then(function(reply) { if(reply.switched)return self.reload();if(apply){if(Object.keys(sectionListOverrides).length || remoteLists.value!==initialRemoteLists)return result(api.action('refresh_lists','')).then(function(){return self.wizardWait();}).then(function(){return self.action('apply');});return self.action('apply');}ui.addNotification(null, node('p', '', label('Правила сохранены. Нажмите «Сохранить и применить», когда готовы.')), 'info'); return self.reload(); }); }
        var groupOrder=node('input','at-group-order',[],{type:'checkbox',checked:!!s.group_order});
        var tcpDomains=node('textarea','at-input at-textarea',label((s.tcp_domains||[]).join('\n')),{rows:2,placeholder:'video.example.org'});
        var tunMtu=node('input','at-input',[],{type:'number',min:1280,max:1500,placeholder:'Авто · '+(d.recommended_mtu||1400),value:s.tun_mtu||''});
        var overlaps=d.route_conflicts||[];
        var autoQuic=node('input','',[],{type:'checkbox',checked:!!s.auto_quic});
        var disableQuic = node('input', '', [], { type: 'checkbox', checked: !!s.disable_quic });
        var excludeNtp = node('input', '', [], { type: 'checkbox', checked: !!s.exclude_ntp });
        var blockDoh = node('input', '', [], { type: 'checkbox', checked: !!s.block_known_doh });
        var fetchListsViaProxy = node('input', 'at-fetch-lists-proxy', [], { type: 'checkbox', checked: !!s.fetch_lists_via_proxy });
        var fetchListsSubscription = node('select', 'at-input at-fetch-lists-subscription', [atlasElement('option', { value: '', selected: !s.fetch_lists_subscription }, 'Общий авто-пул')].concat((d.subscriptions || []).filter(function(x) { return x.enabled; }).map(function(x) { return atlasElement('option', { value: x.id, selected: s.fetch_lists_subscription === x.id }, x.name + ' · отдельный авто-пул'); })));
        var fetchListsSection = node('select','at-input at-fetch-section',[atlasElement('option',{value:'',selected:!s.fetch_lists_section},'Не использовать отдельную секцию')].concat((s.sections || []).filter(function(x) {return x.enabled !== false && ['proxy','interface','direct'].indexOf(x.policy)>=0;}).map(function(x) {return atlasElement('option',{value:x.id,selected:s.fetch_lists_section===x.id},x.name);} )));
        var listSectionChoices = {};
        var listPermissions = {};
        function groupLists(group){
            var candidates=(s.remote_lists || []).filter(function(item){return item.section===group.id || (!item.section && (item.policy==='proxy' && ['proxy','interface','direct'].indexOf(group.policy)>=0 || item.policy===group.policy && ['direct','block'].indexOf(group.policy)>=0));});
            var checks=candidates.map(function(item){var control=node('input','',[],{type:'checkbox',checked:item.section===group.id});return {item:item,control:control,element:node('label','at-checkbox',[control,label(item.name)])};});
            ui.showModal('Списки группы «'+group.name+'»',[node('p','',label('Отметьте подходящие списки. Их сайты будут проверяться вместе с этой группой. Списки другой группы здесь не переназначаются.')),node('div','',checks.map(function(x){return x.element;})),node('p','at-footnote',label(candidates.length ? 'Изменения попадут в текущую форму. После закрытия сохраните правила и примените их.' : 'Подходящих списков пока нет. Готовый набор можно добавить через мастер; собственный источник — в дополнительных настройках.')),self.button('Добавить в форму',function(){checks.forEach(function(x){listSectionChoices[x.item.id].value=x.control.checked ? group.id : '';});ui.hideModal();},'primary'),self.button('Отмена',function(){ui.hideModal();},'ghost')]);
        }

        var listAssignments = node('div','', (s.remote_lists || []).map(function(item,index) {
            var select = node('select','at-input at-list-section',[atlasElement('option',{value:'',selected:!item.section},'Маршрут из списка')].concat((s.sections || []).filter(function(x) {return x.enabled !== false && (item.policy==='proxy' && ['proxy','interface','direct'].indexOf(x.policy)>=0 || item.policy===x.policy && ['direct','block'].indexOf(x.policy)>=0);}).map(function(x) {return atlasElement('option',{value:x.id,selected:item.section===x.id},x.name);} )));
            listSectionChoices[item.id || String(index)] = select;
            var privateAccess = node('input','at-list-private',[],{type:'checkbox',checked:!!item.allow_private});
            var symlinks = node('input','at-list-symlinks',[],{type:'checkbox',checked:!!item.allow_symlinks});
            listPermissions[item.id || String(index)] = {privateAccess:privateAccess,symlinks:symlinks};
            if(item.section){var owner=(s.sections || []).find(function(x){return x.id===item.section;});return node('p','at-owned-list-note',label(item.name+' → секция «'+(owner ? owner.name : 'не найдена')+'». Редактируется внутри «Настроить секцию».'));}
            return node('div','at-card at-padded at-unassigned-list',[
                self.field('Добавить список «' + item.name + '» к секции',select,'Выберите секцию: её подключение будет использоваться для сайтов из списка. После назначения редактируйте список внутри этой секции.'),
                atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Особые разрешения загрузки'),node('label','at-checkbox',[privateAccess,label('Скачивать список из локальной сети')]),node('label','at-checkbox',[symlinks,label('Следовать ссылкам на локальные файлы')])])
            ]);
        }));
        var communityLists = atlasSelectableLists(self.data.settings);
        var communitySelect = node('select', 'at-input at-community-catalog', communityLists.map(function(x) { return atlasElement('option', { value: x[0] }, x[1]); }));
        var communityPolicy = node('select', 'at-input at-community-policy', [
            atlasElement('option', { value: 'exclude', selected: true }, 'Всегда напрямую — для всех секций'),
            atlasElement('option', { value: 'block' }, 'Блокировать — для всех секций')
        ]);
        var communityIface = node('input', 'at-input at-community-interface', [], { placeholder: 'wg0 — только для VPN интерфейса' });
        var listMaxBytes = node('input','at-list-max-bytes',[],{type:'number',min:0,max:256,step:1,value:String((s.list_max_bytes == null ? 4194304 : s.list_max_bytes)/1048576)});
        var remoteLists = node('textarea', 'at-input at-textarea', label((s.remote_lists || []).map(function(x) { return [x.name, x.url, x.policy, x.format, x.enabled ? 'on' : 'off', x.id, x.interface || ''].join(' | '); }).join('\n')), { rows: 6, spellcheck: 'false', placeholder: 'EasyList | https://example.org/domains.txt | dnsblock | auto | on | |\nProxy rules | https://example.org/rules.json | proxy | json | on | |\nPrivate routes | https://example.org/routes.txt | proxy | cidrs | on | |' });
        var initialRemoteLists=remoteLists.value;
        var adsListName='Реклама: category-ads-all', adsListUrl='https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ads-all.srs';
        var adsExisting=(s.remote_lists || []).find(function(x){return x.name===adsListName && x.policy==='dnsblock' && x.format==='srs' && !x.section;});
        var adsId=adsExisting ? adsExisting.id : self.newGroupId();
        var adsList=node('input','at-category-ads-all',[],{type:'checkbox',checked:!!(adsExisting && adsExisting.enabled)});
        adsList.addEventListener('change',function(){
            var rows=remoteLists.value.split(/\r?\n/).filter(function(x){return x.trim();}), found=false;
            rows=rows.map(function(line){var parts=line.split('|').map(function(x){return x.trim();});if(parts[5]!==adsId)return line;found=true;parts[4]=adsList.checked?'on':'off';return parts.join(' | ');});
            if(!found && adsList.checked)rows.push([adsListName,adsListUrl,'dnsblock','srs','on',adsId,''].join(' | '));
            remoteLists.value=rows.join('\n');
        });
        var pendingGlobalLists=node('div','at-pending-global-lists',[]),pendingCatalogue={};
        var localTarget = node('select', 'at-input at-local-target', [atlasElement('option', { value: 'direct' }, 'Всегда напрямую — для всех секций'), atlasElement('option', { value: 'block' }, 'Блокировать домены'), atlasElement('option', { value: 'proxy' }, 'Общий прокси — старый формат')]);
        var localFile = node('input', 'at-input at-local-file', [], { type: 'file', accept: '.txt,.lst,.list,.json,text/plain,application/json', change: function(event) {
            var file = event.target.files && event.target.files[0];
            if (!file) return;
            if (file.size > 4*1024*1024) { error(new Error('Файл должен быть меньше 4 МиБ')); event.target.value = ''; return; }
            var reader = new FileReader();
            reader.onerror = function() { error(new Error('Не удалось прочитать локальный файл')); };
            reader.onload = function() {
                var bytes = new Uint8Array(reader.result), binary = '';
                for (var offset = 0; offset < bytes.length; offset += 8192)
                    binary += String.fromCharCode.apply(null, bytes.subarray(offset, offset + 8192));
                result(api.importRules(btoa(binary), localTarget.value)).then(function(r) {
                    ui.addNotification(null, node('p', '', label(r.rules != null ? 'Импортирован JSON ruleset: ' + r.rules + ' правил верхнего уровня.' : 'Импортировано новых правил: ' + r.domains + ' доменов и ' + r.cidrs + ' IP-сетей.')), 'info');
                    return self.reload();
                }).catch(error).finally(function() { event.target.value = ''; });
            };
            reader.readAsArrayBuffer(file);
        } });
        function addCommunityList() {
            var item = atlasSelectableLists(self.data.settings).filter(function(x) { return x[0] === communitySelect.value; })[0];
            if (!item) throw new Error('Выберите список сообщества или мой сохранённый список');
            var routePolicy = communityPolicy.value;
            var iface = routePolicy === 'interface' ? communityIface.value.trim() : '';
            if (routePolicy === 'interface' && !iface) throw new Error('Для VPN интерфейса укажите его имя, например wg0');
            var url = item[2] ? item[2].url : 'https://github.com/itdoginfo/allow-domains/releases/latest/download/' + item[0] + '.srs';
            if (!item[2] && remoteLists.value.split(/\r?\n/).map(function(x) { return x.trim(); }).filter(Boolean).some(function(line) { return line.split('|')[1] && line.split('|')[1].trim() === url; }))
                throw new Error('Этот community list уже добавлен');

            if(item[2] && (Object.values(pendingCatalogue).indexOf(item[2].id)>=0 || (s.remote_lists || []).some(function(x){return x.catalogue_origin===item[2].id && !x.section && x.policy===routePolicy;})))throw new Error('Этот мой список уже добавлен в общие правила');
            var route = item[0] === 'block' && routePolicy === 'proxy' ? 'block' : routePolicy;
            var id=self.newGroupId();if(item[2])pendingCatalogue[id]=item[2].id;var line = [item[1].replace(/\|/g,' '), url, route, item[2] ? item[2].format : 'srs', 'on', id, iface].join(' | ');
            remoteLists.value = remoteLists.value.trim() ? remoteLists.value.trim() + '\n' + line : line;
            pendingGlobalLists.appendChild(node('p','at-footnote',label('Добавлено в форму: '+item[1]+' · '+(route==='exclude' ? 'всегда напрямую' : 'блокировать')+'. Сохраните и примените правила, чтобы скачать и включить список.')));
        }
        var listStatus = node('div', 'at-privacy-list', (s.remote_lists || []).map(function(x) {
            var count = Number(x.count || 0);
            var stat=(d.srs_stats || {})[x.id];
            return node('div', 'at-privacy-row', [pill(!x.enabled ? 'ВЫКЛЮЧЕН' : x.error ? 'ОШИБКА' : x.updated ? 'ОБНОВЛЁН' : 'ОЖИДАЕТ', !x.enabled ? 'neutral' : x.error ? 'danger' : x.updated ? 'success' : 'neutral'), node('span', '', label(x.name + ' · ' + (x.format === 'srs' ? stat ? stat.domains + ' доменных записей · ' + stat.patterns + ' шаблонов' : 'SRS: подсчёт недоступен' : count + ' правил') + ' · ' + (x.error || (x.updated ? date(x.updated) : 'не загружен'))))]);
        }));
        return self.routingLayout(node('div', 'at-content', [self.sectionHead('Куда направлять трафик', 'Исключения имеют приоритет. Локальная сеть всегда доступна напрямую.', self.button('Обновления источников',function(){self.navigate('settings');},'',self.busy())),
            self.plannerCard(),
            node('section','at-card at-padded at-adaptive-card',[node('h3','',label('Если сайт не открылся')),node('p','at-footnote',label(!(self.data.adaptive_proxy || {}).active ? 'Выключено' : !(self.data.adaptive_proxy || {}).healthy ? 'Запускается или недоступно' : (self.data.adaptive_proxy || {}).suspended ? 'Приостановлено правилами' : 'Включено · временных адресов: '+Number((self.data.adaptive_proxy || {}).count || 0))),self.button('Настроить',function(){return self.adaptiveDialog();},'ghost',self.busy())]),
            node('section','at-card at-padded',[node('h3','',label('Журнал службы')),node('p','at-footnote',label('Последние 200 строк Atlas из системного журнала. Доступны только администратору; могут содержать адреса и сведения о подключениях.')),self.button('Показать журнал',function(){return result(api.serviceLogs()).then(function(r){ui.showModal('Журнал Atlas',[node('pre','',label(r.content||'Записей нет')),node('p','at-footnote',label(r.truncated?'Показана последняя часть журнала.':'')),atlasElement('button',{'class':'btn',click:ui.hideModal},'Закрыть')]);});},'ghost',self.busy())]),
            node('section', 'at-card at-padded', [self.field('Режим маршрутизации', mode),node('label','at-checkbox',[groupOrder,label('Проверять группы по порядку вместе с их списками')])]),
            node('section','at-card at-padded at-global-direct',[node('h3','',label('Всегда напрямую — для всех секций')),node('p','at-footnote',label('Эти сайты и IP обходят все прокси и VPN секций, в обоих режимах маршрутизации. Добавьте один раз — дублировать в секциях не нужно. Сайт при прямом доступе увидит ваш IP провайдера.')),node('div','at-grid-2',[self.field('Сайты всегда напрямую',inputs.bypass_domains,'Без https://, по одному на строку. Поддомены включены.'),self.field('IP и сети всегда напрямую',inputs.bypass_cidrs,'IP сайтов или подсети назначения, по одному на строку.')]),atlasElement('details',{},[atlasElement('summary',{},'Целые устройства напрямую'),self.field('Устройства всегда напрямую',inputs.routing_excluded_ips,'IP домашних устройств. Все их соединения обходят прокси, а не только отдельные сайты.')]),node('p','at-footnote',label('Исключения меняют маршрут, но не отключают общие запреты. Защита от прямого выхода при её включении может запретить такое соединение.'))]),
            node('section','at-card at-padded at-global-block',[node('h3','',label('Блокировать рекламу и отслеживание')),node('label','at-checkbox',[adsList,label('Список сообщества category-ads-all')]),node('p','at-footnote at-srs-category-stats',label(categoryAdsStatsText(d))),node('p','at-footnote',label('Список работает, когда галочка включена и правила применены. Другие готовые фильтры — в разделе «Безопасность» → «Блокировка рекламы».')),node('p','at-footnote',label('Укажите домены, которые нужно заблокировать во всех секциях. Вводите по одному домену на строку, без https://; поддомены тоже блокируются.')),self.field('Заблокированные домены',blocked),node('p','at-footnote',label('После изменения сохраните и примените правила внизу страницы. Блокировка действует через DNS Atlas; приложения со своим DNS могут её обойти.'))]),
            node('section','at-card at-padded at-legacy-tunnel',[node('p','at-footnote',label('Сохранённые правила общего прокси без привязки к секции. Они проверяются после правил секций; общие прямые исключения выше. Для новой настройки добавляйте сайты и устройства в секцию. Эти поля оставлены, чтобы прежние маршруты не исчезли.')),self.field('Старые домены общего прокси',inputs.domains),self.field('Старые IP общего прокси',inputs.cidrs),self.field('Старые устройства общего прокси',inputs.routed_source_ips)]),
            node('section', 'at-card at-padded', [node('h3', '', label('Секции: подключение, сайты и списки')), node('p', 'at-footnote', label('При включённом порядке групп секции проверяются сверху вниз. Исключения имеют приоритет.')), sectionList, addSection, atlasElement('details', {}, [atlasElement('summary', {}, 'Текстовый формат секций'), node('p','at-footnote',label('Поля через |: имя | действие | домены | CIDR | источник | пул | интерфейс | DNS | входящие интерфейсы | порты | tcp/udp. Для секций с портами/транспортом задавайте FakeIP отдельной доменной секцией. JSON outbound и настройки прокси сохраняются при совпадении имени.')), self.field('Секция на строку', sections)])]),
            node('section', 'at-card at-padded', [node('h3', '', label('Импорт локального списка')), node('p', 'at-footnote', label('Загрузите UTF-8 файл .txt/.lst/.json размером до 4 МиБ. Записи проверяются на роутере; содержимое хранится только в правилах Atlas.')), self.field('Действие для правил', localTarget), self.field('Файл доменов / CIDR', localFile)]),
            node('section', 'at-card at-padded', [node('h3', '', label('Удалённые списки правил')), node('p','at-footnote',label('Здесь добавляют общие списки для всех секций: прямые исключения или блокировки. Для обычного прокси добавляйте список внутри «Настроить секцию». Выбор в меню только заполняет форму; затем сохраните, обновите списки и примените правила.')), atlasElement('details',{},[atlasElement('summary',{},'Поддерживаемые форматы файлов'), node('p', 'at-footnote', label('HTTP/HTTPS и локальные file:/// списки. Количество источников и записей не ограничено отдельным программным лимитом; учитывайте память роутера. Поддерживаются домены, hosts, CIDR, AdGuard DNS, sing-box JSON и SRS. SRS проверяется движком до сохранения; при ошибке загрузки остаётся прежняя рабочая версия. Параметры URL поддерживаются и скрыты в интерфейсе. Credentials запрещены. Локальным файлам расширение не требуется. JSON сохраняет все поддерживаемые движком поля и логические условия. Временные ошибки загрузки повторяются до трёх попыток. Пустое поле замены сохраняет прежнюю ссылку.'))]), self.field('Максимальный размер файла, МиБ',listMaxBytes,'По умолчанию 4; 0 — без ограничения. Для больших списков требуется достаточно памяти.'), self.field('Готовый список для всех секций', communitySelect), self.field('Что делать с сайтами списка', communityPolicy), self.button('Добавить список в общие правила', addCommunityList, 'ghost', self.busy()), pendingGlobalLists, node('label', 'at-checkbox', [fetchListsViaProxy, label('Загружать и обновлять списки через прокси Atlas; при сбое прямого fallback нет')]), self.field('Подписка для обновления', fetchListsSubscription, 'Общий авто-пул или отдельный авто-пул подписки.'), self.field('Секция для обновления', fetchListsSection, 'Имеет приоритет над подпиской; после изменения примените настройки.'), node('p', 'at-footnote', label('Для этой опции Atlas должен быть запущен и настройки применены. Запросы идут через закрытый loopback HTTP proxy выбранного пула.')), atlasElement('details',{},[atlasElement('summary',{},'Все источники списков — старый текстовый формат'),node('p','at-footnote',label('Для редактирования списков секции откройте саму секцию. Этот формат оставлен для общих источников и прежних настроек.')),self.field('Один список на строку: имя | HTTP/HTTPS URL или file:///путь | proxy/direct/exclude/interface/block/dnsblock | auto/domains/hosts/cidrs/adguard/json/srs | on/off | ID | интерфейс', remoteLists),listAssignments]),atlasElement('details',{},[atlasElement('summary',{},'Состояние загрузки всех списков'),listStatus])]),
            node('details','at-card at-padded at-overlaps',[
                node('summary','',label('Проверка до применения · пересечения правил · '+(overlaps.length===30?'30+':overlaps.length))),
                node('p','at-footnote',label('Возможные пересечения доменов и сетей. Порядок, ограничения устройств и сложные условия не учитываются.')),
                atlasListReview(self),node('div','',overlaps.map(function(x){return node('div','at-footnote',label(x));}))
            ]),
            node('section', 'at-card at-padded', [node('h3', '', label('Транспорт и синхронизация')),
                self.field('Предпочитать TCP для сайтов',tcpDomains,'Домены по одному на строку. Блокирует UDP/443 только для этих доменов и поддоменов. Приложения без поддержки TCP могут перестать работать.'),
                self.field('MTU туннеля',tunMtu,'Оставьте пустым для расчёта по интерфейсу при применении. Вручную от 1280 до 1500.'),
                node('label', 'at-checkbox', [autoQuic,label('Восстанавливать QUIC через резерв или временно предпочитать TCP (90 с)')]), node('label','at-checkbox',[disableQuic, label('Блокировать QUIC (UDP/443), чтобы приложения переходили на TCP')]), node('label', 'at-checkbox', [excludeNtp, label('Направлять NTP (UDP/123) напрямую')]), node('label', 'at-checkbox', [blockDoh, label('Блокировать известные DoH серверы на устройствах')]), node('p', 'at-footnote', label('Блок QUIC действует на весь маршрутизируемый трафик. DoH-блокировка закрывает только известные домены; она не обнаруживает все пользовательские серверы.'))]),
            node('div', 'at-actions', [self.button('Сохранить и применить',function(){return saveRules(true);},'primary',self.busy()),self.button('Сохранить без применения', function(){return saveRules(false);}, 'ghost', self.busy())]),node('p','at-footnote',label('«Сохранить без применения» оставляет действующие маршруты прежними. Чтобы новые правила начали работать, нажмите «Сохранить и применить».')),
            node('p', 'at-footnote', label('Доменные правила используют DNS и распознавание TLS/HTTP/QUIC. Клиентский DoH и ECH могут скрывать домен: для таких назначений используйте IP правила или режим всего трафика.'))]));
    },

    jsonDownloadDialog: function(title, filename, data, notice) {
        var content = JSON.stringify(data, null, 2);
        var box = node('textarea', 'at-input at-textarea', label(content), { rows: 15, readonly: true, spellcheck: 'false' });
        ui.showModal(title, [node('div','at-modal',[node('p','at-footnote',label(notice)),box]),node('div','right',[
            atlasElement('button', {'class':'btn',click:ui.hideModal}, 'Закрыть'), this.button('Скачать JSON',function(){
                var url=URL.createObjectURL(new Blob([content],{type:'application/json;charset=utf-8'}));
                var link=document.createElement('a');link.href=url;link.download=filename;document.body.appendChild(link);link.click();link.remove();setTimeout(function(){URL.revokeObjectURL(url);},1000);
            },'primary')])]);
    },
    backupExport: function() {
        var self=this;
        return result(api.exportBackup()).then(function(r){self.jsonDownloadDialog('Резервная копия Atlas','atlas-backup.json',r.backup,'Копия содержит ссылки подписок, HTTP-заголовки и пароли. Храните её как файл с учётными данными. Кеш DNS, журналы и история соединений не включены.');});
    },
    diagnosticExport: function() {
        var self=this;
        return result(api.diagnosticReport()).then(function(r){self.jsonDownloadDialog('Диагностический отчёт','atlas-diagnostics.json',r.report,'Версии, состояние службы, число источников и результаты проверок. Пароли, ссылки, адреса устройств и история соединений не включены.');});
    },
    backupRestoreDialog: function() {
        var self=this,content=node('textarea','at-input at-textarea at-backup-json',[],{rows:12,spellcheck:'false'}),msg=node('p','at-inline-error');
        var file=node('input','at-input',[],{type:'file',accept:'.json,application/json',change:function(event){
            var selected=event.target.files&&event.target.files[0];if(!selected)return;
            if(selected.size>16*1024*1024){msg.textContent='Копия ограничена 16 МиБ';return;}
            var reader=new FileReader();reader.onload=function(){content.value=reader.result;};reader.onerror=function(){msg.textContent='Не удалось прочитать файл';};reader.readAsText(selected,'utf-8');
        }});
        ui.showModal('Восстановить настройки Atlas',[node('div','at-modal',[self.field('JSON файл резервной копии',file),self.field('Или вставьте JSON',content),node('p','at-footnote',label('Сначала остановите Atlas в обзоре. Восстановление заменяет настройки и источники после проверки; сервис остаётся остановленным. Предыдущие настройки сохраняются на роутере в backup-before-restore.json. Страна выхода после восстановления проверяется заново.')),msg]),node('div','right',[
            atlasElement('button',{'class':'btn',click:ui.hideModal},'Отмена'),self.button('Восстановить настройки',function(){return result(api.restoreBackup(content.value)).then(function(){ui.hideModal();return self.reload();}).catch(function(e){msg.textContent=e.message;});},'primary',self.data.running||self.busy())
        ])]);
    },

    settingsLayout: function(items) {
        var schedule=items.shift(),save=items.pop();
        return node('section','at-card at-padded',[schedule,
            node('p','at-footnote',label('Сайты и серверы настраиваются в разделе «Маршрутизация».')),
            node('details','at-settings-advanced',[node('summary','',label('Технические параметры всей программы')),node('div','at-settings-fields',items)]),save]);
    },
    settingsPage: function() {
        var self = this, d = self.data;
        var interval = node('input', 'at-input', [], { type: 'number', min: 1, max: 168, value: d.settings.interval_hours, 'data-at-update-hours':'true' });
        var maxActive = node('select', 'at-input at-max-active', [128,256,512,1024,2048,4096,0].map(function(n) { return atlasElement('option', { value: String(n), selected: Number(d.settings.max_active_nodes == null ? 512 : d.settings.max_active_nodes) === n }, n ? String(n) + ' профилей' : 'Без лимита активного пула'); }));
        var dohAlt=node('input','at-input at-doh-alt',[],{type:'text',value:d.settings.doh_alt||'',placeholder:'Пусто — использовать основной адрес'});
        var dnsFilter = node('select', 'at-input', [atlasElement('option', { value: 'cloudflare', selected: d.settings.dns_filter === 'cloudflare' }, 'Cloudflare DoH'), atlasElement('option', { value: 'adguard', selected: d.settings.dns_filter === 'adguard' }, 'AdGuard DoH — реклама и трекеры'), atlasElement('option', { value: 'custom', selected: d.settings.dns_filter === 'custom' }, 'Свой DNS')]);
        var yacdEnabled = node('input','at-yacd-enabled',[],{type:'checkbox',checked:!!d.settings.yacd_enabled});
        var yacdWan = node('input','at-yacd-wan',[],{type:'checkbox',checked:!!d.settings.yacd_wan});
        var yacdListen = node('input','at-input at-yacd-listen',[],{value:d.settings.yacd_listen || '127.0.0.1'});
        var dnsType = node('select', 'at-input', [atlasElement('option', { value: 'https', selected: d.settings.custom_dns_type === 'https' }, 'DoH (HTTPS)'), atlasElement('option', { value: 'tls', selected: d.settings.custom_dns_type === 'tls' }, 'DoT (TLS)'), atlasElement('option', { value: 'udp', selected: d.settings.custom_dns_type === 'udp' }, 'UDP (без шифрования)')]);
        var dnsServer = node('input', 'at-input', [], { value: d.settings.custom_dns_server || '', placeholder: '1.1.1.1 или dns.example.net' });
        var dnsSni = node('input', 'at-input', [], { value: d.settings.custom_dns_sni || '', placeholder: 'dns.example.net' });
        var dnsPath = node('input', 'at-input', [], { value: d.settings.custom_dns_path || '/dns-query', placeholder: '/dns-query' });
        var fakeip = node('input', '', [], { type: 'checkbox', checked: !!d.settings.fakeip });
        var directFakeipDoh = node('input', '', [], { type: 'checkbox', checked: !!d.settings.direct_fakeip_doh });
        var dnsFallbackDirectDoh = node('input', '', [], { type: 'checkbox', checked: !!d.settings.dns_fallback_direct_doh });
        var fakeipTtl = node('input', 'at-input', [], { type: 'number', min: 1, max: 86400, value: d.settings.fakeip_ttl_seconds || 60 });
        var resolveRealIp = node('input', '', [], { type: 'checkbox', checked: !!d.settings.resolve_real_ip });
        var killSwitch = node('input', '', [], { type: 'checkbox', checked: !!d.settings.kill_switch });
        var bootstrapDnsType = node('select', 'at-input at-bootstrap-type', [atlasElement('option', { value: 'https', selected: (d.settings.bootstrap_dns_type || 'https') === 'https' }, 'DoH (HTTPS)'), atlasElement('option', { value: 'tls', selected: d.settings.bootstrap_dns_type === 'tls' }, 'DoT (TLS)'), atlasElement('option', {value:'udp',selected:d.settings.bootstrap_dns_type === 'udp'},'UDP (без шифрования)')]);
        var bootstrapDnsServer = node('input', 'at-input', [], { value: d.settings.bootstrap_dns_server || '1.1.1.1', placeholder: '1.1.1.1' });
        var bootstrapDnsSni = node('input', 'at-input', [], { value: d.settings.bootstrap_dns_sni || 'cloudflare-dns.com', placeholder: 'cloudflare-dns.com' });
        var bootstrapDnsPath = node('input', 'at-input', [], { value: d.settings.bootstrap_dns_path || '/dns-query', placeholder: '/dns-query' });
        var udpOverTcp = node('input', '', [], { type: 'checkbox', checked: !!d.settings.udp_over_tcp });
        var udpOverTcpVersion = node('select', 'at-input', [atlasElement('option', { value: '2', selected: Number(d.settings.udp_over_tcp_version || 2) === 2 }, 'Версия 2'), atlasElement('option', { value: '1', selected: Number(d.settings.udp_over_tcp_version || 2) === 1 }, 'Версия 1')]);
        var interfaceMonitoring = node('input', '', [], { type: 'checkbox', checked: !!d.settings.interface_monitoring });
        var monitoredInterfaces = node('input', 'at-input', [], { value: (d.settings.monitored_interfaces || []).join(', '), placeholder: 'wan, wan6' });
        var captureInterfaces = node('input', 'at-input', [], { value: (d.settings.capture_interfaces || []).join(', '), placeholder: 'br-lan' });
        var interfaceDelay = node('input','at-input at-interface-delay',[],{type:'number',min:0,max:60000,value:d.settings.interface_reload_delay_ms == null ? 2000 : d.settings.interface_reload_delay_ms});
        var defaultInterface = node('select', 'at-input', [atlasElement('option', { value: '', selected: !d.settings.default_interface }, 'Автоматически (маршрут по умолчанию)')].concat((d.interfaces || []).filter(function(x) { return x !== 'lo' && x !== 'atlas0'; }).map(function(x) { return atlasElement('option', { value: x, selected: d.settings.default_interface === x }, x); })));
        var logLevel = node('select', 'at-input', ['error','warn','info','debug'].map(function(x) { return atlasElement('option', { value: x, selected: (d.settings.log_level || 'warn') === x }, x); }));
        var mixedEnabled = node('input', '', [], { type: 'checkbox', checked: !!d.settings.mixed_proxy_enabled });
        var mixedAddress = node('input', 'at-input', [], { value: d.settings.mixed_proxy_listen || '', placeholder: '192.0.2.1' });
        var mixedPort = node('input', 'at-input', [], { type: 'number', min: 1024, max: 65535, value: d.settings.mixed_proxy_port || 2080 });
        var mixedUser = node('input', 'at-input', [], { value: d.settings.mixed_proxy_username || '', placeholder: 'atlas-client', maxlength: 64 });
        var mixedPass = node('input', 'at-input', [], { type: 'password', autocomplete: 'new-password', placeholder: 'Оставьте пустым, чтобы сохранить пароль' });
        var dhcpDns = node('input', '', [], { type: 'checkbox', checked: !!d.settings.dhcp_dns_enabled });
        var configStorage = node('select', 'at-input at-config-storage', [atlasElement('option', { value: 'flash', selected: (d.settings.config_storage || 'flash') === 'flash' }, 'Flash — сохранять между перезагрузками'), atlasElement('option', { value: 'ram', selected: d.settings.config_storage === 'ram' }, 'RAM — уменьшить запись во flash')]);
        configStorage.appendChild(atlasElement('option',{value:'external',selected:d.settings.config_storage==='external'},'USB / внешний накопитель'));
        var configDir = node('input','at-input at-config-dir',[],{value:d.settings.config_custom_dir || '',placeholder:'/mnt/usb/atlas'});
        var cacheStorage = node('select', 'at-input', [atlasElement('option', { value: 'flash', selected: (d.settings.cache_storage || 'flash') === 'flash' }, 'Flash'), atlasElement('option', { value: 'ram', selected: d.settings.cache_storage === 'ram' }, 'RAM'), atlasElement('option', { value: 'external', selected: d.settings.cache_storage === 'external' }, 'USB/внешнее хранилище')]);
        var cachePath = node('input', 'at-input', [], { value: d.settings.cache_custom_path || '', placeholder: '/mnt/usb/atlas-cache.db' });
        return node('div', 'at-content', [self.upgradeControls(d),
            self.settingsLayout([self.field('Обновлять подписки и списки каждые, часов', interval, 'От 1 до 168. Минутный планировщик запускает обновление только при наступлении срока.'),
                self.field('Активный пул профилей', maxActive, 'Хранится до 4096 профилей суммарно; размер runtime-пула ограничивает память роутера.'),
                self.field('Второй IPv4 того же DoH-сервиса',dohAlt,'По желанию. Atlas выбирает более быстрый адрес. Оба адреса могут получать запросы. При смене сервиса проверьте адрес.'),
                self.field('DNS для приложений', dnsFilter, 'Выбранный DNS идет через прокси. UDP вариант шифруется только транспортом прокси.'),
                self.field('Протокол своего DNS', dnsType), self.field('Адрес DNS', dnsServer), self.field('TLS SNI / имя сертификата', dnsSni), self.field('Путь DoH', dnsPath),
                node('hr'), node('h3', '', label('Bootstrap DNS для адресов серверов')), node('p', 'at-footnote', label('Этот resolver напрямую видит домены VPN серверов. Задайте IP, чтобы избежать DNS цикла; поддерживаются DoH и DoT.')),
                self.field('Протокол bootstrap DNS', bootstrapDnsType), self.field('IP DNS сервера', bootstrapDnsServer), self.field('TLS имя сервера', bootstrapDnsSni), self.field('Путь DoH', bootstrapDnsPath),
                node('label', 'at-checkbox', [fakeip, label('Использовать FakeIP для доменов через прокси')]),
                node('label', 'at-checkbox', [directFakeipDoh, label('FakeIP и DoH для прямых сайтов')]),
                node('p', 'at-footnote', label('Включено: явные прямые исключения используют FakeIP и зашифрованный DNS без прокси; DNS-сервис видит ваш IP и названия этих сайтов. Неоднозначные адреса проверяются через прокси. Выключено: прямые сайты получают обычные IP, а DNS-запросы идут через прокси. Для включения нужны FakeIP и DNS через HTTPS.')),
                node('label', 'at-checkbox', [dnsFallbackDirectDoh, label('Резервный DNS при сбое прокси')]),
                node('p', 'at-footnote', label('Если прокси недоступен, DNS-запросы временно идут напрямую через зашифрованный DoH. DNS-сервис увидит ваш IP и названия запрашиваемых сайтов. Маршруты сайтов при этом не меняются.')),
                self.field('TTL FakeIP, секунд', fakeipTtl, 'Срок, после которого устройства забывают синтетический адрес. По умолчанию 60 секунд.'),
                node('label', 'at-checkbox', [resolveRealIp, label('Повторно разрешать реальные IP перед маршрутизацией')]),
                node('label', 'at-checkbox', [killSwitch, label('Fail-closed: блокировать LAN → WAN при остановке Atlas')]),
                node('p', 'at-footnote', label('При включении firewall4 блокирует прямую пересылку LAN→WAN, если Atlas/TUN недоступен. Отключение Atlas тогда оставит LAN без интернета до выключения этой опции.')),
                node('hr'), node('h3', '', label('DNS клиентов и dnsmasq')),
                self.field('Входные интерфейсы LAN', captureInterfaces, 'Например br-lan. Пустое значение включает перехват для всех входных сетей.'),
                node('label', 'at-checkbox', [dhcpDns, label('Автоматически направлять DNS dnsmasq в Atlas')]),
                node('p', 'at-footnote', label('При включении сохраняются исходные UCI параметры server/noresolv/cachesize и восстанавливаются при остановке. Проверка приватности показывает текущее состояние DHCP/DNS. Для клиентов со статическим DNS настройте DNS вручную.')),
                node('p', 'at-footnote', label('Маршрутизируемые домены разрешаются через выбранный защищённый DNS. Для прокси с собственным резолвером это помогает не направлять FakeIP обратно в туннель.')),
                node('p', 'at-footnote', label('В режиме «По правилам» FakeIP применяется к доменам из списка «Через туннель». В глобальном режиме — ко всем DNS-запросам. Сам по себе FakeIP не скрывает личность.')),
                node('label', 'at-checkbox', [udpOverTcp, label('UDP over TCP для Shadowsocks и SOCKS')]), self.field('Версия UDP over TCP', udpOverTcpVersion, 'Может помочь при нестабильном UDP; сервер должен поддерживать выбранную версию.'),
                node('hr'), node('h3','',label('Внешняя панель YACD')),
                node('label','at-checkbox',[yacdEnabled,label('Включить YACD')]),
                self.field('Адрес панели на роутере',yacdListen,'127.0.0.1, LAN IP или 0.0.0.0 при включённом WAN-доступе. Порт 19090.'),
                node('label','at-checkbox',[yacdWan,label('Разрешить адрес WAN / все интерфейсы')]),
                node('p','at-footnote',label('Правило firewall автоматически не открывается. Для доступа используется обязательный секретный ключ.')),
                self.button('Адрес и ключ панели',function(){return result(api.dashboardAccess()).then(function(r){var host=r.controller.split(':')[0];if(host==='0.0.0.0')host=location.hostname;ui.showModal('Подключение YACD',[node('p','',label('http://' + host + ':19090/ui')),node('input','at-input',[],{value:r.secret,readonly:true}),node('p','at-footnote',label('Ключ даёт управление прокси. Передавайте его только доверенным устройствам.')),self.button('Закрыть',function(){ui.hideModal();},'ghost')]);});},'ghost',self.busy()),
                node('hr'), node('h3', '', label('LAN HTTP/SOCKS proxy')), node('label', 'at-checkbox', [mixedEnabled, label('Включить listener для устройств LAN')]),
                self.field('Частный LAN IP роутера', mixedAddress, 'Только выбранный RFC1918 / IPv6 ULA адрес; не 0.0.0.0.'), self.field('Порт', mixedPort), self.field('Имя пользователя', mixedUser), self.field('Пароль', mixedPass, 'Минимум 12 символов. Сохранённый пароль обратно в браузер не передаётся.'),
                node('p', 'at-footnote', label('Доступ открыт только на заданном частном IP и защищён паролем. В LuCI укажите http://IP:порт для HTTP CONNECT или socks5://IP:порт для SOCKS.')),
                node('hr'), node('h3', '', label('Мониторинг WAN')), node('label', 'at-checkbox', [interfaceMonitoring, label('Перезапускать sing-box после восстановления выбранной сети')]), self.field('Задержка после подъёма WAN, мс',interfaceDelay,'0–60000; событие обрабатывается без ожидания минутного планировщика.'), self.field('Логические интерфейсы OpenWrt', monitoredInterfaces, 'Например wan, wan6. Событие ifup перезапустит Atlas один раз; ifdown только записывается.'),
                node('hr'), node('h3', '', label('Хранение конфигурации и кеша')), self.field('Внешний каталог конфигурации',configDir,'Абсолютный путь к каталогу. Существующие права каталога сохраняются.'), self.field('Рабочая конфигурация', configStorage, 'RAM уменьшает записи flash, но состояние подписок и настроек всё равно сохраняется в /etc/atlas.'),
                self.field('Кеш DNS/FakeIP', cacheStorage, 'Можно указать собственный абсолютный путь к файлу кеша.'), self.field('Путь кеша', cachePath, 'Используется только при выборе USB/внешнего хранилища; укажите файл .db.'),
                node('hr'), node('h3', '', label('Выход sing-box в сеть')), self.field('Сетевой интерфейс', defaultInterface, 'Пустое значение автоматически использует текущий маршрут. Можно закрепить исходящие соединения за интерфейсом OpenWrt.'), self.field('Уровень журнала', logLevel, 'Режим debug пишет больше сетевых метаданных и занимает больше места; используйте временно для диагностики.'),
                self.button(d.running ? 'Сохранить и применить' : 'Сохранить настройки', function() { var safeLists = (d.settings.remote_lists || []).map(function(x) { return { id: x.id, name: x.name, url: x.url, policy: x.policy, format: x.format, enabled: x.enabled, interface: x.interface || '', section:x.section || '', allow_private:!!x.allow_private, allow_symlinks:!!x.allow_symlinks }; }); return result(api.saveSettings(Object.assign({}, d.settings, { remote_lists: safeLists, capture_interfaces: lines(captureInterfaces.value), yacd_enabled:yacdEnabled.checked, yacd_wan:yacdWan.checked, yacd_listen:yacdListen.value.trim(), interval_hours: Number(interval.value), max_active_nodes: Number(maxActive.value), doh_alt:String(dohAlt.value||'').trim(), dns_filter: dnsFilter.value, custom_dns_type: dnsType.value, custom_dns_server: dnsServer.value.trim(), custom_dns_sni: dnsSni.value.trim(), custom_dns_path: dnsPath.value.trim(), bootstrap_dns_type: bootstrapDnsType.value, bootstrap_dns_server: bootstrapDnsServer.value.trim(), bootstrap_dns_sni: bootstrapDnsSni.value.trim(), bootstrap_dns_path: bootstrapDnsPath.value.trim(), udp_over_tcp: udpOverTcp.checked, udp_over_tcp_version: Number(udpOverTcpVersion.value), interface_monitoring: interfaceMonitoring.checked, monitored_interfaces: lines(monitoredInterfaces.value), interface_reload_delay_ms:Number(interfaceDelay.value), default_interface: defaultInterface.value, log_level: logLevel.value, fakeip: fakeip.checked, direct_fakeip_doh: directFakeipDoh.checked, dns_fallback_direct_doh: dnsFallbackDirectDoh.checked, browser_diagnostics: fakeip.checked && !!d.settings.browser_diagnostics, fakeip_ttl_seconds: Number(fakeipTtl.value), resolve_real_ip: resolveRealIp.checked, kill_switch: killSwitch.checked, dhcp_dns_enabled: dhcpDns.checked, config_storage: configStorage.value, config_custom_dir:configStorage.value === 'external' ? configDir.value.trim() : '', cache_storage: cacheStorage.value, cache_custom_path: cacheStorage.value === 'external' ? cachePath.value.trim() : '', mixed_proxy_enabled: mixedEnabled.checked, mixed_proxy_listen: mixedAddress.value.trim(), mixed_proxy_port: Number(mixedPort.value), mixed_proxy_username: mixedUser.value.trim(), mixed_proxy_password: mixedPass.value }))).then(function() { return d.running ? self.action('apply') : self.reload(); }).then(function() { ui.addNotification(null, node('p', '', label('Настройки сохранены')), 'info'); }); }, 'primary', self.busy())]),
            node('section', 'at-card at-padded', [node('h3', '', label('Резервная копия и диагностика')), node('div','at-actions',[self.button('Экспорт настроек',function(){return self.backupExport();},'',self.busy()),self.button('Восстановить из копии',function(){self.backupRestoreDialog();},'',self.busy()||d.running),self.button('Диагностический отчёт',function(){return self.diagnosticExport();},'',self.busy())]), node('p','at-footnote',label('Для восстановления остановите службу в обзоре. Резервная копия содержит секреты; диагностический отчёт их исключает.'))]),
            node('section', 'at-card at-padded', [node('h3', '', label('Система')),atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Запуск и восстановление'),self.startupCard()]), node('dl', 'at-details', [node('dt', '', label('Atlas')), node('dd', '', label(d.version + ' beta')), node('dt', '', label('Движок')), node('dd', '', label(d.engine || 'Не установлен')), node('dt', '', label('Применение')), node('dd', '', label(d.applied.at ? date(d.applied.at) : 'Не применялось')), node('dt', '', label('Watchdog')), node('dd', '', label(d.watchdog && d.watchdog.reason ? d.watchdog.reason + ' · ' + date(d.watchdog.at) : 'Ошибок восстановления нет')), node('dt', '', label('Конфигурация')), node('dd', '', label('sing-box check + ограниченный откат к последней рабочей конфигурации'))])]),
            node('p', 'at-footnote', label('Atlas управляет собственным экземпляром sing-box. Одновременная работа с Podkop, Passwall или OpenClash блокируется. Ссылка подписки не показывается в статусе или журнале Atlas.'))]);
    },
    connectionRulesFields: function(original) {
        var self=this,rows=JSON.parse(JSON.stringify(original || [])),container=node('div','at-owned-rule-fields');
        function draw(){container.replaceChildren.apply(container,rows.length ? rows.map(function(row,index){
            var title=node('input','at-input',[],{value:row.name,'aria-label':'Название правила из соединений'});
            var domains=node('textarea','at-input',label((row.domains || []).join('\n')),{rows:2,'aria-label':'Домены правила из соединений'});
            var ips=node('textarea','at-input',label((row.cidrs || []).join('\n')),{rows:2,'aria-label':'IP правила из соединений'});
            title.addEventListener('input',function(){row.name=title.value;});domains.addEventListener('input',function(){row.domains=lines(domains.value);});ips.addEventListener('input',function(){row.cidrs=lines(ips.value);});
            return node('div','at-owned-rule',[self.field('Название',title),node('div','at-grid-2',[self.field('Домены и поддомены',domains),self.field('Отдельные публичные IP',ips)]),self.button('Убрать правило',function(){rows.splice(index,1);draw();},'danger-link')]);
        }) : [node('p','at-footnote',label('Добавляйте адреса кнопкой «В секцию» в мониторе соединений.'))]);}
        draw();return {element:container,values:function(){return rows;}};
    },
    connectionRuleDialog: function(connection,existing,removing) {
        var self=this,sections=(self.data.settings.sections || []).filter(function(s){return s.enabled && s.policy==='proxy';});
        if(!sections.length && !removing){error(new Error('Сначала создайте включённую прокси-секцию.'));return Promise.resolve();}
        var ready=existing ? Promise.resolve({domain:'',site:'',cidr:'',related:[]}) : result(api.connectionRule('preview','','',{host:connection.host || '',destination:connection.destination || '',related:(self.monitor.connections || []).filter(function(c){return connection.source && c.source===connection.source && c.host && c.host!==connection.host && (!Date.parse(connection.start)||!Date.parse(c.start)||Math.abs(Date.parse(c.start)-Date.parse(connection.start))<=12000);}).sort(function(a,b){return Math.abs(Date.parse(a.start)-Date.parse(connection.start))-Math.abs(Date.parse(b.start)-Date.parse(connection.start));}).map(function(c){return c.host || '';}).slice(0,50)}));
        return ready.then(function(target){
            var record=existing && existing.rule,identity=record ? record.id : '';
            var section=node('select','at-input at-connection-section',sections.map(function(s){return atlasElement('option',{value:s.id,selected:existing ? existing.section.id===s.id : false},s.name);}));
            var scope=node('select','at-input at-connection-domain-scope',target.domain ? [atlasElement('option',{value:target.site,selected:true},'Сайт и поддомены: '+target.site),target.site!==target.domain ? atlasElement('option',{value:target.domain},'Только этот домен: '+target.domain) : null] : []);
            var useDomain=node('input','',[],{type:'checkbox',checked:!!target.domain});
            var useIP=node('input','',[],{type:'checkbox',checked:!target.domain && !!target.cidr});
            var domains=node('textarea','at-input at-connection-domains',label(record ? record.domains.join('\n') : target.site),{rows:2,'aria-label':'Домены правила'});
            var ips=node('textarea','at-input at-connection-ips',label(record ? record.cidrs.join('\n') : (!target.domain ? target.cidr : '')),{rows:2,'aria-label':'IP правила'});
            var title=node('input','at-input at-connection-name',[],{value:record ? record.name : target.site || target.cidr,maxlength:80});
            var message=node('p','error');
            scope.addEventListener('change',function(){domains.value=useDomain.checked ? scope.value : '';});
            useDomain.addEventListener('change',function(){domains.value=useDomain.checked ? scope.value : '';});
            useIP.addEventListener('change',function(){ips.value=useIP.checked ? target.cidr : '';});
            var extra=node('div','at-connection-related',(target.related || []).map(function(d){var check=node('input','',[],{type:'checkbox'});check.addEventListener('change',function(){var values=lines(domains.value).filter(function(x){return x!==d;});if(check.checked)values.push(d);domains.value=values.join('\n');atlasResizeTextArea(domains);});return atlasElement('label',{'class':'at-checkbox'},[check,label(d)]);}));
            function commit(){
                var payload=removing ? {} : {name:title.value.trim(),domains:lines(domains.value),cidrs:lines(ips.value)};
                if(!removing && !payload.domains.length && !payload.cidrs.length){message.textContent='Добавьте домен или IP.';return Promise.resolve();}
                return result(api.connectionRule(removing ? 'delete' : 'save',section.value || '',identity,payload)).then(function(){ui.hideModal();return self.data.running ? self.action('apply') : self.reload();}).catch(function(e){if(message.isConnected)message.textContent=e.message;else error(e);});
            }
            ui.showModal(removing ? 'Убрать правило из секции' : record ? 'Изменить правило соединения' : 'Направить в прокси-секцию',[
                node('div','at-modal at-connection-modal',removing ? [node('strong','',label(record.name)),node('p','at-footnote',label('Будут удалены домены и IP только этого правила. Введённые вручную адреса и другие списки сохранятся.'))] : [
                    self.field('Секция',section),self.field('Название',title),
                    !record && target.domain ? node('div','at-connection-suggestion',[atlasElement('label',{'class':'at-checkbox'},[useDomain,label('Добавить домен')]),scope]) : label(''),
                    !record && target.cidr ? atlasElement('label',{'class':'at-checkbox'},[useIP,label('Добавить IP '+target.cidr+' — он может использоваться другими сайтами')]) : label(''),
                    node('div','at-grid-2',[self.field('Домены и все их поддомены',domains),self.field('Публичные IP',ips)]),
                    target.related.length ? atlasElement('details',{},[atlasElement('summary',{},'Другие сайты этого устройства'),node('p','at-footnote',label('Подсказки по одновременным соединениям устройства. Возможны другие приложения. Проверьте адреса перед добавлением.')),extra]) : label(''),
                    node('p','at-footnote',label('Это явное назначение сайта для всех устройств, с приоритетом перед обычными секциями. Глобальные исключения сохраняют приоритет.'))
                ]),
                node('p','at-footnote',label(self.data.running ? 'Применение перезапустит Atlas. Затем откройте сайт заново.' : 'Правило сохранится; начнёт работать после запуска Atlas.')),message,
                node('div','right',[self.button('Отмена',function(){ui.hideModal();},'ghost'),self.button((removing ? 'Убрать' : 'Сохранить')+(self.data.running ? ' и применить' : ''),commit,removing ? 'danger' : 'primary',self.busy())])
            ]);
        });
    },
    monitorPage: function() {
        var self = this, m = self.monitor || {}, connections = m.connections || [], rules = m.rules || [], owned=atlasConnectionRules(self.data), resources = m.resources || {}, cache = resources.cache || {}, system = resources.system || {};
        return node('div', 'at-content', [
            self.sectionHead('', 'Данные видны только администраторам LuCI.',
                self.button('Обновить', function() { return self.requestMonitor().then(function(data) { self.monitor = data; self.draw(); }); }, 'small', self.busy())),
            (m.slow||[]).length ? atlasElement('details',{'class':'at-advanced'},[atlasElement('summary',{},'Медленные соединения за 3 минуты · '+m.slow.length),node('small','',label('Этап, на котором замечена задержка. Первый ответ может включать установку TLS.')),node('div','at-content',m.slow.map(function(x){return node('div','at-footnote',label(x.host+' · '+({dns:'DNS',tcp:'Подключение',first:'Первый ответ',proxy:'Ответ через прокси'}[x.stage])+' · '+x.ms+' мс'));}))]):label(''),
            !m.available ? node('div', 'at-notice', label(m.message || 'Загрузка данных монитора…')) : label(''),
            node('div', 'at-stats at-monitor-stats', [
                self.stat('СОЕДИНЕНИЯ', String(connections.length), m.truncated ? 'Часть потоков и правил скрыта' : 'Активные потоки'),
                self.stat('ОТДАНО', bytes(m.upload_total), 'Счётчик процесса sing-box'),
                self.stat('ПОЛУЧЕНО', bytes(m.download_total), 'Счётчик процесса sing-box'),
                self.stat('ПАМЯТЬ', m.memory && m.memory.inuse ? bytes(m.memory.inuse) : '—', m.memory && m.memory.oslimit ? 'лимит ' + bytes(m.memory.oslimit) : 'sing-box'),
                self.stat('КЭШ', typeof cache.size_bytes === 'number' ? bytes(cache.size_bytes) : '—', 'Размер базы на диске'),
                self.stat('СВОБОДНО', typeof cache.free_bytes === 'number' ? bytes(cache.free_bytes) : '—', 'На разделе кэша'),
                self.stat('ДОСТУПНАЯ RAM', typeof system.available_bytes === 'number' ? bytes(system.available_bytes) : '—', 'Для всей системы')
            ]),
            node('div', '', (resources.warnings || []).map(function(warning) { return node('div', 'at-notice', label(warning)); })),
            node('p', 'at-footnote', label('Данные обновляются, пока открыт монитор. Кэш хранит соответствия FakeIP.')),
            atlasElement('details', {'class':'at-card at-monitor-panel'}, [atlasElement('summary',{'aria-label':'Активные соединения'},[label('Активные соединения'),pill(String(connections.length),'neutral')]),node('div','at-padded',[
                connections.length ? node('div', 'at-flow-list', connections.map(function(c) {
                    var target=c.host || c.destination || 'неизвестный адрес';
                    var existing=owned.filter(function(x){return atlasConnectionRuleMatches(x.rule,c);}).sort(function(a,b){return Math.max.apply(null,b.rule.domains.map(function(d){return d.split('.').length;}).concat([0]))-Math.max.apply(null,a.rule.domains.map(function(d){return d.split('.').length;}).concat([0]));})[0];
                    var rule=c.rule ? c.rule + (c.rule_payload ? ' · '+c.rule_payload : '') : 'Правило не указано';
                    return node('article', 'at-flow', [
                        node('strong', 'at-flow-target', label(target), {title:target+' · '+rule}),
                        node('div', 'at-flow-origin', [node('span','at-flow-protocol',label((c.network || '—').toUpperCase())),node('span','',label(c.source || '—'),{'title':'Источник подключения'})]),
                        node('div', 'at-flow-route', label('→ '+atlasRouteChain(c.chains,self.data)), {'title':'Маршрут подключения'}),
                        node('div', 'at-flow-traffic', label('↑ '+bytes(c.upload)+' · ↓ '+bytes(c.download)), {'title':'Отправлено · получено'}),
                        node('div','at-flow-actions',[self.button(existing ? 'Правило' : 'В секцию',function(){return self.connectionRuleDialog(c,existing);},'small',self.busy()),existing ? atlasElement('button',{'class':'at-btn small danger-link','aria-label':'Убрать правило '+existing.rule.name,disabled:self.busy() || self.readonly,click:function(){return self.connectionRuleDialog(c,existing,true).catch(error);}},'×') : label('')])
                    ], {'aria-label':'Соединение: '+target});
                })) : node('p', 'at-footnote', label(m.available ? 'Активных соединений сейчас нет.' : 'Нет данных от движка.'))
            ])]),
            atlasElement('details',{'class':'at-card at-monitor-panel at-owned-rules'},[atlasElement('summary',{'aria-label':'Добавлено из соединений'},[label('Добавлено из соединений'),pill(String(owned.length),'neutral')]),node('div','at-padded',owned.length ? owned.map(function(x){return node('div','at-owned-rule-summary',[node('strong','',label(x.rule.name)),node('small','',label(x.section.name+' · '+x.rule.domains.concat(x.rule.cidrs).join(', '))),node('div','at-actions',[self.button('Изменить',function(){return self.connectionRuleDialog(null,x);},'small',self.busy()),self.button('Убрать',function(){return self.connectionRuleDialog(null,x,true);},'small danger-link',self.busy())])]);}) : [node('p','at-footnote',label('Правила останутся здесь после закрытия соединения.'))])]),
            atlasElement('details', {'class':'at-card at-monitor-panel'}, [atlasElement('summary',{'aria-label':'Правила работающего движка'},[label('Правила работающего движка'),pill(String(rules.length),'neutral')]),node('div','at-padded',[
                rules.length ? node('div', 'at-rule-list', [
                    node('div','at-rule at-rule-head',[node('span','',label('Тип')),node('span','',label('Условие')),node('span','',label('Выход'))],{'aria-hidden':'true'}),
                    rules.map(function(r){return node('article','at-rule',[
                        node('span','at-rule-type',label(r.type || '—'),{'aria-label':'Тип правила'}),
                        node('span','at-rule-condition',label(r.payload || '—'),{'aria-label':'Условие правила'}),
                        node('span','at-rule-outbound',label(r.outbound || '—'),{'aria-label':'Выход правила'})
                    ]);})
                ]) : node('p', 'at-footnote', label('Правил нет или API недоступен.'))
            ])]),
            node('p', 'at-footnote', label('Хосты, источники, правила и счётчики могут раскрывать привычки использования сети. LuCI получает их только при открытой этой вкладке; API sing-box привязан к 127.0.0.1.'))
        ]);
    },
    clientPrivacyTest: function(options) {
        options=options || {};var observations={ipv4:'',ipv6:'',webrtc:[],stun:!!options.stun};
        var self = this;
        self.clientPrivacy = ['Проверка выполняется…'];
        self.draw();
        function publicIP(host, family) {
            var controller = new AbortController(), timer = setTimeout(function() { controller.abort(); }, 8000);
            return fetch('https://' + host + '/?format=json', { signal: controller.signal, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' })
                .then(function(r) { if (!r.ok) throw new Error('HTTP'); return r.json(); })
                .then(function(r) {
                    if (!r || typeof r.ip !== 'string' || r.ip.length > 45 || !/^[0-9a-fA-F:.]+$/.test(r.ip)) throw new Error('IP');
                    observations[family==='IPv4' ? 'ipv4' : 'ipv6']=r.ip;
                    return family + ': ' + r.ip + ' — адрес, видимый с этого браузера';
                }).catch(function() { return family + ': ответ не получен (нет маршрута, блокировка или сервис недоступен)'; })
                .finally(function() { clearTimeout(timer); });
        }
        function rtc() {
            return new Promise(function(resolve) {
                if (typeof RTCPeerConnection === 'undefined') { resolve('WebRTC: API недоступен'); return; }
                var pc, timer, addresses = [], finished = false;
                function done() {
                    if (finished) return;
                    finished = true; clearTimeout(timer); if (pc) pc.close();
                    resolve((options.stun ? 'WebRTC со STUN: ' : 'WebRTC без STUN: ') + (addresses.length ? 'локальные ICE адреса: ' + addresses.join(', ') : 'адреса не получены; это не доказывает отсутствие утечек'));
                }
                try {
                    pc = new RTCPeerConnection({ iceServers: options.stun ? [{urls:'stun:stun.l.google.com:19302'}] : [] });
                    timer = setTimeout(done, 4000);
                    pc.onicecandidate = function(event) {
                        if (!event.candidate) { done(); return; }
                        var address = event.candidate.address;
                        if (!address) { var fields = event.candidate.candidate.split(' '); address = fields[4]; }
                        if (address && /^[a-zA-Z0-9:.\-]{1,253}$/.test(address) && addresses.indexOf(address) < 0 && addresses.length < 16) addresses.push(address);
                    };
                    observations.webrtc=addresses;
                    pc.createDataChannel('atlas-local-check');
                    pc.createOffer().then(function(offer) { return pc.setLocalDescription(offer); }).catch(done);
                } catch (e) { done(); }
            });
        }
        return Promise.all([publicIP('api.ipify.org', 'IPv4'), publicIP('api6.ipify.org', 'IPv6'), rtc()]).then(function(results) {
            self.clientPrivacy = results; self.draw();
            if(options.compare)return result(api.securityCompare(observations)).then(function(r){self.clientSecurity=r;self.draw();}).catch(function(e){self.clientSecurity={checks:[],notice:'Сравнение недоступно: '+e.message};self.draw();});
        });
    },
    browserFakeipTest: function() {
        var self = this;
        function query(host) {
            var controller = new AbortController(), timer = setTimeout(function() { controller.abort(); }, 8000);
            return fetch('https://' + host + '/check', { signal: controller.signal, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' }).then(function(response) {
                if (!response.ok) throw new Error('HTTP ' + response.status);
                return response.text();
            }).then(function(body) {
                if (body.length > 4096) throw new Error('Ответ слишком большой');
                var data = JSON.parse(body);
                if (typeof data.IP !== 'string' || !/^[0-9a-fA-F:.]{2,45}$/.test(data.IP)) throw new Error('Некорректный IP');
                return data;
            }).finally(function() { clearTimeout(timer); });
        }
        return Promise.all([query('fakeip.podkop.fyi'), query('ip.podkop.fyi')]).then(function(values) {
            if (typeof values[0].fakeip !== 'boolean') throw new Error('Нет результата FakeIP');
            self.browserFakeip = [values[0].fakeip ? 'Браузер использует маршрут FakeIP.' : 'FakeIP не подтверждён: проверьте DNS/DoH клиента.',
                values[0].IP !== values[1].IP ? 'Прямой и прокси выходы различаются.' : 'Выходы совпадают: отдельный выход прокси не подтверждён.'];
        }).catch(function(error) { self.browserFakeip = ['Проверка недоступна: ' + error.message]; }).then(function() { self.draw(); });
    },
    privacyPage: function() {
        var self = this, p = this.data.privacy || {}, checks = p.checks || [], egress = this.data.privacy_egress || {}, test = this.data.selftest || {};
        return self.privacyLayout(node('div', 'at-content', [this.securityCard(),this.sectionHead('Проверка приватности', 'Аудит активной конфигурации Atlas.'),
            node('section','at-card at-padded',[node('h3','',label('Firewall и маршрутизация')),node('p','at-footnote',label('Читает таблицы и правила nftables, маршруты IPv4/IPv6 и правила выбора таблиц. Отчёт содержит сетевые адреса и доступен администратору.')),self.button('Проверить nftables',function(){return result(api.nftDiagnostics()).then(function(r){ui.showModal('Диагностика nftables',[node('div','',r.checks.map(function(c){return node('p','',label((c.ok?'OK · ':'ПРОВЕРИТЬ · ')+c.label));})),node('pre','',label(JSON.stringify(r,null,2))),atlasElement('button',{'class':'btn',click:ui.hideModal},'Закрыть')]);});},'ghost',self.busy())]),
            node('section', 'at-card at-padded', [node('h3', '', label('FakeIP в браузере и цепочка прокси')),
                node('p', 'at-footnote', label('Внешние сервисы fakeip.podkop.fyi и ip.podkop.fyi увидят прямой и прокси IP. Диагностика создаёт исключение прямого маршрута только для первого домена. Результаты остаются в памяти страницы. Проверка не доказывает анонимность.')),
                node('div', 'at-actions', [self.button(self.data.settings.browser_diagnostics ? 'Отключить диагностические маршруты' : 'Включить FakeIP и диагностические маршруты', function() {
                    return result(api.saveSettings(Object.assign({}, self.data.settings, { fakeip: true, browser_diagnostics: !self.data.settings.browser_diagnostics }))).then(function() { return self.action('apply'); });
                }, '', self.busy() || !self.data.nodes.length), self.button('Проверить FakeIP браузера', function() { return self.browserFakeipTest(); }, 'primary', !self.data.running || !self.data.settings.browser_diagnostics)]),
                node('div', 'at-privacy-list', (self.browserFakeip || []).map(function(x) { return node('p', 'at-footnote', label(x)); }))]),
            node('section', 'at-card at-padded', [node('div', 'at-section-head', [node('div', '', [node('h3', '', label('Функциональная самопроверка')), node('p', '', label(test.checked ? 'Последняя проверка: ' + date(test.checked) + (test.ok ? ' · ошибок нет' : ' · есть пункты для проверки') : 'Проверяет конфигурацию, процесс, локальный API, TUN, FakeIP через dnsmasq, DNS и HTTPS через выбранный сервер.'))]), self.button('Запустить самопроверку', function() { return self.action('selftest'); }, 'primary', self.busy() || !this.data.nodes.length)]),
                node('div', 'at-privacy-list', (test.checks || []).map(function(c) { return node('div', 'at-privacy-row', [node('span', 'at-pill ' + (c.ok ? 'success' : 'danger'), label(c.ok ? 'OK' : 'ПРОВЕРИТЬ')), node('span', '', label(c.label))]); })),
                node('p', 'at-footnote', label(test.notice || 'HTTPS проверка подтверждает один прокси с роутера. Она не подменяет проверку с клиентского устройства.'))]),
            node('section', 'at-card at-padded', [node('div', 'at-actions', [pill(checks.filter(function(c) { return c.ok; }).length + ' / ' + checks.length + ' проверок', checks.length && checks.every(function(c) { return c.ok; }) ? 'success' : 'neutral')]),
                node('div', 'at-privacy-list', checks.map(function(c) { return node('div', 'at-privacy-row', [node('span', 'at-pill ' + (c.ok ? 'success' : 'danger'), label(c.ok ? 'OK' : 'ПРОВЕРИТЬ')), node('span', '', label(c.label))]); })),
                node('p', 'at-footnote', label(p.notice || 'Аудит анализирует настройки приложения; это не проверка с внешнего устройства.'))]),
            node('section', 'at-card at-padded', [node('div', 'at-section-head', [node('div', '', [node('h3', '', label('Внешний IP через прокси')), node('p', '', label(egress.status === 'done' ? (egress.same_exit ? 'Напрямую и через выбранный узел виден одинаковый IP.' : 'IP напрямую отличается от IP через выбранный узел.') : egress.status === 'error' ? egress.error : 'Сравнивает IP роутера напрямую и через один выбранный узел.'))]), self.button('Запустить тест', function() { return self.action('privacy'); }, 'primary', self.busy() || !self.data.nodes.length)]),
                node('p', 'at-footnote', label('По нажатию Atlas отправит два HTTPS-запроса к api.ipify.org. Этот внешний сервис увидит IP роутера и IP прокси. Atlas сохраняет только результат сравнения, не сами адреса. Тест одного узла не проверяет DNS с клиентского устройства и не доказывает анонимность.'))]),
            node('section', 'at-card at-padded', [node('div', 'at-section-head', [node('h3', '', label('Проверка с этого браузера')), self.button('Проверить браузер', function() { return self.clientPrivacyTest(); }, 'primary')]),
                node('div', 'at-privacy-list', (self.clientPrivacy || []).map(function(x) { return node('p', 'at-footnote', label(x)); })),
                node('p', 'at-footnote', label('По нажатию браузер отправляет запросы к api.ipify.org и api6.ipify.org; сервис видит ваш выходной IP. WebRTC проверяется локально без STUN. Адреса остаются в памяти страницы и не отправляются роутеру. Сравните их с выходом прокси. Доступность IPv6 сама по себе не означает утечку; эта проверка не измеряет DNS/DoH и WebRTC через STUN.'))]),
            node('section', 'at-card at-padded', [node('h3', '', label('Ограничения проверки')), node('p', 'at-footnote', label('Atlas не видит собственный DoH/VPN клиента и не обещает анонимность. В режиме «По правилам» трафик вне заданных правил идёт напрямую. Для защиты всей сети выберите глобальный режим и дополнительно проверьте соединение с клиентского устройства.'))])]));
    }
});
