
"use strict";
// Dashboard forms are handled in JS; never submit/reload the page
// (replaces inline onsubmit handlers for strict CSP).
document.querySelectorAll("form").forEach((f) =>
  f.addEventListener("submit", (e) => e.preventDefault()));
const $ = (id) => document.getElementById(id);
const LBL = {up:"يعمل", down:"متوقف", unreachable:"لا يمكن الوصول", unknown:"قيد الفحص"};
const ORD = {down:0, unreachable:1, unknown:2, up:3};
const EVC = {reboot:"إعادة تشغيل", down:"سقط", up:"رجع", unreachable:"تعذر الوصول (جهاز أعلى متوقف)",
  new_device:"جهاز جديد", ip_change:"تغيّر عنوان IP", port_down:"سقط منفذ", high_cpu:"ارتفاع CPU",
  high_mem:"ارتفاع الذاكرة", high_rtt:"ارتفاع التأخير", sfp_low:"ضعف إشارة SFP",
  custom_sensor:"مستشعر مخصص", maintenance_on:"بدأت الصيانة", maintenance_off:"انتهت الصيانة",
  new_client:"جهاز غير معروف على الواي فاي"};
const EVI = {down:"🔴", up:"🟢", unreachable:"🟠", new_device:"🆕", ip_change:"🔄", port_down:"🔌",
  high_cpu:"🔥", high_mem:"🧠", high_rtt:"🐢", sfp_low:"🔻",
  custom_sensor:"📟", reboot:"🔁", maintenance_on:"🛠", maintenance_off:"✅"};
const SKEY = "nabd.ui.v2";

const state = {q:"", group:"", kindFilter:"", filter:"all", sort:"status", paused:false,
               data:null, timer:null, loading:false, groups:[], failed:false, editing:null,
               detailName:null, scanTimer:null, scanResults:[], settings:null,
               detailSnmp:null, detailTab:"system", detailSnmpAt:0, detailSnmpBusy:false,
               toolsInfo:null, toolsBusy:false,
               pathDiagJob:null, pathDiagTimer:null,
               view:"devices", reportRange:"24h", report:null, reportBusy:false,
               detailRange:"24h", detailMetrics:null, detailMetricsRange:"",
               sensorDetail:null, sensorRange:"24h", sensorBusy:false,
               mapPos:{}, mapView:null, mapDragging:false, maintName:null,
               mapLayout:null, alerts:null, alertsAt:0, alertCounts:null,
               alertMaint:[], reportAt:0, mapQ:"", mapStatus:"all", mapGroup:"",
              history:null, historyAt:0, historyRange:"24h", historyBusy:false, db:null, dbAt:0,
              es:null, streamOn:false, lastRev:0, savedFilters:[],
              audit:null, auditAt:0, auditRange:"7d", auditBusy:false,
              health:null, healthAt:0};
// انتهت الجلسة أو تغيرت كلمة المرور: إلى صفحة الدخول
const rawFetch = window.fetch.bind(window);
function csrfToken(){
  const m = document.cookie.match(/(?:^|;\s*)nabd_csrf_\d+=([^;]*)/);
  return m ? decodeURIComponent(m[1]) : "";
}
window.fetch = async (input, init = {}) => {
  const method = String(init.method ||
    (input instanceof Request ? input.method : "GET")).toUpperCase();
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const headers = new Headers(init.headers ||
      (input instanceof Request ? input.headers : undefined));
    const token = csrfToken();
    if (token && !headers.has("X-CSRF-Token")) headers.set("X-CSRF-Token", token);
    init = {...init, headers};
  }
  const r = await rawFetch(input, init);
  if (r.status === 401) location.replace("/login");
  return r;
};
const VIEWS = ["devices", "problems", "incidents", "infra", "clients", "map", "reports", "alerts", "events", "audit", "health", "apm", "db"];

function fmtDur(s){
  s = Math.max(0, Math.floor(Number(s) || 0));
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  if (d) return d + " يوم و " + h + " ساعة";
  if (h) return h + " ساعة و " + m + " دقيقة";
  if (m) return m + " دقيقة";
  return s + " ثانية";
}
function fmtRtt(v){
  if (v == null || isNaN(v)) return {t:"—", c:""};
  const n = Math.round(v);
  return {t:n + " ms", c:n < 30 ? "rtt-ok" : (n < 120 ? "rtt-mid" : "rtt-bad")};
}
function fmtBps(v){
  const n = Number(v);
  if (!isFinite(n) || n <= 0) return "0 bps";
  if (n >= 1e9) return (n / 1e9).toFixed(2) + " Gbps";
  if (n >= 1e6) return (n / 1e6).toFixed(2) + " Mbps";
  if (n >= 1e3) return (n / 1e3).toFixed(1) + " Kbps";
  return Math.round(n) + " bps";
}
function fmtBytes(v){
  const n = Number(v);
  if (!isFinite(n) || n <= 0) return "—";
  if (n >= 1099511627776) return (n / 1099511627776).toFixed(2) + " TB";
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + " GB";
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
  if (n >= 1024) return (n / 1024).toFixed(0) + " KB";
  return Math.round(n) + " B";
}
function sigClass(v){
  if (v == null || isNaN(v)) return "";
  const n = Number(v);
  return n >= -67 ? "sig-good" : (n >= -75 ? "sig-mid" : "sig-bad");
}
function safeText(v){ return v == null ? "—" : String(v); }
function td(txt, cls){
  const x = document.createElement("td");
  if (cls) x.className = cls;
  x.textContent = txt;
  return x;
}
function setConn(kind, text){
  const c = $("conn");
  c.className = "conn " + kind;
  c.textContent = text;
}
function setError(msg){
  const e = $("err");
  if (msg) { e.hidden = false; e.textContent = msg; }
  else { e.hidden = true; e.textContent = ""; }
}
function saveUi(){
  try { localStorage.setItem(SKEY, JSON.stringify({q:state.q, group:state.group,
    kindFilter:state.kindFilter, filter:state.filter, sort:state.sort, view:state.view})); } catch (e) {}
}
function restoreUi(){
  try {
    const v = JSON.parse(localStorage.getItem(SKEY) || "{}");
    if (typeof v.q === "string") state.q = v.q;
    if (typeof v.group === "string") state.group = v.group;
    if (typeof v.kindFilter === "string") state.kindFilter = v.kindFilter;
    if (typeof v.filter === "string") state.filter = v.filter;
    if (typeof v.sort === "string") state.sort = v.sort;
    if (VIEWS.includes(v.view)) state.view = v.view;
  } catch (e) {}
  $("q").value = state.q;
  const gq = $("global-q"); if (gq) gq.value = state.q;
  $("kindFilter").value = state.kindFilter;
  $("filter").value = state.filter === "slow" ? "all" : state.filter;
  $("sort").value = state.sort;
}
function applyView(){
  for (const name of VIEWS) $("view-" + name).hidden = name !== state.view;
  document.querySelectorAll("#views button[data-view]").forEach(b =>
    b.classList.toggle("active", b.dataset.view === state.view));
}
function setView(v){
  if (!VIEWS.includes(v)) v = "devices";
  state.view = v;
  applyView();
  saveUi();
  if (v === "reports"){ if (!state.report) loadReports(); if (!state._reportScheduleLoaded){ state._reportScheduleLoaded=true; loadReportSchedule(); } }
  else if (v === "alerts"){ if (!state.alerts) loadAlerts(); else renderAlerts(); loadSchedules(); }
  else if (v === "events"){ if (!state.history) loadHistory(); else renderHistory(); }
  else if (v === "audit"){ if (!state.audit) loadAudit(); else renderAudit(); }
  else if (v === "health"){ loadHealth(); }
  else if (v === "apm"){ loadApm(); }
  else if (v === "db"){ if (!state.db) loadDb(); else { renderDb(); loadConfigBackups(); loadExpiryStatus(); loadAgents(); } }
  else if (v === "map") renderMap();
  else if (v === "problems") loadFixProblems();
  else if (v === "incidents") loadIncidents();
  else if (v === "clients") loadClients();
  else if (v === "infra") loadInfra();
}

function renderNet(j){
  const net = $("net"), n = j.net || {};
  net.className = "net " + (n.state || "unknown");
  net.classList.toggle("compact", !!(n.ready && !n.probes));
  if (n.state === "up"){
    $("net-ico").textContent = "🌐";
    $("net-title").textContent = "الإنترنت يعمل";
    $("net-sub").textContent = "استجابة " + (n.probes_up || 0) + " من " + (n.probes || 0) +
      " · مستقر منذ " + fmtDur(j.now - n.since);
  } else if (n.state === "down"){
    $("net-ico").textContent = "🌐";
    $("net-title").textContent = "الإنترنت مقطوع";
    $("net-sub").textContent = "منذ " + fmtDur(j.now - (n.down_at || n.since));
  } else {
    $("net-ico").textContent = "🌐";
    if (n.ready && !n.probes){
      const total = (j.counts && j.counts.total) || 0;
      const up = (j.counts && j.counts.up) || 0;
      const pct = total ? Math.round((up/total)*100) : 0;
      $("net-title").textContent = "صحة الشبكة " + pct + "%";
      $("net-sub").innerHTML = "";
      $("net-sub").append(
        document.createTextNode("لا يوجد جهاز إنترنت مضبوط للمراقبة الخارجية. "),
      );
      const a = document.createElement("button");
      a.type = "button"; a.className = "link-btn"; a.textContent = "إعداد فحص الإنترنت";
      a.addEventListener("click", ()=>{ setView("settings"); showToast("أضف جهازاً بنوع internet أو اضبط internet_targets من الإعدادات/الأجهزة.", "warn"); });
      $("net-sub").appendChild(a);
    } else {
      $("net-title").textContent = "حالة الإنترنت قيد الفحص";
      $("net-sub").textContent = "بانتظار أول دورة فحص…";
    }
  }
}

function fillSelect(sel, first, values, current){
  const key = values.join("\u0000");
  if (sel.dataset.key === key) return;
  sel.dataset.key = key;
  sel.replaceChildren(new Option(first, ""), ...values.map(v => new Option(v, v)));
  sel.value = current;
}
function renderGroups(j){
  const names = j.devices.map(d => d.name).sort((a, b) => a.localeCompare(b, (window.NabdI18n?NabdI18n.locale():"ar-SY")));
  const evn = $("ev-name");
  fillSelect(evn, "كل الأجهزة", names, evn.value);
  const gs = Array.from(new Set(j.devices.map(d => d.group).filter(Boolean)))
    .sort((a, b) => a.localeCompare(b, (window.NabdI18n?NabdI18n.locale():"ar-SY")));
  if (state.group && !gs.includes(state.group)) { state.group = ""; saveUi(); }
  if (gs.join("\u0000") === state.groups.join("\u0000")) return;
  state.groups = gs;
  const sel = $("group");
  sel.replaceChildren(new Option("كل المجموعات", ""));
  for (const g of gs) sel.appendChild(new Option(g, g));
  sel.value = state.group;
  const ms = $("map-group");
  if (ms){
    ms.replaceChildren(new Option("كل المجموعات", ""));
    for (const g of gs) ms.appendChild(new Option(g, g));
    ms.value = state.mapGroup;
  }
}

const SFKEY = "nabd.savedFilters.v1";
function loadSavedFilters(){ try{ state.savedFilters = JSON.parse(localStorage.getItem(SFKEY)||"[]")||[]; }catch(e){ state.savedFilters=[]; } }
function persistSavedFilters(){ try{ localStorage.setItem(SFKEY, JSON.stringify(state.savedFilters||[])); }catch(e){} }
function renderSavedFilters(){
  const box = $("saved-filters"); if(!box) return; box.replaceChildren();
  for(const f of (state.savedFilters||[])){
    const wrap = document.createElement("span"); wrap.style.display="inline-flex"; wrap.style.gap="2px";
    const b = document.createElement("button"); b.type="button"; b.textContent = f.name;
    const active = (state.q||"")===(f.q||"") && (state.group||"")===(f.group||"") && (state.kindFilter||"")===(f.kind||"") && (state.filter||"all")===(f.filter||"all") && (state.sort||"status")===(f.sort||"status");
    b.className = active ? "active" : "";
    b.title = "تطبيق الفلتر";
    b.addEventListener("click", ()=>{ state.q=f.q||""; state.group=f.group||""; state.kindFilter=f.kind||""; state.filter=f.filter||"all"; state.sort=f.sort||"status";
      $("q").value=state.q; $("group").value=state.group; $("kindFilter").value=state.kindFilter; $("filter").value=state.filter; $("sort").value=state.sort;
      saveUi(); render(); renderSavedFilters(); });
    const del = document.createElement("button"); del.type="button"; del.className="del"; del.textContent="×"; del.title="حذف الفلتر";
    del.addEventListener("click",(e)=>{ e.stopPropagation(); state.savedFilters=(state.savedFilters||[]).filter(x=>x.id!==f.id); persistSavedFilters(); renderSavedFilters(); });
    wrap.appendChild(b); wrap.appendChild(del); box.appendChild(wrap);
  }
}
function saveCurrentFilter(){
  const name = prompt("اسم الفلتر المحفوظ (مثال: سيرفرات ساقطة / MikroTik):", "");
  if(!name) return;
  const f = {id:String(Date.now())+Math.random().toString(16).slice(2), name:name.trim().slice(0,40), q:state.q||"", group:state.group||"", kind:state.kindFilter||"", filter:state.filter||"all", sort:state.sort||"status"};
  state.savedFilters = [f, ...(state.savedFilters||[]).filter(x=>x.name!==f.name)].slice(0,12);
  persistSavedFilters(); renderSavedFilters();
}
function renderFilterMeta(){
  const active = [];
  if (state.q.trim()) active.push("بحث: " + state.q.trim());
  if (state.group) active.push("مجموعة: " + state.group);
  if (state.kindFilter) active.push("النوع: " + ($("kindFilter").selectedOptions[0]?.textContent || state.kindFilter));
  if (state.filter && state.filter !== "all") {
    const label = state.filter === "slow" ? "بطيئة" : ($("filter").selectedOptions[0]?.textContent || state.filter);
    active.push("الحالة: " + label);
  }
  const box = $("active-filters");
  const clear = $("clear-filters");
  const has = active.length > 0;
  box.hidden = !has;
  box.textContent = has ? ("فلاتر نشطة: " + active.join(" · ")) : "";
  clear.hidden = !has;
  document.querySelectorAll("#summary-cards .card.clickable").forEach(c => {
    const f = c.dataset.filter;
    const on = (f === "all" && state.filter === "all" && !state.q && !state.group && !state.kindFilter)
      || (f !== "all" && state.filter === f);
    c.classList.toggle("active", !!on);
  });
}

function useIcon(name){
  const svg = svgNode("svg", {class:"i", "aria-hidden":"true"});
  svg.appendChild(svgNode("use", {href:"#i-" + name}));
  return svg;
}
function renderHero(j){
  const c = j.counts || {}; const bad = (c.down || 0) + (c.unreachable || 0);
  const inc = $("incnav-n");
  if (inc){ inc.hidden = bad === 0; inc.textContent = String(bad); inc.className = "nav-badge" + (bad ? " bad":""); }
  let cls = "ok", icon = "check", title = "كل الأجهزة تعمل";
  if (!c.total){ cls = ""; icon = "plus"; title = "أضف أول جهاز لبدء المراقبة"; }
  else if (c.down){ cls = "bad"; icon = "warn"; title = "أجهزة متوقفة: " + c.down; }
  else if (c.unreachable){ cls = "warn"; icon = "warn"; title = "أجهزة لا يمكن الوصول إليها: " + c.unreachable; }
  else if (c.unknown){ cls = ""; icon = "refresh"; title = "جارٍ فحص الشبكة…"; }
  $("hero").className = "hero " + cls;
  $("hero-icon").setAttribute("href", "#i-" + icon);
  $("hero-title").textContent = title;
  $("hero-sub").textContent = c.total ? "يعمل " + (c.up || 0) + " من " + c.total +
    (bad ? " · متأثر " + bad : "") : "";
}
function renderOnboarding(j){
  const box = $("onboarding");
  if (!box) return;
  const empty = !((j.counts || {}).total || (j.devices || []).length);
  box.hidden = !empty;
  if (!empty || box.dataset.bound) return;
  box.dataset.bound = "1";
  const add = $("onboard-add"), scan = $("onboard-scan");
  if (add) add.addEventListener("click", () => openForm(null));
  if (scan) scan.addEventListener("click", openNetwork);
}

function _topHostAlertCount(name){
  const items = (state.alerts && Array.isArray(state.alerts.items)) ? state.alerts.items : [];
  let n = 0;
  for (const a of items){ if ((a.name||a.device||a.host) === name) n++; }
  return n;
}

function renderLinks(j){
  const box = $("links-list"); if (!box) return;
  const devs = ((j && j.devices) || []).filter(d => ["tower","dish","ptp","sector","starlink","ap","wifi","ubiquiti","ubnt","wireless"].includes(String(d.kind||"").toLowerCase()));
  const sum = $("links-summary");
  if (sum) {
    const down = devs.filter(d=>d.eff==="down"||d.eff==="unreachable").length;
    sum.textContent = devs.length ? (`${devs.length} جهاز · مشاكل: ${down}`) : "لا توجد أجهزة روابط/Starlink بعد";
  }
  box.replaceChildren();
  if (!devs.length){
    box.appendChild(mk("div","hint","أضف أجهزة بنوع Tower/Dish/Sector/Starlink (أو AP/WiFi) لتظهر هنا."));
    return;
  }
  devs.sort((a,b)=> ( (a.eff==="down"?2:a.eff==="unreachable"?1:0) - (b.eff==="down"?2:b.eff==="unreachable"?1:0) ) * -1 || (Number(b.rtt||0)-Number(a.rtt||0)) || String(a.name||'').localeCompare(String(b.name||''),(window.NabdI18n?NabdI18n.locale():"ar-SY")));
  devs.slice(0,12).forEach(d=>{
    const bad = d.eff==="down"||d.eff==="unreachable";
    const warn = (typeof d.rtt==='number' && d.rtt>=200);
    const row = mk('div','alert ' + (bad?'critical':warn?'warning':'info'));
    row.style.cursor='pointer';
    row.addEventListener('click', ()=>openDetail(d.name));
    row.appendChild(mk('span','sev ' + (bad?'critical':warn?'warning':'info'), bad?'Down':warn?'Latency':'OK'));
    const b = mk('div','msg');
    const k = ({tower:'برج',dish:'صحن/PTP',ptp:'PTP',sector:'قطاع',starlink:'Starlink',ap:'AP',wifi:'WiFi',ubiquiti:'UBNT',ubnt:'UBNT',wireless:'Wireless'}[(String(d.kind||'').toLowerCase())] || d.kind || 'Link');
    b.appendChild(mk('b','', (d.name||'?') + ' · ' + k));
    const meta = [d.ip||'', d.group?('group='+d.group):'', (typeof d.rtt==='number'?('RTT='+Math.round(d.rtt)+'ms'):''), d.parent?('parent='+d.parent):''].filter(Boolean).join(' · ');
    b.appendChild(mk('div','meta', meta || '-'));
    row.appendChild(b); box.appendChild(row);
  });
}
function renderTopHosts(j){
  const body = $("top-hosts-body");
  if (!body) return;
  if (!state.alerts && !state._alertsLoadingTop && typeof loadAlerts === 'function') {
    state._alertsLoadingTop = true;
    Promise.resolve(loadAlerts()).catch(()=>{}).finally(()=>{ state._alertsLoadingTop=false; try{ renderTopHosts(state.data||j); }catch(e){} });
  }
  const q = (($("top-hosts-q") && $("top-hosts-q").value) || "").trim().toLowerCase();
  const filter = (($("top-hosts-filter") && $("top-hosts-filter").value) || "all");
  const sort = (($("top-hosts-sort") && $("top-hosts-sort").value) || "score");
  const devs = ((j && j.devices) || []).map(d => {
    const s = (d.snmp_info && d.snmp_info.summary) || {};
    const cpu = (typeof s.cpu === "number") ? s.cpu : null;
    const mem = (typeof s.mem_pct === "number") ? s.mem_pct : null;
    const rtt = (typeof d.rtt === "number") ? d.rtt : null;
    const fails = Number(d.fails || 0);
    const alerts = _topHostAlertCount(d.name);
    const down = (d.eff === "down" || d.eff === "unreachable");
    const score = (down ? 1000 : 0) + alerts*50 + fails*10 + (rtt||0)/10 + (cpu||0) + (mem||0);
    return {d, cpu, mem, rtt, fails, alerts, down, score};
  });
  let rows = devs.filter(x => {
    if (q){
      const hay = `${x.d.name||""} ${x.d.ip||""} ${x.d.group||""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (filter === "problems") return x.down || x.alerts>0 || x.fails>0 || (x.cpu!=null && x.cpu>=85) || (x.mem!=null && x.mem>=90);
    if (filter === "down") return x.down;
    if (filter === "snmp") return !!(x.d.snmp_info && x.d.snmp_info.ok);
    return true;
  });
  rows.sort((a,b)=>{
    if (sort==="alerts") return (b.alerts-a.alerts) || (b.score-a.score);
    if (sort==="cpu") return ((b.cpu??-1)-(a.cpu??-1)) || (b.score-a.score);
    if (sort==="mem") return ((b.mem??-1)-(a.mem??-1)) || (b.score-a.score);
    if (sort==="latency") return ((b.rtt??-1)-(a.rtt??-1)) || (b.score-a.score);
    if (sort==="loss") return (b.fails-a.fails) || (b.score-a.score);
    if (sort==="name") return String(a.d.name||"").localeCompare(String(b.d.name||""), (window.NabdI18n?NabdI18n.locale():"ar-SY"));
    return (b.score-a.score);
  });
  rows = rows.slice(0, 30);
  body.replaceChildren();
  if (!rows.length){
    const tr=document.createElement("tr"); const td=document.createElement("td"); td.colSpan=8; td.className="sub"; td.textContent="لا توجد بيانات مطابقة."; tr.appendChild(td); body.appendChild(tr); return;
  }
  for (const x of rows){
    const tr=document.createElement("tr");
    tr.style.cursor="pointer";
    tr.addEventListener("click", ()=> openDetail(x.d.name));
    const tdN=document.createElement("td");
    const b=document.createElement("b"); b.textContent = x.d.name||"";
    const sub=document.createElement("div"); sub.className="sub"; sub.textContent = x.d.ip||"";
    tdN.append(b, sub);
    const tdS=document.createElement("td"); const st=document.createElement("span"); st.className="pill " + (x.d.eff==="up"?"st-up":x.d.eff==="down"?"st-down":"st-unknown"); const _st={up:"متصل",down:"متوقف",unreachable:"غير متاح",unknown:"غير معروف"}; st.textContent = _st[x.d.eff] || x.d.eff || "-"; tdS.appendChild(st);
    const tdCpu=document.createElement("td"); tdCpu.textContent = x.cpu==null?"—":(Math.round(x.cpu)+"%");
    const tdMem=document.createElement("td"); tdMem.textContent = x.mem==null?"—":(Math.round(x.mem)+"%");
    const tdRtt=document.createElement("td"); tdRtt.textContent = x.rtt==null?"—":(Math.round(x.rtt)+" ms");
    const tdLoss=document.createElement("td"); tdLoss.textContent = String(x.fails||0);
    const tdA=document.createElement("td"); tdA.textContent = String(x.alerts||0);
    const tdG=document.createElement("td"); tdG.textContent = x.d.group || "—";
    tr.append(tdN,tdS,tdCpu,tdMem,tdRtt,tdLoss,tdA,tdG);
    body.appendChild(tr);
  }
}
document.addEventListener("input", (e)=>{
  if (e.target && (e.target.id==="top-hosts-q")) renderTopHosts(state.data);
});
document.addEventListener("change", (e)=>{
  if (e.target && (e.target.id==="top-hosts-filter" || e.target.id==="top-hosts-sort")) renderTopHosts(state.data);
});
function renderProblems(j){
  const panel = $("problems-panel");
  const probs = j.devices.filter(d => d.eff === "down" || d.eff === "unreachable");
  panel.hidden = !probs.length;
  if (!probs.length) return;
  const byName = new Map(j.devices.map(d => [d.name, d]));
  const names = new Set(probs.map(d => d.name));
  // group by root cause
  const groups = new Map();
  for (const d of probs){
    let root = d.name;
    let rootLabel = d.name;
    if (d.eff === "unreachable" && d.blocked_by) {
      root = d.blocked_by;
      const rd = byName.get(d.blocked_by);
      rootLabel = d.blocked_by + (rd && rd.ip ? " ("+rd.ip+")" : "");
    } else if (d.parent && d.eff !== "up") {
      // keep device itself as root unless it's blocked; but still useful to group children later
      root = d.name;
    }
    if (!groups.has(root)) groups.set(root, {root, rootLabel, items:[]});
    groups.get(root).items.push(d);
  }
  const groupList = [...groups.values()].map(g=>{
    const rootDev = byName.get(g.root);
    const down = g.items.filter(x=>x.eff==='down').length;
    const unreach = g.items.filter(x=>x.eff==='unreachable').length;
    const sev = (rootDev && rootDev.eff==='down') || down>0 ? 2 : (unreach>0?1:0);
    g.down=down; g.unreach=unreach; g.sev=sev; g.rootDev=rootDev;
    return g;
  }).sort((a,b)=> (b.sev-a.sev) || ((b.items.length)-(a.items.length)) || String(a.root).localeCompare(String(b.root),(window.NabdI18n?NabdI18n.locale():"ar-SY")));

  const totalDown = probs.filter(d=>d.eff==='down').length;
  const totalUnreach = probs.filter(d=>d.eff==='unreachable').length;
  const totalUnknown = j.devices.filter(d=>d.eff==='unknown').length;

  const head = mk("div", "problems-head");
  const left = mk("div","");
  left.appendChild(mk("h3", "", "يحتاج انتباهك الآن"));
  const counters = mk("div","rowline");
  counters.style.gap = "6px"; counters.style.flexWrap = "wrap";
  const mkC = (txt, cls)=>{ const s=mk("span","pill "+cls, txt); return s; };
  counters.append(mkC("حرج/متوقف: "+totalDown, "st-down"), mkC("غير متاح: "+totalUnreach, "st-unknown"), mkC("مجهول: "+totalUnknown, "st-unknown"));
  left.appendChild(counters);
  head.append(left, mk("span", "count", "أسباب جذرية: " + groupList.length + " · أجهزة متأثرة: " + probs.length));

  const wrap = mk("div", "problems-groups");
  wrap.style.display = "grid";
  wrap.style.gap = "10px";

  groupList.slice(0,6).forEach(g => {
    const card = mk("div", "problem-group");
    card.style.border = "1px solid var(--line, #2a3a4a)";
    card.style.borderRadius = "10px";
    card.style.padding = "10px";
    const ghead = mk("div","rowline");
    ghead.style.justifyContent = "space-between"; ghead.style.gap = "8px"; ghead.style.flexWrap="wrap";
    const title = mk("div","problem-title");
    const rootDev = g.rootDev;
    const rootName = rootDev ? rootDev.name : g.root;
    title.append(mk("span","problem-name", "السبب الجذري: " + rootName));
    if (rootDev && rootDev.ip) title.append(mk("span","ip-badge", rootDev.ip));
    const meta = mk("div","problem-meta");
    meta.style.marginTop="4px";
    const sevPill = mk("span","pill " + (g.sev===2?"st-down":"st-unknown"), g.sev===2?"حرج":"تحذير");
    meta.append(sevPill, mk("span","meta-chip","متوقف: "+g.down), mk("span","meta-chip","غير متاح: "+g.unreach), mk("span","meta-chip","إجمالي: "+g.items.length));
    const leftBox = mk("div",""); leftBox.append(title, meta);
    if (rootDev && rootDev.reason) leftBox.appendChild(mk("div","problem-reason", rootDev.reason));
    const actions = mk("div","problem-acts");
    if (rootDev){
      const b = mk("button","btn mini ghost","تفاصيل السبب"); b.type="button"; b.addEventListener("click",(e)=>{e.stopPropagation(); openDetail(rootDev.name);}); actions.appendChild(b);
    }
    ghead.append(leftBox, actions);
    card.appendChild(ghead);

    const list = mk("div","problem-list");
    list.style.marginTop = "8px"; list.style.display="grid"; list.style.gap="6px";
    g.items.slice(0,5).forEach(d => {
      const item = mk("div", "problem-item " + d.eff);
      item.tabIndex = 0; item.setAttribute("role","button");
      item.style.margin="0";
      const body = mk("div", "problem-body");
      const t = mk("div", "problem-title");
      t.append(mk("span", "problem-name", d.name), mk("span", "ip-badge", d.ip || "—"));
      const reason = mk("div", "problem-reason", d.reason || "—");
      const m = mk("div", "problem-meta");
      const kind = ({router:"راوتر",switch:"سويتش",camera:"كاميرا",server:"سيرفر",printer:"طابعة",pc:"كمبيوتر",ap:"نقطة وصول",wifi:"واي فاي",internet:"إنترنت",ups:"UPS",nvr:"NVR",dvr:"DVR"}[(d.kind||"").toLowerCase()] || d.kind || "جهاز");
      m.append(mk("span","meta-chip",kind));
      if (d.group) m.append(mk("span","meta-chip",d.group));
      m.append(mk("span","meta-chip","التوقف: " + fmtDur(j.now - d.since)));
      if (d.blocked_by && d.blocked_by !== d.name) m.append(mk("span","meta-chip muted","بسبب: " + d.blocked_by));
      body.append(t, reason, m);
      const side = mk("div","problem-side");
      side.appendChild(mk("span","problem-time","منذ " + fmtDur(j.now - d.since)));
      item.append(mk("span","problem-mark"), body, side);
      item.addEventListener("click", () => openDetail(d.name));
      item.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openDetail(d.name); } });
      list.appendChild(item);
    });
    if (g.items.length > 5) list.appendChild(mk("div","problems-more","+" + (g.items.length-5) + " أجهزة أخرى ضمن نفس السبب."));
    card.appendChild(list);
    wrap.appendChild(card);
  });

  panel.replaceChildren(head, wrap);
  if (groupList.length > 6)
    panel.appendChild(mk("div", "problems-more", "وهناك " + (groupList.length - 6) + " أسباب جذرية أخرى — استخدم فلتر «المشاكل فقط»."));
}

function renderTable(j){
  const q = state.q.trim().toLowerCase();
  let rows = j.devices.filter(d => {
    if (state.group && d.group !== state.group) return false;
    if (state.kindFilter){
      const k = (d.kind || "device").toLowerCase();
      const fk = state.kindFilter;
      const ok = fk === "ap" ? ["ap","wifi","ubiquiti","ubnt","wireless","sector"].includes(k)
        : fk === "router" ? ["router","mikrotik","routeros"].includes(k)
        : fk === "switch" ? ["switch","sfp"].includes(k)
        : fk === "links" ? ["tower","dish","ptp","sector","starlink","ap","wifi","ubiquiti","ubnt","wireless"].includes(k)
        : k === fk;
      if (!ok) return false;
    }
    if (state.filter === "problems"){ if (d.eff === "up") return false; }
    else if (state.filter === "slow"){ if (!(d.rtt != null && d.rtt >= 200)) return false; }
    else if (state.filter !== "all" && d.eff !== state.filter) return false;
    if (q){
      const hay = (d.name + " " + d.ip + " " + (d.group || "") + " " +
        (d.kind || "") + " " + (d.parent || "") + " " + (d.reason || "") + " " + (d.blocked_by || "")).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  rows.sort((a, b) => {
    if (state.sort === "name") return a.name.localeCompare(b.name, (window.NabdI18n?NabdI18n.locale():"ar-SY"), {numeric:true});
    if (state.sort === "latency"){
      const av = a.rtt == null ? -1 : a.rtt, bv = b.rtt == null ? -1 : b.rtt;
      return bv - av || a.name.localeCompare(b.name, (window.NabdI18n?NabdI18n.locale():"ar-SY"), {numeric:true});
    }
    return (ORD[a.eff] ?? 9) - (ORD[b.eff] ?? 9) ||
      a.name.localeCompare(b.name, (window.NabdI18n?NabdI18n.locale():"ar-SY"), {numeric:true});
  });

  $("count").textContent = rows.length + " / " + j.devices.length;
  const c2 = $("count2"); if (c2) c2.textContent = rows.length + " من " + j.devices.length;
  renderFilterMeta();
  const tb = $("tb");
  const frag = document.createDocumentFragment();
  if (!rows.length){
    const tr = document.createElement("tr");
    const tdEmpty = document.createElement("td");
    tdEmpty.colSpan = 10;
    tdEmpty.innerHTML = '<div class="empty-state"><div>لا توجد أجهزة مطابقة للفلاتر الحالية.</div><div class="hint s-mt6">جرّب مسح الفلاتر أو تغيير كلمة البحث.</div></div>';
    tr.appendChild(tdEmpty);
    frag.appendChild(tr);
  }
  for (const d of rows){
    const tr = document.createElement("tr");
    tr.className = d.eff;
    const c1 = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = "pill st-" + d.eff;
    pill.textContent = LBL[d.eff] || d.eff;
    c1.appendChild(pill);
    tr.appendChild(c1);
    tr.dataset.row = d.name;
    const nameTd = td("", "name");
    nameTd.appendChild(mk("span", "", d.name));
    if (d.kind) nameTd.title = "النوع: " + d.kind + (d.reason ? "\n" + d.reason : "");
    const si = d.snmp_info;
    if (si){
      const badge = document.createElement("span");
      const cpuHigh = si.cpu != null && si.cpu >= 85;
      badge.className = "snmp-badge" + (!si.ok ? " bad" : (cpuHigh ? " warn" : ""));
      badge.textContent = !si.ok ? "SNMP ✕" : (si.cpu != null ? "CPU " + Math.round(si.cpu) + "%" : "SNMP");
      badge.title = !si.ok ? ("SNMP: " + (si.error || "لا استجابة"))
        : "SNMP متصل · منافذ " + (si.ports_up ?? 0) + "/" + (si.ports ?? 0) +
          (si.wifi ? " · لاسلكي " + si.wifi : "") +
          " · حركة " + fmtBps(si.in_bps || 0) + " دخول / " + fmtBps(si.out_bps || 0) + " خروج";
      nameTd.appendChild(badge);
    }
    if (d.reason && d.eff !== "up") nameTd.appendChild(mk("span", "why", d.reason));
    tr.appendChild(nameTd);
    const ipTd = document.createElement("td");
    const ipBtn = mk("button", "ip-badge", d.ip || "—");
    ipBtn.type = "button"; ipBtn.title = "نسخ IP";
    ipBtn.addEventListener("click", async (e)=>{ e.stopPropagation(); try{ await navigator.clipboard.writeText(d.ip||""); showToast("تم نسخ IP: " + (d.ip||""), "ok"); }catch(_){ showToast("تعذر النسخ", "bad"); } });
    ipTd.appendChild(ipBtn);
    tr.appendChild(ipTd);
    tr.appendChild(td(d.kind, "col-kind"));
    tr.appendChild(td(d.group, "col-group"));
    tr.appendChild(td(d.parent || "—", "col-parent sub"));
    const r = fmtRtt(d.rtt);
    tr.appendChild(td(r.t, r.c));
    tr.appendChild(td(d.eff === "unknown" ? "—" : fmtDur(j.now - d.since)));
    const seen = d.last_ok == null ? "—" :
      (j.now - d.last_ok < 15 ? "الآن" : fmtDur(j.now - d.last_ok) + " مضت");
    tr.appendChild(td(seen, "col-seen sub"));
    const act = document.createElement("td");
    act.className = "col-act";
    const box = document.createElement("div");
    box.className = "acts";
    for (const [action, icon, label, extra] of [["info","info","تفاصيل",""],
        ["edit","edit","تعديل",""], ["del","trash","حذف"," danger"]]){
      const btn = mk("button", "btn ghost icon" + extra);
      btn.type = "button";
      btn.title = label;
      btn.setAttribute("aria-label", label);
      btn.dataset.action = action;
      btn.dataset.name = d.name;
      btn.appendChild(useIcon(icon));
      box.appendChild(btn);
    }
    act.appendChild(box);
    tr.appendChild(act);
    frag.appendChild(tr);
  }
  tb.replaceChildren(frag);
  $("count").textContent = "عرض " + rows.length + " من " + j.devices.length;
}

function renderSnmpChip(j){
  const chip = $("snmpchip");
  if (chip.dataset.busy) return;
  const s = j.snmp || {};
  if (!s.enabled){
    chip.className = "btn ghost snmp-chip bad";
    chip.textContent = "SNMP متوقف";
    chip.title = "مراقبة SNMP متوقفة من الإعدادات";
    return;
  }
  const p = s.poll || {};
  if (p.running){
    chip.className = "btn ghost snmp-chip warn";
    chip.textContent = "SNMP " + (p.done || 0) + "/" + (p.total || 0);
    chip.title = "جارٍ الاستعلام عن الأجهزة عبر SNMP…";
    return;
  }
  const total = s.monitored || 0, ok = s.responded || 0;
  chip.className = "btn ghost snmp-chip " +
    (!total ? "warn" : (ok === 0 ? "bad" : (ok < total ? "warn" : "ok")));
  chip.textContent = "SNMP " + ok + "/" + total;
  chip.title = "الأجهزة المستجيبة لـ SNMP في آخر دورة فحص: " + ok + " من " + total +
    (p.finished ? " · آخر استعلام " + new Date(p.finished * 1000).toLocaleTimeString((window.NabdI18n?NabdI18n.locale():"ar-SY"))
                : " · لم يُستعلم بعد") +
    " — اضغط للاستعلام الآن";
}

function renderEvents(j){
  const ev = $("ev");
  const frag = document.createDocumentFragment();
  const warn = (j.warnings || []).find(w => w && w.code === "events_unavailable");
  if (warn){
    const tr = document.createElement("tr");
    const cell = td(warn.message || "تعذّر تحميل سجل الأحداث", "sub");
    cell.colSpan = 3;
    tr.appendChild(cell);
    frag.appendChild(tr);
    ev.replaceChildren(frag);
    $("evcount").textContent = "(!)";
    return;
  }
  if (!j.events || !j.events.length){
    const tr = document.createElement("tr");
    const cell = td("لا توجد أحداث", "sub");
    cell.colSpan = 3;
    tr.appendChild(cell);
    frag.appendChild(tr);
    ev.replaceChildren(frag);
    $("evcount").textContent = "";
    return;
  }
  for (const e of j.events){
    const tr = document.createElement("tr");
    tr.appendChild(td(fmtDur(j.now - e.ts) + " مضت", "sub"));
    tr.appendChild(td(e.name + (e.ip && e.ip !== "-" ? " · " + e.ip : "")));
    const cell = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = "pill ev-" + e.type;
    pill.textContent = (EVC[e.type] || e.type);
    pill.title = new Date(e.ts * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"));
    cell.appendChild(pill);
    tr.appendChild(cell);
    frag.appendChild(tr);
  }
  ev.replaceChildren(frag);
  $("evcount").textContent = j.events.length ? "(" + j.events.length + ")" : "";
}

function render(){
  const j = state.data;
  if (!j) return;
  for (const k of ["total", "up", "down", "unreachable", "unknown"]){
    $("c-" + k).textContent = j.counts[k] ?? 0;
  }
  document.body.dataset.role = j.role || "admin";
  $("logoutbtn").hidden = !j.auth;
  if (j.role === "viewer" && state.view === "db") setView("devices");
  renderHero(j);
  renderOnboarding(j);
  renderGroupSummary(j);
  loadSummary();
  renderNet(j);
  renderGroups(j);
  renderSnmpChip(j);
  renderFilterMeta();
  renderQuickFilters();
  renderProblems(j);
  renderLinks(j);
  renderTopHosts(j);
  renderTable(j);
  renderEvents(j);
  renderTalkers(j);
  if (!state.infra || Date.now() - (state.infraAt || 0) > 60000){
    loadInfra();
  }
  renderTopErrorPorts(state.infra);
  renderSnmpDownDevices(state.infra);
  renderGroupCards(j);
  updateAlertBadges(j.alerts);
  loadServiceQuality(false);
  if (state.view === "db" && Date.now() - (state.dbAt || 0) > 60000) loadDb();
  if (state.view === "problems" && Date.now() - (state.problemsAt || 0) > 15000) loadFixProblems();
  if (state.view === "incidents") loadIncidents();
  if (state.view === "clients") loadClients();
  if (state.view === "infra") loadInfra();
  if (state.view === "map") renderMap();
  else if (state.view === "alerts" && Date.now() - (state.alertsAt || 0) > 15000) loadAlerts();
  else if (state.view === "health" && Date.now() - (state.healthAt || 0) > 30000) loadHealth();
  else if (state.view === "apm" && Date.now() - (state.apmAt || 0) > 30000) loadApm();
  else if (state.view === "events" && Date.now() - (state.historyAt || 0) > 30000) loadHistory();
  else if (state.view === "reports" && state.report &&
           Date.now() - (state.reportAt || 0) > 60000) loadReports();
  $("intv").textContent = j.live || j.interval || 5;
  $("ver").textContent = j.version || "2.6";
  if ($("nav-ver")) $("nav-ver").textContent = "v" + (j.version || "2.6");
  $("authwarn").hidden = !!j.auth;
  if ($("demowarn")) $("demowarn").hidden = !j.demo;
  document.title = (j.counts.down ? "(" + j.counts.down + ") " : "") + "نبض — مراقبة الشبكة";
  renderNoc();
}

let _refreshMeta = {start:0, ms:5000, remain:5000, raf:null, pausedForUi:false};
function _setRefreshBar(frac, mode){ const b=$("refresh-bar"), f=$("refresh-bar-fill"); if(!b||!f) return; b.classList.toggle("paused", !!mode); f.style.width=(Math.max(0,Math.min(1,frac))*100)+"%"; }
function _stopRefreshAnim(){ if(_refreshMeta.raf){ cancelAnimationFrame(_refreshMeta.raf); _refreshMeta.raf=null; } }
function _startRefreshAnim(ms){ _stopRefreshAnim(); _refreshMeta.start=Date.now(); _refreshMeta.ms=Math.max(1000,ms||5000); _refreshMeta.remain=_refreshMeta.ms;
  const tick=()=>{ if(state.paused||_refreshMeta.pausedForUi){ _setRefreshBar(_refreshMeta.remain/_refreshMeta.ms,true); _refreshMeta.raf=requestAnimationFrame(tick); return; }
    const remain=Math.max(0,_refreshMeta.ms-(Date.now()-_refreshMeta.start)); _refreshMeta.remain=remain; _setRefreshBar(remain/_refreshMeta.ms,false); _refreshMeta.raf=requestAnimationFrame(tick); };
  tick(); }
function _pauseRefreshForUi(on){ if(_refreshMeta.pausedForUi===!!on) return; _refreshMeta.pausedForUi=!!on; if(on){ _refreshMeta.remain=Math.max(0,_refreshMeta.ms-(Date.now()-_refreshMeta.start)); clearTimeout(state.timer); } else { if(state.paused||state.loading) return; _refreshMeta.start=Date.now()-(_refreshMeta.ms-_refreshMeta.remain); clearTimeout(state.timer); state.timer=setTimeout(load, Math.max(800,_refreshMeta.remain)); } }
function schedule(){
  clearTimeout(state.timer);
  if (state.paused) { _setRefreshBar((_refreshMeta.remain/_refreshMeta.ms)||1,true); return; }
  if (!state.streamOn && window.EventSource && !state.es) startStream();
  // مع SSE نكتفي بفحص احتياطي نادر؛ التحديث الفوري يأتي من /api/stream
  const seconds = state.streamOn ? 60 : ((state.data && (state.data.live || state.data.interval)) || 5);
  const ms = seconds * 1000;
  _refreshMeta.pausedForUi = false;
  _startRefreshAnim(ms);
  state.timer = setTimeout(load, ms);
}

function startStream(){
  if (state.es || !window.EventSource) return;
  try {
    const es = new EventSource("/api/stream");
    state.es = es;
    es.addEventListener("open", () => {
      state.streamOn = true; setConn("live", "مباشر (SSE)"); schedule();
    });
    es.addEventListener("status", (ev) => {
      if (state.paused) return;
      try { state.lastRev = JSON.parse(ev.data).rev || 0; } catch(e){}
      load();
    });
    es.addEventListener("error", () => {
      if (!state.es) return;
      // EventSource.CONNECTING (0) = browser is auto-reconnecting after server closed the cycle.
      if (es.readyState === EventSource.CLOSED) {
        state.streamOn = false;
        state.es = null;
        if (!state.paused) { setConn("bad", "إعادة الاتصال…"); schedule(); }
      } else {
        state.streamOn = false;
        if (!state.paused) setConn("live", "إعادة الاتصال…");
      }
    });
  } catch(e){ state.streamOn = false; }
}

async function load(){
  if (state.loading) return;
  state.loading = true;
  const rb = $("refresh");
  if (rb) rb.classList.add("busy");
  const ctrl = new AbortController();
  const t = setTimeout(() => { try { ctrl.abort(); } catch(_){} }, 9000);
  try {
    const r = await fetch("/api/status", {signal: ctrl.signal, cache: "no-store"});
    if (r.status === 401) { window.location.href = "/login"; return; }
    if (!r.ok) throw new Error("HTTP " + r.status);
    state.data = await r.json();
    state.failed = false;
    setError("");
    maybeNotifyChanges(state.data);
    setConn(state.paused ? "paused" : "live",
            state.paused ? "متوقف مؤقتاً" : (state.streamOn ? "مباشر (SSE)" : "مباشر"));
    $("upd").textContent = "آخر تحديث: " + new Date().toLocaleTimeString((window.NabdI18n?NabdI18n.locale():"ar-SY"));
    render();
    if (state.pendingDevice && state.data && Array.isArray(state.data.devices)){
      const dn = state.pendingDevice;
      const found = state.data.devices.find(x => x.name === dn);
      if (found){ state.pendingDevice = null; openDetail(dn); }
    }
    maybeFirstRun(state.data);
    if ($("detail").open && state.detailName &&
        Date.now() - state.detailSnmpAt > 15000){
      loadSnmpDetail(state.detailName, false);
    }
  } catch (e) {
    if (e && e.name === 'AbortError') {
      state.failed = true;
      setConn("bad", "\u0627\u0646\u062a\u0647\u062a \u0645\u0647\u0644\u0629 \u0627\u0644\u0627\u062a\u0635\u0627\u0644");
      setError("\u0627\u0646\u062a\u0647\u062a \u0645\u0647\u0644\u0629 \u0627\u0644\u0627\u062a\u0635\u0627\u0644 \u0628\u0646\u0628\u0636 \u2014 \u0633\u062a\u062a\u0645 \u0625\u0639\u0627\u062f\u0629 \u0627\u0644\u0645\u062d\u0627\u0648\u0644\u0629 \u062a\u0644\u0642\u0627\u0626\u064a\u0627\u064b.");
    } else {
      state.failed = true;
      setConn("bad", "\u063a\u064a\u0631 \u0645\u062a\u0635\u0644");
      const detail = (e && e.message) ? (" (" + e.message + ")") : "";
      setError("\u062a\u0639\u0630\u0631 \u0627\u0644\u0627\u062a\u0635\u0627\u0644 \u0628\u0646\u0628\u0636 \u2014 \u0633\u062a\u062a\u0645 \u0625\u0639\u0627\u062f\u0629 \u0627\u0644\u0645\u062d\u0627\u0648\u0644\u0629 \u062a\u0644\u0642\u0627\u0626\u064a\u0627\u064b." + detail);
      console.error("nabd load error", e);
    }
  } finally {
    clearTimeout(t);
    state.loading = false;
    if (rb) rb.classList.remove("busy");
    schedule();
  }
}

function setPaused(p){
  state.paused = p;
  $("pause").replaceChildren(useIcon(p ? "play" : "pause"));
  $("pause").title = p ? "استئناف التحديث" : "إيقاف التحديث مؤقتاً";
  $("pause").setAttribute("aria-label", $("pause").title);
  if (p){ setConn("paused", "متوقف مؤقتاً"); clearTimeout(state.timer); _setRefreshBar((_refreshMeta.remain/_refreshMeta.ms)||1,true); }
  else { setConn("live", state.streamOn ? "مباشر (SSE)" : "مباشر"); load(); }
}

function syncSearchInputs(v){
  if ($("q") && $("q").value !== v) $("q").value = v;
  const gq = $("global-q"); if (gq && gq.value !== v) gq.value = v;
}
function setQuickFilter(kind){
  // reset quick-filter state then apply
  state.group = ""; state.kindFilter = ""; $("group").value = ""; $("kindFilter").value = "";
  if (kind === "all"){
    state.filter = "all";
  } else if (kind === "down"){
    state.filter = "down";
  } else if (kind === "slow"){
    state.filter = "slow";
  } else if (kind === "camera" || kind === "router"){
    state.filter = "all";
    state.kindFilter = kind;
    $("kindFilter").value = kind;
  }
  $("filter").value = state.filter === "slow" ? "all" : state.filter;
  saveUi(); render(); renderQuickFilters();
}
function renderQuickFilters(){
  const box = $("quick-filters"); if(!box) return;
  box.querySelectorAll(".qf").forEach(btn => {
    const k = btn.dataset.qf;
    const on = (k === "all" && state.filter === "all" && !state.kindFilter && !state.q && !state.group)
      || (k === "down" && state.filter === "down")
      || (k === "slow" && state.filter === "slow")
      || ((k === "camera" || k === "router") && state.kindFilter === k && (state.filter === "all" || !state.filter));
    btn.classList.toggle("active", !!on);
  });
}
$("q").addEventListener("input", () => { state.q = $("q").value; syncSearchInputs(state.q); saveUi(); render(); });
const gq = $("global-q");
if (gq) gq.addEventListener("input", () => { state.q = gq.value; syncSearchInputs(state.q); saveUi(); render(); if(state.view!=="devices") setView("devices"); });
document.querySelectorAll("#quick-filters .qf").forEach(btn => {
  btn.addEventListener("click", () => { setQuickFilter(btn.dataset.qf || "all"); if(state.view!=="devices") setView("devices"); });
});
$("group").addEventListener("change", () => { state.group = $("group").value; saveUi(); render(); });
$("filter").addEventListener("change", () => { state.filter = $("filter").value; saveUi(); render(); });
$("kindFilter").addEventListener("change", () => { state.kindFilter = $("kindFilter").value; saveUi(); render(); });
for (const id of ["in-q","in-state","in-kind","in-days"])
  $(id).addEventListener(id === "in-q" ? "input" : "change", () => loadIncidents());
for (const id of ["if-q","if-type","if-state"])
  $(id).addEventListener(id === "if-q" ? "input" : "change", renderInfra);
$("sort").addEventListener("change", () => { state.sort = $("sort").value; saveUi(); render(); });
$("clear-filters").addEventListener("click", () => {
  state.q = ""; state.group = ""; state.kindFilter = ""; state.filter = "all";
  syncSearchInputs("");
  $("group").value = ""; $("kindFilter").value = ""; $("filter").value = "all";
  saveUi(); render(); renderSavedFilters(); renderQuickFilters();
});
$("save-filter").addEventListener("click", saveCurrentFilter);
document.querySelectorAll("#summary-cards .card.clickable").forEach(card => {
  const activate = () => {
    const f = card.dataset.filter || "all";
    state.filter = f;
    $("filter").value = f;
    saveUi(); render();
    const target = document.querySelector(".bar");
    if (target) target.scrollIntoView({behavior:"smooth", block:"start"});
  };
  card.addEventListener("click", activate);
  card.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); activate(); } });
});
$("refresh").addEventListener("click", load);
if($("soundbtn")) $("soundbtn").addEventListener("click", ()=>{ setSoundEnabled(!soundEnabled()); if(soundEnabled()) playAlertBeep(); });
updateSoundBtn();
$("snmpchip").addEventListener("click", async () => {
  const chip = $("snmpchip");
  if (chip.dataset.busy) return;
  chip.dataset.busy = "1";
  chip.className = "btn ghost snmp-chip warn";
  chip.textContent = "جارٍ الاستعلام…";
  try {
    await postJSON("/api/snmp/poll", {force: true});
    setError("");
  } catch (e) {
    const m = String((e && e.message) || e);
    if (!m.includes("قيد التنفيذ")) setError("تعذر بدء استعلام SNMP: " + m);
  } finally {
    delete chip.dataset.busy;
    load();
  }
});
$("pause").addEventListener("click", () => setPaused(!state.paused));
$("add").addEventListener("click", () => openForm(null));
for (const body of document.querySelectorAll("table.stack tbody"))
  new MutationObserver(() => labelCells(body)).observe(body, {childList: true});
try { if (localStorage.getItem("nabd.summary") === "closed") $("summary").open = false; } catch (e) {}
$("summary").addEventListener("toggle", () => {
  try { localStorage.setItem("nabd.summary", $("summary").open ? "open" : "closed"); } catch (e) {}
  loadSummary();
});
$("logoutbtn").addEventListener("click", async () => {
  await fetch("/api/logout", {method:"POST", headers:{"Content-Type":"application/json"}, body:"{}"});
  location.replace("/login");
});
$("cl-q").addEventListener("input", renderClients);
$("cl-name-cancel").addEventListener("click", () => $("cl-name").close());
$("cl-name-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await postClientLabel({mac: clNaming, label: $("cl-name-input").value, known: true});
    $("cl-name").close();
  } catch (err) {
    $("cl-name-err").textContent = err.message;
    $("cl-name-err").hidden = false;
  }
});
$("cl-allknown").addEventListener("click", async () => {
  if (!confirm("اعتبار كل الأجهزة التي ظهرت حتى الآن معروفة؟")) return;
  try { await postClientLabel({all: true}); } catch (err) { setError(err.message); }
});
$("cl-ap").addEventListener("change", renderClients);
$("cl-state").addEventListener("change", renderClients);
$("tb").addEventListener("click", (e) => {
  const row = e.target.closest("tr[data-row]");
  if (row && !e.target.closest("button,a") && !String(getSelection())) openDetail(row.dataset.row);
});
$("themebtn").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("nabd.theme", next); } catch (e) {}
});
$("authwarn-fix").addEventListener("click", () => $("settingsbtn").click());
$("more-btn").addEventListener("click", () => {
  const open = $("views").classList.toggle("open");
  $("more-btn").setAttribute("aria-expanded", String(open));
});
$("views").addEventListener("click", (e) => {
  if (e.target.closest("button[data-view]")){ $("views").classList.remove("open"); scrollTo(0, 0); }
});
$("dcancel").addEventListener("click", () => $("dlg").close());
$("df").addEventListener("submit", saveDevice);
$("f-sensor-add").addEventListener("click", () => {
  const row = sensorRow({});
  $("f-sensors").appendChild(row);
  const first = row.querySelector("input");
  if (first) first.focus();
});
$("tb").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-action]");
  if (!b) return;
  if (b.dataset.action === "edit"){
    const d = ((state.data && state.data.devices) || []).find(x => x.name === b.dataset.name);
    if (d) openForm(d);
  } else if (b.dataset.action === "info"){
    openDetail(b.dataset.name);
  } else {
    delDevice(b.dataset.name);
  }
});

const KIND_OPTIONS = [
  ["device", "جهاز عام"], ["router", "راوتر"], ["switch", "سويتش"],
  ["ap", "نقطة وصول"], ["wifi", "واي فاي"], ["server", "سيرفر"],
  ["camera", "كاميرا"], ["nvr", "NVR"], ["dvr", "DVR"],
  ["printer", "طابعة"], ["pc", "كمبيوتر"], ["ups", "UPS"],
  ["internet", "إنترنت"], ["tower", "برج"], ["dish", "صحن/رابط لاسلكي (PTP)"],
  ["sector", "قطاع/AP"], ["starlink", "Starlink"]
];
const GROUP_OPTIONS = ["عام", "السيرفرات", "الكاميرات", "السويتشات", "الراوتر",
  "الطابعات", "الواي فاي", "أجهزة", "مكتشف"];
function fillList(id, values){
  const el = $(id);
  el.replaceChildren();
  for (const v of values){
    const [value, label] = Array.isArray(v) ? v : [v, ""];
    if (!value) continue;
    const o = document.createElement("option");
    o.value = value;
    if (label) o.label = label;
    el.appendChild(o);
  }
}

/* ── قوائم منسدلة مصممة لحقلَي النوع والمجموعة ─────────────────────────── */
const COMBO = {};

function comboOptions(which){
  const ds = (state.data && state.data.devices) || [];
  if (which === "kind"){
    const m = new Map(KIND_OPTIONS);
    for (const d of ds) if (d.kind && !m.has(d.kind)) m.set(d.kind, d.kind);
    return [...m].map(([value, label]) => ({value, label, code: value.toUpperCase()}));
  }
  const counts = new Map();
  for (const d of ds){
    const g = d.group || "عام";
    counts.set(g, (counts.get(g) || 0) + 1);
  }
  const names = [...GROUP_OPTIONS];
  for (const g of counts.keys()) if (!names.includes(g)) names.push(g);
  return names.map(value => ({value, label: value, count: counts.get(value) || 0}));
}

function comboValue(which){
  const st = COMBO[which];
  if (!st) return "";
  const raw = String(st.input.value || "").trim();
  if (st.input.dataset.code) return st.input.dataset.code;
  if (!raw) return "";
  const hit = comboOptions(which).find(o => o.label === raw || o.value === raw);
  return hit ? hit.value : raw;
}

function comboSet(which, raw){
  const st = COMBO[which];
  if (!st) return;
  const code = String(raw || "").trim();
  st.typed = false;
  st.input.dataset.code = "";
  if (!code){ st.input.value = ""; return; }
  const hit = comboOptions(which).find(o => o.value === code);
  st.input.value = hit ? hit.label : code;
  if (which === "kind") st.input.dataset.code = hit ? hit.value : code;
}

function comboPlace(st){
  const r = st.wrap.getBoundingClientRect();
  const mh = st.menu.offsetHeight || 240;
  const below = window.innerHeight - r.bottom - 10;
  const top = (below >= mh || r.top < mh) ? (r.bottom + 6) : (r.top - mh - 6);
  st.menu.style.left = r.left + "px";
  st.menu.style.width = r.width + "px";
  st.menu.style.top = Math.max(8, top) + "px";
}

function comboRender(which){
  const st = COMBO[which];
  const q = st.typed ? st.input.value.trim().toLowerCase() : "";
  const current = comboValue(which);
  const items = comboOptions(which).filter(o => !q ||
    (o.label + " " + o.value + " " + (o.code || "")).toLowerCase().includes(q));
  st.items = items;
  st.active = -1;
  const frag = document.createDocumentFragment();
  items.forEach((o, i) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "combo-opt";
    b.id = st.menu.id + "-opt-" + i;
    b.dataset.value = o.value;
    b.setAttribute("role", "option");
    b.setAttribute("aria-selected", String(o.value === current));
    if (which === "group"){
      const dot = document.createElement("span");
      dot.className = "combo-dot";
      b.appendChild(dot);
    } else {
      const code = document.createElement("span");
      code.className = "combo-code";
      code.textContent = o.code || "—";
      b.appendChild(code);
    }
    const label = document.createElement("span");
    label.className = "combo-label";
    label.textContent = o.label;
    b.appendChild(label);
    if (which === "group" && o.count){
      const cnt = document.createElement("span");
      cnt.className = "combo-count";
      cnt.textContent = String(o.count);
      cnt.title = o.count + " جهاز في هذه المجموعة";
      b.appendChild(cnt);
    }
    const check = document.createElement("span");
    check.className = "combo-check";
    check.textContent = "✓";
    b.appendChild(check);
    frag.appendChild(b);
  });
  if (!items.length){
    const hint = document.createElement("span");
    hint.className = "combo-hint";
    const typed = st.input.value.trim();
    hint.textContent = typed ? "لا نتائج — ستُحفظ «" + typed + "» كما كتبت" : "لا توجد خيارات";
    frag.appendChild(hint);
  }
  st.menu.replaceChildren(frag);
}

function comboClose(which){
  const st = COMBO[which];
  if (!st) return;
  st.menu.hidden = true;
  st.wrap.classList.remove("open");
  st.input.setAttribute("aria-expanded", "false");
  st.input.removeAttribute("aria-activedescendant");
  st.active = -1;
}

function comboOpen(which){
  const st = COMBO[which];
  if (!st) return;
  for (const k in COMBO) if (k !== which) comboClose(k);
  comboRender(which);
  st.menu.hidden = false;
  st.wrap.classList.add("open");
  st.input.setAttribute("aria-expanded", "true");
  comboPlace(st);
}

function comboPick(which, value){
  const st = COMBO[which];
  if (!st) return;
  const hit = comboOptions(which).find(o => o.value === value);
  if (!hit) return;
  st.typed = false;
  st.input.value = hit.label;
  st.input.dataset.code = which === "kind" ? hit.value : "";
  comboClose(which);
}

function comboSetup(which, inputId, menuId){
  const input = $(inputId);
  const menu = $(menuId);
  if (!input || !menu) return;
  const wrap = input.closest(".combo");
  const st = {input, menu, wrap, items: [], active: -1, typed: false};
  COMBO[which] = st;

  input.addEventListener("focus", () => comboOpen(which));
  input.addEventListener("click", () => { if (st.menu.hidden) comboOpen(which); });
  input.addEventListener("input", () => {
    st.typed = true;
    if (which === "kind") input.dataset.code = "";
    comboOpen(which);
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp"){
      e.preventDefault();
      if (st.menu.hidden) comboOpen(which);
      if (!st.items.length) return;
      const dir = e.key === "ArrowDown" ? 1 : -1;
      st.active = st.active < 0 ? (dir > 0 ? 0 : st.items.length - 1)
        : (st.active + dir + st.items.length) % st.items.length;
      const opts = st.menu.querySelectorAll(".combo-opt");
      opts.forEach((el, i) => el.classList.toggle("active", i === st.active));
      const act = opts[st.active];
      if (act){
        input.setAttribute("aria-activedescendant", act.id);
        act.scrollIntoView({block: "nearest"});
      }
      return;
    }
    if (e.key === "Escape"){
      if (!st.menu.hidden){ e.preventDefault(); e.stopPropagation(); comboClose(which); }
      return;
    }
    if (e.key === "Tab"){ comboClose(which); return; }
    if (e.key === "Enter" && !st.menu.hidden){
      const opts = st.menu.querySelectorAll(".combo-opt");
      const act = st.active >= 0 ? opts[st.active] : null;
      e.preventDefault();
      if (act) comboPick(which, act.dataset.value);
      else comboClose(which);
    }
  });
  const caret = wrap.querySelector(".combo-caret");
  if (caret) caret.addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (st.menu.hidden) comboOpen(which); else comboClose(which);
    input.focus();
  });
  menu.addEventListener("mousedown", (e) => e.preventDefault());
  menu.addEventListener("click", (e) => {
    const b = e.target.closest(".combo-opt");
    if (b) comboPick(which, b.dataset.value);
  });
}

comboSetup("kind", "f-kind", "menu-kind");
comboSetup("group", "f-group", "menu-group");
$("dlg").addEventListener("close", () => { comboClose("kind"); comboClose("group"); });
document.addEventListener("pointerdown", (e) => {
  for (const k in COMBO){
    const st = COMBO[k];
    if (!st.menu.hidden && !st.wrap.contains(e.target)) comboClose(k);
  }
});
window.addEventListener("resize", () => {
  for (const k in COMBO) if (!COMBO[k].menu.hidden) comboPlace(COMBO[k]);
});
document.addEventListener("scroll", () => {
  for (const k in COMBO) if (!COMBO[k].menu.hidden) comboPlace(COMBO[k]);
}, true);
function setFormError(msg){
  const e = $("derr");
  if (msg){ e.hidden = false; e.textContent = msg; }
  else { e.hidden = true; e.textContent = ""; }
}
function sensorRow(s){
  const row = mk("div", "sensor-row");
  const fields = [
    ["oid", "OID", "text", "1.3.6.1.4.1..."],
    ["name", "الاسم", "text", "مثال: temperature"],
    ["unit", "الوحدة", "text", "C / % / dBm"],
    ["warn", "تحذير", "number", "0"],
    ["crit", "خطر", "number", "0"],
    ["scale", "Scale", "number", "1"]
  ];
  for (const [key, label, type, placeholder] of fields){
    const lab = mk("label", "", label);
    const input = document.createElement("input");
    input.type = type;
    input.dataset.field = key;
    input.placeholder = placeholder;
    input.value = (s && s[key] != null) ? s[key] : "";
    if (type === "number") input.step = "any";
    if (key === "oid") input.dir = "ltr";
    lab.appendChild(input);
    row.appendChild(lab);
  }
  const low = mk("label", "checks");
  const check = document.createElement("input");
  check.type = "checkbox";
  check.dataset.field = "low";
  check.checked = !!(s && s.low);
  low.append(check, document.createTextNode(" قيمة منخفضة خطرة"));
  row.appendChild(low);
  const del = mk("button", "btn mini ghost", "✕");
  del.type = "button";
  del.title = "إزالة المستشعر";
  del.addEventListener("click", () => row.remove());
  row.appendChild(del);
  return row;
}
function renderSensorRows(list){
  const rows = (list && list.length) ? list : [{}];
  $("f-sensors").replaceChildren(...rows.map(sensorRow));
}
function collectSensors(){
  return Array.from($("f-sensors").children).map(row => {
    const item = {};
    for (const input of row.querySelectorAll("[data-field]")){
      item[input.dataset.field] = input.type === "checkbox"
        ? input.checked : input.value.trim();
    }
    return item;
  }).filter(x => x.oid || x.name);
}
function openForm(dev){
  state.editing = dev ? dev.name : null;
  $("dtitle").textContent = dev ? "تعديل جهاز" : "إضافة جهاز";
  $("f-name").value = dev ? dev.name : "";
  $("f-ip").value = dev ? dev.ip : "";
  comboSet("kind", dev ? (dev.kind || "device") : "");
  comboSet("group", dev ? (dev.group || "") : "");
  $("f-parent").value = dev ? (dev.parent || "") : "";
  $("f-parent-port").value = dev ? (dev.parent_port || "") : "";
  if ($("f-agent")) $("f-agent").value = dev ? (dev.agent || "") : "";
  if ($("f-mac")) $("f-mac").value = dev ? (dev.mac || "") : "";
  if ($("f-site")) $("f-site").value = dev ? (dev.site || "") : "";
  if ($("f-location")) $("f-location").value = dev ? (dev.location || "") : "";
  if ($("f-gps")) $("f-gps").value = dev ? (dev.gps || "") : "";
  if ($("f-provider")) $("f-provider").value = dev ? (dev.provider || "") : "";
  if ($("f-model")) $("f-model").value = dev ? (dev.model || "") : "";
  if ($("f-peer")) $("f-peer").value = dev ? (dev.peer || "") : "";
  if ($("f-band")) $("f-band").value = dev ? (dev.band || "") : "";
  $("f-snmp").value = dev ? (dev.snmp || "auto") : "auto";
  $("f-profile").value = dev ? (dev.profile || "auto") : "auto";
  $("f-community").value = "";
  const savedComm = !!(dev && dev.has_snmp_community);
  $("f-community").placeholder = savedComm
    ? "محفوظ — اتركه فارغاً للإبقاء عليه"
    : "اتركه فارغاً لاستخدام المجتمع العام";
  $("f-community-clear").checked = false;
  $("f-community-clear-row").hidden = !savedComm;
  const lim = (dev && dev.limits) || {};
  $("f-cpu-warn").value = lim.cpu_warn ?? "";
  $("f-mem-warn").value = lim.mem_warn ?? "";
  $("f-rtt-warn").value = lim.rtt_warn ?? "";
  $("f-sfp-min").value = lim.sfp_rx_min ?? "";
  renderSensorRows(lim.sensors || []);
  setFormError("");
  const ds = (state.data && state.data.devices) || [];
  fillList("dl-parents", ds.map(x => x.name).filter(n => !dev || n !== dev.name).sort());
  comboClose("kind");
  comboClose("group");
  $("dlg").showModal();
  setTimeout(() => $("f-name").focus(), 30);
}
async function saveDevice(ev){
  ev.preventDefault();
  const body = {
    name: $("f-name").value.trim(),
    ip: $("f-ip").value.trim(),
    kind: comboValue("kind") || "device",
    group: comboValue("group") || "عام",
    parent: $("f-parent").value.trim(),
    parent_port: $("f-parent-port").value.trim(),
    agent: $("f-agent") ? $("f-agent").value.trim() : "",
    mac: $("f-mac") ? $("f-mac").value.trim() : "",
    site: $("f-site") ? $("f-site").value.trim() : "",
    location: $("f-location") ? $("f-location").value.trim() : "",
    gps: $("f-gps") ? $("f-gps").value.trim() : "",
    provider: $("f-provider") ? $("f-provider").value.trim() : "",
    model: $("f-model") ? $("f-model").value.trim() : "",
    peer: $("f-peer") ? $("f-peer").value.trim() : "",
    band: $("f-band") ? $("f-band").value.trim() : "",
    snmp: $("f-snmp").value,
    profile: $("f-profile").value,
    snmp_community: $("f-community").value.trim(),
    clear_snmp_community: $("f-community-clear").checked,
    cpu_warn: $("f-cpu-warn").value.trim(),
    mem_warn: $("f-mem-warn").value.trim(),
    rtt_warn: $("f-rtt-warn").value.trim(),
    sfp_rx_min: $("f-sfp-min").value.trim(),
    sensors: collectSensors()
  };
  if (!body.name || !body.ip){ setFormError("الاسم والعنوان مطلوبان"); return; }
  const btn = ev.submitter || $("df").querySelector("button[type=submit]");
  btn.disabled = true;
  setFormError("");
  try {
    const url = state.editing ? "/api/devices/" + encodeURIComponent(state.editing) : "/api/devices";
    const r = await fetch(url, {
      method: state.editing ? "PUT" : "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body)
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.ok) throw new Error(j.error || ("HTTP " + r.status));
    $("dlg").close();
    await load();
  } catch (err) {
    setFormError(err.message || "تعذر الحفظ");
  } finally {
    btn.disabled = false;
  }
}
async function delDevice(name){
  if (!confirm("حذف «" + name + "» من المراقبة؟")) return;
  try {
    const r = await fetch("/api/devices/" + encodeURIComponent(name), {method: "DELETE"});
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.ok) throw new Error(j.error || ("HTTP " + r.status));
    await load();
  } catch (err) {
    setError(err.message || "تعذر حذف الجهاز");
    setTimeout(() => setError(""), 5000);
  }
}

function showToast(text, kind){
  if (!text || /^جارٍ/.test(text)) return;
  const box = $("toastBox");
  if (!box) return;
  const shade = (kind === "ok") ? "ok" : ((kind === "bad" || kind === "err") ? "bad" : "info");
  const el = document.createElement("div");
  el.className = "toast " + shade;
  el.textContent = (shade === "ok" ? "✓ " : shade === "bad" ? "⚠ " : "• ") + text;
  box.appendChild(el);
  requestAnimationFrame(() => el.classList.add("in"));
  while (box.children.length > 4) box.firstElementChild.remove();
  setTimeout(() => {
    el.classList.remove("in");
    setTimeout(() => el.remove(), 280);
  }, 3800);
}
function msg(el, text, kind){
  const e = typeof el === "string" ? $(el) : el;
  if (!e) return;
  if (!text){ e.hidden = true; e.textContent = ""; e.className = "msg"; return; }
  e.hidden = false;
  e.textContent = text;
  e.className = "msg" + (kind ? " " + kind : "");
  if (kind) showToast(text, kind);
}
function postJSON(url, body){
  return fetch(url, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body || {})
  }).then(async (r) => {
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.ok === false) throw new Error(j.error || ("HTTP " + r.status));
    return j;
  });
}

/* ---------------- قاعدة البيانات والنسخ الاحتياطي ---------------- */
async function loadDb(){
  try {
    const [s, b] = await Promise.all([
      fetch("/api/db/status", {cache:"no-store"}).then(r => r.json()),
      fetch("/api/db/backups", {cache:"no-store"}).then(r => r.json())
    ]);
    state.db = {status:s, backups:b};
    state.dbAt = Date.now();
    renderDb();
    loadConfigBackups();
    loadExpiryStatus();
    loadAgents();
  } catch(e){ msg("db-msg", "تعذر جلب معلومات قاعدة البيانات: " + e.message, "err"); }
}
function renderDb(){
  const d = state.db;
  if (!d) return;
  const st = d.status.db || {}, t = st.tables || {};
  const stats = [
    ["المحرك", st.driver === "postgres" ? "PostgreSQL" : "SQLite", st.connected ? "ok" : "bad"],
    ["الحجم", fmtBytes(st.size_bytes), "neutral"],
    ["الأحداث", t.events || 0, "neutral"],
    ["القياسات", t.samples || 0, "neutral"],
    ["النسخ", st.backup_count || 0, "ok"],
    ...(st.driver === "postgres" ? [["التجمع",
      (((st.pool || {}).idle) || 0) + "/" + (((st.pool || {}).max) || 8), "neutral"]] : [])
  ];
  $("db-status-cards").replaceChildren(...stats.map(([k, v, c]) => {
    const el = mk("div", "card " + c);
    el.append(mk("span", "ico", cardIcon(k)), mk("span", "k", k), mk("b", "", String(v)));
    return el;
  }));
  const list = d.backups.backups || [];
  $("db-count").textContent = "(" + list.length + " نسخة)";
  const sc = d.status.settings || {}, cfg = sc.backup || {}, pgc = sc.postgres || {};
  $("db-dir-hint").textContent = d.backups.dir || "";
  $("db-enabled").checked = !!cfg.enabled;
  $("db-interval").value = cfg.interval_hours || 6;
  $("db-keep-daily").value = cfg.keep_daily || 7;
  $("db-keep-weekly").value = cfg.keep_weekly || 0;
  $("db-keep-monthly").value = cfg.keep_monthly || 0;
  $("db-dir").value = cfg.dir || "backups";
  $("db-driver").value = st.driver || "sqlite";
  $("db-pg").hidden = st.driver !== "postgres";
  $("db-host").value = pgc.host || "127.0.0.1";
  $("db-port").value = pgc.port || 5432;
  $("db-name").value = pgc.dbname || "nabd";
  $("db-user").value = pgc.user || "nabd";
  $("db-bin").value = pgc.bin_dir || "";
  $("db-data-dir").value = pgc.data_dir || "";
  $("db-watchdog").checked = pgc.watchdog !== false;
  $("db-wd-sec").value = pgc.watchdog_seconds || 15;
  $("db-pool-size").value = pgc.pool_size || 8;
  const wd = st.watchdog || {};
  $("db-wd-hint").textContent = !wd.enabled ? "المراقبة متوقفة"
    : ("آخر فحص: " + (wd.last || "—") +
       (wd.restarts ? " · إعادة تشغيل: " + wd.restarts : ""));
  const frag = document.createDocumentFragment();
  for (const b of list){
    const tr = document.createElement("tr");
    tr.appendChild(td(new Date(b.ts * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")), "sub"));
    tr.appendChild(td(b.reason || "—"));
    tr.appendChild(td(fmtBytes(b.bytes), "sub"));
    tr.appendChild(td(b.verified === true ? "✓ سليمة" :
                      (b.verified === false ? "✗ تالفة" : "—"), "sub"));
    const cell = document.createElement("td");
    const dl = mk("a", "btn ghost mini", "تنزيل");
    dl.href = "/api/db/backups/" + encodeURIComponent(b.name) + "/download";
    cell.appendChild(dl);
    const rest = mk("button", "btn ghost mini", "استعادة");
    rest.type = "button";
    rest.addEventListener("click", () => dbRestore(b.name));
    cell.appendChild(rest);
    const del = mk("button", "btn ghost mini", "حذف");
    del.type = "button";
    del.addEventListener("click", () => dbDelete(b.name));
    cell.appendChild(del);
    tr.appendChild(cell);
    frag.appendChild(tr);
  }
  $("db-tbody").replaceChildren(frag);
}
async function dbBackupNow(){
  try {
    const r = await postJSON("/api/db/backup", {});
    msg("db-msg", "تم إنشاء النسخة: " + r.name, "ok");
    state.db = null; loadDb();
  } catch(e){ msg("db-msg", e.message, "err"); }
}
async function dbWatchdogCheck(){
  msg("db-msg", "جارٍ فحص PostgreSQL — ستظهر النتيجة تلقائياً.");
  try {
    const r = await postJSON("/api/db/watchdog", {});
    if (!r.ok) throw new Error(r.error || "تعذر بدء الفحص");
    let n = 0;
    const timer = setInterval(async () => {
      n++;
      await loadDb();
      const wd = (state.db && state.db.status.db && state.db.status.db.watchdog) || {};
      const up = !!(state.db && state.db.status.db && state.db.status.db.connected);
      if (n >= 16 || up){
        clearInterval(timer);
        msg("db-msg", wd.restarts ? "تمت إعادة تشغيل PostgreSQL تلقائياً."
          : "PostgreSQL يعمل — لا حاجة للإصلاح.", "ok");
      }
    }, 5000);
  } catch(e){ msg("db-msg", e.message, "err"); }
}
async function dbHealth(){
  const box = $("db-health-box");
  box.hidden = false;
  box.className = "health-report";
  box.textContent = "جارٍ إعداد تقرير الصحة…";
  try {
    const r = await fetch("/api/db/health", {cache:"no-store"}).then(r => r.json());
    const h = r.health || {}, p = h.pool || {}, w = h.watchdog || {}, b = h.backups || {};
    const rows = [
      "تقرير صحة قاعدة البيانات — " + new Date().toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")),
      "• الحالة: " + (h.state === "good" ? "ممتازة" : h.state === "warning" ? "تحتاج انتباهاً" : "حرجة"),
      "• المحرك: " + (h.driver === "postgres" ? "PostgreSQL" : "SQLite"),
      "• الاتصال: " + (h.connected ? "متصل" : ("غير متصل — " + (h.error || ""))),
      "• زمن الاستجابة: " + (h.latency_ms == null ? "—" : h.latency_ms + " مللي ثانية"),
      "• الإصدار: " + (h.version || "—"),
      "• الحجم: " + fmtBytes(h.size_bytes || 0),
      "• الأحداث / القياسات: " + ((h.tables||{}).events||0) + " / " + ((h.tables||{}).samples||0),
      "• التجمع: خامل " + (p.idle||0) + " من " + (p.max||0) +
        " · أُنشئ " + (p.created||0) + " · أُعيد استخدام " + (p.reused||0) +
        " · إعادة محاولة " + (p.retries||0),
      "• المراقبة: " + (w.enabled ? "مفعّلة · إعادة تشغيل: " + (w.restarts||0) : "متوقفة"),
      "• النسخ: " + (b.enabled ? ((b.count||0) + " نسخة · أحدثها قبل " +
        (b.age_hours == null ? "—" : b.age_hours + " ساعة")) : "متوقف")
    ];
    if (h.postgres && h.postgres.max_connections)
      rows.push("• PostgreSQL: max_connections=" + h.postgres.max_connections +
        " · shared_buffers=" + (h.postgres.shared_buffers || "—"));
    const recs = h.recommendations || [];
    rows.push("", recs.length ? "التوصيات:" : "التوصيات: لا توجد ملاحظات — كل شيء يعمل بشكل طبيعي.");
    for (const x of recs) rows.push("  - " + x);
    box.className = "health-report " + (h.state || "");
    box.textContent = rows.join(String.fromCharCode(10));
  } catch(e){
    box.className = "health-report critical";
    box.textContent = "تعذر إعداد التقرير: " + e.message;
  }
}
async function dbSave(){
  const driver = $("db-driver").value;
  const body = {driver:driver, backup:{
    enabled:$("db-enabled").checked,
    interval_hours:Number($("db-interval").value) || 6,
    keep_daily:Number($("db-keep-daily").value) || 7,
    keep_weekly:Number($("db-keep-weekly").value) || 0,
    keep_monthly:Number($("db-keep-monthly").value) || 0,
    dir:$("db-dir").value || "backups"
  }};
  if (driver === "postgres"){
    body.postgres = {
      host:$("db-host").value || "127.0.0.1",
      port:Number($("db-port").value) || 5432,
      dbname:$("db-name").value || "nabd",
      user:$("db-user").value || "nabd",
      bin_dir:$("db-bin").value || "",
      data_dir:$("db-data-dir").value || "",
      watchdog:$("db-watchdog").checked,
      watchdog_seconds:Number($("db-wd-sec").value) || 15,
      pool_size:Number($("db-pool-size").value) || 8
    };
    if ($("db-password").value) body.postgres.password = $("db-password").value;
  }
  try {
    const r = await postJSON("/api/db/settings", body);
    $("db-password").value = "";
    msg("db-msg", r.restart_required
      ? "تم الحفظ — يلزم إعادة التشغيل لتفعيل تغيير المحرك."
      : "تم حفظ الإعدادات.", "ok");
    state.db = null; loadDb();
  } catch(e){ msg("db-msg", e.message, "err"); }
}
async function dbDelete(name){
  if (!window.confirm("حذف النسخة " + name + "؟")) return;
  try {
    const r = await fetch("/api/db/backups/" + encodeURIComponent(name), {method:"DELETE"});
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.ok === false) throw new Error(j.error || "HTTP " + r.status);
    state.db = null; loadDb();
  } catch(e){ msg("db-msg", e.message, "err"); }
}
async function dbRestore(name){
  if (!window.confirm("استعادة النسخة " + name + "؟ سيُنشأ نسخة أمان قبل الاستعادة.")) return;
  try {
    const r = await postJSON("/api/db/backups/" + encodeURIComponent(name) + "/restore", {});
    msg("db-msg", "تمت الاستعادة. نسخة الأمان: " + (r.safety_backup || "—"), "ok");
    state.db = null; loadDb();
  } catch(e){ msg("db-msg", e.message, "err"); }
}
async function dbMigrate(){
  if (!window.confirm("نقل بيانات nabd.db القديمة إلى PostgreSQL؟")) return;
  try {
    const r = await postJSON("/api/db/migrate", {});
    msg("db-msg", "تم النقل: " + JSON.stringify(r.counts || {}), "ok");
    state.db = null; loadDb();
  } catch(e){ msg("db-msg", e.message, "err"); }
}

/* ---------------- الإعدادات ---------------- */
const NOTIF_IDS = {device_down:"n-device_down", device_up:"n-device_up",
  internet:"n-internet", new_device:"n-new_device", daily_report:"n-daily_report",
  port_down:"n-port_down", high_cpu:"n-high_cpu", high_mem:"n-high_mem",
  high_rtt:"n-high_rtt", sfp_low:"n-sfp_low", custom_sensor:"n-custom_sensor",
  new_client:"n-new_client"};

const NOTIF_ACTION_KINDS = [
  ["device_down","سقوط جهاز"],["device_up","عودة جهاز"],["internet","إنترنت"],["new_device","جهاز جديد"],
  ["daily_report","تقرير يومي"],["port_down","سقوط منفذ"],["high_cpu","CPU مرتفع"],["high_mem","RAM مرتفع"],
  ["high_rtt","تأخير مرتفع"],["sfp_low","SFP منخفض"],["custom_sensor","مستشعر مخصص"],["service_down","خدمة متوقفة"],["service_degraded","خدمة متدهورة"]
];
const NOTIF_ACTION_MEDIA = [["telegram","Telegram"],["email","Email"],["webhook","Webhook"],["slack","Slack"],["teams","Teams"],["sms","SMS"]];
let _notifActions = [];

function _normNotifActions(data){
  const list = Array.isArray(data) ? data : [];
  return list.map((a, i) => ({
    name: String(a?.name || ("Action " + (i+1))),
    enabled: a?.enabled !== false,
    kinds: Array.isArray(a?.kinds) ? a.kinds.filter(k=>NOTIF_ACTION_KINDS.some(x=>x[0]===k)) : [],
    steps: (Array.isArray(a?.steps) && a.steps.length ? a.steps : [{delay_minutes:0, media:["telegram"]}]).map(s=>({
      delay_minutes: Math.max(0, Number(s?.delay_minutes||0)||0),
      media: Array.isArray(s?.media) ? s.media.filter(m=>NOTIF_ACTION_MEDIA.some(x=>x[0]===m)) : ["telegram"],
      message_prefix: String(s?.message_prefix || "")
    }))
  }));
}
function _syncNotifActionsJSON(){
  const ta = $("notif-actions-json");
  if (ta) ta.value = JSON.stringify(_notifActions, null, 2);
}
function setNotifActionsData(data){
  _notifActions = _normNotifActions(data);
  _syncNotifActionsJSON();
  renderNotifActions(_notifActions);
  renderNotifActionsBuilder();
}
function renderNotifActionsBuilder(){
  const box = $("notif-actions-builder");
  if (!box) return;
  box.replaceChildren();
  if (!_notifActions.length){
    box.appendChild(mk("div","hint","لا توجد إجراءات. استخدم “إضافة إجراء” أو اتركه فارغًا للسلوك الافتراضي."));
    return;
  }
  _notifActions.forEach((a, idx) => {
    const card = mk("div","card");
    card.style.marginBottom = "8px";
    const head = mk("div","rowline"); head.style.gap="8px"; head.style.flexWrap="wrap";
    const en = document.createElement("label"); en.className="checks"; en.style.margin="0";
    const cb = document.createElement("input"); cb.type="checkbox"; cb.checked=a.enabled!==false;
    cb.addEventListener("change", ()=>{ a.enabled=cb.checked; _syncNotifActionsJSON(); renderNotifActions(_notifActions); });
    en.append(cb, document.createTextNode("مفعّل"));
    const name = document.createElement("input"); name.value=a.name||""; name.placeholder="اسم الإجراء"; name.style.maxWidth="260px";
    name.addEventListener("input", ()=>{ a.name=name.value; _syncNotifActionsJSON(); renderNotifActions(_notifActions); });
    const del = mk("button","btn ghost mini","حذف"); del.type="button"; del.addEventListener("click", ()=>{ _notifActions.splice(idx,1); setNotifActionsData(_notifActions); });
    head.append(en, name, del);
    card.appendChild(head);

    const kinds = mk("div","rowline"); kinds.style.gap="8px"; kinds.style.flexWrap="wrap"; kinds.style.marginTop="8px";
    kinds.appendChild(mk("span","sub","الشرط (أنواع الأحداث):"));
    NOTIF_ACTION_KINDS.forEach(([k,label])=>{
      const lab=document.createElement("label"); lab.className="checks"; lab.style.margin="0";
      const c=document.createElement("input"); c.type="checkbox"; c.checked=(a.kinds||[]).includes(k);
      c.addEventListener("change", ()=>{ const set=new Set(a.kinds||[]); if(c.checked) set.add(k); else set.delete(k); a.kinds=[...set]; _syncNotifActionsJSON(); renderNotifActions(_notifActions); });
      lab.append(c, document.createTextNode(label)); kinds.appendChild(lab);
    });
    card.appendChild(kinds);

    const stepsWrap = mk("div",""); stepsWrap.style.marginTop="8px";
    stepsWrap.appendChild(mk("div","sub","الخطوات (تأخير + وسائط):"));
    (a.steps||[]).forEach((st, si)=>{
      const row = mk("div","rowline"); row.style.gap="8px"; row.style.flexWrap="wrap"; row.style.marginTop="6px";
      const delay = document.createElement("input"); delay.type="number"; delay.min="0"; delay.max="1440"; delay.value=String(st.delay_minutes||0); delay.style.maxWidth="110px";
      delay.addEventListener("input", ()=>{ st.delay_minutes=Math.max(0, Number(delay.value||0)||0); _syncNotifActionsJSON(); renderNotifActions(_notifActions); });
      row.append(mk("span","sub","تأخير (دقيقة)"), delay);
      NOTIF_ACTION_MEDIA.forEach(([m,label])=>{
        const lab=document.createElement("label"); lab.className="checks"; lab.style.margin="0";
        const c=document.createElement("input"); c.type="checkbox"; c.checked=(st.media||[]).includes(m);
        c.addEventListener("change", ()=>{ const set=new Set(st.media||[]); if(c.checked) set.add(m); else set.delete(m); st.media=[...set]; _syncNotifActionsJSON(); renderNotifActions(_notifActions); });
        lab.append(c, document.createTextNode(label)); row.appendChild(lab);
      });
      const delS = mk("button","btn ghost mini","حذف خطوة"); delS.type="button"; delS.addEventListener("click", ()=>{ a.steps.splice(si,1); if(!a.steps.length) a.steps.push({delay_minutes:0,media:["telegram"],message_prefix:""}); setNotifActionsData(_notifActions); });
      row.appendChild(delS);
      stepsWrap.appendChild(row);
    });
    const addS = mk("button","btn ghost mini","+ خطوة"); addS.type="button"; addS.style.marginTop="8px";
    addS.addEventListener("click", ()=>{ (a.steps=a.steps||[]).push({delay_minutes:10,media:["telegram"],message_prefix:""}); setNotifActionsData(_notifActions); });
    stepsWrap.appendChild(addS);
    card.appendChild(stepsWrap);
    box.appendChild(card);
  });
}

function renderNotifActions(actions){
  const box = $("notif-actions-list");
  if (!box) return;
  box.replaceChildren();
  const list = Array.isArray(actions) ? actions : [];
  if (!list.length){
    box.appendChild(mk("div","hint","\u0644\u0627 \u062a\u0648\u062c\u062f \u0625\u062c\u0631\u0627\u0621\u0627\u062a \u0645\u0639\u0631\u0641\u0629 (\u0627\u0644\u0633\u0644\u0648\u0643 \u0627\u0644\u0627\u0641\u062a\u0631\u0627\u0636\u064a \u0633\u0627\u0631\u064d)."));
    return;
  }
  list.forEach((a, i) => {
    const row = mk("div","alert info");
    const kinds = Array.isArray(a.kinds) && a.kinds.length ? a.kinds.join(", ") : "\u0643\u0644 \u0627\u0644\u0623\u0646\u0648\u0627\u0639";
    const steps = Array.isArray(a.steps) ? a.steps : [];
    const stepsTxt = steps.map(s => {
      const d = Number(s.delay_minutes||0);
      const media = Array.isArray(s.media) ? s.media.join("+") : "telegram";
      return (d>0 ? ("\u0628\u0639\u062f "+d+"\u062f:") : "\u0641\u0648\u0631\u064b\u0627:") + media;
    }).join("  \u2190  ");
    row.appendChild(mk("span","sev info", a.enabled===false ? "\u0645\u0639\u0637\u0644" : "\u0645\u0641\u0639\u0651\u0644"));
    const body = mk("div","msg");
    body.appendChild(mk("b","", (a.name || ("Action "+(i+1)))));
    body.appendChild(mk("div","meta", "\u0627\u0644\u0623\u0646\u0648\u0627\u0639: " + kinds));
    body.appendChild(mk("div","meta", "\u0627\u0644\u062e\u0637\u0648\u0627\u062a: " + (stepsTxt || "-")));
    row.appendChild(body);
    box.appendChild(row);
  });
}
document.addEventListener("click", (e) => {
  const add = e.target.closest && e.target.closest("#notif-action-add");
  if (add){
    _notifActions = Array.isArray(_notifActions) ? _notifActions : [];
    _notifActions.push({name:"إجراء جديد", enabled:true, kinds:["device_down"], steps:[{delay_minutes:0, media:["telegram"], message_prefix:""}]});
    setNotifActionsData(_notifActions);
  }
  const ex = e.target.closest && e.target.closest("#notif-actions-example");
  if (ex){
    const sample = [
      {name:"Device down escalation", enabled:true, kinds:["device_down"], steps:[
        {delay_minutes:0, media:["telegram","email"], message_prefix:"[P1]"},
        {delay_minutes:10, media:["telegram","sms","email"], message_prefix:"[P1 ESCALATION]"}
      ]},
      {name:"Service/API issues", enabled:true, kinds:["service_down","service_degraded"], steps:[
        {delay_minutes:0, media:["telegram","webhook"]},
        {delay_minutes:15, media:["telegram","sms"], message_prefix:"[SERVICE ESCALATION]"}
      ]}
    ];
    setNotifActionsData(sample);
    msg("notif-actions-msg","\u062a\u0645 \u062a\u062d\u0645\u064a\u0644 \u0645\u062b\u0627\u0644 \u2014 \u0627\u062d\u0641\u0638 \u0625\u0646 \u0623\u0631\u062f\u062a.", "ok");
  }
  const clr = e.target.closest && e.target.closest("#notif-actions-clear");
  if (clr){
    setNotifActionsData([]);
    msg("notif-actions-msg","\u062a\u0645 \u0627\u0644\u0645\u0633\u062d (\u0633\u064a\u064f\u0633\u062a\u062e\u062f\u0645 \u0627\u0644\u0633\u0644\u0648\u0643 \u0627\u0644\u0627\u0641\u062a\u0631\u0627\u0636\u064a \u0628\u0639\u062f \u0627\u0644\u062d\u0641\u0638).", "ok");
  }
});

async function loadLicenseStatus(){
  const box = $("license-status");
  const details = $("license-details");
  if (!box) return;
  box.className = "msg";
  box.textContent = "جارٍ التحقق من حالة الترخيص…";
  details.hidden = true;
  try {
    const r = await fetch("/api/license/status", {cache: "no-store"});
    if (!r.ok) throw new Error("HTTP " + r.status);
    const j = await r.json();
    const labels = {
      license_not_configured: "غير مهيأ — لم يتم إعداد ترخيص لهذا التثبيت.",
      license_expired: "منتهٍ — يرجى تجديد الترخيص.",
      invalid_signature: "غير صالح — توقيع الترخيص غير صحيح.",
      malformed_license: "غير صالح — صيغة الترخيص غير صحيحة.",
      issued_in_future: "غير صالح — تاريخ إصدار الترخيص غير صحيح.",
      unsupported_license_format: "غير صالح — إصدار الترخيص غير مدعوم.",
      ok: "صالح — الترخيص مفعل.",
    };
    box.textContent = labels[j.reason] || (j.valid ? "صالح — الترخيص مفعل." : "غير صالح — تعذر التحقق من الترخيص.");
    if (Array.isArray(j.warnings) && j.warnings.length) {
      box.textContent += " " + j.warnings.map(w => w.message).join(" ");
    }
    box.classList.add(j.valid ? "ok" : (j.configured ? "error" : "warn"));
    if (j.configured) {
      $("license-customer").textContent = j.customer || "—";
      $("license-plan").textContent = j.plan || "—";
      $("license-expires").textContent = j.expires_at ? new Date(Number(j.expires_at) * 1000).toLocaleDateString(window.NabdI18n?NabdI18n.locale():"ar-SY") : "—";
      $("license-limit").textContent = j.device_limit == null ? "غير محدد" : String(j.device_limit);
      details.hidden = false;
    }
  } catch (err) {
    box.textContent = "تعذر تحميل حالة الترخيص مؤقتًا.";
    box.classList.add("error");
  }
}

async function checkLicenseBanner(){
  try {
    const r = await fetch("/api/license/status", {cache: "no-store"});
    if (!r.ok) return;  // غير المدير لا يرى حالة الترخيص
    const j = await r.json();
    const warnings = Array.isArray(j.warnings) ? j.warnings : [];
    let banner = document.getElementById("license-banner");
    if (!warnings.length) { if (banner) banner.remove(); return; }
    if (!banner) {
      banner = document.createElement("div");
      banner.id = "license-banner";
      banner.setAttribute("role", "alert");
      const main = document.querySelector("main.main") || document.body;
      main.prepend(banner);
    }
    const urgent = warnings.some(w => w.level === "error");
    banner.className = "msg " + (urgent ? "error" : "warn");
    banner.textContent = "🔑 " + warnings.map(w => w.message).join(" ");
  } catch (e) { /* تحذير الترخيص لا يعطّل اللوحة أبداً */ }
}

async function openSettings(){
  msg("s-msg", "");
  msg("tg-msg", "");
  loadLicenseStatus();
  try {
    const r = await fetch("/api/settings", {cache: "no-store"});
    if (!r.ok) throw new Error("HTTP " + r.status);
    const j = await r.json();
    state.settings = j;
    const m = j.monitor || {};
    $("s-interval").value = m.check_interval ?? "";
    $("s-thresh").value = m.fail_threshold ?? "";
    $("s-workers").value = m.workers ?? "";
    $("s-timeout").value = m.check_timeout_seconds ?? 3;
    $("s-retention").value = m.events_retention_days ?? "";
    $("s-heartbeat").value = m.heartbeat_hour == null ? "" : m.heartbeat_hour;
    if ($("s-language")) $("s-language").value = m.language === "en" ? "en" : "ar";
    $("s-live").value = (j.dashboard && j.dashboard.live_seconds) || "";
    const n = j.notifications || {};
    for (const [k, id] of Object.entries(NOTIF_IDS)) $(id).checked = n[k] !== false;
    const tg = j.telegram || {};
    $("s-token").value = "";
    $("s-token").placeholder = tg.has_token ? "•••••• (محفوظ — اتركه فارغاً للإبقاء)" : "الصق توكن البوت من BotFather";
    $("s-chats").value = (tg.chat_ids || []).join(", ");
    $("s-token-hint").textContent = tg.token_from_env
      ? "التوكن يُقرأ من المتغير NABD_TELEGRAM_TOKEN — غيّره من نظام التشغيل."
      : (tg.enabled ? "الإشعارات مفعّلة." : "أضف التوكن وchat_id لتفعيل إشعارات البوت.");
    const s = j.scan || {};
    $("s-scan-subnets").value = (s.subnets || []).join(", ");
    $("s-scan-hint").textContent = "النطاقات الفعلية: " + ((s.effective_subnets || []).join("، ") || "غير معروفة") + " — يمكنك إدخال CIDR مثل 172.25.10.0/24";
    $("s-scan-auto").value = s.auto_minutes ?? 0;
    const d = j.discover || {};
    $("s-disc-host").value = d.host || "";
    $("s-disc-user").value = d.user || "";
    $("s-disc-pass").value = "";
    $("s-disc-pass").placeholder = d.has_password ? "•••••• (محفوظة — اتركها فارغة للإبقاء)" : "كلمة مرور مستخدم القراءة فقط";
    $("s-disc-port").value = d.port ?? 8728;
    $("s-disc-auto").value = d.auto_minutes ?? 0;
    const dd = j.dashboard || {};
    $("s-dash-pass").value = "";
    $("s-dash-pass").placeholder = dd.has_password ? "•••••• (محفوظة — اتركها فارغة للإبقاء)" : "بدون كلمة مرور";
    $("s-viewer-pass").value = "";
    $("s-viewer-pass").placeholder = dd.has_viewer_password ? "•••••• (محفوظة — اتركها فارغة للإبقاء)" : "غير مفعّل";
    $("s-oper-pass").value = "";
    $("s-oper-pass").placeholder = dd.has_operator_password ? "•••••• (محفوظة — اتركها فارغة للإبقاء)" : "غير مفعّل";
    $("s-viewer-clear").checked = false;
    $("s-oper-clear").checked = false;
    $("s-dash-port").value = dd.port ?? 8080;
    $("s-auth-fails").value = dd.auth_max_fails ?? 6;
    $("s-auth-block").value = dd.auth_block_seconds ?? 300;
    $("s-dash-clear").checked = false;

    const sn = j.snmp || {};
    $("s-snmp-on").checked = sn.enabled !== false;
    const comm = $("s-snmp-community");
    comm.value = sn.community || "";
    comm.placeholder = sn.has_community
      ? "محفوظ — اتركه فارغاً للإبقاء عليه"
      : "public";
    $("s-snmp-port").value = sn.port ?? 161;
    $("s-snmp-poll").value = sn.poll_seconds ?? 60;
    $("s-snmp-timeout").value = sn.timeout ?? 1.5;
    $("s-snmp-retries").value = sn.retries ?? 1;
    $("s-snmp-cpu").value = sn.cpu_warn ?? 85;
    $("s-snmp-mem").value = sn.mem_warn ?? 85;
    $("s-snmp-rtt").value = sn.rtt_warn ?? 200;
    $("s-snmp-sfp").value = sn.sfp_rx_min ?? -20;
    $("s-snmp-history").value = sn.history_points ?? 120;
    $("s-snmp-cooldown").value = sn.alert_cooldown_minutes ?? 30;
    const tpl = sn.threshold_templates || {};
    const tget = (k, f, d) => (tpl[k] && tpl[k][f] != null ? tpl[k][f] : d);
    if ($("tpl-server-cpu")) $("tpl-server-cpu").value = tget("server","cpu_warn",85);
    if ($("tpl-server-mem")) $("tpl-server-mem").value = tget("server","mem_warn",85);
    if ($("tpl-switch-cpu")) $("tpl-switch-cpu").value = tget("switch","cpu_warn",80);
    if ($("tpl-switch-mem")) $("tpl-switch-mem").value = tget("switch","mem_warn",80);
    if ($("tpl-router-cpu")) $("tpl-router-cpu").value = tget("router","cpu_warn",80);
    if ($("tpl-router-mem")) $("tpl-router-mem").value = tget("router","mem_warn",80);
    if ($("tpl-ap-cpu")) $("tpl-ap-cpu").value = tget("ap","cpu_warn",75);
    if ($("tpl-ap-mem")) $("tpl-ap-mem").value = tget("ap","mem_warn",75);
    if ($("tpl-server-rtt")) $("tpl-server-rtt").value = tget("server","rtt_warn",200);
    if ($("tpl-server-sfp")) $("tpl-server-sfp").value = tget("server","sfp_rx_min",-20);
    const poll = sn.poll || {};
    $("s-snmp-hint").textContent = poll.running
      ? ("جارٍ الاستعلام الآن… " + (poll.done || 0) + "/" + (poll.total || 0))
      : (poll.finished ? ("آخر استعلام: استجاب " + (poll.ok || 0) + " من " + (poll.total || 0) + " جهاز")
                       : "لم يُجرَ استعلام بعد — سيبدأ تلقائياً بعد التشغيل.");
    msg("snmp-msg", "");
    const mt = j.metrics || {};
    $("m-enabled").checked = mt.enabled !== false;
    $("m-seconds").value = mt.sample_seconds ?? 60;
    $("m-days").value = mt.keep_days ?? 7;
    $("m-rollup").checked = mt.rollup_enabled !== false;
    $("m-rollup-days").value = mt.rollup_keep_days ?? 90;
    const em = j.email || {};
    $("e-enabled").checked = !!em.enabled;
    $("e-host").value = em.host || "";
    $("e-port").value = em.port ?? 587;
    $("e-user").value = em.user || "";
    $("e-pass").value = "";
    $("e-pass").placeholder = em.has_password ? "•••••• (محفوظة — اتركها فارغة للإبقاء)" : "كلمة مرور SMTP";
    $("e-from").value = em.from || "";
    $("e-to").value = (em.to || []).join(", ");
    $("e-tls").checked = em.tls !== false;
    $("e-ssl").checked = !!em.ssl;
    msg("email-msg", "");
    const wh = j.webhook || {};
    $("w-enabled").checked = !!wh.enabled;
    $("w-url").value = wh.url || "";
    $("w-slack").value = wh.slack_url || "";
    $("w-teams").value = wh.teams_url || "";
    $("w-secret").value = "";
    $("w-secret").placeholder = wh.has_secret ? "•••••• (محفوظ — اتركه فارغاً للإبقاء)" : "مفتاح توقيع اختياري";
    $("w-clear-secret").checked = false;
    const kinds = wh.kinds || [];
    for (const opt of $("w-kinds").options) opt.selected = kinds.includes(opt.value);
    $("w-url").placeholder = wh.ready ? "جاهز للإرسال" : "https://hooks.example.com/nabd";
    msg("w-msg", "");
    const na = Array.isArray(j.notification_actions) ? j.notification_actions : [];
    setNotifActionsData(na);
    const naBox = $("notif-actions-json");
    if (naBox && !naBox._boundSync) {
      naBox._boundSync = true;
      naBox.addEventListener("input", () => {
        try {
          const txt = naBox.value.trim();
          const parsed = txt ? JSON.parse(txt) : [];
          if (!Array.isArray(parsed)) throw new Error("array");
          _notifActions = _normNotifActions(parsed);
          renderNotifActions(_notifActions);
          renderNotifActionsBuilder();
          msg("notif-actions-msg", "");
        } catch(e) {
          // keep builder as-is; save will validate
        }
      });
    }
    msg("notif-actions-msg", "");
    loadMfa();
    loadTokens();
    $("settings").showModal();
  } catch (e) {
    setError("تعذر جلب الإعدادات: " + e.message);
  }
}

async function saveSettings(ev){
  ev.preventDefault();
  const btn = $("settings-form").querySelector("button[type=submit]");
  btn.disabled = true;
  msg("s-msg", "جارٍ الحفظ…");
  const hb = $("s-heartbeat").value.trim();
  const snmpCommunity = $("s-snmp-community").value.trim();
  const body = {
    monitor: {
      check_interval: Number($("s-interval").value) || 10,
      fail_threshold: Number($("s-thresh").value) || 3,
      workers: Number($("s-workers").value) || 100,
      check_timeout_seconds: Number($("s-timeout").value) || 3,
      events_retention_days: Number($("s-retention").value) || 30,
      heartbeat_hour: hb === "" ? null : Number(hb),
      language: $("s-language") ? $("s-language").value : "ar"
    },
    notifications: {},
    telegram: {
      token: $("s-token").value.trim(),
      chat_ids: $("s-chats").value.split(/[,،\s]+/).map(x => x.trim()).filter(Boolean)
    },
    scan: {
      subnets: $("s-scan-subnets").value,
      auto_minutes: Number($("s-scan-auto").value) || 0
    },
    discover: {
      host: $("s-disc-host").value.trim(),
      user: $("s-disc-user").value.trim(),
      password: $("s-disc-pass").value,
      port: Number($("s-disc-port").value) || 8728,
      auto_minutes: Number($("s-disc-auto").value) || 0
    },
    dashboard: {
      password: $("s-dash-pass").value,
      port: Number($("s-dash-port").value) || 8080,
      auth_max_fails: Number($("s-auth-fails").value) || 6,
      auth_block_seconds: Number($("s-auth-block").value) || 300,
      live_seconds: Number($("s-live").value) || 5,
      clear_password: $("s-dash-clear").checked,
      viewer_password: $("s-viewer-pass").value,
      clear_viewer_password: $("s-viewer-clear").checked,
      operator_password: $("s-oper-pass").value,
      clear_operator_password: $("s-oper-clear").checked
    },
    snmp: {
      enabled: $("s-snmp-on").checked,
      port: Number($("s-snmp-port").value) || 161,
      poll_seconds: Number($("s-snmp-poll").value) || 60,
      timeout: Number($("s-snmp-timeout").value) || 1.5,
      retries: Number($("s-snmp-retries").value) || 0,
      cpu_warn: Number($("s-snmp-cpu").value) || 85,
      mem_warn: Number($("s-snmp-mem").value) || 85,
      rtt_warn: Number($("s-snmp-rtt").value) || 200,
      sfp_rx_min: Number($("s-snmp-sfp").value || -20),
      history_points: Number($("s-snmp-history").value) || 120,
      alert_cooldown_minutes: Number($("s-snmp-cooldown").value) || 0,
      threshold_templates: {
        server: { cpu_warn: Number($("tpl-server-cpu")?.value)||85, mem_warn: Number($("tpl-server-mem")?.value)||85, rtt_warn: Number($("tpl-server-rtt")?.value)||200, sfp_rx_min: Number($("tpl-server-sfp")?.value || -20) },
        switch: { cpu_warn: Number($("tpl-switch-cpu")?.value)||80, mem_warn: Number($("tpl-switch-mem")?.value)||80 },
        router: { cpu_warn: Number($("tpl-router-cpu")?.value)||80, mem_warn: Number($("tpl-router-mem")?.value)||80 },
        ap:     { cpu_warn: Number($("tpl-ap-cpu")?.value)||75, mem_warn: Number($("tpl-ap-mem")?.value)||75 }
      }
    },
    metrics: {
      enabled: $("m-enabled").checked,
      sample_seconds: Number($("m-seconds").value) || 60,
      keep_days: Number($("m-days").value) || 7,
      rollup_enabled: $("m-rollup").checked,
      rollup_keep_days: Number($("m-rollup-days").value) || 90
    },
    email: {
      enabled: $("e-enabled").checked,
      host: $("e-host").value.trim(),
      port: Number($("e-port").value) || 587,
      user: $("e-user").value.trim(),
      password: $("e-pass").value,
      from: $("e-from").value.trim(),
      to: $("e-to").value.split(/[,;\s]+/).map(x => x.trim()).filter(Boolean),
      tls: $("e-tls").checked,
      ssl: $("e-ssl").checked
    },
    webhook: {
      enabled: $("w-enabled").checked,
      url: $("w-url").value.trim(),
      slack_url: $("w-slack").value.trim(),
      teams_url: $("w-teams").value.trim(),
      secret: $("w-secret").value,
      clear_secret: $("w-clear-secret").checked,
      kinds: Array.from($("w-kinds").selectedOptions).map(o => o.value)
    }
  };
  const naRaw = $("notif-actions-json") ? $("notif-actions-json").value.trim() : "";
  if (naRaw) {
    try {
      const parsed = JSON.parse(naRaw);
      if (!Array.isArray(parsed)) throw new Error("Actions JSON must be an array");
      // if JSON is valid, prefer it (advanced override) but keep builder synced
      body.notification_actions = parsed;
      setNotifActionsData(parsed);
    } catch (e) {
      msg("notif-actions-msg", "JSON غير صالح: " + e.message, "bad");
      btn.disabled = false;
      return;
    }
  } else {
    body.notification_actions = Array.isArray(_notifActions) ? _notifActions : [];
    _syncNotifActionsJSON();
  }
  if (snmpCommunity) body.snmp.community = snmpCommunity;
  for (const [k, id] of Object.entries(NOTIF_IDS)) body.notifications[k] = $(id).checked;
  try {
    const r = await fetch("/api/settings", {
      method: "PUT",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body)
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.ok) throw new Error(j.error || ("HTTP " + r.status));
    msg("s-msg", j.message || "حُفظت الإعدادات.", j.restart_required ? "" : "ok");
    if (window.NabdI18n && body.monitor.language) NabdI18n.setLang(body.monitor.language);
    await load();
  } catch (e) {
    msg("s-msg", e.message || "تعذر حفظ الإعدادات", "bad");
  } finally {
    btn.disabled = false;
  }
}

async function tgTest(){
  msg("tg-msg", "جارٍ الإرسال…");
  try {
    const j = await postJSON("/api/telegram/test", {});
    const lines = (j.results || []).map(r => r.chat + ": " + (r.result === "ok" ? "وصلت ✓" : r.result));
    msg("tg-msg", "تم الإرسال — " + (lines.join(" · ") || "لا نتائج"), j.ok ? "ok" : "bad");
  } catch (e) {
    msg("tg-msg", e.message || "تعذر الإرسال — احفظ الإعدادات أولاً", "bad");
  }
}

async function tgChats(){
  msg("tg-msg", "جارٍ جلب المحادثات…");
  try {
    const token = $("s-token").value.trim();
    const j = await postJSON("/api/telegram/chats", token ? {token} : {});
    if (!j.chats || !j.chats.length){
      msg("tg-msg", "لا محادثات. أرسل رسالة للبوت من تيليجرام أولاً ثم أعد المحاولة.", "bad");
      return;
    }
    $("s-chats").value = j.chats.map(c => c.id).join(", ");
    msg("tg-msg", "وُجدت: " + j.chats.map(c => (c.title ? c.title + " (" + c.id + ")" : c.id)).join(" · "), "ok");
  } catch (e) {
    msg("tg-msg", e.message || "تعذر جلب المحادثات", "bad");
  }
}

/* ---------------- فحص الشبكة ---------------- */
function openNetwork(){
  msg("scan-msg", "");
  $("network").showModal();
  refreshScan();
}
function renderPortsInline(ports){
  if (!ports || !ports.length) return "—";
  return ports.map(p => typeof p === "object" ? (p.port + (p.service ? " " + p.service : "")) : p).join("، ");
}
function renderScan(){
  const tb = $("scan-tbody");
  const frag = document.createDocumentFragment();
  const onlyNew = $("scan-new-only") && $("scan-new-only").checked;
  const rows = (state.scanResults || []).filter(r => !onlyNew || !r.known);
  for (const r of rows){
    const tr = document.createElement("tr");
    const c0 = document.createElement("td");
    if (!r.known){
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.className = "scan-check";
      cb.value = r.ip;
      c0.appendChild(cb);
    }
    tr.appendChild(c0);
    tr.appendChild(td(r.ip));
    tr.appendChild(td(r.name || "—", "name"));
    tr.appendChild(td(r.kind || "—"));
    const mac = [r.mac || "", r.vendor || r.reason || ""].filter(Boolean).join(" · ");
    tr.appendChild(td(mac || "—", "ports"));
    tr.appendChild(td(r.group || "—"));
    const rt = fmtRtt(r.rtt);
    tr.appendChild(td(rt.t, rt.c));
    tr.appendChild(td(renderPortsInline(r.ports), "ports"));
    const st = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = "pill " + (r.known ? "st-up" : "st-unknown");
    pill.textContent = r.known ? "مراقَب" : "جديد غير مضاف";
    st.appendChild(pill);
    tr.appendChild(st);
    frag.appendChild(tr);
  }
  tb.replaceChildren(frag);
  $("scan-all").checked = false;
}
function renderScanState(j){
  const total = j.total || 0, done = j.done || 0;
  const pct = total ? Math.min(100, Math.round(done * 100 / total)) : 0;
  $("scan-fill").style.width = pct + "%";
  const parts = [];
  if (j.running) parts.push("جارٍ الفحص… " + done + "/" + total + " (" + pct + "%)");
  else if (j.finished) parts.push("انتهى الفحص");
  if (j.subnets && j.subnets.length) parts.push("النطاقات: " + j.subnets.join("، "));
  if (j.alive) parts.push("استجاب: " + j.alive);
  $("scan-status").textContent = parts.join(" · ");
  const news = (state.scanResults || []).filter(r => !r.known).length;
  const shown = (state.scanResults || []).length;
  $("scan-summary").textContent = shown
    ? ("النتائج: " + shown + " جهاز ظاهر · أجهزة مكتشفة غير مضافة: " + news + " — حدّد الأجهزة ثم اضغط «إضافة المحدد للمراقبة».")
    : (j.running ? "جارٍ الفحص…" : "لم يبدأ الفحص بعد. أدخل نطاقاً مثل 172.25.10.0/24 من الإعدادات ثم ابدأ الفحص.");
  if (j.error) msg("scan-msg", j.error, "bad");
}
async function refreshScan(){
  try {
    const r = await fetch("/api/scan/status", {cache: "no-store"});
    const j = await r.json();
    if (Array.isArray(j.results)) state.scanResults = j.results;
    renderScan();
    renderScanState(j);
    clearTimeout(state.scanTimer);
    if (j.running) state.scanTimer = setTimeout(refreshScan, 1500);
  } catch (e) {
    msg("scan-msg", "تعذر جلب حالة الفحص", "bad");
  }
}
async function startScan(){
  msg("scan-msg", "");
  try {
    const j = await postJSON("/api/scan/start", {});
    msg("scan-msg", j.message || "بدأ الفحص", "ok");
    state.scanResults = [];
    refreshScan();
  } catch (e) {
    msg("scan-msg", e.message || "تعذر بدء الفحص", "bad");
  }
}
async function scanAdd(all){
  const ips = Array.from(document.querySelectorAll(".scan-check:checked")).map(x => x.value);
  if (!all && !ips.length){ msg("scan-msg", "حدّد أجهزة أولاً، أو استخدم «إضافة كل الجديد».", "bad"); return; }
  msg("scan-msg", "جارٍ الإضافة…");
  try {
    const j = await postJSON("/api/scan/add", all ? {all: true} : {ips});
    msg("scan-msg", "أُضيف " + (j.added || []).length + " جهاز" +
      ((j.skipped || 0) ? " · تُخطّي " + j.skipped : ""), "ok");
    await load();
    refreshScan();
  } catch (e) {
    msg("scan-msg", e.message || "تعذر إضافة الأجهزة", "bad");
  }
}
async function discoverNow(){
  msg("scan-msg", "جارٍ الاكتشاف من الراوتر… قد يستغرق بعض الوقت.");
  const btn = $("scan-discover");
  btn.disabled = true;
  try {
    const j = await postJSON("/api/discover", {});
    const newOnes = j.new || [];
    msg("scan-msg", newOnes.length ? ("اكتُشف وأُضيف: " + newOnes.map(x => x.name + " (" + x.ip + ")").join("، ")) : "لا أجهزة جديدة من الراوتر.", "ok");
    await load();
  } catch (e) {
    msg("scan-msg", e.message || "تعذر الاكتشاف", "bad");
  } finally {
    btn.disabled = false;
  }
}

/* ---------------- عرض SNMP داخل تفاصيل الجهاز ---------------- */
const WIFI_KIND = {client:"عميل", ap:"نقطة وصول", radio:"راديو"};
function mk(tag, cls, text){
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}
function cardIcon(label){
  const s = String(label || "");
  if (/سقوط|متوقف|تالفة|انقطاع/.test(s)) return "▲";
  if (/عودة|يعمل|سليمة|متصل|نشط/.test(s)) return "●";
  if (/تحذير|منافذ|قياس|حجم|أحداث|نسخ|توفر/.test(s)) return "◆";
  return "◈";
}
function snmpTable(headers, rows){
  const wrap = mk("div");
  const table = mk("table", "snmp-table");
  const thead = document.createElement("thead");
  const hr = document.createElement("tr");
  for (const h of headers) hr.appendChild(mk("th", "", h));
  thead.appendChild(hr);
  const tbody = document.createElement("tbody");
  for (const row of rows){
    const tr = document.createElement("tr");
    for (const cell of row){
      const val = (cell && typeof cell === "object") ? cell : {t: cell};
      const tdEl = mk("td", val.c || "", val.t == null ? "—" : String(val.t));
      if (val.title) tdEl.title = val.title;
      tr.appendChild(tdEl);
    }
    tbody.appendChild(tr);
  }
  table.append(thead, tbody);
  wrap.appendChild(table);
  return wrap;
}
function metricCard(label, value, sub, barPct, barClass){
  const box = mk("div", "metric");
  box.appendChild(mk("span", "k", label));
  box.appendChild(mk("b", "", value == null ? "—" : String(value)));
  if (sub) box.appendChild(mk("small", "", " " + sub));
  if (barPct != null && isFinite(barPct)){
    const bar = mk("div", "progress");
    const fill = document.createElement("i");
    fill.style.width = Math.max(0, Math.min(100, barPct)) + "%";
    if (barClass) fill.className = barClass;
    bar.appendChild(fill);
    box.appendChild(bar);
  }
  return box;
}
function svgNode(name, attrs){
  const e = document.createElementNS("http://www.w3.org/2000/svg", name);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  return e;
}
function drawTrafficChart(history){
  const box = mk("div");
  const points = (history || []).filter(p => Array.isArray(p) && p.length >= 3);
  if (points.length < 2){
    box.appendChild(mk("div", "hint", "لا توجد نقاط كافية بعد — ستظهر الحركة بعد استعلامين متتاليين."));
    return box;
  }
  const W = 680, H = 230, L = 62, R = 12, T = 14, B = 28;
  const max = Math.max(1, ...points.map(p => Math.max(Number(p[1]) || 0, Number(p[2]) || 0)));
  const x = i => L + i * (W - L - R) / Math.max(1, points.length - 1);
  const y = v => T + (1 - (Number(v) || 0) / max) * (H - T - B);
  const svg = svgNode("svg", {viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img",
    "aria-label": "رسم حركة البيانات الداخلة والخارجة"});
  for (let i = 0; i <= 4; i++){
    const gy = T + i * (H - T - B) / 4;
    svg.appendChild(svgNode("line", {x1: L, y1: gy, x2: W - R, y2: gy,
      stroke: "var(--line)", "stroke-width": 1}));
    const label = svgNode("text", {x: L - 8, y: gy + 4, fill: "var(--mut)",
      "font-size": 11, "text-anchor": "end"});
    label.textContent = fmtBps(Math.round(max * (1 - i / 4)));
    svg.appendChild(label);
  }
  const mkPath = (key, color, fill) => {
    const pts = points.map((p, i) => `${x(i).toFixed(1)},${y(p[key]).toFixed(1)}`);
    if (fill){
      const area = `M ${L},${H - B} L ${pts.join(" L ")} L ${x(points.length - 1)},${H - B} Z`;
      svg.appendChild(svgNode("path", {d: area, fill: color, "fill-opacity": ".12", stroke: "none"}));
    }
    svg.appendChild(svgNode("polyline", {points: pts.join(" "), fill: "none",
      stroke: color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round"}));
    const last = points[points.length - 1];
    svg.appendChild(svgNode("circle", {cx: x(points.length - 1), cy: y(last[key]),
      r: 3, fill: color}));
  };
  mkPath(1, "var(--ok)", true);
  mkPath(2, "var(--info)", true);
  const t0 = new Date(points[0][0] * 1000).toLocaleTimeString((window.NabdI18n?NabdI18n.locale():"ar-SY"),
    {hour: "2-digit", minute: "2-digit"});
  const t1 = new Date(points[points.length - 1][0] * 1000).toLocaleTimeString((window.NabdI18n?NabdI18n.locale():"ar-SY"),
    {hour: "2-digit", minute: "2-digit"});
  const l0 = svgNode("text", {x: L, y: H - 8, fill: "var(--mut)", "font-size": 11});
  l0.textContent = t0;
  const l1 = svgNode("text", {x: W - R, y: H - 8, fill: "var(--mut)",
    "font-size": 11, "text-anchor": "end"});
  l1.textContent = t1;
  svg.append(l0, l1);
  box.appendChild(svg);
  const legend = mk("div", "legend");
  const inL = mk("span"); inL.innerHTML = '<i class="dot-ok"></i>دخول';
  const outL = mk("span"); outL.innerHTML = '<i class="dot-info"></i>خروج';
  legend.append(inL, outL);
  box.appendChild(legend);
  return box;
}
function renderSnmpPane(){
  const pane = $("det-pane");
  pane.replaceChildren();
  document.querySelectorAll("#det-tabs button").forEach(b => {
    b.classList.toggle("active", b.dataset.tab === state.detailTab);
  });
  const s = state.detailSnmp;
  const tab = state.detailTab;
  if (tab === "traffic"){
    renderTrafficPane(pane, s || {});
    return;
  }
  if (tab === "sensors"){
    renderSensorPane(pane);
    return;
  }
  if (!s){
    pane.appendChild(mk("span", "hint", "لا توجد بيانات SNMP بعد. اضغط «استعلام SNMP الآن»."));
    return;
  }
  if (!s.ok){
    const err = mk("div", "msg bad", "SNMP: " + (s.error || "لا استجابة"));
    pane.appendChild(err);
    if (!(s.interfaces && s.interfaces.length) && !(s.sfp && s.sfp.length)) return;
  }
  if (tab === "system"){
    const sys = s.sys || {}, mem = s.mem || {}, lim = s.limits || {};
    const cpuWarn = lim.cpu_warn || 85, memWarn = lim.mem_warn || 85;
    const grid = mk("div", "metrics");
    grid.append(
      metricCard("المعالج (CPU)", s.cpu == null ? "—" : Math.round(s.cpu) + "%",
        s.cpu == null ? "غير متاح" : (s.cpu >= cpuWarn ? "مرتفع" : "طبيعي")),
      metricCard("الذاكرة", mem.pct == null ? "—" : mem.pct + "%",
        mem.total ? fmtBytes(mem.used) + " من " + fmtBytes(mem.total) : "غير متاحة",
        mem.pct, mem.pct >= memWarn ? "bad" : (mem.pct >= memWarn * 0.88 ? "mid" : "")),
      metricCard("التأخير", s.rtt == null ? "—" : Math.round(s.rtt) + " ms",
        "الحد " + Math.round(lim.rtt_warn || 200) + " ms"),
      metricCard("الحرارة", s.temp == null ? "—" : Math.round(s.temp) + "°",
        s.temp >= 70 ? "مرتفعة" : "طبيعية"),
      metricCard("مدة التشغيل", sys.uptime_seconds ? fmtDur(sys.uptime_seconds) : "—", "منذ آخر إقلاع"),
      metricCard("المنافذ", (s.summary && s.summary.ports_up != null ? s.summary.ports_up + "/" + s.summary.ports : "—"),
        "منفذ يعمل"),
      metricCard("الحركة الآن", fmtBps((s.total || {}).in_bps || 0),
        "دخول · " + fmtBps((s.total || {}).out_bps || 0) + " خروج"),
      metricCard("اللاسلكي", (s.wifi || []).length, "جهاز/راديو"),
      metricCard("SFP", (s.sfp || []).length, "منفذ ضوئي")
    );
    pane.appendChild(grid);
    const rows = [
      ["النظام", sys.descr || "—"],
      ["اسم النظام", sys.name || "—"],
      ["الشركة/النوع", s.vendor || "—"],
      ["Object ID", sys.objectid || "—"],
      ["الموقع", sys.location || "—"],
      ["جهة الاتصال", sys.contact || "—"],
      ["آخر استعلام", s.at ? new Date(s.at * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : "—"],
    ];
    pane.appendChild(snmpTable(["الحقل", "القيمة"], rows));
  } else if (tab === "ports"){
    const items = s.interfaces || [];
    if (!items.length) pane.appendChild(mk("div", "hint", "لا توجد واجهات IF-MIB — قد يكون SNMP مغلقاً أو الجهاز لا يدعم الجدول."));
    else {
      const hidden = $("det-port-filter");
      const filter = hidden ? hidden.value : "all";
      const filtered = items.filter(r => {
        const up = r.oper === 1;
        const disabled = r.admin === 2;
        if (filter === "up") return up && !disabled;
        if (filter === "down") return !up && !disabled;
        if (filter === "disabled") return disabled;
        return true;
      });
      const bar = mk("div", "rowline");
      bar.style.cssText = "gap:6px;margin-bottom:8px;flex-wrap:wrap;align-items:center";
      for (const [k,label] of [["all","الكل"],["up","يعمل"],["down","متوقف"],["disabled","معطّل"]]){
        const b = mk("button", filter===k?"btn mini active":"btn mini", label);
        b.type="button";
        b.addEventListener("click", ()=>{ if(hidden){hidden.value=k;} renderSnmpPane(); });
        bar.appendChild(b);
      }
      const inp = mk("input","",""); inp.type="hidden"; inp.id="det-port-filter"; inp.value=filter;
      pane.appendChild(bar);
      pane.appendChild(inp);
      const rows = filtered.map(r => {
        const up = r.oper === 1;
        const st = {t: up ? "يعمل" : (r.admin === 2 ? "معطّل" : "متوقف"), c: up ? "sig-good" : "sig-bad"};
        return [
          {t: r.name, title: r.alias || r.descr || ""},
          st,
          (r.speed || 0) ? String(r.speed) + " Mbps" : "—",
          fmtBps(r.in_bps),
          fmtBps(r.out_bps),
          fmtBytes(r.in_octets),
          fmtBytes(r.out_octets),
          (r.in_errors || 0) + " / " + (r.out_errors || 0),
          (r.in_discards || 0) + " / " + (r.out_discards || 0),
          r.alias || r.descr || "—"
        ];
      });
      pane.appendChild(snmpTable(["المنفذ", "الحالة", "السرعة", "دخول", "خروج",
        "بايتات داخلة", "بايتات خارجة", "أخطاء دخ/خر", "مهمَل دخ/خر", "الوصف"], rows));
    }
  } else if (tab === "counters"){
    const items = s.interfaces || [];
    if (!items.length) pane.appendChild(mk("div", "hint", "لا توجد واجهات IF-MIB — قد يكون SNMP مغلقاً أو الجهاز لا يدعم الجدول."));
    else {
      const rows = items.map(r => {
        const up = r.oper === 1;
        const st = {t: up ? "يعمل" : (r.admin === 2 ? "معطّل" : "متوقف"), c: up ? "sig-good" : "sig-bad"};
        const n = (v) => (v == null ? "—" : String(v));
        const nz = (v) => { const x = Number(v||0); return {t: String(x), c: x>0?"sig-bad":""}; };
        const pps = (v) => (v == null ? "—" : (Number(v).toFixed(2) + " pps"));
        return [
          {t: r.name, title: r.alias || r.descr || ""},
          st,
          fmtBps(r.in_bps), fmtBps(r.out_bps),
          pps(r.in_pps), pps(r.out_pps),
          fmtBytes(r.in_octets), fmtBytes(r.out_octets),
          n(r.in_pkts), n(r.out_pkts),
          n(r.in_ucast_pkts), n(r.out_ucast_pkts),
          n(r.in_bcast_pkts), n(r.out_bcast_pkts),
          n(r.in_mcast_pkts), n(r.out_mcast_pkts),
          n(r.tx_qlen),
          n(r.rx_pauses), nz(r.rx_mac_errors), nz(r.rx_fcs_errors), nz(r.rx_jabbers), nz(r.rx_runts), nz(r.rx_fragments), n(r.rx_overruns),
          n(r.tx_pauses), n(r.tx_underruns), nz(r.tx_collisions), nz(r.tx_multi_collisions), nz(r.tx_excessive_collisions), nz(r.tx_late_collisions), n(r.tx_deferred), n(r.reset_errors),
        ];
      });
      pane.appendChild(snmpTable([
        "المنفذ","الحالة",
        "Rx Rate","Tx Rate","Rx Packet Rate","Tx Packet Rate",
        "Rx Bytes","Tx Bytes","Rx Total Packets","Tx Total Packets",
        "Rx Unicasts","Tx Unicasts","Rx Broadcasts","Tx Broadcasts","Rx Multicasts","Tx Multicasts",
        "Tx Queue",
        "Rx Pauses","Rx MAC Errors","Rx FCS Errors","Rx Jabber","Rx Runts","Rx Fragments","Rx Overruns",
        "Tx Pauses","Tx Underruns","Tx Collisions","Tx Multiple Collisions","Tx Excessive Collisions","Tx Late Collisions","Tx Deferred","Reset Errors"
      ], rows));
      pane.appendChild(mk("div","hint","ملاحظة: العدادات تُقرأ عبر SNMP (IF-MIB/IFX-MIB + EtherLike/RMON عند توفرها). بعض السويتشات لا تدعم Unicast/Broadcast/Multicast أو Queue أو بعض عدادات الأخطاء؛ تظهر كـ — أو 0 حسب دعم الجهاز."));
    }
  } else if (tab === "sfp"){
    const items = s.sfp || [];
    if (!items.length) pane.appendChild(mk("div", "hint", "لا توجد بيانات SFP. هذه الميزة تُقرأ تلقائياً من MikroTik (mtxrOpticalTable)."));
    else {
      const rows = items.map(r => {
        const rxCls = r.rx == null ? "" : (r.rx <= -20 ? "sig-bad" : (r.rx <= -15 ? "sig-mid" : "sig-good"));
        return [
          {t: r.name, title: r.vendor || ""},
          {t: r.rx == null ? "—" : r.rx + " dBm", c: rxCls},
          r.tx == null ? "—" : r.tx + " dBm",
          r.temp == null ? "—" : r.temp + "°",
          r.voltage == null ? "—" : r.voltage + " V",
          r.bias == null ? "—" : r.bias + " mA",
          r.wavelength ? r.wavelength + " nm" : "—",
          r.rx_loss ? "فقد استقبال" : (r.tx_fault ? "خطأ إرسال" : "سليم"),
          r.serial || r.vendor || "—"
        ];
      });
      pane.appendChild(snmpTable(["المنفذ", "استقبال Rx", "إرسال Tx", "الحرارة",
        "الجهد", "التيار", "الطول الموجي", "الحالة", "الماركة/التسلسل"], rows));
    }
  } else if (tab === "wifi"){
    const items = s.wifi || [];
    if (!items.length) pane.appendChild(mk("div", "hint", "لا يوجد عملاء أو راديوهات لاسلكية في SNMP لهذا الجهاز."));
    else {
      const rows = items.map(r => [
        WIFI_KIND[r.kind] || r.kind || "—",
        {t: r.ssid || r.name || "—", title: r.mac || ""},
        {t: r.signal == null ? "—" : r.signal + " dBm", c: sigClass(r.signal)},
        r.noise == null ? "—" : r.noise + " dBm",
        r.snr == null ? "—" : r.snr + " dB",
        r.tx_rate == null ? "—" : r.tx_rate + " Mbps",
        r.rx_rate == null ? "—" : r.rx_rate + " Mbps",
        r.ccq == null ? "—" : r.ccq + "%",
        r.freq ? (r.freq + " MHz") : (r.band || "—"),
        r.ip || "—",
        r.uptime ? fmtDur(r.uptime) : "—"
      ]);
      pane.appendChild(snmpTable(["النوع", "الاسم/SSID", "الإشارة", "الضجيج", "SNR",
        "إرسال", "استقبال", "CCQ", "التردد", "IP", "المدة"], rows));
    }
  }
}
function renderTrafficPane(pane, s){
  const total = s.total || {};
    const grid = mk("div", "metrics");
    grid.append(
      metricCard("الحركة الداخلة", fmtBps(total.in_bps || 0), "الآن"),
      metricCard("الحركة الخارجة", fmtBps(total.out_bps || 0), "الآن"),
      metricCard("نقاط الرسم", (s.history || []).length, "نقطة في الذاكرة")
    );
    pane.appendChild(grid);
    pane.appendChild(drawTrafficChart(s.history));
    const hist = mk("div", "sect");
    hist.appendChild(mk("h4", "", "السجل التاريخي (قاعدة البيانات)"));
    const bar = mk("div", "rangebar");
    for (const [key, label] of [["1h", "ساعة"], ["6h", "6 ساعات"],
                                 ["24h", "24 ساعة"], ["7d", "7 أيام"], ["30d", "30 يوماً"]]){
      const b = mk("button", state.detailRange === key ? "active" : "", label);
      b.type = "button";
      b.dataset.hrange = key;
      b.addEventListener("click", () => { state.detailRange = key; loadDetailMetrics(); });
      bar.appendChild(b);
    }
    hist.appendChild(bar);
    const hbox = mk("div", "chart-split");
    hbox.id = "det-hchart";
    hbox.appendChild(mk("div", "hint", "جارٍ تحميل السجل…"));
    hist.appendChild(hbox);
    pane.appendChild(hist);
    loadDetailMetrics();
}
function drawHistoryChart(points, defs, title, opts){
  opts = opts || {};
  const comparePoints = Array.isArray(opts.comparePoints) ? opts.comparePoints : null;
  const wrap = mk("div");
  const head = mk("div","rowline");
  if (title) head.appendChild(mk("div", "hint", title));
  const invBtn = mk("button","btn ghost mini", state.chartInvertY ? "Y: مقلوب" : "Y: عادي");
  invBtn.type = "button";
  invBtn.addEventListener("click", () => { state.chartInvertY = !state.chartInvertY; loadDetailMetrics(); });
  head.appendChild(invBtn);
  wrap.appendChild(head);
  const rows = (points || []).filter(p => defs.some(d => p[d.idx] != null));
  if (rows.length < 2){
    wrap.appendChild(mk("div", "hint", "لا توجد نقاط كافية لهذا الرسم بعد."));
    return wrap;
  }
  const W = 680, H = 210, L = 66, R = 12, T = 12, B = 26;
  let max = 1, min = 0;
  for (const p of rows) for (const d of defs){
    const v = Number(p[d.idx]);
    if (isNaN(v)) continue;
    if (v > max) max = v;
    if (v < min) min = v;
  }
  if (max === min) { max += 1; min -= 1; }
  const vspan = max - min;
  const invert = !!state.chartInvertY;
  const x = i => L + i * (W - L - R) / Math.max(1, rows.length - 1);
  const y = v => T + ((invert ? ((Number(v) - min) / vspan) : (1 - (Number(v) - min) / vspan))) * (H - T - B);
  const svg = svgNode("svg", {viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img",
    "aria-label": title || "رسم بياني"});
  for (let i = 0; i <= 4; i++){
    const gy = T + i * (H - T - B) / 4;
    svg.appendChild(svgNode("line", {x1: L, y1: gy, x2: W - R, y2: gy,
      stroke: "var(--line)", "stroke-width": 1}));
    const lb = svgNode("text", {x: L - 8, y: gy + 4, fill: "var(--mut)",
      "font-size": 11, "text-anchor": "end"});
    const val = invert ? (min + vspan * (i / 4)) : (min + vspan * (1 - i / 4));
    lb.textContent = defs[0].fmt(Math.round(val));
    svg.appendChild(lb);
  }
  function drawSeries(seriesRows, d, dashed){
    let run = [];
    const flush = () => {
      if (run.length > 1){
        const attrs = {points: run.join(" "), fill: "none",
          stroke: d.color, "stroke-width": dashed?1.5:2, "stroke-linejoin": "round",
          "stroke-linecap": "round", opacity: dashed?"0.45":"1"};
        if (dashed) attrs["stroke-dasharray"] = "4 3";
        svg.appendChild(svgNode("polyline", attrs));
      } else if (run.length === 1){
        const [cx, cy] = run[0].split(",");
        svg.appendChild(svgNode("circle", {cx, cy, r: 2, fill: d.color, opacity: dashed?"0.45":"1"}));
      }
      run = [];
    };
    seriesRows.forEach((p, i) => {
      const v = p[d.idx];
      if (v == null){ flush(); return; }
      run.push(`${x(i).toFixed(1)},${y(v).toFixed(1)}`);
    });
    flush();
  }
  for (const d of defs){
    if (comparePoints && comparePoints.length) drawSeries(comparePoints, d, true);
    drawSeries(rows, d, false);
  }
  const span = rows[rows.length - 1][0] - rows[0][0];
  const tf = ts => new Date(ts * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"),
    span > 172800 ? {month: "2-digit", day: "2-digit"} : {hour: "2-digit", minute: "2-digit"});
  const l0 = svgNode("text", {x: L, y: H - 7, fill: "var(--mut)", "font-size": 11});
  l0.textContent = tf(rows[0][0]);
  const lm = svgNode("text", {x: W / 2, y: H - 7, fill: "var(--mut)",
    "font-size": 11, "text-anchor": "middle"});
  lm.textContent = tf(rows[Math.floor(rows.length / 2)][0]);
  const l1 = svgNode("text", {x: W - R, y: H - 7, fill: "var(--mut)",
    "font-size": 11, "text-anchor": "end"});
  l1.textContent = tf(rows[rows.length - 1][0]);
  svg.append(l0, lm, l1);
  wrap.appendChild(svg);
  const legend = mk("div", "legend");
  for (const d of defs){
    const s = mk("span");
    const dot = mk("i");
    dot.style.background = d.color;
    s.append(dot, document.createTextNode(String(d.label == null ? "" : d.label)));
    legend.appendChild(s);
  }
  wrap.appendChild(legend);
  return wrap;
}
async function loadDetailMetrics(){
  const name = state.detailName;
  const box = $("det-hchart");
  if (!name || !box) return;
  box.replaceChildren(mk("div", "hint", "جارٍ تحميل السجل…"));
  try {
    const r = await fetch("/api/metrics/" + encodeURIComponent(name) +
      "?range=" + encodeURIComponent(state.detailRange), {cache: "no-store"});
    const j = await r.json();
    if (state.detailName !== name || !$("det-hchart")) return;
    state.detailMetrics = j;
    const box2 = $("det-hchart");
    box2.replaceChildren();
    const ptsAll = j.series || [];
    if (!ptsAll.length){
      box2.appendChild(mk("div", "hint",
        "لا توجد قياسات محفوظة لهذه المدة بعد. يُحفظ سجل جديد كل " +
        (j.step || 60) + " ثانية تقريباً."));
      return;
    }
    const sum = j.summary || {};
    const g = mk("div", "metrics");
    g.append(
      metricCard("التوفر", sum.pct == null ? "—" : sum.pct + "%", (sum.up || 0) + " من " + (sum.samples || 0) + " عينة"),
      metricCard("متوسط التأخير", sum.avg_rtt == null ? "—" : Math.round(sum.avg_rtt) + " ms", "خلال المدة"),
      metricCard("متوسط CPU", sum.avg_cpu == null ? "—" : sum.avg_cpu + "%", "حسب SNMP"),
      metricCard("متوسط الذاكرة", sum.avg_mem == null ? "—" : sum.avg_mem + "%", "حسب SNMP"),
      metricCard("ذروة الدخول", fmtBps(sum.peak_in || 0), "أعلى قيمة"),
      metricCard("ذروة الخروج", fmtBps(sum.peak_out || 0), "أعلى قيمة")
    );
    box2.appendChild(g);

    state.chartZoom = state.chartZoom || 1; // 1=all,2=last half,4=last quarter
    state.chartCompare = !!state.chartCompare;
    state.chartMetrics = state.chartMetrics || {perf:{rtt:true,cpu:true,mem:true}, traffic:{in:true,out:true}};

    const controls = mk("div","rowline");
    controls.style.gap="8px"; controls.style.flexWrap="wrap"; controls.style.margin="8px 0";
    const rangeLabel = mk("span","pill st-unknown", "النطاق: " + (state.detailRange||"24h") + " · نقاط: " + ptsAll.length);
    controls.appendChild(rangeLabel);

    const zoomBox = mk("div","rowline"); zoomBox.style.gap="6px";
    zoomBox.appendChild(mk("span","sub","Zoom:"));
    [["1x",1],["2x",2],["4x",4]].forEach(([label,z])=>{
      const b=mk("button","btn ghost mini"+(state.chartZoom===z?" active":""), label);
      b.type="button"; b.addEventListener("click",()=>{ state.chartZoom=z; loadDetailMetrics(); });
      zoomBox.appendChild(b);
    });
    controls.appendChild(zoomBox);

    const cmp = mk("label","checks"); cmp.style.margin="0";
    const cbCmp=document.createElement("input"); cbCmp.type="checkbox"; cbCmp.checked=state.chartCompare;
    cbCmp.addEventListener("change",()=>{ state.chartCompare=cbCmp.checked; loadDetailMetrics(); });
    cmp.append(cbCmp, document.createTextNode("مقارنة بالفترة السابقة"));
    controls.appendChild(cmp);

    const perfSel = mk("div","rowline"); perfSel.style.gap="8px"; perfSel.style.flexWrap="wrap";
    perfSel.appendChild(mk("span","sub","الأداء:"));
    [["rtt","التأخير"],["cpu","CPU"],["mem","RAM"]].forEach(([k,label])=>{
      const lab=mk("label","checks"); lab.style.margin="0";
      const cb=document.createElement("input"); cb.type="checkbox"; cb.checked=state.chartMetrics.perf[k]!==false;
      cb.addEventListener("change",()=>{ state.chartMetrics.perf[k]=cb.checked; loadDetailMetrics(); });
      lab.append(cb, document.createTextNode(label)); perfSel.appendChild(lab);
    });
    const trafSel = mk("div","rowline"); trafSel.style.gap="8px"; trafSel.style.flexWrap="wrap";
    trafSel.appendChild(mk("span","sub","الحركة:"));
    [["in","دخول"],["out","خروج"]].forEach(([k,label])=>{
      const lab=mk("label","checks"); lab.style.margin="0";
      const cb=document.createElement("input"); cb.type="checkbox"; cb.checked=state.chartMetrics.traffic[k]!==false;
      cb.addEventListener("change",()=>{ state.chartMetrics.traffic[k]=cb.checked; loadDetailMetrics(); });
      lab.append(cb, document.createTextNode(label)); trafSel.appendChild(lab);
    });
    controls.append(perfSel, trafSel);
    box2.appendChild(controls);

    const z = Math.max(1, Number(state.chartZoom)||1);
    const take = Math.max(10, Math.floor(ptsAll.length / z));
    const pts = ptsAll.slice(Math.max(0, ptsAll.length - take));
    // comparison: previous window of same size (if available)
    let cmpPts = null;
    if (state.chartCompare && ptsAll.length >= take*2) {
      const prev = ptsAll.slice(Math.max(0, ptsAll.length - take*2), Math.max(0, ptsAll.length - take));
      const shift = pts.length ? (pts[0][0] - (prev[0]?.[0] || pts[0][0])) : 0;
      cmpPts = prev.map(p => { const n=p.slice(); n[0] = (n[0]||0) + shift; return n; });
    } else if (state.chartCompare) {
      box2.appendChild(mk("div","hint","لا توجد بيانات كافية لمقارنة الفترة السابقة."));
    }

    const perfDefsAll = [
      {key:"rtt", idx: 1, label: "التأخير (ms)", color: "var(--warn)", fmt: v => Math.round(v) + " ms"},
      {key:"cpu", idx: 2, label: "CPU %", color: "var(--bad)", fmt: v => Math.round(v) + "%"},
      {key:"mem", idx: 3, label: "الذاكرة %", color: "var(--violet)", fmt: v => Math.round(v) + "%"}
    ];
    const trafDefsAll = [
      {key:"in", idx: 4, label: "دخول", color: "var(--ok)", fmt: fmtBps},
      {key:"out", idx: 5, label: "خروج", color: "var(--info)", fmt: fmtBps}
    ];
    const perfDefs = perfDefsAll.filter(d=>state.chartMetrics.perf[d.key]!==false);
    const trafDefs = trafDefsAll.filter(d=>state.chartMetrics.traffic[d.key]!==false);

    const split = mk("div", "chart-split");
    split.appendChild(drawHistoryChart(pts, perfDefs.length?perfDefs:[perfDefsAll[0]], "الأداء" + (cmpPts?" (خط متقطع = الفترة السابقة)":"")) || mk("div"));
    // overlay compare for performance by drawing another chart? easier: merge compare points as dashed series
    // We'll draw compare by temporarily appending dashed defs if compare enabled.
    split.replaceChildren();
    split.appendChild(drawHistoryChart(pts, perfDefs.length?perfDefs:[perfDefsAll[0]], "الأداء" + (cmpPts?" (خط متقطع = الفترة السابقة)":""), {comparePoints: cmpPts}));
    split.appendChild(drawHistoryChart(pts, trafDefs.length?trafDefs:[trafDefsAll[0]], "الحركة" + (cmpPts?" (خط متقطع = الفترة السابقة)":""), {comparePoints: cmpPts}));
    box2.appendChild(split);
    box2.appendChild(mk("div", "hint", "المصدر: قياسات محفوظة في nabd.db · " + pts.length + " / " + (j.series || []).length + " نقطة معروضة"));
  } catch (e) {
    const b = $("det-hchart");
    if (b) b.replaceChildren(mk("div", "msg bad", "تعذر جلب السجل التاريخي"));
  }
}
async function loadSensorDetail(name){
  if (!name || state.sensorBusy) return;
  state.sensorBusy = true;
  const box = $("det-sensor-box");
  if (box) box.replaceChildren(mk("div", "hint", "جارٍ تحميل المستشعرات…"));
  try {
    const r = await fetch("/api/snmp/sensors/" + encodeURIComponent(name) +
      "?range=" + encodeURIComponent(state.sensorRange), {cache: "no-store"});
    if (!r.ok) throw new Error("HTTP " + r.status);
    const j = await r.json();
    if (state.detailName !== name || state.detailTab !== "sensors") return;
    state.sensorDetail = j;
    renderSensorPane();
  } catch (e) {
    const b = $("det-sensor-box");
    if (b) b.replaceChildren(mk("div", "msg bad", "تعذر جلب المستشعرات: " + e.message));
  } finally { state.sensorBusy = false; }
}
function renderSensorPane(pane){
  pane = pane || $("det-pane");
  pane.replaceChildren();
  const bar = mk("div", "rangebar");
  for (const [key, label] of [["1h", "ساعة"], ["6h", "6 ساعات"],
                              ["24h", "24 ساعة"], ["7d", "7 أيام"], ["30d", "30 يوماً"]]){
    const b = mk("button", state.sensorRange === key ? "active" : "", label);
    b.type = "button";
    b.addEventListener("click", () => {
      state.sensorRange = key;
      state.sensorDetail = null;
      renderSensorPane();
    });
    bar.appendChild(b);
  }
  pane.appendChild(bar);
  const box = mk("div");
  box.id = "det-sensor-box";
  pane.appendChild(box);
  const j = state.sensorDetail;
  if (!j){
    box.appendChild(mk("div", "hint", "جارٍ تحميل المستشعرات…"));
    loadSensorDetail(state.detailName);
    return;
  }
  const defs = j.sensors || [];
  if (!defs.length){
    box.appendChild(mk("div", "hint",
      "لا توجد مستشعرات مخصصة لهذا الجهاز. أضفها من زر «تعديل» في قائمة الأجهزة."));
    return;
  }
  const grid = mk("div", "metrics");
  for (const s of defs){
    const card = mk("div", "metric");
    card.appendChild(mk("span", "k", s.name));
    const value = s.value == null ? "—" : s.value + (s.unit || "");
    card.appendChild(mk("b", "", value));
    card.appendChild(mk("span", "sensor-state " + (s.state || "unknown"),
      s.state === "ok" ? "طبيعي" : s.state === "warning" ? "تحذير" :
      s.state === "critical" ? "خطر" : "غير معروف"));
    card.appendChild(mk("small", "", " OID: " + s.oid));
    grid.appendChild(card);
  }
  box.appendChild(grid);
  const charts = mk("div", "chart-split");
  for (const s of defs){
    if ((s.history || []).length < 2) continue;
    charts.appendChild(drawHistoryChart(
      s.history.map(p => [p[0], p[1]]),
      [{idx: 1, label: s.name, color: "var(--violet)",
        fmt: v => v + (s.unit || "")}],
      "سجل " + s.name));
  }
  if (charts.children.length) box.appendChild(charts);
  box.appendChild(mk("div", "hint",
    "القياسات محفوظة في قاعدة البيانات ·خطوة التجميع " + (j.step || 60) + " ثانية"));
}
function setDetailTab(tab){
  state.detailTab = tab;
  renderSnmpPane();
}
function setSnmpHint(text, kind){
  const el = $("det-snmp-hint");
  el.textContent = text || "";
  el.className = "hint" + (kind ? " " + kind : "");
}
async function loadSnmpDetail(name, force){
  if (!name || state.detailSnmpBusy) return;
  state.detailSnmpBusy = true;
  setSnmpHint(force ? "جارٍ الاستعلام عبر SNMP…" : "جارٍ التحديث…");
  try {
    if (force){
      const r = await postJSON("/api/snmp/poll", {name});
      if (!r.ok) throw new Error(r.error || "لا استجابة SNMP");
    }
    const res = await fetch("/api/snmp/device/" + encodeURIComponent(name), {cache: "no-store"});
    if (res.status === 404){
      state.detailSnmp = null;
      state.detailSnmpAt = Date.now();
      renderSnmpPane();
      setSnmpHint("لم يُستعلم هذا الجهاز بعد.");
      return;
    }
    if (!res.ok) throw new Error("HTTP " + res.status);
    state.detailSnmp = await res.json();
    if (state.detailSnmp.pending || state.detailSnmp.error_code === "no_data"){
      state.detailSnmp = null;
      state.detailSnmpAt = Date.now();
      renderSnmpPane();
      setSnmpHint("لم يُستعلم هذا الجهاز بعد.");
      return;
    }
    state.detailSnmpAt = Date.now();
    renderSnmpPane();
    $("det-snmp-at").textContent = state.detailSnmp.at
      ? "· آخر استعلام " + new Date(state.detailSnmp.at * 1000).toLocaleTimeString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : "";
    setSnmpHint(state.detailSnmp.ok ? "" : ("تعذر: " + (state.detailSnmp.error || "لا استجابة")));
  } catch (e){
    setSnmpHint(e.message || "تعذر جلب بيانات SNMP", "bad");
  } finally {
    state.detailSnmpBusy = false;
  }
}
function renderPorts(el, ports, at){
  el.replaceChildren();
  if (!ports || !ports.length){
    const s = document.createElement("span");
    s.className = "hint";
    s.textContent = "لا منافذ مفتوحة من القائمة المفحوصة.";
    el.appendChild(s);
    return;
  }
  for (const p of ports){
    const row = document.createElement("span");
    row.className = "port";
    row.textContent = typeof p === "object" ? (p.port + (p.service ? " · " + p.service : "")) : String(p);
    el.appendChild(row);
  }
  if (at){
    const s = document.createElement("span");
    s.className = "hint";
    s.textContent = "فُحص " + new Date(at * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"));
    el.appendChild(s);
  }
}
function openDetail(name){
  const d = ((state.data && state.data.devices) || []).find(x => x.name === name);
  if (!d) return;
  stopPathDiagPoll();
  state.pathDiagJob = null;
  state.detailName = name;
  msg("det-msg", "");
  const pb=$("pathdiag-box"); if(pb) pb.hidden=true;
  const pbody=$("pathdiag-body"); if(pbody){ pbody.replaceChildren(); const tr=document.createElement('tr'); const td=document.createElement('td'); td.colSpan=9; td.className='hint'; td.textContent='لم يبدأ الفحص بعد.'; tr.appendChild(td); pbody.appendChild(tr);} 
  const pmsg=$("pathdiag-msg"); if(pmsg){ pmsg.hidden=true; pmsg.textContent=''; pmsg.className='msg'; }
  const psub=$("pathdiag-sub"); if(psub) psub.textContent='—';
  const vb=$("voice-box"); if(vb) vb.hidden=true;
  const vm=$("voice-msg"); if(vm){vm.hidden=true;vm.textContent='';vm.className='msg';}
  const vg=$("voice-grid"); if(vg) vg.replaceChildren();
  const vs=$("voice-sub"); if(vs) vs.textContent='—';
  $("dettitle").textContent = "تفاصيل: " + d.name;
  const dl = $("det-body");
  dl.replaceChildren();
  const rows = [
    ["العنوان", d.ip],
    ["الحالة", LBL[d.eff] || d.eff],
    ["السبب", d.reason || "—"],
    ["النوع", d.kind || "—"],
    ["المجموعة", d.group || "—"],
    ["يتبع", d.parent || "—"],
    ["الجهاز المسبب", d.blocked_by || "—"],
    ["التأخير", d.rtt == null ? "—" : Math.round(d.rtt) + " ms"],
    ["آخر ظهور", d.last_ok == null ? "—" : new Date(d.last_ok * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"))],
    ["منذ", d.since ? fmtDur(((state.data && state.data.now) || Date.now()/1000) - d.since) : "—"]
  ];
  if (d.maint_until && d.maint_until > ((state.data && state.data.now) || Date.now()/1000)) {
    rows.push(["الصيانة", "مفعّلة حتى " + new Date(d.maint_until * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"))]);
  }
  for (const [k, v] of rows){
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd"); dd.textContent = v;
    dl.append(dt, dd);
  }
  renderPorts($("det-ports"), d.ports, d.ports_at);
  state.detailSnmp = null;
  state.sensorDetail = null;
  state.detailTab = "system";
  $("det-snmp-at").textContent = "";
  setDetailTab("system");
  $("detail").showModal();
  updateMaintHint();
  loadToolsInfo();
  loadDeviceNotes(name);
  loadSnmpDetail(name, false);
}
async function checkPorts(){
  if (!state.detailName) return;
  const btn = $("det-check");
  btn.disabled = true;
  msg("det-msg", "جارٍ فحص المنافذ…");
  try {
    const j = await postJSON("/api/device/" + encodeURIComponent(state.detailName) + "/ports", {});
    renderPorts($("det-ports"), j.ports, j.checked);
    msg("det-msg", j.ports.length ? ("فُتح " + j.ports.length + " منفذ") : "لا منافذ مفتوحة من القائمة المفحوصة.", "ok");
    await load();
  } catch (e) {
    msg("det-msg", e.message || "تعذر فحص المنافذ", "bad");
  } finally {
    btn.disabled = false;
  }
}

/* ---------------- الأدوات السريعة: Traceroute / منافذ / إعادة تشغيل ---------------- */
function toolEl(tag, cls, text){
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text != null) node.textContent = text;
  return node;
}
function openToolsDialog(title){
  const dlg = $("tools-dlg");
  if (!dlg) return;
  $("tools-title").textContent = title;
  if (!dlg.open) dlg.showModal();
}
function toolsLoading(text){
  const body = $("tools-body");
  if (!body) return;
  body.replaceChildren(toolEl("div", "hint", text || "جارٍ التنفيذ…"));
}
function toolsError(text){
  const body = $("tools-body");
  if (!body) return;
  body.replaceChildren(toolEl("div", "msg bad", text || "تعذر تنفيذ الأداة"));
}
async function loadToolsInfo(){
  try {
    const r = await fetch("/api/tools/info", {cache:"no-store"});
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.ok === false) throw new Error(j.error || ("HTTP " + r.status));
    state.toolsInfo = j;
  } catch (e){
    state.toolsInfo = null;
  }
  renderToolsInfo();
  return state.toolsInfo;
}
function renderToolsInfo(){
  const info = state.toolsInfo;
  const role = (document.body.dataset.role || "admin");
  const btn = $("tool-reboot");
  const hint = $("tools-hint");
  if (btn){
    const isAdmin = role === "admin";
    btn.hidden = !isAdmin;
    const conf = (info && info.reboot) || {};
    const available = conf.available || [];
    btn.disabled = !conf.enabled || !available.length;
    btn.title = !conf.enabled
      ? "إعادة التشغيل غير مفعّلة في الإعدادات"
      : (!available.length ? "لم تُضبط بيانات SNMP أو SSH" : "");
  }
  if (!hint) return;
  if (!info){
    hint.textContent = "تعذر تحميل حالة الأدوات — سيعمل الفحص عند المحاولة.";
    return;
  }
  const conf = info.reboot || {};
  if (role !== "admin"){
    hint.textContent = "Traceroute وفحص المنافذ متاحان. إعادة التشغيل تتطلب حساب مدير.";
  } else if (!conf.enabled){
    hint.textContent = "إعادة التشغيل معطّلة — فعّلها من remote_reboot في الإعدادات عند الحاجة.";
  } else if (!(conf.available || []).length){
    const notes = Object.values(conf.notes || {}).filter(Boolean);
    hint.textContent = notes.length ? notes[0] : "لم تُضبط بيانات إعادة التشغيل بعد.";
  } else {
    hint.textContent = "إعادة التشغيل متاحة عبر: " + conf.available.map(m => m === "snmp" ? "SNMP" : "SSH").join(" · ");
  }
}
async function runTraceroute(){
  const name = state.detailName;
  if (!name || state.toolsBusy) return;
  state.toolsBusy = true;
  const btn = $("tool-trace");
  if (btn) btn.disabled = true;
  openToolsDialog("Traceroute — " + name);
  toolsLoading("جارٍ تتبع المسار… قد يستغرق حتى 30 ثانية.");
  try {
    const j = await postJSON("/api/tools/traceroute", {name});
    renderTraceroute(j);
  } catch (e){
    toolsError(e.message || "تعذر تنفيذ Traceroute");
  } finally {
    state.toolsBusy = false;
    if (btn) btn.disabled = false;
  }
}
function renderTraceroute(j){
  const body = $("tools-body");
  if (!body) return;
  body.replaceChildren();
  const hops = j.hops || [];
  let summary;
  let kind = "ok";
  if (j.reached){
    summary = "وصل إلى الهدف " + j.target + " عبر " + hops.length + " قفزة.";
  } else if (j.stopped_at){
    kind = "bad";
    summary = "لم يصل إلى " + j.target + " — أول انقطاع عند القفزة " + j.stopped_at + ".";
  } else {
    kind = "bad";
    summary = "لم يصل إلى " + j.target + " خلال " + hops.length + " قفزة.";
  }
  body.appendChild(toolEl("div", "msg " + kind, summary));
  if (!hops.length){
    body.appendChild(toolEl("div", "hint", "لم تُرجع الأداة أي قفزات."));
    return;
  }
  const lastOk = hops.reduce((acc, h, i) => (!h.timeout ? i : acc), -1);
  const list = toolEl("ol", "hops");
  hops.forEach((h, i) => {
    let cls = "hop";
    if (h.timeout) cls += " timeout";
    else cls += " ok";
    if (h.ip === j.target) cls += " target";
    else if (i === lastOk) cls += " last-ok";
    const row = toolEl("li", cls);
    row.appendChild(toolEl("span", "hop-n", String(h.hop)));
    row.appendChild(toolEl("span", "hop-ip", h.ip || "لا استجابة"));
    row.appendChild(toolEl("span", "hop-rtt", h.timeout ? "—" : (h.rtt_ms == null ? "—" : h.rtt_ms + " ms")));
    list.appendChild(row);
  });
  body.appendChild(list);
}
function stopPathDiagPoll(){
  if (state.pathDiagTimer){ clearTimeout(state.pathDiagTimer); state.pathDiagTimer = null; }
}
function pathDiagLossClass(pct){
  const n = Number(pct);
  if (!Number.isFinite(n)) return "";
  if (n <= 0) return "pathdiag-loss-ok";
  if (n < 30) return "pathdiag-loss-warn";
  return "pathdiag-loss-bad";
}
function renderPathDiag(job){
  const box = $("pathdiag-box");
  const body = $("pathdiag-body");
  const msg = $("pathdiag-msg");
  const sub = $("pathdiag-sub");
  const stopBtn = $("pathdiag-stop");
  if (!box || !body) return;
  box.hidden = false;
  if (stopBtn) stopBtn.hidden = !(job && job.status === "running");
  if (sub){
    const target = job && job.target ? job.target : (state.detailName || "—");
    const st = job ? (job.status === "running" ? "جارٍ الفحص المباشر..." : (job.status === "error" ? "خطأ" : "اكتمل")) : "—";
    sub.textContent = `الهدف: ${target} — ${st} — 10 حزم لكل قفزة`;
  }
  if (msg){
    if (job && job.error){ msg.hidden = false; msg.className = "msg bad"; msg.textContent = job.error; }
    else if (job && job.status === "done"){
      msg.hidden = false; msg.className = "msg " + (job.reached ? "ok" : "bad");
      msg.textContent = job.reached ? "وصل الفحص إلى الهدف. راقب القفزات ذات الفقدان/التأخير العالي." : "لم يصل المسار إلى الهدف بشكل كامل. راجع آخر قفزة مستجيبة.";
    } else { msg.hidden = true; msg.textContent = ""; msg.className = "msg"; }
  }
  body.replaceChildren();
  const hops = (job && job.hops) || [];
  if (!hops.length){
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 9; td.className = "hint";
    td.textContent = (job && job.status === "running") ? "جارٍ اكتشاف المسار (traceroute)..." : "لا توجد قفزات.";
    tr.appendChild(td); body.appendChild(tr); return;
  }
  for (const h of hops){
    const tr = document.createElement("tr");
    const loss = (h.sent > 0) ? Number(h.lost_pct || 0) : null;
    const lossCls = pathDiagLossClass(loss);
    const ipTxt = h.ip || (h.timeout_hop ? "*" : "—");
    const status = h.done ? (h.ip ? "مكتمل" : "لا استجابة") : (h.ip ? "مباشر" : "انتظار");
    const cells = [
      String(h.hop ?? ""),
      ipTxt,
      (loss == null ? "—" : loss.toFixed(1) + "%"),
      String(h.sent ?? 0),
      (h.last_ms == null ? "—" : h.last_ms + " ms"),
      (h.min_ms == null ? "—" : h.min_ms + " ms"),
      (h.avg_ms == null ? "—" : h.avg_ms + " ms"),
      (h.max_ms == null ? "—" : h.max_ms + " ms"),
      status
    ];
    cells.forEach((v, i) => {
      const td = document.createElement("td");
      td.textContent = v;
      if (i === 2 && lossCls) td.className = lossCls;
      if (i === 8 && !h.done && h.ip){
        const dot = document.createElement("span"); dot.className = "pathdiag-live"; td.appendChild(dot);
      }
      tr.appendChild(td);
    });
    body.appendChild(tr);
  }
}
async function pollPathDiag(){
  const job = state.pathDiagJob;
  const name = state.detailName;
  if (!job || !job.id || !name) return;
  try {
    const j = await apiJSON(`/api/tools/pathdiag/status?job_id=${encodeURIComponent(job.id)}`);
    if (!state.detailName || state.detailName !== name) return;
    state.pathDiagJob = j.job || job;
    renderPathDiag(state.pathDiagJob);
    if (state.pathDiagJob && state.pathDiagJob.status === "running"){
      stopPathDiagPoll();
      state.pathDiagTimer = setTimeout(pollPathDiag, 1000);
    } else {
      stopPathDiagPoll();
      const btn = $("tool-pathdiag"); if (btn) btn.disabled = false;
    }
  } catch (e){
    stopPathDiagPoll();
    const btn = $("tool-pathdiag"); if (btn) btn.disabled = false;
    const msg = $("pathdiag-msg");
    if (msg){ msg.hidden = false; msg.className = "msg bad"; msg.textContent = e.message || "تعذر قراءة حالة فحص المسار"; }
  }
}
async function runPathDiag(){
  const name = state.detailName;
  if (!name) return;
  stopPathDiagPoll();
  const btn = $("tool-pathdiag");
  if (btn) btn.disabled = true;
  const box = $("pathdiag-box");
  if (box) box.hidden = false;
  renderPathDiag({status:"running", target:name, hops:[], count:10});
  try {
    const j = await postJSON("/api/tools/pathdiag/start", {name, count:10});
    state.pathDiagJob = j.job;
    renderPathDiag(state.pathDiagJob);
    stopPathDiagPoll();
    state.pathDiagTimer = setTimeout(pollPathDiag, 1000);
  } catch (e){
    if (btn) btn.disabled = false;
    const msg = $("pathdiag-msg");
    if (msg){ msg.hidden = false; msg.className = "msg bad"; msg.textContent = e.message || "تعذر بدء فحص المسار"; }
  }
}

async function loadDeviceNotes(name){
  const box = $("det-notes");
  if (!box) return;
  const target = name || state.detailName;
  if (!target){ box.innerHTML = '<span class="hint">لا يوجد جهاز.</span>'; return; }
  try {
    const j = await apiJSON(`/api/devices/${encodeURIComponent(target)}/notes`);
    if (state.detailName !== target) return;
    renderDeviceNotes(j.notes || []);
  } catch(e){
    if (state.detailName !== target) return;
    box.innerHTML = '<span class="hint">تعذر تحميل الملاحظات.</span>';
  }
}
function noteKindLabel(k){
  return ({note:"ملاحظة", maintenance:"صيانة", location:"موقع/تركيب", credential:"وصول/كلمة مرور", other:"أخرى"})[k] || k || "ملاحظة";
}
function renderDeviceNotes(items){
  const box = $("det-notes");
  if (!box) return;
  box.replaceChildren();
  if (!items.length){ box.innerHTML = '<span class="hint">لا توجد ملاحظات بعد.</span>'; return; }
  for (const n of items){
    const item = document.createElement("div"); item.className = "note-item";
    const meta = document.createElement("div"); meta.className = "note-meta";
    const kind = document.createElement("span"); kind.className = "note-kind"; kind.textContent = noteKindLabel(n.kind);
    const when = document.createElement("span"); when.textContent = n.ts ? new Date(n.ts*1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : "";
    const who = document.createElement("span"); who.textContent = n.author ? ("— " + n.author) : "";
    const del = document.createElement("button"); del.type="button"; del.className="btn mini ghost note-del"; del.textContent="حذف";
    del.addEventListener("click", async () => {
      if (!state.detailName) return;
      if (!confirm("حذف هذه الملاحظة؟")) return;
      try {
        await fetch(`/api/devices/${encodeURIComponent(state.detailName)}/notes/${encodeURIComponent(n.id)}`, {method:'DELETE', headers:{'Accept':'application/json'}});
      } catch {}
      loadDeviceNotes(state.detailName);
    });
    meta.append(kind, when, who, del);
    const text = document.createElement("div"); text.className = "note-text"; text.textContent = n.note || "";
    item.append(meta, text);
    box.appendChild(item);
  }
}
async function addDeviceNote(){
  const name = state.detailName;
  if (!name) return;
  const input = $("note-text");
  const kindSel = $("note-kind");
  const msg = $("note-msg");
  const note = (input && input.value || "").trim();
  const kind = kindSel ? kindSel.value : "note";
  if (!note){ if(msg){ msg.hidden=false; msg.className='msg bad'; msg.textContent='اكتب الملاحظة أولاً.';} return; }
  try {
    const j = await postJSON(`/api/devices/${encodeURIComponent(name)}/notes`, {note, kind});
    if (j && j.ok === false) throw new Error(j.error || 'فشل الحفظ');
    if (input) input.value = '';
    if (msg){ msg.hidden=false; msg.className='msg ok'; msg.textContent='تم حفظ الملاحظة.'; setTimeout(()=>{ if(msg.textContent==='تم حفظ الملاحظة.') msg.hidden=true; }, 1500); }
    loadDeviceNotes(name);
  } catch(e){
    if(msg){ msg.hidden=false; msg.className='msg bad'; msg.textContent=e.message || 'تعذر حفظ الملاحظة'; }
  }
}

function openAssetCard(name){
  const d = ((state.data && state.data.devices) || []).find(x => x.name === name);
  if (!d) return;
  const url = location.origin + "/?device=" + encodeURIComponent(d.name);
  $("asset-name").textContent = d.name || "—";
  $("asset-ip").textContent = "IP: " + (d.ip || "—");
  $("asset-kind").textContent = "النوع: " + (d.kind || "—");
  $("asset-group").textContent = "المجموعة: " + (d.group || "—");
  $("asset-parent").textContent = "يتبع: " + (d.parent || "—");
  $("asset-url").textContent = url;
  const box = $("asset-qr");
  box.replaceChildren();
  try {
    if (typeof qrcode !== "function") throw new Error("QR library not loaded");
    const qr = qrcode(0, 'M');
    qr.addData(url);
    qr.make();
    const img = document.createElement('img');
    img.alt = 'QR';
    img.width = 180; img.height = 180;
    img.src = qr.createDataURL(6, 2);
    box.appendChild(img);
  } catch(e){
    box.textContent = "تعذر إنشاء QR";
  }
  $("asset-dlg").showModal();
}

function voiceRatingLabel(r){
  return ({excellent:'ممتاز',good:'جيد',fair:'مقبول',poor:'ضعيف',bad:'سيئ',unknown:'غير معروف'})[r] || r || '—';
}
function voiceClassForMos(mos){
  const v = Number(mos); if (!Number.isFinite(v)) return '';
  if (v >= 4.0) return 'voice-good'; if (v >= 3.1) return 'voice-warn'; return 'voice-bad';
}
function voiceClassForLoss(loss){
  const v = Number(loss); if (!Number.isFinite(v)) return '';
  if (v <= 1) return 'voice-good'; if (v <= 5) return 'voice-warn'; return 'voice-bad';
}
function voiceClassForJitter(j){
  const v = Number(j); if (!Number.isFinite(v)) return '';
  if (v <= 20) return 'voice-good'; if (v <= 50) return 'voice-warn'; return 'voice-bad';
}
function renderVoiceQuality(j){
  const box=$("voice-box"), sub=$("voice-sub"), msg=$("voice-msg"), grid=$("voice-grid");
  if (!box||!grid) return;
  box.hidden=false;
  if (sub) sub.textContent = `الهدف: ${j.ip || j.target || state.detailName || '—'} — عينات: ${j.samples ?? j.received ?? 0}/${j.sent ?? 0}`;
  if (msg){
    if (j.error){ msg.hidden=false; msg.className='msg bad'; msg.textContent=j.error; }
    else { msg.hidden=false; msg.className='msg ' + (Number(j.mos)>=3.6 ? 'ok' : (Number(j.mos)>=3.1 ? '' : 'bad'));
      msg.textContent = `MOS ${j.mos ?? '—'} (${voiceRatingLabel(j.rating)}) — فقدان ${j.loss_pct ?? 0}% — Jitter ${j.jitter_ms ?? '—'} ms`; }
  }
  grid.replaceChildren();
  const metrics = [
    ['MOS', (j.mos ?? '—'), voiceClassForMos(j.mos)],
    ['التقييم', voiceRatingLabel(j.rating), voiceClassForMos(j.mos)],
    ['Jitter', (j.jitter_ms==null?'—':j.jitter_ms+' ms'), voiceClassForJitter(j.jitter_ms)],
    ['Loss', (j.loss_pct==null?'—':j.loss_pct+'%'), voiceClassForLoss(j.loss_pct)],
    ['Avg RTT', (j.avg_ms==null?'—':j.avg_ms+' ms'), ''],
    ['Min / Max', ((j.min_ms==null?'—':j.min_ms) + ' / ' + (j.max_ms==null?'—':j.max_ms) + ' ms'), ''],
  ];
  for (const [k,v,cls] of metrics){
    const m=document.createElement('div'); m.className='voice-metric';
    const kk=document.createElement('div'); kk.className='k'; kk.textContent=k;
    const vv=document.createElement('div'); vv.className='v '+(cls||''); vv.textContent=String(v);
    m.append(kk,vv); grid.appendChild(m);
  }
}
async function runVoiceQualityProbe(){
  const name = state.detailName;
  if (!name) return;
  const btn=$('tool-voice'); if(btn) btn.disabled=true;
  const box=$('voice-box'); if(box) box.hidden=false;
  const sub=$('voice-sub'); if(sub) sub.textContent='جارٍ إرسال burst probe (30 حزمة)...';
  const msg=$('voice-msg'); if(msg){ msg.hidden=false; msg.className='msg'; msg.textContent='جارٍ قياس jitter/loss/MOS...'; }
  const grid=$('voice-grid'); if(grid) grid.replaceChildren();
  try {
    const j = await postJSON('/api/tools/voice-quality', {name, count:30});
    renderVoiceQuality(j);
  } catch(e){
    if(msg){ msg.hidden=false; msg.className='msg bad'; msg.textContent=e.message || 'تعذر فحص جودة الاتصال'; }
  } finally {
    if(btn) btn.disabled=false;
  }
}

async function runWakeOnLan(){
  const name = state.detailName;
  if (!name) return;
  const d = ((state.data && state.data.devices) || []).find(x => x.name === name);
  const mac = d && d.mac ? d.mac : "";
  if (!mac){
    msg("det-msg", "لا يوجد عنوان MAC لهذا الجهاز. عدّل الجهاز وأضف MAC أولاً.");
    return;
  }
  const btn = $("tool-wol");
  if (btn) btn.disabled = true;
  msg("det-msg", "جارٍ إرسال حزمة Wake-on-LAN...");
  try {
    const j = await postJSON("/api/tools/wol", {name});
    msg("det-msg", `تم إرسال Magic Packet إلى ${j.mac || mac} (ports 9/7).`);
  } catch(e){
    msg("det-msg", e.message || "تعذر إرسال Wake-on-LAN");
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function runPortScan(){
  const name = state.detailName;
  if (!name || state.toolsBusy) return;
  state.toolsBusy = true;
  const btn = $("tool-ports");
  if (btn) btn.disabled = true;
  openToolsDialog("فحص المنافذ — " + name);
  toolsLoading("جارٍ فحص المنافذ…");
  try {
    const j = await postJSON("/api/tools/ports", {name});
    renderPortScan(j);
  } catch (e){
    toolsError(e.message || "تعذر فحص المنافذ");
  } finally {
    state.toolsBusy = false;
    if (btn) btn.disabled = false;
  }
}
function renderPortScan(j){
  const body = $("tools-body");
  if (!body) return;
  body.replaceChildren();
  const rows = (j.ports || []).slice().sort((a, b) => (b.open - a.open) || (a.port - b.port));
  const opened = rows.filter(p => p.open).map(p => p.port);
  const openText = opened.length ? ("مفتوح: " + opened.join("، ")) : "لا منافذ مفتوحة من القائمة المفحوصة.";
  body.appendChild(toolEl("div", "msg " + (opened.length ? "ok" : ""), openText));
  if (!rows.length){
    body.appendChild(toolEl("div", "hint", "لم تُرجع الأداة أي منافذ."));
    return;
  }
  const grid = toolEl("div", "ports-grid");
  for (const p of rows){
    const pill = toolEl("span", "port-pill " + (p.open ? "up" : "down"));
    pill.appendChild(toolEl("b", null, String(p.port)));
    if (p.service) pill.appendChild(toolEl("span", "svc", p.service));
    pill.title = (p.service ? p.service + " — " : "") + (p.open ? "مفتوح" : "مغلق") +
      (p.ms == null ? "" : " · " + p.ms + " ms");
    grid.appendChild(pill);
  }
  body.appendChild(grid);
}
async function openRebootDialog(){
  if ((document.body.dataset.role || "admin") !== "admin") return;
  const info = state.toolsInfo || await loadToolsInfo();
  const conf = (info && info.reboot) || {};
  const available = conf.available || [];
  if (!conf.enabled){
    if (typeof showToast === "function") showToast("إعادة التشغيل غير مفعّلة في الإعدادات", "bad");
    return;
  }
  if (!available.length){
    const notes = Object.values(conf.notes || {}).filter(Boolean);
    if (typeof showToast === "function") showToast(notes[0] || "لم تُضبط بيانات إعادة التشغيل", "bad");
    return;
  }
  $("rb-device").textContent = state.detailName || "—";
  const box = $("rb-methods");
  box.replaceChildren();
  available.forEach((method, index) => {
    const label = toolEl("label", "check");
    const input = document.createElement("input");
    input.type = "radio";
    input.name = "rb-method";
    input.value = method;
    input.checked = index === 0;
    label.append(input, document.createTextNode(method === "snmp" ? "SNMP SET" : "SSH"));
    box.appendChild(label);
  });
  $("rb-pass").value = "";
  msg("rb-msg", "");
  $("reboot-dlg").showModal();
}
async function submitReboot(){
  const name = state.detailName;
  const methodEl = document.querySelector('input[name="rb-method"]:checked');
  if (!name || !methodEl) return;
  const password = $("rb-pass").value;
  if (!password){ msg("rb-msg", "أدخل كلمة مرور المدير للتأكيد", "bad"); return; }
  const btn = $("rb-go");
  btn.disabled = true;
  msg("rb-msg", "جارٍ إرسال أمر إعادة التشغيل…");
  try {
    const j = await postJSON("/api/tools/reboot", {name, method: methodEl.value, password});
    msg("rb-msg", j.message || "أُرسل أمر إعادة التشغيل.", "ok");
    $("reboot-dlg").close();
    if (typeof showToast === "function") showToast("أُرسل أمر إعادة التشغيل ✓", "ok");
    setTimeout(() => { if (typeof load === "function") load(); }, 3000);
  } catch (e){
    msg("rb-msg", e.message || "تعذر إرسال أمر إعادة التشغيل", "bad");
  } finally {
    btn.disabled = false;
  }
}


async function snmpTest(){
  msg("snmp-msg", "جارٍ اختبار SNMP…");
  let body = {};
  const ip = $("s-snmp-test-ip").value.trim();
  if (ip) body.ip = ip;
  else {
    const d = ((state.data && state.data.devices) || []).find(x =>
      (x.snmp || "auto") !== "off" && ["router","switch","mikrotik","wifi","ap","server","device"].includes(x.kind));
    if (!d){ msg("snmp-msg", "اكتب عنوان IP لاختباره، أو أضف جهازاً أولاً.", "bad"); return; }
    body.name = d.name;
  }
  const btn = $("snmp-test");
  btn.disabled = true;
  try {
    const j = await postJSON("/api/snmp/test", body);
    const c = j.counts || {};
    msg("snmp-msg", "نجح الاتصال بـ " + j.ip + " (" + j.vendor + ") — " +
      safeText((j.sys || {}).descr) + " · واجهات: " + (c.interfaces || 0) +
      " · SFP: " + (c.sfp || 0) + " · لاسلكي: " + (c.wifi || 0) +
      " · CPU: " + (j.cpu == null ? "—" : j.cpu + "%"), "ok");
    await load();
  } catch(e){
    msg("snmp-msg", e.message || "فشل اختبار SNMP", "bad");
  } finally { btn.disabled = false; }
}
async function snmpPollNow(){
  msg("snmp-msg", "جارٍ استعلام كل الأجهزة عبر SNMP… قد يستغرق بعض الوقت.");
  const btn = $("snmp-poll");
  btn.disabled = true;
  try {
    const j = await postJSON("/api/snmp/poll", {});
    msg("snmp-msg", "انتهى الاستعلام: استجاب " + (j.responded || 0) + " من " + (j.total || 0) + " جهاز.", "ok");
    await load();
  } catch(e){
    msg("snmp-msg", e.message || "تعذر الاستعلام", "bad");
  } finally { btn.disabled = false; }
}
async function emailTest(){
  msg("email-msg", "جارٍ إرسال البريد…");
  const btn = $("email-test");
  btn.disabled = true;
  try {
    const j = await postJSON("/api/email/test", {});
    msg("email-msg", j.message || "أُرسل البريد.", "ok");
  } catch(e){
    msg("email-msg", e.message || "تعذر إرسال البريد — احفظ الإعدادات أولاً", "bad");
  } finally { btn.disabled = false; }
}
async function webhookTest(){
  msg("w-msg", "جارٍ الإرسال…");
  const btn = $("w-test");
  btn.disabled = true;
  const body = {};
  if ($("w-url").value.trim()) body.url = $("w-url").value.trim();
  if ($("w-secret").value) body.secret = $("w-secret").value;
  try {
    const j = await postJSON("/api/webhook/test", body);
    msg("w-msg", j.message || "وصل الإشعار التجريبي.", "ok");
  } catch(e){
    msg("w-msg", e.message || "تعذر الإرسال — احفظ الإعدادات أولاً", "bad");
  } finally { btn.disabled = false; }
}
async function detailSnmpTest(){
  if (!state.detailName) return;
  setSnmpHint("جارٍ اختبار الاتصال…");
  try {
    const j = await postJSON("/api/snmp/test", {name: state.detailName});
    setSnmpHint("نجح الاتصال (" + j.vendor + ") · واجهات " + ((j.counts || {}).interfaces || 0) +
      " · CPU " + (j.cpu == null ? "—" : j.cpu + "%"));
  } catch(e){
    setSnmpHint(e.message || "فشل اختبار SNMP", "bad");
  }
}

$("det-tabs").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-tab]");
  if (b) setDetailTab(b.dataset.tab);
});
$("det-snmp-poll").addEventListener("click", () => loadSnmpDetail(state.detailName, true));
$("det-snmp-test").addEventListener("click", detailSnmpTest);
$("snmp-test").addEventListener("click", snmpTest);
$("snmp-poll").addEventListener("click", snmpPollNow);
$("email-test").addEventListener("click", emailTest);
$("w-test").addEventListener("click", webhookTest);
$("netbtn").addEventListener("click", openNetwork);
$("settingsbtn").addEventListener("click", openSettings);
$("s-cancel").addEventListener("click", () => $("settings").close());
$("settings-form").addEventListener("submit", saveSettings);
$("tg-test").addEventListener("click", tgTest);
$("tg-chats").addEventListener("click", tgChats);
$("scan-start").addEventListener("click", startScan);
$("scan-discover").addEventListener("click", discoverNow);
$("scan-addsel").addEventListener("click", () => scanAdd(false));
$("scan-addall").addEventListener("click", () => scanAdd(true));
$("scan-new-only").addEventListener("change", () => renderScan());
$("scan-close").addEventListener("click", () => { clearTimeout(state.scanTimer); $("network").close(); });
$("scan-all").addEventListener("change", (e) => {
  for (const cb of document.querySelectorAll(".scan-check")) cb.checked = e.target.checked;
});
$("det-check").addEventListener("click", checkPorts);
if ($("tool-trace")) $("tool-trace").addEventListener("click", runTraceroute);
if ($("tool-pathdiag")) $("tool-pathdiag").addEventListener("click", runPathDiag);
if ($("tool-voice")) $("tool-voice").addEventListener("click", runVoiceQualityProbe);
if ($("tool-wol")) $("tool-wol").addEventListener("click", runWakeOnLan);
if ($("note-add")) $("note-add").addEventListener("click", addDeviceNote);
const noteInput=$("note-text"); if(noteInput) noteInput.addEventListener("keydown",(e)=>{ if(e.key==='Enter'){ e.preventDefault(); addDeviceNote(); }});
if ($("pathdiag-stop")) $("pathdiag-stop").addEventListener("click", () => { stopPathDiagPoll(); const b=$("tool-pathdiag"); if(b) b.disabled=false; const sub=$("pathdiag-sub"); if(sub) sub.textContent += " (تم إيقاف العرض)"; });
if ($("tool-ports")) $("tool-ports").addEventListener("click", runPortScan);
if ($("tool-reboot")) $("tool-reboot").addEventListener("click", openRebootDialog);
if ($("tools-close")) $("tools-close").addEventListener("click", () => $("tools-dlg").close());
if ($("rb-go")) $("rb-go").addEventListener("click", submitReboot);
if ($("rb-cancel")) $("rb-cancel").addEventListener("click", () => $("reboot-dlg").close());
$("detail").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-maint]");
  if (!b || !state.detailName) return;
  doMaint(state.detailName, Number(b.dataset.maint) || 0);
});
$("det-close").addEventListener("click", () => $("detail").close());
if ($("det-qr")) $("det-qr").addEventListener("click", () => { if (state.detailName) openAssetCard(state.detailName); });
if ($("asset-close")) $("asset-close").addEventListener("click", () => $("asset-dlg").close());
if ($("asset-print")) $("asset-print").addEventListener("click", () => window.print());
$("detail").addEventListener("close", () => {
  stopPathDiagPoll();
  state.pathDiagJob = null;
  const pb = $("pathdiag-box"); if (pb) pb.hidden = true;
  const pm = $("pathdiag-msg"); if (pm){ pm.hidden = true; pm.textContent=''; pm.className='msg'; }
  const nm = $("note-msg"); if (nm){ nm.hidden=true; nm.textContent=''; nm.className='msg'; }
  const vb=$("voice-box"); if(vb) vb.hidden=true;
  const vm=$("voice-msg"); if(vm){vm.hidden=true;vm.textContent='';vm.className='msg';}
  const vg=$("voice-grid"); if(vg) vg.replaceChildren();
  const ni = $("note-text"); if (ni) ni.value='';
  state.detailName = null;
  state.detailSnmp = null;
  state.detailSnmpAt = 0;
});
$("network").addEventListener("close", () => clearTimeout(state.scanTimer));

/* ---- التنقل بين العروض ---- */
document.querySelectorAll("#views button[data-view]").forEach(b =>
  b.addEventListener("click", () => setView(b.dataset.view)));
$("alertchip").addEventListener("click", () => setView("alerts"));
$("alert-refresh").addEventListener("click", () => { loadAlerts(); loadSchedules(); });
$("problems-refresh").addEventListener("click", () => loadFixProblems());
if ($("maint-schedule")) $("maint-schedule").addEventListener("click", () => openMaint());
$("alert-ackall").addEventListener("click", async () => {
  const alerts = (state.alerts && state.alerts.alerts) || [];
  const todo = alerts.filter(a => !a.acked);
  if (!todo.length) return;
  try {
    await Promise.all(todo.map(a =>
      postJSON("/api/alerts/ack", {key: a.key, ack: true})));
    loadAlerts();
  } catch (e) { setError("تعذر تأكيد بعض التنبيهات"); }
});
async function loadServiceQuality(force){
  const box = $("svcq-list"); if(!box) return;
  const now = Date.now();
  if (!force && state.svcqAt && (now - state.svcqAt) < 60000) { renderServiceQuality(); return; }
  try {
    const r = await fetch("/api/service-quality", {cache:"no-store"});
    const j = await r.json();
    state.svcq = (j && j.items) || [];
    state.svcqAt = now;
    renderServiceQuality();
  } catch(e) {
    if (!state.svcq) box.replaceChildren(mk("div","hint","تعذر تحميل فحص جودة الخدمة."));
  }
}
function renderServiceQuality(){
  const box = $("svcq-list"); if(!box) return;
  const items = state.svcq || [];
  const f = state.svcqFilter || "all";
  const counts = {all:items.length, ok:0, warn:0, down:0};
  for (const it of items){ const k=(it.status==="down"?"down":it.status==="warn"?"warn":"ok"); counts[k]++; }
  const sum = $("svcq-summary");
  if (sum) sum.textContent = `الكل: ${counts.all} · سليم: ${counts.ok} · تحذير: ${counts.warn} · متوقف: ${counts.down}`;
  ["all","down","warn","ok"].forEach(k=>{ const b=$("svcq-f-"+k); if(b) b.classList.toggle("active", f===k); });
  box.replaceChildren();
  const shown = items.filter(it => f==="all" ? true : (f==="down"?it.status==="down":f==="warn"?it.status==="warn":(it.status!=="down"&&it.status!=="warn")));
  if (!shown.length){ box.appendChild(mk("div","hint", items.length ? "لا توجد نتائج لهذا الفلتر." : "\u0644\u0627 \u062a\u0648\u062c\u062f \u0646\u062a\u0627\u0626\u062c \u0628\u0639\u062f. \u0641\u0639\u0651\u0644 \u0641\u062d\u0635 \u062c\u0648\u062f\u0629 \u0627\u0644\u062e\u062f\u0645\u0629.")); return; }
  for (const it of shown){
    const bad = it.status === "down";
    const warn = it.status === "warn";
    const row = mk("div","alert " + (bad?"critical":(warn?"warning":"info")));
    row.appendChild(mk("span","sev " + (bad?"critical":(warn?"warning":"info")), bad?"\u0645\u062a\u0648\u0642\u0641":(warn?"\u062a\u062d\u0630\u064a\u0631":"\u0633\u0644\u064a\u0645")));
    const body = mk("div","msg");
    const kind = (it.kind||"?");
    const kindLabel = {http:"HTTP", ping:"Ping", dns:"DNS", rtsp:"RTSP", tcp:"TCP", smtp:"SMTP", web_keyword:"Web Keyword", api:"API", redis:"Redis", postgres:"PostgreSQL", mysql:"MySQL", vmware:"VMware", proxmox:"Proxmox", hyperv:"Hyper-V", aws:"AWS", azure:"Azure", custom:"Cloud/VM"}[kind] || kind.toUpperCase();
    const title = mk("div","rowline"); title.style.gap="8px"; title.style.flexWrap="wrap";
    title.appendChild(mk("b","", it.target||"?"));
    const chip = mk("span","pill st-unknown", kindLabel); chip.style.fontSize="11px"; title.appendChild(chip);
    const rt = (it.latency_ms===0 || it.latency_ms) ? (Math.round(Number(it.latency_ms)) + " ms") : "—";
    const rtP = mk("span","pill " + (bad?"st-down":warn?"st-unknown":"st-up"), "RT: " + rt); rtP.style.fontSize="11px"; title.appendChild(rtP);
    body.appendChild(title);
    let meta = (it.host||"");
    if (kind === "ping") meta += " \u00b7 \u0627\u0644\u0641\u0642\u062f: " + (it.loss_pct ?? 0) + "% \u00b7 Jitter: " + (it.jitter_ms ?? 0) + "ms \u00b7 RTT: " + (it.latency_ms ?? "?") + "ms";
    else if (kind === "tcp" || kind === "redis" || kind === "postgres" || kind === "mysql") meta += " \u00b7 \u0632\u0645\u0646 \u0627\u0644\u0627\u0633\u062a\u062c\u0627\u0628\u0629: " + (it.latency_ms ?? "?") + "ms";
    else if (kind === "smtp") meta += " \u00b7 SMTP: " + (it.status_code || "?") + " \u00b7 \u0632\u0645\u0646 \u0627\u0644\u0627\u0633\u062a\u062c\u0627\u0628\u0629: " + (it.latency_ms ?? "?") + "ms";
    else meta += " \u00b7 \u0627\u0644\u062d\u0627\u0644\u0629: " + (it.status_code || "?") + " \u00b7 \u0632\u0645\u0646 \u0627\u0644\u0627\u0633\u062a\u062c\u0627\u0628\u0629: " + (it.latency_ms ?? "?") + "ms";
    if (it.detail) meta += " \u00b7 " + it.detail;
    body.appendChild(mk("div","meta", meta));
    row.appendChild(body);
    box.appendChild(row);
  }
}
if ($("svcq-refresh")) $("svcq-refresh").addEventListener("click", ()=>loadServiceQuality(true));
document.addEventListener("click", (e)=>{
  const fb = e.target.closest && e.target.closest("[data-svcq-filter]");
  if (fb){ state.svcqFilter = fb.getAttribute("data-svcq-filter") || "all"; renderServiceQuality(); }
  const tpl = e.target.closest && e.target.closest("#svcq-templates");
  if (tpl){ const d=$("svcq-templates-modal"); if(d && d.showModal) d.showModal(); }
  const cp = e.target.closest && e.target.closest("#svcq-copy-templates");
  if (cp){
    const txt = `service_quality:\n  enabled: true\n  http_targets:\n    - name: "بوابة داخلية"\n      url: "https://intranet.local/health"\n  tcp_targets:\n    - name: "DNS"\n      host: "1.1.1.1"\n      port: 53\n  smtp_targets:\n    - name: "Mail Gateway"\n      host: "mail.local"\n      port: 25\n      use_tls: false\n  redis_targets:\n    - name: "Redis"\n      host: "127.0.0.1"\n      port: 6379\n  postgres_targets:\n    - name: "Postgres"\n      host: "127.0.0.1"\n      port: 5432\n  mysql_targets:\n    - name: "MySQL"\n      host: "127.0.0.1"\n      port: 3306\n`;
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).catch(()=>{});
  }
});

async function loadReportSchedule(){
  try {
    const r = await fetch("/api/settings", {cache:"no-store"});
    if (!r.ok) return;
    const j = await r.json();
    const rep = j.reports || {};
    if ($("rep-sch-enabled")) $("rep-sch-enabled").checked = !!rep.schedule_enabled;
    if ($("rep-sch-freq")) $("rep-sch-freq").value = rep.schedule_frequency || "daily";
    if ($("rep-sch-day")) $("rep-sch-day").value = String(rep.schedule_day_of_week ?? 0);
    if ($("rep-sch-hour")) $("rep-sch-hour").value = String(rep.schedule_hour ?? 8);
    if ($("rep-sch-minute")) $("rep-sch-minute").value = String(rep.schedule_minute ?? 0);
    if ($("rep-sch-range")) $("rep-sch-range").value = rep.schedule_range || "24h";
    const dayWrap = $("rep-sch-day");
    if (dayWrap) dayWrap.style.display = ($("rep-sch-freq") && $("rep-sch-freq").value === "weekly") ? "" : "none";
  } catch(e) {}
}
async function saveReportSchedule(){
  const msg = $("rep-sch-msg");
  if (msg) msg.textContent = "جارٍ الحفظ...";
  try {
    const body = {reports:{
      schedule_enabled: !!$("rep-sch-enabled")?.checked,
      schedule_frequency: $("rep-sch-freq")?.value || "daily",
      schedule_day_of_week: Number($("rep-sch-day")?.value || 0),
      schedule_hour: Number($("rep-sch-hour")?.value || 8),
      schedule_minute: Number($("rep-sch-minute")?.value || 0),
      schedule_range: $("rep-sch-range")?.value || "24h"
    }};
    const r = await fetch("/api/settings", {method:"PUT", headers:{"Content-Type":"application/json"}, body: JSON.stringify(body)});
    const j = await r.json().catch(()=>({}));
    if (!r.ok || j.ok === false) throw new Error(j.error || ("HTTP "+r.status));
    if (msg) msg.textContent = "تم حفظ الجدولة.";
  } catch(e) {
    if (msg) msg.textContent = "فشل الحفظ: " + (e.message || e);
  }
}
async function sendReportNow(){
  const msg = $("rep-sch-msg");
  if (msg) msg.textContent = "جارٍ الإرسال...";
  try {
    const r = await fetch("/api/reports/send", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({range: state.reportRange || "24h"})});
    const j = await r.json().catch(()=>({}));
    if (!r.ok || j.ok === false) throw new Error(j.error || ("HTTP "+r.status));
    if (msg) msg.textContent = j.sent ? ("تم إرسال التقرير (" + (j.range||state.reportRange) + ").") : ("تم التنفيذ: " + (j.skipped || "ok"));
  } catch(e) {
    if (msg) msg.textContent = "فشل الإرسال: " + (e.message || e);
  }
}

$("rep-ranges").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-range]");
  if (!b) return;
  state.reportRange = b.dataset.range;
  loadReports();
});
if ($("rep-sch-save")) $("rep-sch-save").addEventListener("click", saveReportSchedule);
if ($("rep-send-now")) $("rep-send-now").addEventListener("click", sendReportNow);
if ($("rep-sch-freq")) $("rep-sch-freq").addEventListener("change", () => {
  if ($("rep-sch-day")) $("rep-sch-day").style.display = $("rep-sch-freq").value === "weekly" ? "" : "none";
});
$("maint-opts").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-min]");
  if (!b || !state.maintName) return;
  doMaint(state.maintName, Number(b.dataset.min) || 0);
});
$("maint-close").addEventListener("click", () => $("maint").close());
$("map-q").addEventListener("input", (e) => {
  state.mapQ = e.target.value;
  renderMap();
});
$("map-status").addEventListener("change", (e) => {
  state.mapStatus = e.target.value;
  renderMap();
});
$("map-group").addEventListener("change", (e) => {
  state.mapGroup = e.target.value;
  renderMap();
});
$("ev-refresh").addEventListener("click", loadHistory);
$("au-refresh").addEventListener("click", loadAudit);
let auditSearchTimer = null;
$("au-q").addEventListener("input", () => {
  clearTimeout(auditSearchTimer);
  auditSearchTimer = setTimeout(loadAudit, 400);
});
$("au-ranges").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-range]");
  if (!b) return;
  state.auditRange = b.dataset.range;
  for (const x of $("au-ranges").querySelectorAll("button[data-range]"))
    x.classList.toggle("active", x === b);
  loadAudit();
});
async function loadConfigBackups(){
  const box=$("cfgbk-list"); if(!box) return;
  try{
    const j=await fetch('/api/config-backups/status',{cache:'no-store'}).then(r=>r.json());
    box.replaceChildren();
    const items=(j.items)||[];
    if(!items.length){ box.appendChild(mk('div','hint','لا توجد نسخ إعدادات بعد. فعّل config_backup في الإعدادات ثم اضغط نسخ الإعدادات الآن.')); return; }
    for(const it of items){
      const card=mk('div','alert info');
      card.appendChild(mk('span','sev info','Config'));
      const body=mk('div','msg');
      body.appendChild(mk('b','',it.name));
      body.appendChild(mk('div','meta','عدد النسخ: '+(it.count||0)+' · آخر ملف: '+(it.latest||'—')));
      const ops=mk('div','ops');
      if(it.files && it.files.length>=2){
        const a=it.files[1], b=it.files[0];
        ops.appendChild(miniBtn('عرض آخر Diff','ghost', async()=>{
          msg('cfgbk-msg','جارٍ جلب الفرق...','');
          try{
            const d=await fetch('/api/config-backups/diff?name='+encodeURIComponent(it.name)+'&a='+encodeURIComponent(a)+'&b='+encodeURIComponent(b)).then(r=>r.json());
            if(!d.ok) throw new Error(d.error||'خطأ');
            msg('cfgbk-msg', d.changed ? ('تم اكتشاف تغييرات في '+it.name) : ('لا يوجد فرق بين آخر نسختين لـ '+it.name), d.changed?'warn':'ok');
            let pre=document.getElementById('cfgbk-diff');
            if(!pre){ pre=document.createElement('pre'); pre.id='cfgbk-diff'; pre.className='health-report'; box.parentNode.insertBefore(pre, box.nextSibling); }
            pre.hidden=false; pre.textContent = d.diff || '(لا يوجد فرق)';
          }catch(e){ msg('cfgbk-msg', e.message, 'err'); }
        }));
      }
      if(it.latest){
        const link=document.createElement('a');
        link.className='btn ghost mini'; link.textContent='تحميل آخر نسخة';
        link.href='/api/config-backups/download?name='+encodeURIComponent(it.name)+'&file='+encodeURIComponent(it.latest);
        ops.appendChild(link);
      }
      card.appendChild(body); card.appendChild(ops); box.appendChild(card);
    }
  }catch(e){ box.replaceChildren(mk('div','msg bad','تعذر تحميل نسخ الإعدادات')); }
}

async function loadExpiryStatus(){
  const box=$("expiry-list"); if(!box) return;
  try{
    const j=await fetch('/api/expiry/status',{cache:'no-store'}).then(r=>r.json());
    box.replaceChildren();
    const items=(j.items)||[];
    if(!items.length){ box.appendChild(mk('div','hint','لا توجد أهداف لفحص SSL/النطاق. أضف expiry_monitor.targets في الإعدادات.')); return; }
    for(const it of items){
      const days = it.ssl_days_left ?? it.domain_days_left;
      const warn = (typeof days === 'number' && days <= 7) ? 'critical' : (typeof days === 'number' && days <= 30 ? 'warning' : 'info');
      const card=mk('div','alert ' + (warn==='critical'?'danger':warn));
      card.appendChild(mk('span','sev ' + (warn==='critical'?'danger':warn), warn==='critical'?'حرج':(warn==='warning'?'تحذير':'OK')));
      const body=mk('div','msg');
      body.appendChild(mk('b','', it.name || it.host || '-'));
      const parts=[];
      if(it.ssl_days_left!=null) parts.push('SSL: '+Math.round(it.ssl_days_left)+' يوم' + (it.ssl_expires?(' ('+it.ssl_expires+')'):''));
      if(it.domain_days_left!=null) parts.push('Domain: '+Math.round(it.domain_days_left)+' يوم' + (it.domain_expires?(' ('+it.domain_expires+')'):''));
      if(it.ssl_error) parts.push('SSL خطأ: '+it.ssl_error);
      if(it.domain_error) parts.push('WHOIS: '+it.domain_error);
      body.appendChild(mk('div','meta', parts.join(' · ') || 'لا توجد بيانات بعد'));
      card.appendChild(body); box.appendChild(card);
    }
  }catch(e){ box.replaceChildren(mk('div','msg bad','تعذر تحميل حالة SSL/النطاقات')); }
}

async function loadAgents(){
  const box=agent-list; if(!box) return;
  try{
    const j=await fetch('/api/agents/status',{cache:'no-store'}).then(r=>r.json());
    box.replaceChildren();
    const agents = j.agents || {};
    const names = Object.keys(agents).sort();
    if(!j.enabled){ box.appendChild(mk('div','hint','الوكلاء غير مفعّلين. فعّل agents في config.yaml وأضف tokens.')); }
    if(!names.length){ box.appendChild(mk('div','hint','لا يوجد وكلاء بعد. اضغط "＋ إضافة وكيل" لتوليد agent.json.')); return; }
    for(const name of names){
      const a = agents[name] || {};
      const online = !!a.online;
      const card=mk('div','alert ' + (online ? 'info' : 'danger'));
      card.appendChild(mk('span','sev ' + (online ? 'info' : 'danger'), online ? 'متصل' : 'Offline'));
      const body=mk('div','msg');
      body.appendChild(mk('b','', name));
      const last = a.last_seen ? new Date(a.last_seen*1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : '—';
      const parts = [
        'آخر نبضة: ' + last,
        'إصدار: ' + (a.version || '—'),
        'أجهزة مبلّغ عنها: ' + (a.reported ?? a.updated ?? 0),
        'IP: ' + (a.remote_addr || '—')
      ];
      if(a.offline) parts.push('تنبيه: انقطاع الوكيل (قد لا تكون أجهزة الفرع ساقطة)');
      body.appendChild(mk('div','meta', parts.join(' ? ')));

      const hm = Array.isArray(a.host_metrics_latest) ? a.host_metrics_latest : [];
      if(hm.length){
        const hmWrap = mk('div','meta','\u0645\u0642\u0627\u064a\u064a\u0633 \u0627\u0644\u062e\u0627\u062f\u0645 (\u0645\u0646 \u0627\u0644\u0648\u0643\u064a\u0644):');
        hmWrap.style.marginTop = '6px';
        body.appendChild(hmWrap);
        for(const h of hm.slice(0,5)){
          const hostName = h.hostname || h.ip || 'host';
          const bits = [];
          if(h.cpu_pct != null) bits.push('CPU ' + Math.round(h.cpu_pct) + '%');
          if(h.mem_pct != null) bits.push('RAM ' + Math.round(h.mem_pct) + '%');
          if(h.disk_pct != null) bits.push('Disk ' + Math.round(h.disk_pct) + '%');
          if(h.uptime_sec != null) bits.push('Uptime ' + fmtDur(h.uptime_sec));
          if(h.load1 != null) bits.push('Load ' + Number(h.load1).toFixed(2));
          body.appendChild(mk('div','meta', '\u2022 ' + hostName + (h.ip && h.hostname && h.ip !== h.hostname ? ' ('+h.ip+')' : '') + (bits.length ? ' \u2014 ' + bits.join(' \u00b7 ') : ' \u2014 \u0644\u0627 \u062a\u0648\u062c\u062f \u0645\u0642\u0627\u064a\u064a\u0633 \u0628\u0639\u062f')));

          const details = h.details || {};
          const procs = Array.isArray(details.top_processes) ? details.top_processes : [];
          if(procs.length){
            const ptxt = procs.slice(0,3).map(p => {
              const n = p.name || '?';
              const pid = p.pid ? ('#'+p.pid) : '';
              const mem = (p.mem_mb != null) ? (Math.round(p.mem_mb)+'MB') : (p.mem_pct != null ? (Number(p.mem_pct).toFixed(1)+'%mem') : '');
              const cpu = (p.cpu_pct != null) ? (Number(p.cpu_pct).toFixed(1)+'%cpu') : (p.cpu_s != null ? (Number(p.cpu_s).toFixed(1)+'s cpu') : '');
              return [n,pid,cpu,mem].filter(Boolean).join(' ');
            }).join(' | ');
            body.appendChild(mk('div','meta','  \u0623\u0639\u0644\u0649 \u0627\u0644\u0639\u0645\u0644\u064a\u0627\u062a: ' + ptxt));
          }
          const svcs = Array.isArray(details.services) ? details.services : [];
          if(svcs.length){
            const stxt = svcs.slice(0,5).map(sv => {
              const nm = sv.name || sv.unit || 'service';
              const st = String(sv.status || 'unknown').toLowerCase();
              const mark = (st === 'running' || st === 'active') ? '?' : ((st === 'not_found') ? '?' : '??');
              return mark + ' ' + nm + ' (' + st + ')';
            }).join(' ? ');
            body.appendChild(mk('div','meta','  \u0627\u0644\u062e\u062f\u0645\u0627\u062a \u0627\u0644\u0645\u0631\u0627\u0642\u0628\u0629: ' + stxt));
          }
        }
        if(a.host_metrics_at){
          body.appendChild(mk('div','meta','\u0622\u062e\u0631 \u0645\u0642\u0627\u064a\u064a\u0633: ' + new Date(a.host_metrics_at*1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"))));
        }
      } else {
        body.appendChild(mk('div','meta','\u0645\u0642\u0627\u064a\u064a\u0633 \u0627\u0644\u062e\u0627\u062f\u0645: \u0644\u0645 \u062a\u0635\u0644 \u0628\u0639\u062f (\u062d\u062f\u0651\u062b \u0627\u0644\u0648\u0643\u064a\u0644 \u0625\u0644\u0649 v2 \u0623\u0648 \u0641\u0639\u0651\u0644 collect_host_metrics).'));
      }

card.appendChild(body); box.appendChild(card);
    }
  }catch(e){ box.replaceChildren(mk('div','msg bad','تعذر تحميل حالة الوكلاء')); }
}

async function addAgentConfig(){
  const name = prompt('اسم الوكيل/الفرع (مثال: branch-1):', 'branch-1');
  if(name===null) return;
  try{
    const j = await postJSON('/api/agents/config-template', {name: name.trim() || 'branch-1', server: location.origin});
    if(!j.ok) throw new Error(j.error || 'فشل');
    const txt = JSON.stringify(j.config, null, 2);
    msg('agent-msg', j.note || 'تم توليد الإعداد.', 'ok');
    let pre=document.getElementById('agent-config');
    if(!pre){ pre=document.createElement('pre'); pre.id='agent-config'; pre.className='health-report'; const box=$('agent-list'); box.parentNode.insertBefore(pre, box.nextSibling); }
    pre.hidden=false;
    pre.textContent = '# agent.json\n' + txt + '\n\n# تشغيل:\n' + (j.command || '') + '\n';
    try{ await navigator.clipboard.writeText(txt); showToast('تم نسخ agent.json','ok'); }catch(e){}
  }catch(e){ msg('agent-msg', e.message, 'err'); }
}
$("db-refresh").addEventListener("click", ()=>{ loadDb(); loadConfigBackups(); loadExpiryStatus(); loadAgents(); });
$("db-backup-now").addEventListener("click", dbBackupNow);
if ($("cfgbk-run")) $("cfgbk-run").addEventListener("click", async()=>{
  msg("cfgbk-msg","جارٍ نسخ إعدادات الأجهزة...","");
  try{
    const j = await postJSON("/api/config-backups/run", {});
    const changed = (j.changed || []).length;
    msg("cfgbk-msg", j.ok ? (`تمت العملية. الأجهزة: ${j.count||0} · تغييرات: ${changed}`) : (j.error||"فشل"), j.ok ? "ok":"err");
    loadConfigBackups();
  }catch(e){ msg("cfgbk-msg", e.message, "err"); }
});
if ($("cfgbk-refresh")) $("cfgbk-refresh").addEventListener("click", loadConfigBackups);
if ($("expiry-run")) $("expiry-run").addEventListener("click", async()=>{
  msg("expiry-msg","جارٍ فحص الشهادات/النطاقات...","");
  try{ await postJSON("/api/expiry/run", {}); msg("expiry-msg","تم الفحص.","ok"); loadExpiryStatus(); }
  catch(e){ msg("expiry-msg", e.message, "err"); }
});
if ($("expiry-refresh")) $("expiry-refresh").addEventListener("click", loadExpiryStatus);
if ($("agent-refresh")) $("agent-refresh").addEventListener("click", loadAgents);
if ($("agent-add")) $("agent-add").addEventListener("click", addAgentConfig);
$("db-restore-test").addEventListener("click", async () => {
  msg("db-msg", "جارٍ اختبار الاستعادة…", "");
  try {
    const r = await postJSON("/api/db/restore-test", {});
    msg("db-msg", r.ok
      ? ("اختبار الاستعادة نجح: " + r.name +
         (r.integrity ? (" · السلامة: " + r.integrity) : "") +
         (r.tables != null ? (" · جداول: " + r.tables) : ""))
      : ("فشل اختبار الاستعادة: " + (r.error || "خطأ غير معروف")), r.ok ? "ok" : "err");
  } catch(e){ msg("db-msg", e.message, "err"); }
});
$("db-ext-sync").addEventListener("click", async () => {
  try {
    const r = await postJSON("/api/db/external-sync", {});
    if (!r.enabled) return msg("db-msg", "المجلد الخارجي غير مضبوط (database.backup.external في config.yaml)", "err");
    msg("db-msg", r.error ? ("تعذرت المزامنة: " + r.error)
      : ("مزامنة خارجية: نُسخ " + (r.copied || []).length + " · موجود مسبقاً " + (r.skipped || 0) +
         " · حُذف " + (r.removed || []).length), r.error ? "err" : "ok");
  } catch(e){ msg("db-msg", e.message, "err"); }
});
$("db-wd-check").addEventListener("click", dbWatchdogCheck);
$("db-health-btn").addEventListener("click", dbHealth);
$("db-save").addEventListener("click", dbSave);
$("db-migrate").addEventListener("click", dbMigrate);
$("db-driver").addEventListener("change", () => {
  $("db-pg").hidden = $("db-driver").value !== "postgres";
});
$("ev-q").addEventListener("change", loadHistory);
$("ev-type").addEventListener("change", loadHistory);
$("ev-name").addEventListener("change", loadHistory);
$("ev-limit").addEventListener("change", loadHistory);
$("ev-ranges").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-range]");
  if (!b) return;
  state.historyRange = b.dataset.range;
  for (const x of $("ev-ranges").querySelectorAll("button[data-range]"))
    x.classList.toggle("active", x === b);
  loadHistory();
});
$("map-zoom-in").addEventListener("click", () => mapZoom(1.25));
$("map-zoom-out").addEventListener("click", () => mapZoom(1 / 1.25));
const mapZoomReset = $("map-zoom-reset");
if (mapZoomReset) mapZoomReset.addEventListener("click", () => { state.mapView = {x:0,y:0,k:1}; renderMap(); });
const mapGrouping = $("map-grouping");
if (mapGrouping) mapGrouping.addEventListener("change", (e) => { state.mapGrouping = e.target.value || "group"; renderMap(); });
$("map-fit").addEventListener("click", () => {
  state.mapView = {x: 0, y: 0, k: 1};
  renderMap();
});
$("map-reset").addEventListener("click", () => {
  state.mapPos = {};
  state.mapView = {x: 0, y: 0, k: 1};
  saveMapPos();
  renderMap();
});
const mapDiscoverBtn = $("map-discover");
if (mapDiscoverBtn) mapDiscoverBtn.addEventListener("click", async () => {
  mapDiscoverBtn.disabled = true;
  showToast("جارٍ اكتشاف الروابط عبر SNMP (LLDP/CDP)...", "info");
  try {
    const j = await fetch("/api/topology/discover", {cache:"no-store"}).then(r=>r.json());
    const links = (j.links || []).filter(x => x && x.matched);
    const total = (j.links || []).length;
    if (!j.ok) throw new Error(j.error || "فشل الاكتشاف");
    if (!links.length) { showToast(`تم الاكتشاف: ${total} رابط، لا توجد مطابقات مؤكدة للأجهزة.`, "warn"); return; }
    const lines = links.slice(0, 20).map(l => `${l.remote_name} <- ${l.local_name} (${l.local_port||"?"})`).join("\n");
    const ok = confirm(`تم اكتشاف ${links.length} رابط مطابق (من ${total}).\n\nسيتم تعبئة حقل "يتبع" (parent/port) للأجهزة غير المرتبطة فقط.\n\nأمثلة:\n${lines}\n\nتطبيق؟`);
    if (!ok) return;
    const r = await postJSON("/api/topology/apply", {links, dry_run:false});
    showToast(`تم تطبيق ${ (r.changes||[]).length } رابط. تم تخطي ${ (r.skipped||[]).length }.`, "ok");
    await refresh(false);
    renderMap();
  } catch(e) {
    showToast("فشل اكتشاف الطوبولوجيا: " + e.message, "bad");
  } finally {
    mapDiscoverBtn.disabled = false;
  }
});

document.addEventListener("keydown", (e) => {
  if (e.key === "/" && !/^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName)){
    e.preventDefault();
    $("q").focus();
  } else if (e.key === "Escape" && document.activeElement === $("q")){
    $("q").value = ""; state.q = ""; saveUi(); render(); $("q").blur();
  }
});
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !state.paused) load();
});

/* ================= أعلى استهلاكاً للحركة ================= */
function renderTalkers(j){
  const box = $("talkers");
  if (!box) return;
  const items = [];
  for (const d of (j.devices || [])){
    const s = d.snmp_info;
    if (!s || !s.ok) continue;
    const rate = (s.in_bps || 0) + (s.out_bps || 0);
    if (rate <= 0) continue;
    items.push({d, s, rate});
  }
  items.sort((a, b) => b.rate - a.rate);
  const top = items.slice(0, 6);
  box.replaceChildren();
  if (!top.length){
    box.appendChild(mk("div", "hint",
      "لا توجد حركة SNMP بعد. فعّل SNMP على الأجهزة وحدّد community من الإعدادات."));
    return;
  }
  const max = Math.max(...top.map(x => x.rate), 1);
  for (const it of top){
    const card = mk("div", "talker");
    const head = mk("div", "t");
    head.appendChild(mk("b", "", it.d.name));
    head.appendChild(mk("span", "", fmtBps(it.rate)));
    const bar = mk("div", "progress");
    const fill = mk("i", "");
    fill.style.width = Math.max(2, Math.round(it.rate * 100 / max)) + "%";
    bar.appendChild(fill);
    card.append(head, bar);
    card.title = "دخول " + fmtBps(it.s.in_bps || 0) + " · خروج " +
      fmtBps(it.s.out_bps || 0) + " — اضغط للتفاصيل";
    card.addEventListener("click", () => openDetail(it.d.name));
    box.appendChild(card);
  }
}

/* ================= مركز التنبيهات ================= */
function updateAlertBadges(c){
  c = c || state.alertCounts || {};
  const n = c.unacked || 0, total = c.total || 0, crit = c.critical || 0;
  const badge = $("alerts-badge");
  if (badge){
    badge.textContent = n;
    badge.className = "badge" + (n ? "" : " zero");
  }
  const chip = $("alertchip");
  if (chip){
    chip.className = "btn ghost snmp-chip " + (crit ? "bad" : (total ? "warn" : "ok"));
    chip.title = "مركز التنبيهات — نشطة: " + total + " · حرجة: " + crit +
      " · غير مؤكدة: " + n;
    const cn = $("alertchip-n");
    if (cn) cn.textContent = n;
  }
}
async function loadAlerts(){
  try {
    const r = await fetch("/api/alerts", {cache: "no-store"});
    state.alerts = await r.json();
    state.alertsAt = Date.now();
    state.alertCounts = state.alerts.counts || {};
    state.alertMaint = state.alerts.maintenance || [];
    updateAlertBadges(state.alertCounts);
    renderAlerts();
  } catch (e) {
    const l = $("alert-list");
    if (l) l.replaceChildren(mk("div", "msg bad", "تعذر جلب التنبيهات من الخادم"));
  }
}
/* ================= مركز حل المشاكل: وين؟ شو؟ كيف تنحل؟ ================= */
async function loadFixProblems(){
  const list = $("problems-list");
  try {
    const r = await fetch("/api/problems", {cache: "no-store"});
    state.problems = await r.json();
    state.problemsAt = Date.now();
    renderFixProblems();
  } catch (e) {
    if (list) list.replaceChildren(mk("div", "msg bad", "تعذر جلب المشاكل من الخادم"));
  }
}
function fixSection(title, cls){
  const box = mk("div", "fix-sec " + (cls || ""));
  box.appendChild(mk("h4", "", title));
  return box;
}
function renderFixProblems(){
  const list = $("problems-list");
  if (!list) return;
  const P = state.problems;
  if (!P){
    list.replaceChildren(mk("div", "hint", "جارٍ فحص الشبكة…"));
    return;
  }
  const problems = P.problems || [];
  const c = P.counts || {};
  const badge = $("problems-badge");
  if (badge){
    badge.textContent = problems.length;
    badge.className = "badge" + (problems.length ? "" : " zero");
  }
  const last = P.last_check ? new Date(P.last_check * 1000).toLocaleTimeString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : "—";
  $("problems-summary").textContent = problems.length
    ? ("مشاكل نشطة: " + problems.length + " · حرجة: " + (c.critical || 0) +
       " · تحذيرات: " + (c.warning || 0) + " · آخر فحص " + last)
    : ("آخر فحص " + last + " · أجهزة مراقبة: " + (c.devices || 0));
  list.replaceChildren();
  if (!problems.length){
    const ok = mk("div", "fix-healthy");
    ok.appendChild(mk("div", "fix-healthy-ico", "✓"));
    ok.appendChild(mk("h3", "", "الشبكة سليمة"));
    ok.appendChild(mk("p", "muted",
      "لا توجد مشاكل نشطة الآن. آخر فحص " + last +
      "، وسيظهر هنا أي عطل مع مكانه وخطوات حله فور حدوثه."));
    list.appendChild(ok);
    return;
  }
  for (const p of problems){
    const card = mk("article", "fix-card " + (p.severity || "warning"));
    const head = mk("div", "fix-head");
    head.appendChild(mk("span", "sev " + (p.severity || "warning"), p.severity_label || ""));
    head.appendChild(mk("h3", "", p.title));
    head.appendChild(mk("span", "fix-since", p.since_text || ""));
    card.appendChild(head);

    const where = fixSection("📍 وين المشكلة؟");
    const w = p.where || {};
    where.appendChild(mk("p", "",
      w.name + (w.ip ? " · " + w.ip : "") +
      (w.group && w.group !== "—" ? " · مجموعة " + w.group : "")));
    const chain = w.chain || [];
    if (chain.length > 1){
      where.appendChild(mk("p", "fix-chain",
        chain.map(x => x.name + (x.port ? " [" + x.port + "]" : "")).join(" ← ")));
    }
    if ((w.affected || []).length){
      where.appendChild(mk("p", "fix-affected",
        "متأثر خلفه (" + w.affected.length + "): " + w.affected.slice(0, 12).join("، ")));
    }
    card.appendChild(where);

    const what = fixSection("🔎 شو المشكلة؟");
    const wh = p.what || {};
    if (wh.summary) what.appendChild(mk("p", "", wh.summary));
    if (wh.cause){
      what.appendChild(mk("p", "",
        "السبب المرجّح: " + wh.cause +
        (wh.confidence ? " (ثقة " + wh.confidence +
          (wh.score != null ? " · " + wh.score + "%" : "") + ")" : "")));
    }
    for (const ev of (wh.evidence || []).slice(0, 6)){
      what.appendChild(mk("p", "fix-evidence", "• " + ev));
    }
    card.appendChild(what);

    const how = fixSection("🛠 كيف تنحل؟ خطوة بخطوة");
    const ol = mk("ol", "fix-steps");
    for (const s of (p.steps || [])){
      const li = mk("li", "");
      li.appendChild(mk("div", "fix-action", s.action));
      if (s.expect) li.appendChild(mk("div", "fix-expect", "المتوقع: " + s.expect));
      if (s.if_not) li.appendChild(mk("div", "fix-ifnot", "إذا ما زبطت: " + s.if_not));
      ol.appendChild(li);
    }
    how.appendChild(ol);
    card.appendChild(how);

    const verify = fixSection("✅ التحقق بعد الحل");
    verify.appendChild(mk("p", "", p.verify || ""));
    if (p.escalate) verify.appendChild(mk("p", "fix-escalate", "متى تصعّد: " + p.escalate));
    card.appendChild(verify);

    const ops = mk("div", "ops fix-ops");
    ops.appendChild(miniBtn("نسخ تقرير للفني", "", async () => {
      try {
        await navigator.clipboard.writeText(p.report_text || "");
        showToast("تم نسخ التقرير — الصقه في واتساب للفني", "ok");
      } catch (e) { showToast("تعذر النسخ من المتصفح", "bad"); }
    }));
    ops.appendChild(miniBtn("إعادة الفحص", "ghost", () => loadFixProblems()));
    if (w.name && chain.length) {
      ops.appendChild(miniBtn("تفاصيل الجهاز", "ghost", () => openDetail(w.name)));
    }
    card.appendChild(ops);
    list.appendChild(card);
  }
}

/* ================= ويدجت: أكثر المنافذ أخطاءً (FCS/Errors) ================= */
function portErrorScore(p){
  return (p.in_errors||0) + (p.out_errors||0) + (p.in_discards||0) + (p.out_discards||0)
    + (p.rx_fcs_errors||0) + (p.rx_jabbers||0) + (p.rx_runts||0) + (p.rx_fragments||0)
    + (p.tx_collisions||0) + (p.tx_excessive_collisions||0) + (p.tx_late_collisions||0);
}

function renderTopErrorPorts(j){
  const box = $("top-error-ports-list");
  const sum = $("top-error-ports-summary");
  if (!box) return;
  const devs = (j && j.devices) || [];
  const ports = [];
  for (const d of devs){
    if (!d.snmp_ok) continue; // فقط أجهزة لديها قراءة SNMP ناجحة
    for (const p of (d.ports || [])){
      const score = portErrorScore(p);
      if (score > 0 || (!p.up && !p.disabled)){
        ports.push({d, p, score});
      }
    }
  }
  ports.sort((a,b) => b.score - a.score || (b.p.in_errors||0) - (a.p.in_errors||0));
  const top = ports.slice(0, 6);
  box.replaceChildren();
  if (sum) sum.textContent = top.length ? (`${top.length} منفذ يحتاج اهتمام`) : "لا توجد منافذ بأخطاء ظاهرة";
  if (!top.length){
    box.appendChild(mk("div", "hint", "لا توجد أخطاء ظاهرة في المنافذ عبر SNMP."));
    return;
  }
  for (const it of top){
    const row = mk("div", "talker");
    const head = mk("div", "t");
    head.appendChild(mk("b", "", it.d.name + " · " + (it.p.name || "")));
    head.appendChild(mk("span", "", "أخطاء " + it.score));
    const bar = mk("div", "progress");
    const fill = mk("i", "");
    fill.style.width = Math.min(100, Math.max(2, Math.round(it.score * 20))) + "%";
    bar.appendChild(fill);
    row.append(head, bar);
    const errs = [];
    if (it.p.in_errors) errs.push("داخل " + it.p.in_errors);
    if (it.p.out_errors) errs.push("خارج " + it.p.out_errors);
    if (it.p.in_discards) errs.push("مهمل داخل " + it.p.in_discards);
    if (it.p.out_discards) errs.push("مهمل خارج " + it.p.out_discards);
    if (it.p.rx_fcs_errors) errs.push("FCS " + it.p.rx_fcs_errors);
    if (it.p.tx_collisions) errs.push("تصادم " + it.p.tx_collisions);
    if (it.p.tx_late_collisions) errs.push("تصادم متأخر " + it.p.tx_late_collisions);
    if (!it.p.up && !it.p.disabled) errs.push("بلا رابط");
    row.title = it.p.alias ? (it.p.alias + " · ") : "" + errs.join(" · ") + " — اضغط للتفاصيل";
    row.addEventListener("click", () => openDetail(it.d.name));
    box.appendChild(row);
  }
}

/* ================= ويدجت: أجهزة غير مستجيحة لـ SNMP ================= */
function renderSnmpDownDevices(j){
  const box = $("snmp-down-list");
  const sum = $("snmp-down-summary");
  if (!box) return;
  const devs = (j && j.devices) || [];
  const down = devs.filter(d => d.snmp_at && !d.snmp_ok);
  box.replaceChildren();
  if (sum) sum.textContent = down.length ? (`${down.length} جهاز لا يستجيب لـ SNMP`) : "كل الأجهزة المستجيحة لـ SNMP تعمل";
  if (!down.length){
    box.appendChild(mk("div", "hint", "لا توجد أجهزة غير مستجيحة لـ SNMP في هذه اللحظة."));
    return;
  }
  for (const d of down.slice(0, 8)){
    const row = mk("div", "talker bad");
    const head = mk("div", "t");
    head.appendChild(mk("b", "", d.name));
    head.appendChild(mk("span", "", "SNMP"));
    const bar = mk("div", "progress");
    const fill = mk("i", "bad");
    fill.style.width = "100%";
    bar.appendChild(fill);
    row.append(head, bar);
    const at = d.snmp_at ? new Date(d.snmp_at * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : "غير معروف";
    row.title = (d.snmp_error || "لا استجابة SNMP") + " · آخر محاولة: " + at + " · " + d.ip;
    row.addEventListener("click", () => openDetail(d.name));
    box.appendChild(row);
  }
}

/* ================= widet: تجميع الأجهزة حسب المجموعة ================= */
function renderGroupCards(j){
  const box = $("group-summary-list");
  const sum = $("group-summary-summary");
  if (!box) return;
  const devs = (j && j.devices) || [];
  const groups = new Map();
  for (const d of devs){
    const g = d.group || "عام";
    const cur = groups.get(g) || {total:0, up:0, down:0, other:0};
    cur.total++;
    if (d.eff === "up") cur.up++;
    else if (d.eff === "down") cur.down++;
    else cur.other++;
    groups.set(g, cur);
  }
  box.replaceChildren();
  let total=0, up=0, down=0;
  for (const [name, g] of [...groups].sort((a,b)=>b[1].total-a[1].total)){
    total += g.total; up += g.up; down += g.down;
    const pill = mk("button", "port " + (g.down?"bad":(g.other?"":"up")), name);
    pill.type="button";
    pill.title = "المجموع " + g.total + " · يعمل " + g.up + (g.down?" · متوقف " + g.down:"") + (g.other?" · آخر " + g.other:"");
    pill.addEventListener("click", ()=>{ $("group").value = name; $("group").dispatchEvent(new Event("change")); });
    const inner = mk("div","","");
    inner.appendChild(mk("b","", name));
    inner.appendChild(mk("span","muted", " (" + g.up + "/" + g.total + ")"));
    pill.appendChild(inner);
    box.appendChild(pill);
  }
  if (sum){
    const bad = total ? (Math.round((down + (total-up-down)) * 100 / total)) : 0;
    sum.textContent = total ? (`إجمالي ${total} جهاز · يعمل ${up} · متأثر ${total-up}`) : "لا توجد أجهزة";
  }
}

function miniBtn(text, cls, fn){
  const b = mk("button", "btn mini " + (cls || ""), text);
  b.type = "button";
  b.addEventListener("click", (e) => { e.stopPropagation(); fn(); });
  return b;
}
const ACK_LBL = {acknowledged: "تم الاستلام", in_progress: "جارٍ المعالجة", resolved: "تم الحل"};

function renderAlerts(){
  const list = $("alert-list");
  const mlist = $("maint-list");
  if (!list || !mlist) return;
  const A = state.alerts;
  if (!A){
    list.replaceChildren(mk("div", "hint", "جارٍ تحميل التنبيهات…"));
    return;
  }
  const c = A.counts || {};
  $("alert-summary").textContent = "حرجة: " + (c.critical || 0) +
    " · تحذيرات: " + (c.warning || 0) + " · غير مؤكدة: " + (c.unacked || 0) +
    " · صيانة: " + (A.maintenance || []).length;
  updateAlertBadges(c);
  const alerts = A.alerts || [];
  list.replaceChildren();
  if (!alerts.length){
    list.appendChild(mk("div", "alerts-empty", "لا توجد تنبيهات نشطة — كل شيء يعمل."));
  }
  const selected = state.alertSel || (state.alertSel = new Set());
  const keys = new Set(alerts.map(a=>a.key));
  for (const k of Array.from(selected)) if(!keys.has(k)) selected.delete(k);

  if (alerts.length){
    const bulk = mk("div", "alert-bulk");
    const left = mk("div", "bulk-left");
    const selAll = document.createElement("input"); selAll.type="checkbox"; selAll.className="alert-check";
    selAll.checked = alerts.length>0 && alerts.every(a=>selected.has(a.key));
    selAll.title = "تحديد الكل";
    selAll.addEventListener("change", ()=>{ alerts.forEach(a=> selAll.checked ? selected.add(a.key) : selected.delete(a.key)); renderAlerts(); });
    left.append(selAll, mk("span","muted","تحديد الكل"), mk("span","muted", selected.size ? ("المحدد: "+selected.size) : ""));
    const acts = mk("div","bulk-acts");
    acts.appendChild(miniBtn("تأكيد المحدد","", async ()=>{
      const todo = alerts.filter(a=>selected.has(a.key) && !a.acked);
      for (const a of todo){ try{ await postJSON("/api/alerts/ack",{key:a.key,ack:true,status:"acknowledged",note:"",name:a.name}); }catch(e){} }
      selected.clear(); loadAlerts();
    }));
    const mb = miniBtn("صيانة للمحدد","ghost admin-only", async ()=>{
      const names = [...new Set(alerts.filter(a=>selected.has(a.key)).map(a=>a.name))];
      for (const n of names){ try{ await postJSON("/api/devices/" + encodeURIComponent(n) + "/maintenance", {minutes:60}); }catch(e){} }
      selected.clear(); loadAlerts();
    });
    acts.appendChild(mb);
    bulk.append(left, acts);
    list.appendChild(bulk);
  }

  for (const a of alerts){
    const card = mk("div", "alert " + (a.severity || "warning") + (a.acked ? " acked" : ""));
    const pick = document.createElement("input"); pick.type="checkbox"; pick.className="alert-check";
    pick.checked = selected.has(a.key);
    pick.addEventListener("change", ()=>{ if(pick.checked) selected.add(a.key); else selected.delete(a.key); renderAlerts(); });
    const sev = mk("span", "sev " + (a.severity || "warning"),
      a.severity === "critical" ? "حرج" : (a.severity === "warning" ? "تحذير" : "معلومة"));
    const body = mk("div", "msg");
    body.appendChild(mk("b", "", a.message));
    const meta = mk("div", "meta", a.name + " · " + a.ip + " · منذ " + fmtDur(a.duration) +
      (a.detail ? " · " + a.detail : ""));
    body.appendChild(meta);
    if (a.acked && a.ack_status){
      body.appendChild(mk("div", "meta",
        "الحالة: " + (ACK_LBL[a.ack_status] || a.ack_status) +
        (a.ack_note ? " · ملاحظة: " + a.ack_note : "") +
        (a.ack_at ? " · " + new Date(a.ack_at * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : "")));
    }
    if (a.type === "device_down" && a.name){
      const sug = mk("div", "meta", "");
      body.appendChild(sug);
      fetch("/api/incidents/suggestions?name=" + encodeURIComponent(a.name), {cache:"no-store"})
        .then(r=>r.json()).then(js=>{
          const items=(js&&js.items)||[]; if(!items.length) return;
          sug.textContent = "حلول سابقة: " + items.map(it=>it.resolution).slice(0,3).join(" | ");
        }).catch(()=>{});
    }
    const ackrow = mk("div", "ackrow compact");
    const sel = document.createElement("select");
    for (const [v, t] of Object.entries(ACK_LBL)){
      const o = document.createElement("option");
      o.value = v; o.textContent = t;
      if ((a.ack_status || "acknowledged") === v) o.selected = true;
      sel.appendChild(o);
    }
    const note = document.createElement("input");
    note.placeholder = "ملاحظة (اختياري)";
    note.maxLength = 200;
    note.value = a.ack_note || "";
    ackrow.append(sel, note);
    const actions = mk("div","alert-actions");
    const btns = mk("div","ops");
    btns.appendChild(miniBtn(a.acked ? "تحديث" : "تأكيد", "", async () => {
      try {
        await postJSON("/api/alerts/ack", {key: a.key, ack: true,
          status: sel.value, note: note.value, name: a.name});
        loadAlerts();
      } catch (e) { setError("تعذر تحديث التنبيه: " + e.message); }
    }));
    if (a.acked){
      btns.appendChild(miniBtn("إلغاء", "ghost", async () => {
        try { await postJSON("/api/alerts/ack", {key: a.key, ack: false}); loadAlerts(); }
        catch (e) { setError("تعذر إلغاء التأكيد"); }
      }));
    }
    btns.appendChild(miniBtn("صيانة", "ghost", () => openMaint(a.name)));
    btns.appendChild(miniBtn("تفاصيل", "ghost", () => openDetail(a.name)));
    actions.append(ackrow, btns);
    card.append(pick, sev, body, actions);
    if (a.ack_status === "resolved") card.classList.add("resolved");
    list.appendChild(card);
  }
  mlist.replaceChildren();
  const maint = A.maintenance || [];
  $("maint-count").textContent = maint.length ? "(" + maint.length + ")" : "";
  if (!maint.length){
    mlist.appendChild(mk("div", "hint", "لا يوجد جهاز في وضع الصيانة حالياً."));
  }
  for (const m of maint){
    const until = new Date(m.until * 1000);
    const left = Math.max(0, Math.round((m.until * 1000 - Date.now()) / 1000));
    const card = mk("div", "alert info");
    card.appendChild(mk("span", "sev info", "صيانة"));
    const body = mk("div", "msg");
    body.appendChild(mk("b", "", m.name));
    body.appendChild(mk("div", "meta", "حتى " + until.toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) +
      " · متبقٍ " + fmtDur(left)));
    card.appendChild(body);
    const ops = mk("div", "ops");
    ops.appendChild(miniBtn("إيقاف الصيانة", "ghost admin-only", () => doMaint(m.name, 0)));
    card.appendChild(ops);
    mlist.appendChild(card);
  }
}
const MSTATUS_LBL = {active: "نشطة الآن", upcoming: "قادمة", ended: "منتهية", disabled: "معطّلة"};
function pad2(n){ return String(n).padStart(2, "0"); }
function toLocalInput(epoch){
  const d = new Date(epoch * 1000);
  return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) +
    "T" + pad2(d.getHours()) + ":" + pad2(d.getMinutes());
}
function defaultWindow(){
  const start = new Date();
  start.setSeconds(0, 0);
  start.setMinutes(Math.ceil(start.getMinutes() / 5) * 5);
  const end = new Date(start.getTime() + 2 * 3600 * 1000);
  return [toLocalInput(start.getTime() / 1000), toLocalInput(end.getTime() / 1000)];
}
function labelScope(s){
  if (s.scope_label) return s.scope_label;
  const sc = String(s.scope || "");
  if (sc === "all") return "كل الأجهزة";
  if (sc.startsWith("group:")) return "القسم: " + sc.slice(6);
  if (sc.startsWith("kind:")) return "النوع: " + sc.slice(5);
  if (sc.startsWith("device:")) return sc.slice(7);
  return sc;
}
function openMaint(name){
  state.maintName = name || null;
  const opts = $("maint-opts");
  if (opts) opts.hidden = !name;
  const d = name ? ((state.data && state.data.devices) || []).find(x => x.name === name) : null;
  const until = d && d.maint_until ? new Date(d.maint_until * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : "";
  $("maint-text").textContent = !name
    ? "حدّد أجهزة أو قسماً كاملاً وفترة زمنية. يستمر جمع البيانات، وتتوقف التنبيهات وتُستبعد الفترة من تقارير SLA."
    : (until
      ? "الجهاز " + name + " في وضع الصيانة حتى " + until + ". لن تُرسل تنبيهات حتى انتهاء المدة."
      : "اختر مدة الصيانة للجهاز " + name + " — لن تُرسل تنبيهات خلالها ولن يظهر في مركز التنبيهات.");
  const [a, b] = defaultWindow();
  if ($("mw-start") && (!$("mw-start").value || !name)) $("mw-start").value = a;
  if ($("mw-end") && (!$("mw-end").value || !name)) $("mw-end").value = b;
  loadSchedules();
  $("maint").showModal();
}

const DAY_LBL = ["الإثنين", "الثلاثاء", "الأربعاء", "الخميس", "الجمعة", "السبت", "الأحد"];
function hm(min){ const h = Math.floor(min / 60), m = min % 60; return String(h).padStart(2, "0") + ":" + String(m).padStart(2, "0"); }
function fillScopeSelect(sel){
  if (!sel || sel.options.length) return;
  const d = state.data || {};
  const frag = document.createDocumentFragment();
  const all = document.createElement("option"); all.value = "all"; all.textContent = "كل الأجهزة";
  frag.appendChild(all);
  const kinds = [...new Set((d.devices || []).map(x => x.kind).filter(Boolean))].sort();
  for (const k of kinds){
    const o = document.createElement("option"); o.value = "kind:" + k; o.textContent = "نوع: " + k;
    frag.appendChild(o);
  }
  const groups = [...new Set((d.devices || []).map(x => x.group).filter(Boolean))].sort();
  for (const gr of groups){
    const o = document.createElement("option"); o.value = "group:" + gr; o.textContent = "مجموعة: " + gr;
    frag.appendChild(o);
  }
  for (const dev of (d.devices || []).slice().sort((a, b) => a.name.localeCompare(b.name))){
    const o = document.createElement("option"); o.value = dev.name; o.textContent = dev.name;
    frag.appendChild(o);
  }
  sel.appendChild(frag);
}
function schedMeta(s){
  if (s.kind === "oneoff" && s.starts_at && s.ends_at){
    const a = new Date(s.starts_at * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"));
    const b = new Date(s.ends_at * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"));
    return a + " ← " + b;
  }
  if (s.weekday == null) return "—";
  return DAY_LBL[s.weekday] + " · " + hm(s.start_min) + " · " + s.duration_min + " دقيقة";
}
function schedCard(s, box){
  const card = mk("div", "alert info");
  const body = mk("div", "msg");
  body.appendChild(mk("b", "", labelScope(s)));
  const meta = mk("div", "meta", schedMeta(s));
  meta.appendChild(document.createTextNode(" · " + (s.device_count || 0) + " جهاز"));
  if (s.reason) meta.appendChild(document.createTextNode(" · " + s.reason));
  body.appendChild(meta);
  if (s.kind !== "oneoff" || s.status !== "active"){
    body.appendChild(mk("div", "meta", "الحالة: " + (MSTATUS_LBL[s.status] || s.status)));
  }
  const ops = mk("div", "ops");
  ops.appendChild(miniBtn("حذف", "ghost admin-only", async () => {
    if (!confirm("حذف هذه النافذة؟ لن يُحتسب وقتها النشط ضمن الصيانة.")) return;
    try {
      await fetch("/api/maintenance/schedules/" + s.id, {method: "DELETE"});
      loadSchedules(); loadAlerts();
    } catch(e){ setError("تعذر الحذف"); }
  }));
  card.append(mk("span", "sev " + (s.status === "active" ? "info" : "warning"),
    MSTATUS_LBL[s.status] || "جدولة"), body, ops);
  box.appendChild(card);
}
function renderMaintPlan(rows){
  const box = $("maint-plan-list");
  if (!box) return;
  const live = (rows || []).filter(s => s.status === "active" || s.status === "upcoming");
  const count = $("maint-plan-count");
  if (count) count.textContent = live.length ? "(" + live.length + ")" : "";
  box.replaceChildren();
  if (!live.length){
    box.appendChild(mk("div", "hint", "لا توجد نوافذ صيانة قادمة."));
    return;
  }
  for (const s of live) schedCard(s, box);
}
async function loadSchedules(){
  const wbox = $("ms-list"), obox = $("mw-list");
  fillScopeSelect($("ms-scope"));
  fillScopeSelect($("mw-scope"));
  try {
    const j = await fetch("/api/maintenance/schedules", {cache: "no-store"}).then(r => r.json());
    const rows = j.schedules || [];
    state.schedules = rows;
    const weekly = rows.filter(s => s.kind !== "oneoff");
    const oneoff = rows.filter(s => s.kind === "oneoff");
    if (obox){
      obox.replaceChildren();
      const live = oneoff.filter(s => s.status !== "ended");
      if (!live.length) obox.appendChild(mk("div", "hint", "لا توجد نوافذ محددة قادمة أو نشطة."));
      for (const s of live) schedCard(s, obox);
      for (const s of oneoff.filter(s => s.status === "ended").slice(-3).reverse()) schedCard(s, obox);
    }
    if (wbox){
      wbox.replaceChildren();
      if (!weekly.length) wbox.appendChild(mk("div", "hint", "لا توجد نوافذ أسبوعية."));
      for (const s of weekly) schedCard(s, wbox);
    }
    renderMaintPlan(rows);
  } catch(e){
    if (wbox) wbox.replaceChildren(mk("div", "msg bad", "تعذر جلب الجدولة"));
  }
}
if ($("mw-add")) $("mw-add").addEventListener("click", async () => {
  const start = $("mw-start").value, end = $("mw-end").value;
  if (!start || !end){ setError("حدّد وقت البداية والنهاية"); return; }
  const startsAt = new Date(start).getTime() / 1000;
  const endsAt = new Date(end).getTime() / 1000;
  if (!(endsAt > startsAt)){ setError("وقت النهاية يجب أن يكون بعد البداية"); return; }
  try {
    await postJSON("/api/maintenance/windows", {
      scope: $("mw-scope").value, starts_at: startsAt, ends_at: endsAt,
      reason: $("mw-reason").value || ""
    });
    $("mw-reason").value = "";
    const [a, b] = defaultWindow();
    $("mw-start").value = a; $("mw-end").value = b;
    loadSchedules(); loadAlerts();
  } catch(e){ setError("تعذر جدولة النافذة: " + e.message); }
});
if ($("ms-add")) $("ms-add").addEventListener("click", async () => {
  try {
    await postJSON("/api/maintenance/schedules", {
      scope: $("ms-scope").value,
      weekday: Number($("ms-day").value),
      start: $("ms-start").value || "02:00",
      duration_min: Number($("ms-dur").value) || 60,
      reason: $("ms-reason").value || ""
    });
    $("ms-reason").value = "";
    loadSchedules();
  } catch(e){ setError("تعذر إضافة الجدول: " + e.message); }
});
function updateMaintHint(){
  const el = $("det-maint-hint");
  if (!el) return;
  const d = ((state.data && state.data.devices) || []).find(x => x.name === state.detailName);
  const until = d && d.maint_until ? new Date(d.maint_until * 1000) : null;
  el.textContent = until && until.getTime() > Date.now()
    ? "مفعّل حتى " + until.toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) + " — لن تُرسل تنبيهات."
    : "غير مفعّل — تُرسل التنبيهات عند أي مشكلة.";
}
async function doMaint(name, minutes){
  try {
    await postJSON("/api/devices/" + encodeURIComponent(name) + "/maintenance",
      {minutes: minutes});
    if ($("maint").open) $("maint").close();
    await load();
    updateMaintHint();
    loadAlerts();
    loadSchedules();
  } catch (e) {
    setError("تعذر ضبط وضع الصيانة: " + String((e && e.message) || e));
  }
}

/* ================= التقارير (SLA) ================= */
const RANGE_LBL = {"1h": "ساعة", "6h": "6 ساعات", "24h": "24 ساعة",
                   "7d": "7 أيام", "30d": "30 يوماً", "90d": "90 يوماً"};
function bigCard(label, value, cls){
  const c = mk("div", "card " + (cls || ""));
  c.appendChild(mk("span", "ico", cardIcon(label)));
  c.appendChild(mk("div", "k", label));
  c.appendChild(mk("b", "", value));
  return c;
}
async function loadReports(){
  if (state.reportBusy) return;
  state.reportBusy = true;
  const hint = $("rep-hint");
  if (hint) hint.textContent = "جارٍ حساب التقارير…";
  try {
    const r = await fetch("/api/reports?range=" + encodeURIComponent(state.reportRange),
      {cache: "no-store"});
    state.report = await r.json();
    state.reportAt = Date.now();
    renderReports();
  } catch (e) {
    if (hint) hint.textContent = "تعذر جلب التقرير — تحقق من الاتصال بالخادم.";
  } finally {
    state.reportBusy = false;
  }
}
function renderReports(){
  const rep = state.report;
  if (!rep) return;
  const s = rep.summary || {};
  const range = RANGE_LBL[rep.range] || rep.range;
  $("rep-cards").replaceChildren(
    bigCard("إجمالي الأجهزة", String(s.devices ?? "—"), ""),
    bigCard("مراقَبة بسجل", String(s.monitored ?? "—"), "neutral"),
    bigCard("متوسط التوفر", s.pct == null ? "—" : s.pct + "%",
      s.pct == null ? "" : (s.pct >= 99 ? "ok" : (s.pct >= 95 ? "warn" : "bad"))),
    bigCard("الانقطاعات", String(s.outages ?? 0), (s.outages ? "warn" : "ok")),
    bigCard("زمن التوقف الكلي", fmtDur(s.downtime || 0), (s.downtime ? "warn" : "ok")),
    bigCard("تغطية القياس", s.coverage_pct == null ? "—" : s.coverage_pct + "%",
      s.coverage_pct == null ? "" : (s.coverage_pct >= 95 ? "ok" : (s.coverage_pct >= 80 ? "warn" : "bad")))
  );
  const fmtT = (t)=> new Date(t*1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"),{month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit"});
  $("rep-hint").textContent = "المدة: " + range + " · " + fmtT(rep.since) + " ← " + fmtT(rep.until) +
    (s.coverage_pct != null && s.coverage_pct < 95
      ? " · تنبيه: تغطية القياس " + s.coverage_pct + "% فقط، فالنسب محسوبة من العيّنات الموجودة" : "") +
    (s.legacy_unknown_samples
      ? " · " + s.legacy_unknown_samples + " عيّنة ساعية قديمة مجهولة النتيجة مستبعدة من النسبة" : "");
  const tb = $("rep-tbody");
  const frag = document.createDocumentFragment();
  const devs = rep.devices || [];
  if (!devs.length){
    const tr = document.createElement("tr");
    const td0 = document.createElement("td");
    td0.colSpan = 11;
    td0.className = "hint";
    td0.textContent = "لا توجد أجهزة.";
    tr.appendChild(td0);
    frag.appendChild(tr);
  }
  for (const d of devs){
    const tr = document.createElement("tr");
    tr.style.cursor = "pointer";
    tr.title = "اضغط لعرض تفاصيل " + d.name;
    tr.addEventListener("click", () => openDetail(d.name));
    const nameTd = td(d.name, "name");
    if (d.maint_until && d.maint_until * 1000 > Date.now())
      nameTd.appendChild(mk("span", "maint-badge", "صيانة"));
    tr.appendChild(nameTd);
    const av = document.createElement("td");
    const pct = d.pct;
    const bar = mk("span", "sla-bar");
    const fill = mk("i", pct == null ? "" : (pct >= 99 ? "" : (pct >= 95 ? "mid" : "bad")));
    fill.style.width = (pct == null ? 0 : Math.max(2, Math.min(100, pct))) + "%";
    bar.appendChild(fill);
    av.append(bar, mk("span", "pct", pct == null ? "—" : pct + "%"));
    tr.appendChild(av);
    const heatTd = document.createElement("td");
    const heat = mk("span", "heat");
    const days = new Map((d.days || []).map(x => [x.d, x.pct]));
    for (let i = 29; i >= 0; i--){
      const v = days.has(i) ? days.get(i) : null;
      const cell = mk("i", v == null ? "hna" : (v >= 99 ? "h99" : (v >= 95 ? "h95" : "h0")));
      cell.title = (i === 0 ? "اليوم" : "قبل " + i + " يوم") + ": " +
        (v == null ? "لا بيانات" : v + "%");
      heat.appendChild(cell);
    }
    heatTd.appendChild(heat);
    tr.appendChild(heatTd);
    tr.appendChild(td(d.avg_rtt == null ? "—" : Math.round(d.avg_rtt) + " ms"));
    tr.appendChild(td(String(d.outages || 0), d.outages ? "sig-bad" : ""));
    tr.appendChild(td(fmtDur(d.downtime || 0)));
    tr.appendChild(td(d.mttr == null ? "—" : fmtDur(d.mttr)));
    tr.appendChild(td(d.avg_cpu == null ? "—" : d.avg_cpu + "%"));
    tr.appendChild(td(d.avg_mem == null ? "—" : d.avg_mem + "%"));
    tr.appendChild(td(fmtBps(d.peak_in || 0) + " / " + fmtBps(d.peak_out || 0)));
    tr.appendChild(td(String(d.samples || 0), "sub"));
    frag.appendChild(tr);
  }
  tb.replaceChildren(frag);
  document.querySelectorAll("#rep-ranges button[data-range]").forEach(b =>
    b.classList.toggle("active", b.dataset.range === state.reportRange));
  $("rep-export").href = "/api/reports/export?range=" + encodeURIComponent(state.reportRange) + "&lang=" + (window.NabdI18n ? NabdI18n.lang : "ar");
  $("rep-export-html").href = "/api/reports/export?range=" + encodeURIComponent(state.reportRange) + "&format=html";
  renderSmartSummary();
}

async function renderSmartSummary(){
  const box = $("sm-body");
  if (!box) return;
  $("sm-range").textContent = "(" + (RANGE_LBL[state.reportRange] || state.reportRange) + ")";
  try {
    const s = await fetch("/api/summary?range=" + encodeURIComponent(state.reportRange),
      {cache: "no-store"}).then(r => r.json());
    const rows = [];
    rows.push(mk("div", "", "متوسط التوفر: " + (s.pct == null ? "—" : s.pct + "%") +
      " · انقطاعات: " + (s.outages || 0) + " · توقف: " + fmtDur(s.downtime || 0) +
      (s.mttr != null ? (" · MTTR: " + fmtDur(s.mttr)) : "")));
    if ((s.flapping || []).length){
      rows.push(mk("div", "", "🔁 أجهزة متذبذبة: " + s.flapping.map(x =>
        x.name + " (" + x.outages + " انقطاع)").join("، ")));
    }
    if ((s.slowest || []).length){
      rows.push(mk("div", "", "🐢 أبطأ استجابة: " + s.slowest.map(x =>
        x.name + " (" + Math.round(x.avg_rtt) + "ms)").join("، ")));
    }
    if ((s.worst || []).length){
      rows.push(mk("div", "", "📉 أسوأ توفر: " + s.worst.map(x =>
        x.name + " (" + x.pct + "%)").join("، ")));
    }
    if ((s.incidents || []).length){
      rows.push(mk("div", "", "⚡ أكثر انقطاعات مسجلة: " + s.incidents.slice(0, 5).map(x =>
        x.name + " (" + x.count + (x.open ? "، مفتوح" : "") + ")").join("، ")));
    }
    rows.push(mk("div", "", "🆕 جديد في الفترة: " + (s.new_devices || 0) + " جهاز · " +
      (s.new_clients || 0) + " متصل واي فاي"));
    box.replaceChildren(...rows);
  } catch(e) {
    box.textContent = "تعذر حساب الملخص: " + e.message;
  }
}

/* ================= خريطة الشبكة ================= */
const MAP_KEY = "nabd.map.v1";
const MAP_COLORS = {up: "var(--ok)", down: "var(--bad)", unreachable: "var(--warn)", unknown: "var(--off)"};
function loadMapPos(){
  try { return JSON.parse(localStorage.getItem(MAP_KEY) || "{}") || {}; }
  catch (e) { return {}; }
}
function saveMapPos(){
  try { localStorage.setItem(MAP_KEY, JSON.stringify(state.mapPos || {})); }
  catch (e) {}
}
function mapLayout(devs){
  const names = new Set(devs.map(d => d.name));
  const byName = new Map(devs.map(d => [d.name, d]));
  const kids = new Map();
  const isChild = new Set();
  for (const d of devs){
    if (d.parent && names.has(d.parent) && d.parent !== d.name){
      if (!kids.has(d.parent)) kids.set(d.parent, []);
      kids.get(d.parent).push(d.name);
      isChild.add(d.name);
    }
  }
  // roots grouped by group for visual separation
  const roots = devs.filter(d => !isChild.has(d.name)).map(d => d.name)
    .sort((a,b)=>((byName.get(a)?.group||"") .localeCompare((byName.get(b)?.group||""),(window.NabdI18n?NabdI18n.locale():"ar-SY")) || a.localeCompare(b,(window.NabdI18n?NabdI18n.locale():"ar-SY"))));
  const narrow = $("mapwrap").clientWidth < 700;
  const nodeW = 168, nodeH = 50, gapX = 72, gapY = 18, padX = 50, padY = 40;
  const maxRows = narrow ? 10 : 14; // wrap a level into multiple columns when long
  const pos = {};
  const seen = new Set();
  let level = roots.slice();
  let levelIndex = 0;
  let maxX = 0, maxY = 0;
  // Horizontal tree: levels flow left -> right, nodes stacked vertically per level
  while (seen.size < devs.length){
    if (!level.length){
      const rest = devs.find(d => !seen.has(d.name));
      if (!rest) break;
      level = [rest.name];
    }
    level = level.filter(n => !seen.has(n));
    level.forEach(n => seen.add(n));
    // keep children grouped under parent order when possible
    level.sort((a,b)=>{
      const pa = byName.get(a)?.parent||"", pb = byName.get(b)?.parent||"";
      const ga = byName.get(a)?.group||"", gb = byName.get(b)?.group||"";
      return pa.localeCompare(pb,(window.NabdI18n?NabdI18n.locale():"ar-SY")) || ga.localeCompare(gb,(window.NabdI18n?NabdI18n.locale():"ar-SY")) || a.localeCompare(b,(window.NabdI18n?NabdI18n.locale():"ar-SY"));
    });
    const cols = Math.ceil(level.length / maxRows) || 1;
    level.forEach((n, i) => {
      const row = i % maxRows;
      const colBand = Math.floor(i / maxRows);
      const x = padX + levelIndex * (nodeW + gapX) + colBand * (nodeW + 24);
      const y = padY + row * (nodeH + gapY);
      pos[n] = {x, y};
      if (x > maxX) maxX = x;
      if (y > maxY) maxY = y;
    });
    // advance by number of sub-columns used in this level
    levelIndex += cols;
    level = level.flatMap(n => (kids.get(n) || []).slice().sort((a,b)=>a.localeCompare(b,(window.NabdI18n?NabdI18n.locale():"ar-SY"))));
  }
  const W = Math.max(narrow ? 700 : 1100, maxX + nodeW + padX);
  const H = Math.max(narrow ? 520 : 560, maxY + nodeH + padY);
  const saved = state.mapPos || {};
  for (const n of Object.keys(pos)){
    const sp = saved[n];
    if (sp && typeof sp.x === "number" && typeof sp.y === "number")
      pos[n] = {x: sp.x, y: sp.y};
  }
  return {pos, W, H, nodeW, nodeH, roots, kids};
}
function svgPoint(svg, ev){
  const p = svg.createSVGPoint();
  p.x = ev.clientX; p.y = ev.clientY;
  return p.matrixTransform(svg.getScreenCTM().inverse());
}
function mapLocal(g, svg, ev){
  const p = svg.createSVGPoint();
  p.x = ev.clientX; p.y = ev.clientY;
  const m = g.getScreenCTM();
  return m ? p.matrixTransform(m.inverse()) : p;
}
/* ================= سجل الأحداث ================= */
function historyQuery(){
  const p = new URLSearchParams({range: state.historyRange,
                                 limit: $("ev-limit").value});
  const q = $("ev-q").value.trim();
  const t = $("ev-type").value;
  const n = $("ev-name").value;
  if (q) p.set("q", q);
  if (t) p.set("type", t);
  if (n) p.set("name", n);
  return p.toString();
}
async function loadHistory(){
  if (state.historyBusy) return;
  state.historyBusy = true;
  try {
    const r = await fetch("/api/events?" + historyQuery(), {cache: "no-store"});
    if (!r.ok) throw new Error("HTTP " + r.status);
    state.history = await r.json();
    state.historyAt = Date.now();
    renderHistory();
  } catch (e) {
    setError("تعذر جلب السجل: " + e.message);
  } finally { state.historyBusy = false; }
}
function renderHistory(){
  const j = state.history;
  if (!j) return;
  const types = Object.fromEntries((j.types || []).map(x => [x.type, x.count]));
  $("ev-export").href = "/api/events/export?" + historyQuery() + "&lang=" + (window.NabdI18n ? NabdI18n.lang : "ar");
  $("ev-count").textContent = "(" + j.events.length + " من " + j.total + ")";
  $("ev-hint").textContent = j.total
    ? "أحدث الأحداث أولاً — " + j.total + " حدث مطابق للفلاتر"
    : "لا توجد أحداث في هذه الفترة.";
  const cards = $("ev-cards");
  const stats = [
    ["إجمالي الأحداث", j.total, "neutral"],
    ["سقوط", types.down || 0, "bad"],
    ["عودة", types.up || 0, "ok"],
    ["منافذ/CPU/SFP", (types.port_down || 0) + (types.high_cpu || 0) + (types.sfp_low || 0), "warn"],
  ];
  cards.replaceChildren(...stats.map(([label, value, cls]) => {
    const c = mk("div", "card " + cls);
    c.append(mk("span", "ico", cardIcon(label)), mk("span", "k", label),
             mk("b", "", String(value)));
    return c;
  }));
  const body = $("ev-tbody");
  const frag = document.createDocumentFragment();
  for (const e of j.events){
    const tr = document.createElement("tr");
    const when = new Date(e.ts * 1000);
    tr.appendChild(td(when.toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")), "sub"));
    tr.appendChild(td(fmtDur(j.now - e.ts) + " مضت", "sub"));
    tr.appendChild(td(e.name || "—"));
    tr.appendChild(td(e.ip || "—", "sub"));
    const cell = document.createElement("td");
    const pill = mk("span", "pill ev-" + e.type,
      (EVC[e.type] || e.type));
    pill.title = e.type;
    cell.appendChild(pill);
    tr.appendChild(cell);
    frag.appendChild(tr);
  }
  if (!j.events.length){
    const tr = document.createElement("tr");
    const cell = td("لا توجد نتائج — جرّب توسيع المدة أو إزالة البحث", "sub");
    cell.colSpan = 5;
    tr.appendChild(cell);
    frag.appendChild(tr);
  }
  body.replaceChildren(frag);
}

const AUDIT_RULES = [
  ["/api/login", "تسجيل دخول"],
  ["/api/logout", "تسجيل خروج"],
  ["/api/settings", "تعديل الإعدادات"],
  ["/maintenance", "وضع/إلغاء صيانة"],
  ["/api/telegram/test", "رسالة تيليجرام تجريبية"],
  ["/api/alerts/ack", "تأكيد تنبيه"],
  ["/api/scan/start", "بدء فحص شبكة"],
  ["/api/scan/add", "إضافة أجهزة من الفحص"],
  ["/api/snmp/poll", "استعلام SNMP"],
  ["/api/db/", "عملية على قاعدة البيانات"],
  ["/api/clients/", "إدارة المتصلين"],
  ["/api/incidents/", "عملية على الانقطاعات"],
  ["/api/devices/", "تعديل/حذف أو اختبار جهاز"],
  ["/api/devices", "إضافة جهاز"],
];
function auLabel(action){
  const a = String(action || "");
  for (const [part, label] of AUDIT_RULES) if (a.includes(part)) return label;
  return a;
}
async function loadAudit(){
  if (state.auditBusy) return;
  state.auditBusy = true;
  try {
    const p = new URLSearchParams({range: state.auditRange, q: $("au-q").value.trim(), limit: 300});
    const r = await fetch("/api/audit?" + p, {cache: "no-store"});
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || ("HTTP " + r.status));
    state.audit = j;
    state.auditAt = Date.now();
    renderAudit();
  } catch (e) {
    setError("تعذر جلب سجل التدقيق: " + e.message);
  } finally { state.auditBusy = false; }
}
function renderAudit(){
  const j = state.audit;
  if (!j) return;
  $("au-count").textContent = "(" + (j.entries || []).length + " من " + (j.total || 0) + ")";
  const body = $("au-tbody");
  const frag = document.createDocumentFragment();
  for (const e of (j.entries || [])){
    const tr = document.createElement("tr");
    tr.appendChild(td(new Date(e.ts * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")), "sub"));
    tr.appendChild(td(e.role === "admin" ? "مدير" : (e.role === "viewer" ? "مشاهد" : (e.role || "—")), "sub"));
    tr.appendChild(td(e.ip || "—", "sub"));
    tr.appendChild(td(auLabel(e.action)));
    tr.appendChild(td(e.target || "—"));
    tr.appendChild(td(e.details || "—", "sub"));
    frag.appendChild(tr);
  }
  if (!(j.entries || []).length){
    const tr = document.createElement("tr");
    const cell = td("لا توجد عمليات مسجّلة في هذه الفترة", "sub");
    cell.colSpan = 6;
    tr.appendChild(cell);
    frag.appendChild(tr);
  }
  body.replaceChildren(frag);
}
const INC_KIND = {device:"جهاز", port:"منفذ", reboot:"إعادة تشغيل"};
const openIncidents = new Set();
let incidentSeq = 0;
async function loadIncidents(){
  const seq = ++incidentSeq;
  const p = new URLSearchParams({state:$("in-state").value, kind:$("in-kind").value,
    days:$("in-days").value, q:$("in-q").value.trim()});
  try {
    const r = await fetch("/api/incidents?" + p, {cache:"no-store"});
    const j = await r.json();
    if (seq !== incidentSeq) return;
    if (!j.ok) throw new Error(j.error || ("HTTP " + r.status));
    renderIncidents(j);
  } catch (e) { setError("تعذر جلب الانقطاعات: " + e.message); }
}
function bulletList(title, items){
  const box = mk("div", "");
  box.appendChild(mk("strong", "", title));
  const ul = mk("ul", "");
  for (const x of items) ul.appendChild(mk("li", "", x));
  box.appendChild(ul);
  return box;
}
function renderIncidents(j){
  $("in-count").textContent = j.incidents.length + " انقطاع · المستمر " + j.open;
  const cards = j.incidents.map(x => {
    const d = x.details || {};
    const card = mk("div", "inc" + (x.ended == null ? " open" : ""));
    const head = mk("div", "inc-head");
    head.append(mk("strong", "", x.name + (x.item ? " · " + x.item : "")),
      mk("span", "muted", x.ip), mk("span", "pill", INC_KIND[x.kind] || x.kind),
      mk("span", "pill " + (x.ended == null ? "st-down" : "st-up"),
        x.kind === "reboot" ? "حدث" : (x.ended == null ? "مستمر" : "انتهى")));
    card.append(head, mk("div", "inc-cause", "السبب المرجّح: " + x.cause));
    let when = "بدأ " + new Date(x.started * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"));
    if (x.kind !== "reboot"){
      if (x.ended != null) when += " · انتهى " + new Date(x.ended * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"));
      when += " · المدة " + fmtDur(x.duration);
    }
    card.appendChild(mk("div", "muted", when));
    if (x.resolution){
      const sol = mk("div", "inc-cause", "✅ الحل المسجل: " + x.resolution);
      sol.style.marginTop = "6px";
      card.appendChild(sol);
    }
    const more = document.createElement("details");
    more.open = openIncidents.has(x.id);
    more.addEventListener("toggle", () =>
      more.open ? openIncidents.add(x.id) : openIncidents.delete(x.id));
    more.appendChild(mk("summary", "", "التفاصيل"));
    if (d.confidence) more.appendChild(mk("div", "",
      "درجة الثقة: " + d.confidence + (d.score != null ? " (" + d.score + "%)" : "")));
    if (d.after_return) more.appendChild(mk("div", "", "بعد العودة: " + d.after_return));
    if ((d.evidence || []).length) more.appendChild(bulletList("الأدلة", d.evidence));
    if ((d.affected || []).length) more.appendChild(bulletList("الأجهزة المتأثرة", d.affected));
    if ((d.advice || []).length) more.appendChild(bulletList("ماذا تفعل", d.advice));
    card.appendChild(more);

    // قاعدة معرفة: حلول سابقة لنفس الجهاز
    const sugWrap = mk("div", "muted");
    sugWrap.style.marginTop = "6px";
    card.appendChild(sugWrap);
    if (x.name) {
      fetch("/api/incidents/suggestions?name=" + encodeURIComponent(x.name), {cache:"no-store"})
        .then(r=>r.json()).then(js => {
          const items = (js && js.items) || [];
          if (!items.length) return;
          sugWrap.replaceChildren(mk("div", "muted", "حلول سابقة لهذا الجهاز:"));
          const ul = document.createElement("ul");
          ul.style.margin = "4px 0 0";
          for (const it of items){
            const li = document.createElement("li");
            li.textContent = it.resolution + (it.cause ? " (السبب: " + it.cause + ")" : "");
            ul.appendChild(li);
          }
          sugWrap.appendChild(ul);
        }).catch(()=>{});
    }

    const VERD = {correct: "صحيح", wrong: "غير صحيح", unsure: "غير متأكد"};
    const ICON = {correct: "👍", wrong: "👎", unsure: "❓"};
    const cur = x.feedback && x.feedback.verdict;
    const fbk = mk("div", "fbk-row");
    fbk.appendChild(mk("span", "muted fbk-label", cur ? ("تقييمك: " + (VERD[cur] || cur)) : "التشخيص؟"));
    for (const [v, label] of Object.entries(VERD)){
      const b = mk("button", "btn mini icon-btn" + (cur === v ? " primary" : ""), ICON[v]);
      b.type = "button";
      b.title = label;
      b.setAttribute("aria-label", label);
      b.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        try {
          await postJSON("/api/incidents/" + encodeURIComponent(x.id) + "/feedback",
            {verdict: v});
          loadIncidents();
        } catch (e) { setError("تعذر حفظ التقييم: " + e.message); }
      });
      fbk.appendChild(b);
    }
    const noteBtn = mk("button", "btn mini", x.resolution ? "تعديل الحل" : "سجّل الحل");
    noteBtn.type = "button";
    noteBtn.style.marginInlineStart = "8px";
    noteBtn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const txt = prompt("اكتب الحل/الملاحظة لهذه الحادثة:", x.resolution || "");
      if (txt == null) return;
      const note = String(txt).trim();
      if (!note) return;
      try {
        await postJSON("/api/incidents/" + encodeURIComponent(x.id) + "/note", {note});
        loadIncidents();
      } catch (e) { setError("تعذر حفظ الملاحظة: " + e.message); }
    });
    fbk.appendChild(noteBtn);
    card.appendChild(fbk);
    return card;
  });
  $("in-list").replaceChildren(...(cards.length ? cards :
    [mk("div", "hint", "لا توجد انقطاعات مطابقة. يبدأ التسجيل من لحظة تشغيل هذه النسخة.")]));
}
const CL_LBL = {connected:"متصل", weak:"إشارة ضعيفة", left:"غير متصل", unknown:"غير مؤكد"};
const CL_PILL = {connected:"st-up", weak:"st-unreachable", left:"st-down", unknown:"st-unknown"};
const clOpen = new Set();
async function loadClients(){
  try {
    const r = await fetch("/api/clients", {cache:"no-store"});
    const j = await r.json();
    if (!j.ok) throw new Error(j.error || "خطأ");
    state.clients = j;
    renderClients();
  } catch (e) { setError("تعذر جلب المتصلين: " + e.message); }
}
function clientRow(c, ap, now){
  const key = ap + "|" + (c.mac || c.device);
  const box = mk("details", "client");
  box.open = clOpen.has(key);
  box.addEventListener("toggle", () => box.open ? clOpen.add(key) : clOpen.delete(key));
  const line = mk("summary");
  const who = mk("span", "client-who");
  const title = mk("strong", "", c.name || "جهاز بلا اسم");
  if (c.mac && !c.known) title.appendChild(mk("span", "maint-badge", "غير معروف"));
  who.append(title, mk("span", "sub", c.ip || c.mac || "—"));
  const sig = c.signal != null ? mk("span", "client-sig " + sigClass(c.signal), c.signal + " dBm")
    : mk("span", "client-sig sub", c.link === "child" ? "تابع في المراقبة" : "—");
  const time = c.status === "connected" || c.status === "weak"
    ? "منذ " + fmtDur(c.link === "child" ? now - c.since : (c.uptime || now - c.since))
    : (c.last_seen ? "آخر ظهور قبل " + fmtDur(now - c.last_seen) : "—");
  line.append(mk("span", "pill " + CL_PILL[c.status], CL_LBL[c.status]), who, sig,
    mk("span", "client-time sub", time));
  const list = mk("dl", "detail-grid");
  const when = (t) => t ? new Date(t * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : null;
  const mbps = (v) => v == null ? null : v + " Mbps";
  for (const [label, value] of [
    ["عنوان IP", c.ip || "غير معروف"],
    ["MAC", c.mac ? c.mac + (c.random_mac ? " (عشوائي، غالباً هاتف)" : "") : null],
    ["نوع الارتباط", c.link === "child" ? "جهاز مراقَب يتبع هذه النقطة" : "لاسلكي"],
    ["فحص ping", c.ping ? (LBL[c.ping] || c.ping) : null],
    ["المنفذ", c.port || null],
    ["اسم الشبكة", c.ssid || null],
    ["الإشارة", c.signal == null ? null : c.signal + " dBm"],
    ["الضجيج", c.noise == null ? null : c.noise + " dBm"],
    ["نسبة الإشارة للضجيج", c.snr == null ? null : c.snr + " dB"],
    ["جودة الارتباط CCQ", c.ccq == null ? null : c.ccq + "%"],
    ["سرعة الإرسال إليه", mbps(c.tx_rate)],
    ["سرعة الاستقبال منه", mbps(c.rx_rate)],
    ["بيانات أُرسلت إليه", c.tx_bytes == null ? null : fmtBytes(c.tx_bytes)],
    ["بيانات استُقبلت منه", c.rx_bytes == null ? null : fmtBytes(c.rx_bytes)],
    ["المسافة", c.distance ? c.distance + " م" : null],
    ["أول ظهور", when(c.first_seen)],
    ["آخر ظهور", when(c.last_seen)]]){
    if (value == null) continue;
    list.append(mk("dt", "", label), mk("dd", "", value));
  }
  box.append(line, list);
  if (c.mac){
    const rename = mk("button", "btn mini admin-only", c.label ? "تغيير الاسم" : "تسمية الجهاز");
    rename.type = "button";
    rename.addEventListener("click", () => openClientName(c));
    box.appendChild(rename);
  }
  if (c.device){
    const btn = mk("button", "btn mini", "فتح صفحة الجهاز");
    btn.type = "button";
    btn.addEventListener("click", () => openDetail(c.device));
    box.appendChild(btn);
  }
  return box;
}
function renderClients(){
  const j = state.clients;
  if (!j) return;
  const pick = $("cl-ap"), chosen = pick.value;
  const options = [pick.options[0], ...j.aps.map(a => new Option(a.name, a.name))];
  pick.replaceChildren(...options);
  pick.value = j.aps.some(a => a.name === chosen) ? chosen : "";
  const q = $("cl-q").value.trim().toLowerCase(), st = $("cl-state").value;
  const aps = j.aps.filter(a => !pick.value || a.name === pick.value);
  const everyone = aps.flatMap(a => a.clients);
  // show SNMP-not-supported note once (avoid repeating per AP)
  const noteOnce = [...new Set(aps.map(a => a.note).filter(Boolean))];
  $("cl-cards").replaceChildren(...["connected","weak","left","unknown"].map(k => {
    const card = mk("button", "card clickable " + ({connected:"ok", weak:"warn", left:"bad"}[k] || "neutral") +
      (st === k ? " active" : ""));
    card.type = "button";
    card.append(mk("span", "k", CL_LBL[k]), mk("b", "", everyone.filter(c => c.status === k).length));
    card.addEventListener("click", () => { $("cl-state").value = st === k ? "" : k; renderClients(); });
    return card;
  }));
  let shown = 0;
  const blocks = [];
  for (const a of aps){
    const apHit = q && (a.name + " " + a.ip).toLowerCase().includes(q);
    const rows = a.clients.filter(c => (!st || (st === "new" ? c.mac && !c.known : c.status === st)) && (!q || apHit ||
      [c.name, c.ip, c.mac, c.ssid].join(" ").toLowerCase().includes(q)));
    if ((q || st) && !rows.length) continue;
    shown += rows.length;
    const block = mk("div", "ap-block");
    const head = mk("div", "ap-head");
    head.append(mk("span", "pill st-" + a.eff, LBL[a.eff] || a.eff), mk("strong", "", a.name),
      mk("span", "muted", a.ip), mk("span", "muted count", "المعروض: " + rows.length +
        (a.read_at ? " · قُرئ قبل " + fmtDur(j.now - a.read_at) : "")));
    if (a.note){
      const ni = mk("span", "note-i", "i"); ni.title = a.note; head.appendChild(ni);
    }
    block.appendChild(head);
    block.append(...rows.map(c => clientRow(c, a.name, j.now)));
    blocks.push(block);
  }
  $("cl-hint").textContent = "عرض " + shown + " من " + j.aps.reduce((n, a) => n + a.clients.length, 0);
  const out = [];
  if (noteOnce.length) out.push(mk("div", "ap-note ap-note-once", noteOnce.join(" ")));
  out.push(...(blocks.length ? blocks : [mk("div", "alerts-empty",
    j.aps.length ? "لا نتائج مطابقة." : "لا توجد نقاط وصول. اضبط نوع الجهاز إلى wifi أو ap ليظهر هنا.")]));
  $("cl-list").replaceChildren(...out);
}
let clNaming = null;
function openClientName(c){
  clNaming = c.mac;
  $("cl-name-mac").textContent = c.mac + (c.ip ? " · " + c.ip : "");
  $("cl-name-input").value = c.label || c.name || "";
  $("cl-name-err").hidden = true;
  $("cl-name").showModal();
}
async function postClientLabel(body){
  const r = await fetch("/api/clients/label", {method:"POST",
    headers:{"Content-Type":"application/json"}, body: JSON.stringify(body)});
  const j = await r.json();
  if (!j.ok) throw new Error(j.error || "تعذر الحفظ");
  await loadClients();
}
let summaryAt = 0;
function meterRow(label, text, parts, onClick){
  const row = mk("button", "meter-row");
  row.type = "button";
  const track = mk("span", "meter");
  for (const [cls, width] of parts){
    const fill = mk("i", cls);
    fill.style.width = width + "%";
    track.appendChild(fill);
  }
  const head = mk("span", "meter-head");
  head.append(mk("span", "", label), mk("span", "muted", text));
  row.append(head, track);
  if (onClick) row.addEventListener("click", onClick);
  return row;
}
function renderGroupSummary(j){
  const groups = new Map();
  for (const d of j.devices){
    const g = groups.get(d.group || "عام") || {total:0, up:0, bad:0};
    g.total++;
    if (d.eff === "up") g.up++;
    else if (d.eff !== "unknown") g.bad++;
    groups.set(d.group || "عام", g);
  }
  const rows = [...groups].sort((a, b) => b[1].bad - a[1].bad || b[1].total - a[1].total).slice(0, 6);
  $("sum-groups").replaceChildren(...rows.map(([name, g]) =>
    meterRow(name, "يعمل " + g.up + " من " + g.total + (g.bad ? " · متأثر " + g.bad : ""),
      [["ok", 100 * g.up / g.total], ["bad", 100 * g.bad / g.total]],
      () => { $("group").value = name; $("group").dispatchEvent(new Event("change")); })));
}
async function loadSummary(){
  if (Date.now() - summaryAt < 60000 || !$("summary").open) return;
  summaryAt = Date.now();
  try {
    const r = await fetch("/api/incidents/summary", {cache:"no-store"});
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    renderSummary(j);
  } catch (e) { summaryAt = 0; }
}
function renderSummary(j){
  const days = [];
  const today = new Date(j.now * 1000);
  for (let back = 6; back >= 0; back--){
    const day = new Date(today.getFullYear(), today.getMonth(), today.getDate() - back);
    days.push({key: day.toDateString(), name: back ? day.toLocaleDateString((window.NabdI18n?NabdI18n.locale():"ar-SY"), {weekday:"short"}) : "اليوم",
      full: day.toLocaleDateString((window.NabdI18n?NabdI18n.locale():"ar-SY"), {weekday:"long", day:"numeric", month:"long"}), n: 0});
  }
  const byName = new Map();
  for (const x of j.starts){
    const day = days.find(d => d.key === new Date(x.at * 1000).toDateString());
    if (!day) continue;
    day.n++;
    byName.set(x.name, (byName.get(x.name) || 0) + 1);
  }
  const max = Math.max(1, ...days.map(d => d.n));
  const total = days.reduce((n, d) => n + d.n, 0);
  const idle = "المجموع خلال 7 أيام: " + total;
  $("sum-days").replaceChildren(...days.map(d => {
    const col = mk("button", "daybar");
    col.type = "button";
    const text = d.full + ": " + d.n + " انقطاع";
    col.setAttribute("aria-label", text);
    const bar = mk("i");
    bar.style.height = (d.n ? Math.max(6, 100 * d.n / max) : 0) + "%";
    const plot = mk("span", "daybar-plot");
    plot.appendChild(bar);
    col.append(mk("span", "daybar-n", d.n || ""), plot, mk("span", "daybar-day", d.name));
    for (const ev of ["pointerenter", "focus"]) col.addEventListener(ev, () => $("sum-read").textContent = text);
    for (const ev of ["pointerleave", "blur"]) col.addEventListener(ev, () => $("sum-read").textContent = idle);
    col.addEventListener("click", () => setView("incidents"));
    return col;
  }));
  $("sum-read").textContent = idle;
  const top = [...byName].sort((a, b) => b[1] - a[1]).slice(0, 5);
  $("sum-top").replaceChildren(...(top.length ? top.map(([name, n]) =>
    meterRow(name, n + " مرة", [["count", 100 * n / top[0][1]]], () => openDetail(name)))
    : [mk("div", "muted", "لا انقطاعات خلال 7 أيام.")]));
}
// على الهاتف تُعرض الصفوف بطاقات، فنكتب اسم العمود بجانب كل قيمة
function labelCells(body){
  const names = [...body.parentElement.querySelectorAll("thead th")].map(th => th.textContent.trim());
  for (const row of body.rows)
    [...row.cells].forEach((cell, i) => { if (cell.colSpan === 1) cell.dataset.label = names[i] || ""; });
}
async function loadInfra(){
  try {
    const r = await fetch("/api/infra", {cache:"no-store"});
    if (r.status === 401){ state.infra = {devices:[]}; state.infraAt = Date.now(); return; }
    state.infra = await r.json();
    state.infraAt = Date.now();
    renderInfra();
    renderTopErrorPorts(state.infra);
    renderSnmpDownDevices(state.infra);
  } catch (e) { /* JSON/infra may not be ready yet; keep silent */ }
}
function renderInfra(){
  const j = state.infra;
  if (!j) return;
  const q = $("if-q").value.trim().toLowerCase(), type = $("if-type").value;
  const problems = $("if-state").value === "problems";
  const rows = j.devices.filter(d => {
    if (type && d.type !== type) return false;
    if (problems && d.eff === "up" && (d.snmp_ok || !d.snmp_at) && !d.weak_clients &&
        !d.ports.some(p => !p.up && p.devices.length) &&
        !d.children.some(c => c.eff !== "up")) return false;
    if (!q) return true;
    return [d.name, d.ip, d.group, ...d.ports.flatMap(p => [p.name, p.alias, ...p.devices]),
      ...d.clients.flatMap(c => [c.name, c.mac]), ...d.children.map(c => c.name)]
      .join(" ").toLowerCase().includes(q);
  });
  $("if-hint").textContent = "عرض " + rows.length + " من " + j.devices.length +
    (j.snmp_enabled ? "" : " · SNMP متوقف، فعّله لرؤية المنافذ والعملاء");
  const cards = rows.map(d => {
    const card = mk("div", "ifc " + d.eff);
    const head = mk("div", "ifc-head");
    const info = mk("button", "btn mini", "تفاصيل");
    info.type = "button";
    info.addEventListener("click", () => openDetail(d.name));
    head.append(mk("span", "pill st-" + d.eff, LBL[d.eff] || d.eff), mk("strong", "", d.name),
      mk("span", "muted", d.ip), info);
    card.appendChild(head);
    if (!d.snmp_ok){
      card.appendChild(mk("div", "muted", d.snmp_at ? "SNMP: " + (d.snmp_error || "لا استجابة") +
        " (القيم أدناه من آخر قراءة ناجحة)" : "لا توجد قراءة SNMP بعد"));
    }
    const stats = [];
    if (d.temp != null) stats.push("الحرارة " + Math.round(d.temp) + "°");
    if (d.uptime) stats.push("يعمل منذ " + fmtDur(d.uptime));
    if (d.traffic.in_bps != null) stats.push("دخول " + fmtBps(d.traffic.in_bps) + " / خروج " + fmtBps(d.traffic.out_bps));
    if (d.cpu != null || d.mem != null){
      const meters = mk("div", "if-meters");
      const add = (label, val) => {
        const v = Math.max(0, Math.min(100, Math.round(val)));
        const row = mk("div", "if-meter");
        const head = mk("div", "if-meter-head");
        head.append(mk("span","",label), mk("span","muted", v + "%"));
        const bar = mk("div", "bar"); const fill = mk("i", v >= 85 ? "bad" : (v >= 65 ? "warn" : "ok"));
        fill.style.width = v + "%"; bar.appendChild(fill);
        row.append(head, bar); meters.appendChild(row);
      };
      if (d.cpu != null) add("المعالج", d.cpu);
      if (d.mem != null) add("الذاكرة", d.mem);
      card.appendChild(meters);
    }
    if (stats.length) card.appendChild(mk("div", "muted", stats.join(" · ")));
    if (d.ports.length){
      card.appendChild(mk("div", "", "المنافذ: " + d.ports.filter(p => p.up).length + " من " + d.ports.length + " تعمل"));
      const grid = mk("div", "ports");
      for (const p of d.ports){
        const bad = !p.up && !p.disabled && p.devices.length;
        const chip = mk("span", "port" + (p.up ? " up" : (bad ? " bad" : "")), p.name);
        chip.title = (p.up ? "يعمل" : (p.disabled ? "معطّل" : "بلا رابط")) +
          (p.speed ? " · " + p.speed + " Mbps" : "") + (p.errors ? " · أخطاء " + p.errors : "") +
          (p.alias ? " · " + p.alias : "") + (p.devices.length ? " · " + p.devices.join("، ") : "");
        grid.appendChild(chip);
      }
      card.appendChild(grid);
    }
    if (d.type === "ap" || d.clients.length){
      card.appendChild(mk("div", "", "العملاء المتصلون: " + (d.snmp_at ? d.clients.length : "—") +
        (d.avg_signal != null ? " · متوسط الإشارة " + d.avg_signal + " dBm" : "") +
        (d.weak_clients ? " · إشارة ضعيفة: " + d.weak_clients : "")));
    }
    if (d.type === "ap"){
      const all = mk("button", "btn mini", "كل المتصلين وتفاصيلهم");
      all.type = "button";
      all.addEventListener("click", async () => {
        setView("clients");
        await loadClients();
        $("cl-ap").value = d.name;
        renderClients();
      });
      card.appendChild(all);
    }
    if (d.children.length){
      const down = d.children.filter(c => c.eff !== "up");
      card.appendChild(mk("div", "muted", "أجهزة خلفه: " + d.children.length +
        (down.length ? " · لا تعمل: " + down.map(c => c.name).join("، ") : "")));
    }
    return card;
  });
  $("if-list").replaceChildren(...(cards.length ? cards :
    [mk("div", "hint", "لا توجد أجهزة مطابقة. اضبط نوع الجهاز إلى switch أو wifi أو router.")]));
}
function renderMap(){
  const wrap = $("mapwrap");
  if (!wrap || state.mapDragging) return;
  const all = (state.data && state.data.devices) || [];
  const q = state.mapQ.trim().toLowerCase();
  const devs = all.filter(d => {
    if (state.mapGroup && d.group !== state.mapGroup) return false;
    if (q && !((d.name || "") + " " + (d.ip || "") + " " + (d.group || ""))
        .toLowerCase().includes(q)) return false;
    const maint = d.maint_until && d.maint_until * 1000 > Date.now();
    if (state.mapStatus === "problems") return d.eff !== "up" || !!maint;
    if (state.mapStatus === "maint") return !!maint;
    if (state.mapStatus !== "all") return d.eff === state.mapStatus;
    return true;
  });
  wrap.replaceChildren();
  if (!devs.length){
    const empty = mk("div", "hint", "لا توجد أجهزة مطابقة للفلاتر على الخريطة.");
    empty.style.margin = "18px";
    wrap.appendChild(empty);
    $("map-hint").textContent = "المعروض: 0 من " + all.length + " — غيّر الفلاتر لعرض الأجهزة.";
    return;
  }
  const L = mapLayout(devs);
  state.mapLayout = L;
  const W = L.W, H = L.H;
  const svg = svgNode("svg", {viewBox: "0 0 " + W + " " + H, role: "img",
    "aria-label": "خريطة الشبكة"});
  const defs = svgNode("defs", {});
  const pattern = svgNode("pattern", {id:"mapGrid", width:"36", height:"36", patternUnits:"userSpaceOnUse"});
  pattern.appendChild(svgNode("path", {d:"M 36 0 L 0 0 0 36", fill:"none", stroke:"var(--line)", "stroke-width":"1", opacity:".55"}));
  defs.appendChild(pattern);
  const shadow = svgNode("filter", {id:"nodeShadow", x:"-10%", y:"-15%", width:"130%", height:"160%"});
  shadow.appendChild(svgNode("feDropShadow", {dx:"0", dy:"5", stdDeviation:"5", "flood-color":"#000", "flood-opacity":".28"}));
  defs.appendChild(shadow);
  const glow = svgNode("filter", {id:"badGlow", x:"-20%", y:"-30%", width:"150%", height:"180%"});
  glow.appendChild(svgNode("feDropShadow", {dx:"0", dy:"0", stdDeviation:"6", "flood-color":"#ff6b63", "flood-opacity":".35"}));
  defs.appendChild(glow);
  svg.appendChild(defs);
  svg.appendChild(svgNode("rect", {x:"0", y:"0", width:W, height:H, fill:"transparent"}));
  const g = svgNode("g", {});
  svg.appendChild(g);
  if (!state.mapView) state.mapView = {x: 0, y: 0, k: 1};
  const view = state.mapView;
  const updateZoomLabel = () => { const zl = $("map-zoom-label"); if (zl) zl.textContent = Math.round(view.k * 100) + "%"; };
  const applyView = () => { g.setAttribute("transform",
    "translate(" + view.x + " " + view.y + ") scale(" + view.k + ")"); updateZoomLabel(); };
  applyView();
  g.appendChild(svgNode("rect", {x:"0", y:"0", width:W, height:H, fill:"url(#mapGrid)", opacity:".55"}));

  // مجموعات بصرية
  const byGroup = new Map();
  for (const d of devs){
    const p = L.pos[d.name];
    if (!p) continue;
    const gname = d.group || "عام";
    if (!byGroup.has(gname)) byGroup.set(gname, []);
    byGroup.get(gname).push({d, p});
  }
  const gPalette = ["#5aa2ff","#3ecf72","#b18cff","#e8ad33","#ff8f6b","#4fd1c5","#f472b6","#94a3b8"];
  const groupBoxes = new Map();
  let gi = 0;
  function groupBounds(items){
    const pad = 18;
    const xs = items.map(it => it.p.x), ys = items.map(it => it.p.y);
    return {
      x: Math.min(...xs) - L.nodeW/2 - pad,
      y: Math.min(...ys) - L.nodeH/2 - pad - 18,
      r: Math.max(...xs) + L.nodeW/2 + pad,
      b: Math.max(...ys) + L.nodeH/2 + pad
    };
  }
  function refreshGroupBox(gname){
    const box = groupBoxes.get(gname);
    if (!box) return;
    const b = groupBounds(box.items);
    box.rect.setAttribute("x", b.x);
    box.rect.setAttribute("y", b.y);
    box.rect.setAttribute("width", b.r - b.x);
    box.rect.setAttribute("height", b.b - b.y);
    box.label.setAttribute("x", b.r - 12);
    box.label.setAttribute("y", b.y + 14);
  }
  const groupMode = (state.mapGrouping || "group");
  if (groupMode !== "none") {
    for (const [gname, items] of byGroup){
      if (!items.length) continue;
      const b = groupBounds(items);
      const gc = gPalette[gi % gPalette.length]; gi++;
      const downC = items.filter(it => it.d.eff==="down" || it.d.eff==="unreachable").length;
      const rect = svgNode("rect", {x:b.x, y:b.y, width:b.r-b.x, height:b.b-b.y,
        rx:16, ry:16, fill:gc, "fill-opacity":".055", stroke:gc, "stroke-opacity":".24", "stroke-width":"1.2"});
      g.appendChild(rect);
      const label = svgNode("text", {x:b.r - 12, y:b.y + 14, fill:gc, "font-size":"11", "font-weight":"700",
        "text-anchor":"end", opacity:".92"});
      label.textContent = gname + " (" + items.length + (downC? ", مشاكل "+downC:"") + ")";
      g.appendChild(label);
      groupBoxes.set(gname, {rect, label, items});
    }
  }

  for (const n of Object.keys(L.pos)){
    const d = devs.find(x => x.name === n);
    if (!d || !d.parent) continue;
    const pp = L.pos[d.parent], p = L.pos[n];
    if (!pp || !p) continue;
    const highLatency = (typeof d.rtt === 'number' && d.rtt >= 200);
    const base = (d.eff === 'up' && highLatency) ? 'var(--warn)' : (MAP_COLORS[d.eff] || "var(--off)");
    const bad = d.eff === "down" || d.eff === "unreachable" || highLatency;
    const x1 = pp.x + L.nodeW / 2, y1 = pp.y, x2 = p.x - L.nodeW / 2, y2 = p.y;
    const mx = (x1 + x2) / 2;
    const linkAttrs = {
      d: "M " + x1 + " " + y1 + " C " + mx + " " + y1 + " " + mx + " " + y2 + " " + x2 + " " + y2,
      fill: "none", stroke: base, "stroke-opacity": bad ? ".78" : ".34",
      "stroke-width": bad ? 2.4 : 1.6, "stroke-linecap": "round"};
    if (bad) linkAttrs.class = "map-link-bad";
    g.appendChild(svgNode("path", linkAttrs));
    g.appendChild(svgNode("circle", {cx: x2 - 2, cy: y2, r: bad ? 3 : 2.2, fill: base, opacity: bad ? ".9" : ".45"}));
  }

  const KIND_ICON = {
    router:"M2 8.5A2.5 2.5 0 0 1 4.5 6h7A2.5 2.5 0 0 1 14 8.5v.5H2zM3 10h10v2a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1zm2.2 1.2h.01M8 11.2h.01M10.5 11.2h.01M8 6V3M5.5 4.5 8 3l2.5 1.5",
    switch:"M2 4h12v4H2zM2 9h12v4H2zM4.5 6h.01M7 6h.01M9.5 6h.01M4.5 11h.01M7 11h.01M9.5 11h.01",
    server:"M2 3h12v4H2zM2 9h12v4H2zM5 5h.01M5 11h.01M8 5h3M8 11h3",
    camera:"M2 5h8v6H2zM10 7l4-2v6l-4-2zM5 13v1M7 13v1",
    dvr:"M2 4h12v7H2zM5 13h6M8 11v2M5 7h.01M7.5 7h.01",
    nvr:"M2 4h12v7H2zM5 13h6M8 11v2M5 7h.01M7.5 7h.01M10 6.5l2 1-2 1z",
    printer:"M4 3h8v3H4zM3 6h10v5H3zM5 9h6v4H5z",
    pc:"M3 3h10v7H3zM7 10v2M5 13h6",
    ap:"M8 12h.01M5.5 9.5a4 4 0 0 1 5 0M3.2 7.2a7 7 0 0 1 9.6 0M8 12V9",
    wifi:"M8 12h.01M5.5 9.5a4 4 0 0 1 5 0M3.2 7.2a7 7 0 0 1 9.6 0M8 12V9",
    internet:"M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM2 8h12M8 2c2 1.5 2 10.5 0 12M8 2C6 3.5 6 12.5 8 14",
    isp:"M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM2 8h12M8 2c2 1.5 2 10.5 0 12M8 2C6 3.5 6 12.5 8 14",
    ups:"M4 3h8v9a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1zM7 5l-1 3h2l-1 3M6 13v1M10 13v1",
    device:"M3 4h10v6H3zM6 12h4M8 10v2"
  };
  function kindIcon(kind){
    const k = String(kind || "").toLowerCase();
    if (k === "mikrotik" || k === "routeros") return KIND_ICON.router;
    if (k === "ubiquiti" || k === "ubnt" || k === "wireless") return KIND_ICON.ap;
    return KIND_ICON[k] || KIND_ICON.device;
  }

  for (const d of devs){
    const p = L.pos[d.name];
    if (!p) continue;
    const maint = d.maint_until && d.maint_until * 1000 > Date.now();
    const color = maint ? "var(--info)" : (MAP_COLORS[d.eff] || "var(--off)");
    const half = L.nodeW / 2;
    const node = svgNode("g", {class: "mapnode",
      transform: "translate(" + p.x + " " + p.y + ")"});
    const title = svgNode("title", {});
    title.textContent = d.name + " · " + (LBL[d.eff] || d.eff) +
      (maint ? " · صيانة" : "") + " · " + d.ip + (d.group ? " · " + d.group : "");
    node.appendChild(title);

    const card = svgNode("rect", {x: -half, y: -L.nodeH / 2, width: L.nodeW,
      height: L.nodeH, rx: 12, ry: 12, fill: "var(--surface2)", stroke: "var(--line2)",
      "stroke-width": "1", class: "node-card", filter: (d.eff === "down" ? "url(#badGlow)" : "url(#nodeShadow)")});
    node.appendChild(card);
    node.appendChild(svgNode("rect", {x: half - 5, y: -L.nodeH / 2 + 5, width: 4,
      height: L.nodeH - 10, rx: 2, fill: color, opacity: ".95", class: "node-accent"}));

    const iconX = -half + 18, iconY = -1;
    if (d.eff === "down" || d.eff === "unreachable"){
      node.appendChild(svgNode("circle", {cx: iconX, cy: iconY, r: 10, fill: color, class: "node-pulse"}));
    }
    node.appendChild(svgNode("rect", {x: iconX - 12, y: iconY - 12, width: 24, height: 24, rx: 7,
      fill: color, opacity: ".13"}));
    node.appendChild(svgNode("rect", {x: iconX - 12, y: iconY - 12, width: 24, height: 24, rx: 7,
      fill: "none", stroke: color, "stroke-opacity": ".28"}));
    const icon = svgNode("g", {transform: "translate(" + (iconX - 8) + " " + (iconY - 8) + ")",
      fill: "none", stroke: color, "stroke-width": "1.35", "stroke-linecap": "round", "stroke-linejoin": "round"});
    icon.appendChild(svgNode("path", {d: kindIcon(d.kind)}));
    node.appendChild(icon);
    node.appendChild(svgNode("circle", {cx: half - 14, cy: -L.nodeH / 2 + 12, r: 3, fill: color}));

    const showLabels = (state.mapView ? state.mapView.k : 1) >= 0.62;
    const showSub = (state.mapView ? state.mapView.k : 1) >= 0.85;
    const kind = ({router:"راوتر",switch:"سويتش",camera:"كاميرا",server:"سيرفر",printer:"طابعة",pc:"كمبيوتر",ap:"AP",wifi:"Wi-Fi",internet:"إنترنت",ups:"UPS",nvr:"NVR",dvr:"DVR"}[(d.kind||"").toLowerCase()] || "");
    const t1 = svgNode("text", {x: -half + 38, y: showSub ? -3 : 3, fill: "var(--tx)", "font-size": "12", "font-weight": "700"});
    t1.setAttribute("data-i18n-skip", "1");  // device name: user data, never translate
    t1.textContent = showLabels ? (d.name.length > 14 ? d.name.slice(0, 13) + "…" : d.name) : "";
    const sub = (d.ip || "") + (kind ? " · " + kind : (d.group ? " · " + d.group : ""));
    const t2 = svgNode("text", {x: -half + 38, y: 14, fill: "var(--mut)", "font-size": "9.5"});
    t2.textContent = showSub ? (sub.length > 22 ? sub.slice(0, 21) + "…" : sub) : "";
    node.append(t1, t2);

    let dragging = false, moved = 0, startLocal = null, orig = null;
    node.addEventListener("pointerdown", (ev) => {
      ev.stopPropagation();
      ev.preventDefault();
      dragging = true;
      moved = 0;
      state.mapDragging = true;
      orig = {x: p.x, y: p.y};
      startLocal = mapLocal(g, svg, ev);
      try { node.setPointerCapture(ev.pointerId); } catch (e) {}
      svg.classList.add("panning");
    });
    node.addEventListener("pointermove", (ev) => {
      if (!dragging) return;
      const cur = mapLocal(g, svg, ev);
      p.x = orig.x + (cur.x - startLocal.x);
      p.y = orig.y + (cur.y - startLocal.y);
      moved = Math.max(moved, Math.abs(cur.x - startLocal.x) + Math.abs(cur.y - startLocal.y));
      node.setAttribute("transform", "translate(" + p.x + " " + p.y + ")");
      refreshGroupBox(d.group || "عام");
    });
    const endDrag = () => {
      if (!dragging) return;
      dragging = false;
      state.mapDragging = false;
      svg.classList.remove("panning");
      if (moved > 4){
        state.mapPos = state.mapPos || {};
        state.mapPos[d.name] = {x: Math.round(p.x), y: Math.round(p.y)};
        saveMapPos();
        renderMap();
      } else {
        openDetail(d.name);
      }
    };
    node.addEventListener("pointerup", endDrag);
    node.addEventListener("pointercancel", endDrag);
    g.appendChild(node);
  }

  let panning = false, panStart = null, panView = null, panMoved = 0;
  svg.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    panning = true;
    panMoved = 0;
    panStart = svgPoint(svg, ev);
    panView = {x: view.x, y: view.y};
    svg.classList.add("panning");
    try { svg.setPointerCapture(ev.pointerId); } catch (e) {}
  });
  svg.addEventListener("pointermove", (ev) => {
    if (!panning) return;
    const cur = svgPoint(svg, ev);
    const dx = cur.x - panStart.x, dy = cur.y - panStart.y;
    panMoved = Math.max(panMoved, Math.abs(dx) + Math.abs(dy));
    view.x = panView.x + dx;
    view.y = panView.y + dy;
    applyView();
  });
  const endPan = () => {
    panning = false;
    svg.classList.remove("panning");
  };
  svg.addEventListener("pointerup", endPan);
  svg.addEventListener("pointercancel", endPan);
  svg.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const pt = svgPoint(svg, ev);
    const factor = ev.deltaY < 0 ? 1.15 : 1 / 1.15;
    const k = Math.max(0.4, Math.min(3, view.k * factor));
    view.x = pt.x - (k / view.k) * (pt.x - view.x);
    view.y = pt.y - (k / view.k) * (pt.y - view.y);
    view.k = k;
    applyView();
  }, {passive: false});
  wrap.appendChild(svg);
  const counts = {up: 0, down: 0, unreachable: 0, unknown: 0};
  for (const d of devs) counts[d.eff] = (counts[d.eff] || 0) + 1;
  const statsEl = $("map-stats");
  if (statsEl){
    const items = [
      ["all", "الكل", devs.length, "var(--info)"],
      ["up", "يعمل", counts.up || 0, "var(--ok)"],
      ["down", "متوقف", counts.down || 0, "var(--bad)"],
      ["unreachable", "لا يصل", counts.unreachable || 0, "var(--warn)"],
      ["unknown", "فحص", counts.unknown || 0, "var(--off)"]
    ];
    statsEl.replaceChildren(...items.map(([val, label, n, color]) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "map-stat click" + ((state.mapStatus === val) ? " active" : "");
      const dot = document.createElement("i");
      dot.style.background = color;
      const txt = document.createElement("span");
      txt.textContent = label + " ";
      const num = document.createElement("b");
      num.textContent = String(n);
      txt.appendChild(num);
      b.append(dot, txt);
      b.addEventListener("click", () => {
        state.mapStatus = val;
        const sel = $("map-status");
        if (sel) sel.value = val;
        renderMap();
      });
      return b;
    }));
  }
  const upN=devs.filter(d=>d.eff==="up").length, downN=devs.filter(d=>d.eff==="down").length, unN=devs.filter(d=>d.eff==="unreachable").length;
  const grpMode = state.mapGrouping || "group";
  $("map-hint").textContent = "المعروض: " + devs.length + " من " + all.length +
    " | يعمل: " + upN + " · متوقف: " + downN + " · غير متاح: " + unN +
    " | التجميع: " + (grpMode==="group"?"حسب المجموعة":"بدون") +
    " — اسحب العقدة، اسحب الخلفية للتنقل، عجلة/أزرار للتكبير.";
}
function mapZoom(factor){
  const L = state.mapLayout;
  const view = state.mapView || {x: 0, y: 0, k: 1};
  const cx = L ? L.W / 2 : 500, cy = L ? L.H / 2 : 300;
  const k = Math.max(0.4, Math.min(3, view.k * factor));
  view.x = cx - (k / view.k) * (cx - view.x);
  view.y = cy - (k / view.k) * (cy - view.y);
  view.k = k;
  state.mapView = view;
  renderMap();
}

/* اختصارات لوحة المفاتيح: / أو Ctrl+K بحث · R تحديث · 1-6 تنقل · Esc إغلاق */
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape"){
    document.querySelectorAll("dialog[open]").forEach(d => d.close());
    return;
  }
  const t = e.target;
  const inField = t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable);
  if ((e.ctrlKey || e.metaKey) && (e.key === "k" || e.key === "K")){
    e.preventDefault();
    openPalette();
    return;
  }
  if (inField) return;
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === "/"){ e.preventDefault(); const gq=$("global-q")||$("q"); if(gq){ gq.focus(); gq.select(); } return; }
  if (e.key === "r" || e.key === "R"){ e.preventDefault(); load(); return; }
  const quick = {"1":"devices","2":"map","3":"reports","4":"alerts","5":"events","6":"db"};
  if (quick[e.key]){ e.preventDefault(); setView(quick[e.key]); }
});


/* لوحة الأوامر Ctrl+K: تنقل وإجراءات ببحث فوري */
function paletteCommands(){
  const cmds = [];
  document.querySelectorAll(".views button[data-view]").forEach(b => {
    const label = (b.querySelector("span") || b).textContent.trim();
    cmds.push({label: "فتح: " + label, run: () => setView(b.dataset.view)});
  });
  cmds.push(
    {label: "إضافة جهاز جديد", run: () => openForm(null)},
    {label: "اكتشاف الشبكة", run: () => openNetwork()},
    {label: "فتح الإعدادات", run: () => openSettings()},
    {label: "تحديث البيانات الآن", run: () => load()},
    {label: "تبديل الثيم (فاتح/داكن)", run: () => $("themebtn").click()},
    {label: "Switch language / تبديل اللغة",
     run: () => window.NabdI18n && NabdI18n.toggle()},
    {label: "نسخة احتياطية الآن",
     run: async () => { try { await postJSON("/api/db/backup", {}); } catch(e){} }},
    {label: "تثبيت تطبيق الجوال", run: () => location.assign("/app")},
  );
  return cmds;
}
let paletteItems = [], paletteIndex = 0;
function renderPalette(){
  const q = $("palette-q").value.trim().toLowerCase();
  const list = $("palette-list");
  paletteItems = paletteCommands().filter(c => {
    if (!q) return true;
    const en = window.NabdI18n ? NabdI18n.t(c.label) : c.label;
    return c.label.toLowerCase().includes(q) || en.toLowerCase().includes(q);
  });
  paletteIndex = 0;
  list.replaceChildren();
  paletteItems.forEach((c, i) => {
    const b = mk("button", "palette-item" + (i === 0 ? " active" : ""), c.label);
    b.type = "button"; b.setAttribute("role", "option");
    b.addEventListener("click", () => runPalette(i));
    list.appendChild(b);
  });
  if (!paletteItems.length)
    list.appendChild(mk("div", "hint", "لا أوامر مطابقة"));
}
function runPalette(i){
  const c = paletteItems[i];
  $("palette").close();
  if (c) c.run();
}
function openPalette(){
  const dlg = $("palette");
  if (!dlg) return;
  if (!dlg.open) dlg.showModal();
  $("palette-q").value = "";
  renderPalette();
  $("palette-q").focus();
}
if ($("palette-q")){
  $("palette-q").addEventListener("input", renderPalette);
  $("palette-q").addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp"){
      e.preventDefault();
      paletteIndex = Math.max(0, Math.min(paletteItems.length - 1,
        paletteIndex + (e.key === "ArrowDown" ? 1 : -1)));
      document.querySelectorAll(".palette-item").forEach((el, i) =>
        el.classList.toggle("active", i === paletteIndex));
    } else if (e.key === "Enter"){
      e.preventDefault(); runPalette(paletteIndex);
    }
  });
}

// MFA
function mfaMsg(t, cls){ msg("mfa-msg", t, cls); }
async function loadMfa(){
  try {
    const j = await fetch("/api/mfa/status", {cache:"no-store"}).then(r => r.json());
    $("mfa-box").textContent = j.enabled
      ? "مفعّل — يُطلب رمز 6 أرقام عند كل دخول بكلمة المرور."
      : "غير مفعّل. فعّله لتقوية أمان الدخول (تطبيق مصادقة مثل Authenticator).";
    $("mfa-enroll").hidden = !!j.enabled || !!j.pending;
    $("mfa-disable").hidden = !j.enabled;
    $("mfa-pending").hidden = !j.pending;
    $("mfa-confirm").hidden = !j.pending;
  } catch(e) { $("mfa-box").textContent = "تعذر جلب حالة MFA"; }
}
if ($("mfa-enroll")) $("mfa-enroll").addEventListener("click", async () => {
  try {
    const j = await postJSON("/api/mfa/enroll", {});
    $("mfa-secret").value = j.secret || "";
    $("mfa-pending").hidden = false;
    $("mfa-confirm").hidden = false;
    $("mfa-enroll").hidden = true;
    mfaMsg("أضف المفتاح إلى تطبيق المصادقة ثم أدخل الرمز للتأكيد.", "ok");
  } catch(e){ mfaMsg(e.message, "err"); }
});
if ($("mfa-confirm")) $("mfa-confirm").addEventListener("click", async () => {
  try {
    await postJSON("/api/mfa/verify", {code: $("mfa-code").value.trim()});
    mfaMsg("تم تفعيل التحقق بخطوتين.", "ok");
    $("mfa-code").value = "";
    loadMfa();
  } catch(e){ mfaMsg(e.message, "err"); }
});
if ($("mfa-disable")) $("mfa-disable").addEventListener("click", async () => {
  const code = prompt("أدخل رمز التحقق الحالي لإيقاف MFA:");
  if (!code) return;
  try {
    await postJSON("/api/mfa/disable", {code: code.trim()});
    mfaMsg("تم إيقاف التحقق بخطوتين.", "ok");
    loadMfa();
  } catch(e){ mfaMsg(e.message, "err"); }
});

// رموز API
function fmtTs(ts){ return ts ? new Date(ts * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : "—"; }
async function loadTokens(){
  const body = $("tok-tbody");
  if (!body) return;
  try {
    const j = await fetch("/api/tokens", {cache:"no-store"}).then(r => r.json());
    if (!j.ok) throw new Error(j.error || "تعذر الجلب");
    const frag = document.createDocumentFragment();
    for (const t of (j.tokens || [])){
      const tr = document.createElement("tr");
      tr.appendChild(td(t.name));
      tr.appendChild(td(t.role === "admin" ? "مدير" : (t.role === "operator" ? "مشغّل" : "مشاهد"), "sub"));
      tr.appendChild(td(fmtTs(t.created_at), "sub"));
      tr.appendChild(td(fmtTs(t.last_used), "sub"));
      tr.appendChild(td(t.expires ? fmtTs(t.expires) : "بلا انتهاء", "sub"));
      const cell = document.createElement("td");
      const del = document.createElement("button");
      del.type = "button"; del.className = "btn mini"; del.textContent = "إلغاء";
      del.addEventListener("click", async () => {
        if (!confirm("إلغاء الرمز " + t.name + "؟")) return;
        try {
          await fetch("/api/tokens/" + encodeURIComponent(t.name), {method:"DELETE"});
          loadTokens();
        } catch(e){ msg("tok-msg", e.message, "err"); }
      });
      cell.appendChild(del);
      tr.appendChild(cell);
      frag.appendChild(tr);
    }
    if (!(j.tokens || []).length){
      const tr = document.createElement("tr");
      const c = td("لا توجد رموز بعد", "sub");
      c.colSpan = 6;
      tr.appendChild(c);
      frag.appendChild(tr);
    }
    body.replaceChildren(frag);
  } catch(e){ msg("tok-msg", e.message, "err"); }
}
if ($("tok-create")) $("tok-create").addEventListener("click", async () => {
  const name = $("tok-name").value.trim();
  if (!name) return msg("tok-msg", "اكتب اسماً للرمز", "err");
  try {
    const j = await postJSON("/api/tokens", {name: name, role: $("tok-role").value,
      days: Number($("tok-days").value) || 0});
    $("tok-new").hidden = false;
    $("tok-new").textContent = "الرمز (يظهر مرة واحدة فقط) — " + j.name + ": " + j.token;
    $("tok-name").value = "";
    loadTokens();
  } catch(e){ msg("tok-msg", e.message, "err"); }
});

// إشعارات النظام (تعمل ما دام التطبيق مفتوحاً في الخلفية)
let prevCounts = null;
const NKEY = "nabd.notify.v1";
const SNDKEY = "nabd.sound.v1";
function notifEnabled(){ try { return localStorage.getItem(NKEY) === "1"; } catch(e){ return false; } }
function soundEnabled(){ try { return localStorage.getItem(SNDKEY) === "1"; } catch(e){ return false; } }
function setSoundEnabled(v){ try { localStorage.setItem(SNDKEY, v?"1":"0"); } catch(e){} updateSoundBtn(); }
function updateSoundBtn(){ const b=$("soundbtn"); if(!b) return; const on=soundEnabled(); b.classList.toggle("active", on); b.textContent = on ? "🔔" : "🔕"; b.title = on ? "تنبيه صوتي مفعّل (عند سقوط جهاز حرج)" : "تنبيه صوتي مكتوم"; }
let _audioCtx=null;
function playAlertBeep(){ if(!soundEnabled()) return; try{ const Ctx=window.AudioContext||window.webkitAudioContext; if(!Ctx) return; _audioCtx=_audioCtx||new Ctx(); if(_audioCtx.state==='suspended') _audioCtx.resume().catch(()=>{}); const o=_audioCtx.createOscillator(); const g=_audioCtx.createGain(); o.type='sine'; o.frequency.value=880; g.gain.value=0.0001; o.connect(g); g.connect(_audioCtx.destination); const t=_audioCtx.currentTime; g.gain.exponentialRampToValueAtTime(0.08,t+0.01); g.gain.exponentialRampToValueAtTime(0.0001,t+0.25); o.start(t); o.stop(t+0.28);}catch(e){} }
function localNotify(title, body){
  try {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    const opts = {body: body, icon: "/icon.svg", badge: "/icon.svg", tag: "nabd-status"};
    if (navigator.serviceWorker && navigator.serviceWorker.controller){
      navigator.serviceWorker.ready.then(reg => reg.showNotification(title, opts)).catch(() => {});
    } else {
      new Notification(title, opts);
    }
  } catch(e){}
}
let _downSeen = new Set();
function maybeNotifyChanges(j){
  const counts = j.counts || {};
  const cur = {down: counts.down || 0, up: counts.up || 0};
  const prev = prevCounts;
  prevCounts = cur;
  try {
    const nowDown = new Set((j.devices||[]).filter(d=>d.eff==="down").map(d=>d.name));
    let newDown=false; nowDown.forEach(n=>{ if(!_downSeen.has(n)) newDown=true; });
    _downSeen = nowDown;
    if (newDown && soundEnabled()) playAlertBeep();
  } catch(e){}
  if (!prev || !document.hidden || !notifEnabled()) return;
  const d = cur.down - prev.down, u = cur.up - prev.up;
  if (d > 0) localNotify("سقوط " + d + " جهاز", "المتوقفة الآن: " + cur.down);
  else if (u > 0) localNotify("عاد " + u + " جهاز", "العاملة الآن: " + cur.up);
}

// ويدجت اللوحة
const WIDGETS = [
  {id:"hero", label:"شريط الحالة العلوي"},
  {id:"cards", label:"بطاقات الحالة"},
  {id:"problems", label:"أعلى الأجهزة مشاكلًا"},
  {id:"tophosts", label:"Top Hosts / Problems"},
  {id:"summary", label:"ملخص الأجهزة"},
  {id:"talkers", label:"أكثر الأجهزة كلامًا"},
  {id:"svcq", label:"جودة الخدمات والبورتات"},
  {id:"events", label:"سجل الأحداث"},
];
const WKEY_BASE = "nabd.widgets.v2";
function widgetUserKey(){
  const role = (document.body.dataset.role || "default");
  return WKEY_BASE + "." + role;
}
function widgetState(){
  try {
    const raw = JSON.parse(localStorage.getItem(widgetUserKey()) || "null");
    if (raw && typeof raw === "object") return raw;
  } catch(e){}
  try {
    const v1 = JSON.parse(localStorage.getItem("nabd.widgets.v1") || "null");
    if (v1 && typeof v1 === "object") return {hidden: v1, order: WIDGETS.map(w=>w.id)};
  } catch(e){}
  return {hidden:{}, order: WIDGETS.map(w=>w.id)};
}
function saveWidgetState(st){ try { localStorage.setItem(widgetUserKey(), JSON.stringify(st)); } catch(e){} }
function widgetOrder(st){
  const known = new Set(WIDGETS.map(w=>w.id));
  const order = Array.isArray(st.order) ? st.order.filter(id=>known.has(id)) : [];
  for (const w of WIDGETS) if (!order.includes(w.id)) order.push(w.id);
  return order;
}
function applyWidgets(){
  const st = widgetState();
  const hidden = (st.hidden && typeof st.hidden === 'object') ? st.hidden : st;
  const order = widgetOrder(st);
  for (const w of WIDGETS) document.body.classList.toggle("hide-w-" + w.id, hidden[w.id] === false);
  const parent = document.getElementById('view-devices');
  if (parent){
    const items = order.map(id => parent.querySelector('[data-widget="'+id+'"]')).filter(Boolean);
    if (items.length > 1){
      let last = items[0];
      for (let i=1;i<items.length;i++){
        const el = items[i];
        if (el.parentElement === last.parentElement){
          last.parentElement.insertBefore(el, last.nextSibling);
        }
        last = el;
      }
    }
  }
}
function renderWidgetList(){
  const st = widgetState();
  const hidden = (st.hidden && typeof st.hidden === 'object') ? st.hidden : st;
  const order = widgetOrder(st);
  const box = $("widget-list");
  if (!box) return;
  box.replaceChildren();
  order.forEach((id) => {
    const w = WIDGETS.find(x=>x.id===id); if(!w) return;
    const row = document.createElement("div");
    row.className = "widget-row";
    row.draggable = true;
    row.dataset.wid = id;
    row.style.display = "flex";
    row.style.alignItems = "center";
    row.style.gap = "8px";
    row.style.padding = "6px 4px";
    row.style.border = "1px solid var(--line, #2a3a4a)";
    row.style.borderRadius = "8px";
    row.style.cursor = "grab";
    const handle = document.createElement("span");
    handle.textContent = "☰";
    handle.title = "اسحب للترتيب";
    handle.style.opacity = "0.7";
    handle.style.userSelect = "none";
    const label = document.createElement("label");
    label.style.display = "flex"; label.style.alignItems = "center"; label.style.gap = "8px"; label.style.flex = "1";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = hidden[w.id] !== false;
    cb.addEventListener("change", () => {
      const s = widgetState();
      const h = (s.hidden && typeof s.hidden==='object') ? s.hidden : (s.hidden={});
      h[w.id] = cb.checked;
      s.hidden = h; s.order = widgetOrder(s);
      saveWidgetState(s);
      applyWidgets();
    });
    label.appendChild(cb);
    label.appendChild(document.createTextNode(w.label));
    row.appendChild(handle);
    row.appendChild(label);
    row.addEventListener('dragstart', (e)=>{ row.classList.add('dragging'); try{e.dataTransfer.effectAllowed='move'; e.dataTransfer.setData('text/plain', id);}catch(_){} });
    row.addEventListener('dragend', ()=> row.classList.remove('dragging'));
    row.addEventListener('dragover', (e)=>{ e.preventDefault(); try{e.dataTransfer.dropEffect='move';}catch(_){} });
    row.addEventListener('drop', (e)=>{
      e.preventDefault();
      const from = (e.dataTransfer && e.dataTransfer.getData('text/plain')) || '';
      const to = id;
      if(!from || from===to) return;
      const s = widgetState();
      const ord = widgetOrder(s);
      const fi = ord.indexOf(from), ti = ord.indexOf(to);
      if(fi<0||ti<0) return;
      ord.splice(fi,1); ord.splice(ti,0,from);
      s.order = ord; s.hidden = (s.hidden && typeof s.hidden==='object') ? s.hidden : {};
      saveWidgetState(s); renderWidgetList(); applyWidgets();
    });
    box.appendChild(row);
  });
}
if ($("customize-btn")) $("customize-btn").addEventListener("click", () => {
  renderWidgetList();
  $("customize").showModal();
});
if ($("widgets-reset")) $("widgets-reset").addEventListener("click", () => {
  try { localStorage.removeItem(widgetUserKey()); } catch(e){}
  renderWidgetList();
  applyWidgets();
});
if ($("widgets-export")) $("widgets-export").addEventListener("click", () => {
  try {
    const payload = {type:"nabd-dashboard-widgets", version:2, role:(document.body.dataset.role||"default"), exported_at:new Date().toISOString(), state: widgetState()};
    const blob = new Blob([JSON.stringify(payload, null, 2)], {type:"application/json"});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "nabd-dashboard-widgets.json";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(a.href), 1000);
  } catch(e){}
});
if ($("widgets-import")) $("widgets-import").addEventListener("click", () => {
  const inp = $("widgets-import-file"); if (inp) inp.click();
});
if ($("widgets-import-file")) $("widgets-import-file").addEventListener("change", async (e) => {
  const f = e.target.files && e.target.files[0];
  e.target.value = "";
  if (!f) return;
  try {
    const txt = await f.text();
    const j = JSON.parse(txt);
    const st = (j && typeof j === "object" && j.state && typeof j.state === "object") ? j.state : j;
    if (!st || typeof st !== "object") return;
    const known = new Set(WIDGETS.map(w=>w.id));
    const hidden = (st.hidden && typeof st.hidden === "object") ? st.hidden : {};
    const cleanHidden = {};
    for (const [k,v] of Object.entries(hidden)) { if (known.has(k)) cleanHidden[k] = !!v; }
    const order = Array.isArray(st.order) ? st.order.filter(id=>known.has(id)) : [];
    for (const w of WIDGETS) if (!order.includes(w.id)) order.push(w.id);
    saveWidgetState({hidden: cleanHidden, order});
    renderWidgetList();
    applyWidgets();
  } catch(err){}
});

function _applyWidgetPreset(name){
  const presets = {
    noc: {
      order: ["hero","cards","problems","tophosts","events","summary","talkers","svcq"],
      hidden: {hero:true,cards:true,problems:true,tophosts:true,events:true,summary:true,talkers:false,svcq:false}
    },
    network: {
      order: ["hero","cards","problems","tophosts","talkers","svcq","summary","events"],
      hidden: {hero:true,cards:true,problems:true,tophosts:true,talkers:true,svcq:true,summary:true,events:true}
    },
    servers: {
      order: ["hero","cards","problems","tophosts","svcq","summary","events","talkers"],
      hidden: {hero:true,cards:true,problems:true,tophosts:true,svcq:true,summary:true,events:true,talkers:false}
    }
  };
  const p = presets[name];
  if (!p) return;
  saveWidgetState({hidden: {...p.hidden}, order: [...p.order]});
  renderWidgetList();
  applyWidgets();
}
if ($("widgets-preset-noc")) $("widgets-preset-noc").addEventListener("click", ()=>_applyWidgetPreset("noc"));
if ($("widgets-preset-network")) $("widgets-preset-network").addEventListener("click", ()=>_applyWidgetPreset("network"));
if ($("widgets-preset-servers")) $("widgets-preset-servers").addEventListener("click", ()=>_applyWidgetPreset("servers"));
if ($("widgets-share")) $("widgets-share").addEventListener("click", async () => {
  try {
    const payload = {type:"nabd-dashboard-widgets", version:2, role:(document.body.dataset.role||"default"), exported_at:new Date().toISOString(), state: widgetState()};
    const text = JSON.stringify(payload, null, 2);
    const file = new File([text], "nabd-dashboard-widgets.json", {type:"application/json"});
    if (navigator.share && (!navigator.canShare || navigator.canShare({files:[file]}))) {
      await navigator.share({title:"Nabd dashboard layout", files:[file]});
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      alert("تم نسخ JSON التخطيط. يمكنك مشاركته.");
      return;
    }
    const blob = new Blob([text], {type:"application/json"});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "nabd-dashboard-widgets.json";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(a.href), 1000);
  } catch(e){}
});
applyWidgets();

if ($("w-notif")){
  $("w-notif").checked = notifEnabled() && ("Notification" in window) &&
    Notification.permission === "granted";
  $("w-notif").addEventListener("change", async () => {
    const box = $("w-notif");
    if (!box.checked){
      try { localStorage.setItem(NKEY, "0"); } catch(e){}
      return;
    }
    if (!("Notification" in window)){ box.checked = false; return; }
    let perm = Notification.permission;
    if (perm === "default") perm = await Notification.requestPermission();
    const on = perm === "granted";
    box.checked = on;
    try { localStorage.setItem(NKEY, on ? "1" : "0"); } catch(e){}
  });
}

// صحة النظام
async function loadHealth(){
  try {
    const j = await fetch("/api/health/system", {cache: "no-store"}).then(r => r.json());
    state.health = j;
    state.healthAt = Date.now();
    renderHealth();
  } catch(e){ setError("تعذر جلب صحة النظام: " + e.message); }
}
function renderHealth(){
  const j = state.health;
  if (!j) return;
  const app = j.app || {}, mon = j.monitor || {}, sn = j.snmp || {}, dev = j.devices || {};
  $("health-cards").replaceChildren(
    bigCard("مدة التشغيل", fmtDur(app.uptime || 0), "ok"),
    bigCard("الأجهزة تعمل", (dev.up || 0) + " / " + (dev.total || 0), (dev.down ? "bad" : "ok")),
    bigCard("آخر دورة فحص", mon.last_cycle ? fmtDur(j.now - mon.last_cycle) + " مضت" : "لم تبدأ", mon.last_cycle ? "neutral" : "warn"),
    bigCard("مدة الدورة", (mon.duration || 0) + " ث", "neutral"),
    bigCard("مصادر SNMP", (sn.sources_ok || 0) + " سليم / " + (sn.sources_bad || 0) + " خطأ",
      (sn.sources_bad ? "warn" : "ok"))
  );
  const ltr = (t)=>{ const s=mk("span","ltr",t); s.dir="ltr"; return s; };
  const rows = [];
  const r1 = mk("div",""); r1.append("الإصدار: ", ltr(app.version||"—"), " · PID: ", ltr(String(app.pid||"—")),
    " · بدأ: ", mk("span","",(app.started ? new Date(app.started * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : "—")));
  rows.push(r1);
  rows.push(mk("div", "", "فاصل الفحص: " + (mon.interval || "—") + " ث · العمال: " + (mon.workers || "—")));
  const poll = sn.poll || {};
  rows.push(mk("div", "", "استعلام SNMP: " + (sn.enabled
    ? (poll.running ? ("جارٍ " + (poll.done || 0) + "/" + (poll.total || 0))
       : (poll.finished ? ("آخر استعلام: استجاب " + (poll.ok || 0)) : "لم يبدأ"))
    : "متوقف")));
  if (j.db){ const rdb=mk("div",""); rdb.append("قاعدة البيانات: ", ltr((j.db.driver||"?") + " " + (j.db.version||"")), " · متصلة: " + (j.db.connected == null ? "?" : (j.db.connected ? "نعم" : "لا"))); rows.push(rdb); }
  if (j.backup_dir){ const rb=mk("div",""); rb.append("النسخ الاحتياطية: " + (j.backups || 0) + " في ", ltr(j.backup_dir), (j.external_backup ? (" · مزامنة خارجية: ") : " · لا مزامنة خارجية")); if(j.external_backup) rb.append(ltr(j.external_backup)); rows.push(rb); }
  const al = j.alerts || {};
  rows.push(mk("div", "", "التنبيهات: حرجة " + (al.critical || 0) + " · تحذيرات " + (al.warning || 0) +
    " · غير مؤكدة " + (al.unacked || 0) + " · صيانة " + (j.maintenance || 0)));
    const selfm = j.self || {};
  const sse = selfm.sse || {};
  const q = selfm.queues || {};
  const pub = selfm.publisher || {};
  rows.push(mk("div","", "SSE: نشط " + (sse.active||0) + " · اتصالات " + (sse.connections||0) + " · أحداث " + (sse.events||0) + " · keepalive " + (sse.keepalives||0)));
  rows.push(mk("div","", "قوائم الانتظار: telegram " + (q.telegram ?? "—") + " · email " + (q.email ?? "—") + " · webhook " + (q.webhook ?? "—") + " · sms " + (q.sms ?? "—")));
  if (pub && pub.enabled) rows.push(mk("div","", "Collector publisher queue: " + (pub.queue_size ?? "—")));
  $("health-details").replaceChildren(...rows);
  const src = (j.snmp && j.snmp.sources) || [];
  const frag = document.createDocumentFragment();
  for (const s of src){
    const tr = document.createElement("tr");
    tr.appendChild(td(s.name));
    const c = document.createElement("td");
    c.appendChild(mk("span", "pill " + (s.ok ? "st-up" : "st-down"), s.ok ? "سليم" : "خطأ"));
    tr.appendChild(c);
    tr.appendChild(td(s.at ? new Date(s.at * 1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) : "—", "sub"));
    tr.appendChild(td(s.error || "—", "sub"));
    frag.appendChild(tr);
  }
  if (!src.length){
    const tr = document.createElement("tr");
    const c = td("لا توجد قراءات SNMP بعد", "sub");
    c.colSpan = 4;
    tr.appendChild(c);
    frag.appendChild(tr);
  }
  $("health-sources").replaceChildren(frag);
}
if ($("health-refresh")) $("health-refresh").addEventListener("click", loadHealth);

// شاشة أول تشغيل
const FRKEY = "nabd.firstrun.v1";
function maybeFirstRun(j){
  if (!j || j.role !== "admin") return;
  if ((j.counts && j.counts.total) > 0){
    try { localStorage.setItem(FRKEY, "done"); } catch(e){}
    return;
  }
  try { if (localStorage.getItem(FRKEY)) return; } catch(e){ return; }
  const dlg = $("firstrun");
  if (dlg && !dlg.open){
    const sel = $("fr-lang");
    if (sel) sel.value = (window.NabdI18n && NabdI18n.lang === "en") ? "en" : "ar";
    dlg.showModal();
  }
}
if ($("fr-lang")) $("fr-lang").addEventListener("change", (e) => {
  if (window.NabdI18n) NabdI18n.setLang(e.target.value);
});
async function frSaveTelegram(){
  const token = $("fr-tg-token").value.trim();
  const chat = $("fr-tg-chat").value.trim();
  if (!token && !chat) return false;
  const r = await fetch("/api/settings", {method: "PUT",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({telegram: {token: token,
      chat_ids: chat ? [chat] : []}})});
  if (!r.ok) throw new Error("تعذر حفظ تيليجرام");
  return true;
}
if ($("fr-tg-test")) $("fr-tg-test").addEventListener("click", async () => {
  const box = $("fr-msg");
  box.hidden = false; box.className = "msg"; box.textContent = "جارٍ الإرسال…";
  try {
    if (!await frSaveTelegram()) throw new Error("أدخل التوكن ومعرّف المحادثة أولاً");
    const j = await postJSON("/api/telegram/test", {});
    box.className = "msg " + (j.ok ? "ok" : "err");
    box.textContent = j.ok ? "وصلت الرسالة التجريبية ✓" : "تعذر الإرسال — تحقق من التوكن والمحادثة";
  } catch(e){ box.className = "msg err"; box.textContent = e.message; }
});
if ($("fr-skip")) $("fr-skip").addEventListener("click", () => {
  try { localStorage.setItem(FRKEY, "done"); } catch(e){}
  $("firstrun").close();
});
if ($("fr-save")) $("fr-save").addEventListener("click", async () => {
  const msg = (t, cls) => {
    $("fr-msg").hidden = false;
    $("fr-msg").className = "msg " + (cls || "");
    $("fr-msg").textContent = t;
  };
  const name = $("fr-name").value.trim(), ip = $("fr-ip").value.trim();
  const comm = $("fr-comm").value.trim(), pass = $("fr-pass").value;
  try {
    // ترتيب مهم: الإعدادات وكلمة المرور تُنهي الجلسة، لذا نضعها أخيراً
    if (comm){
      const r = await fetch("/api/settings", {method: "PUT",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({snmp: {community: comm}})});
      if (!r.ok) throw new Error("تعذر حفظ SNMP");
    }
    if (name && ip) await postJSON("/api/devices", {name: name, ip: ip, kind: "device"});
    await frSaveTelegram();
    const langSel = $("fr-lang");
    if (langSel){
      await fetch("/api/settings", {method: "PUT",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({monitor: {language: langSel.value}})});
    }
    if ($("fr-backup") && $("fr-backup").checked){
      try { await postJSON("/api/db/backup", {}); } catch(e){}
    }
    try { localStorage.setItem(FRKEY, "done"); } catch(e){}
    if (pass){
      const r = await fetch("/api/settings", {method: "PUT",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({dashboard: {password: pass}})});
      if (r.ok){
        msg("عُيّنت كلمة المرور — أعد تسجيل الدخول بها.", "ok");
        setTimeout(() => location.replace("/login"), 1500);
        return;
      }
    }
    msg("حُفظت الخطوات. تبدأ المراقبة الآن…", "ok");
    $("firstrun").close();
    load();
  } catch(e){ msg("تعذر الحفظ: " + e.message, "err"); }
});

// PWA: تثبيت تطبيق الجوال مباشرة من الموقع (بدون متجر)
let pwaPrompt = null;
const PWA_STANDALONE =
  (window.matchMedia && matchMedia("(display-mode: standalone)").matches) ||
  window.navigator.standalone === true;

function pwaSetState(text){
  const el = $("pwa-state");
  if (el) el.textContent = text || "";
}
function pwaSyncButton(){
  const b = $("installbtn");
  if (b) b.hidden = PWA_STANDALONE;
}
async function pwaInstall(){
  if (!pwaPrompt){
    pwaSetState("هذا المتصفح لا يعرض زر التثبيت التلقائي — اتبع خطوات أندرويد/آيفون الموضّحة أدناه.");
    return;
  }
  try {
    pwaPrompt.prompt();
    const choice = await pwaPrompt.userChoice;
    if (choice && choice.outcome === "accepted"){
      pwaPrompt = null;
      const d = $("pwa-dlg");
      if (d && d.open) d.close();
      if (typeof showToast === "function") showToast("تم تثبيت تطبيق نبض ✓", "ok");
    }
  } catch (e) {}
}
function pwaOpenDialog(){
  const d = $("pwa-dlg");
  if (!d) return;
  pwaSetState(pwaPrompt
    ? "التثبيت متاح الآن — اضغط «تثبيت الآن» ليظهر مربع التثبيت من المتصفح."
    : "إن لم يظهر زر التثبيت تلقائياً، استخدم خطوات المتصفح الموضّحة أدناه.");
  const ib = $("pwa-install");
  if (ib){ ib.hidden = false; ib.disabled = false; }
  if (typeof d.showModal === "function") d.showModal();
  else d.setAttribute("open", "");
}
window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  pwaPrompt = e;
  pwaSyncButton();
  pwaSetState("التثبيت متاح الآن على هذا المتصفح.");
});
window.addEventListener("appinstalled", () => {
  pwaPrompt = null;
  pwaSyncButton();
  if (typeof showToast === "function") showToast("تم تثبيت تطبيق نبض ✓", "ok");
});
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}
if ($("installbtn")) $("installbtn").addEventListener("click", () => {
  if (pwaPrompt) pwaInstall(); else pwaOpenDialog();
});
if ($("pwa-install")) $("pwa-install").addEventListener("click", pwaInstall);
if ($("pwa-close")) $("pwa-close").addEventListener("click", () => {
  const d = $("pwa-dlg");
  if (d) d.close();
});
if ($("pwa-copy")) $("pwa-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(location.origin);
    if (typeof showToast === "function") showToast("تم نسخ رابط الموقع ✓", "ok");
  } catch (e) {}
});
pwaSyncButton();

restoreUi();
state.mapPos = loadMapPos();
setView(state.view);

function _bindUiPause(){
  const sel = '#alert-list,#problems-panel,.devices table,.inc-list,#cl-list,#alerts-list,.alert-list,#rep-tbody,#ev-tbody,#au-tbody';
  let _hoverPause=false;
  document.addEventListener('focusin', (e)=>{ if(e.target && e.target.closest && e.target.closest(sel)) _pauseRefreshForUi(true); });
  document.addEventListener('focusout', ()=>{ setTimeout(()=>{ const a=document.activeElement; if(!(a && a.closest && a.closest(sel)) && !_hoverPause) _pauseRefreshForUi(false); }, 0); });
  document.addEventListener('mouseover', (e)=>{ if(e.target && e.target.closest && e.target.closest('#alert-list,#problems-panel,.devices tbody tr,.inc-list .inc,#cl-list .client,#ev-tbody tr')){ _hoverPause=true; _pauseRefreshForUi(true); } });
  document.addEventListener('mouseout', (e)=>{ if(e.target && e.target.closest && e.target.closest('#alert-list,#problems-panel,.devices tbody tr,.inc-list .inc,#cl-list .client,#ev-tbody tr')){ const to=e.relatedTarget; const from=e.target.closest('#alert-list,#problems-panel,.devices tbody tr,.inc-list .inc,#cl-list .client,#ev-tbody tr'); if(to && from && from.contains(to)) return; _hoverPause=false; const a=document.activeElement; if(!(a && a.closest && a.closest(sel))) _pauseRefreshForUi(false); } });
}
_bindUiPause();
load();
checkLicenseBanner();

const NOCKEY="nabd.noc.v1";
function setNoc(on){
  document.body.classList.toggle("noc-mode", !!on);
  try{localStorage.setItem(NOCKEY,on?"1":"0");}catch(e){}
  const b=$("nocbtn"); if(b){ b.classList.toggle("active",!!on); b.title=on?"الخروج من وضع شاشة المراقبة":"وضع شاشة المراقبة (NOC)"; }
  if(on) renderNoc();
}
function renderNoc(){
  try {
  const box=$("noc-cards"); if(!box) return;
  const j=state.data||{}; const devs=(j.devices||[]); const c=j.counts||{};
  const down=devs.filter(d=>d.eff==="down");
  const unreach=devs.filter(d=>d.eff==="unreachable");
  const slow=devs.filter(d=>d.eff==="up" && ((d.rtt||0)>=200 || (d.ports_down||0)>0 || (d.loss_pct||0)>0));
  const probs=[...down.map(d=>({sev:"down",d,lab:"متوقف"})), ...unreach.map(d=>({sev:"slow",d,lab:"لا يمكن الوصول"})), ...slow.map(d=>({sev:"slow",d,lab:"بطء/منافذ"}))];
  const stats=[
    {k:"إجمالي الأجهزة",v:c.total??devs.length,cls:""},
    {k:"يعمل",v:c.up??0,cls:"good"},
    {k:"متوقف",v:c.down??0,cls:"bad"},
    {k:"لا يمكن الوصول",v:c.unreachable??0,cls:"warn"},
    {k:"بطء/تنبيه أداء",v:slow.length,cls:slow.length?"warn":"good"},
  ];
  box.replaceChildren();
  for(const s of stats){ const el=mk("div","noc-stat "+(s.cls||"")); el.append(mk("div","k",s.k), mk("b","",String(s.v))); box.appendChild(el); }
  const list=$("noc-problems"); list.replaceChildren();
  $("noc-problems-count").textContent = probs.length ? ("("+probs.length+")") : "(لا توجد مشاكل)";
  if(!probs.length){ list.appendChild(mk("div","hint","لا توجد أجهزة متوقفة أو بطيئة حالياً.")); }
  for(const p of probs.slice(0,60)){
    const row=mk("div","noc-problem");
    row.appendChild(mk("span","sev "+p.sev,p.sev==="down"?"متوقف":(p.lab||"تنبيه")));
    const body=mk("div","");
    body.appendChild(mk("div","name",p.d.name||"—"));
    const meta=(p.d.ip||"—")+" · "+(p.d.group||"—")+" · "+(p.d.kind||"")+(p.d.rtt!=null?(" · RTT "+Math.round(p.d.rtt)+"ms"):"")+(p.d.parent?(" · تابع: "+p.d.parent):"");
    body.appendChild(mk("div","meta",meta));
    row.appendChild(body);
    const since = p.d.since ? fmtDur(Math.max(0,((state.data?.now||Date.now()/1000)-p.d.since))) : "";
    row.appendChild(mk("div","meta", since ? ("منذ "+since) : ""));
    list.appendChild(row);
  }
  const map=$("noc-map"); map.replaceChildren();
  const groups={};
  for(const p of probs){ const g=p.d.group||"بدون مجموعة"; (groups[g]=groups[g]||[]).push(p); }
  const entries=Object.entries(groups).sort((a,b)=>b[1].length-a[1].length);
  if(!entries.length){ map.appendChild(mk("div","hint","الخريطة الحية نظيفة — لا أعطال حالياً.")); }
  for(const [g,items] of entries.slice(0,24)){
    const card=mk("div","noc-group");
    const h=mk("h4",""); h.append(document.createTextNode(g), mk("span","",String(items.length))); card.appendChild(h);
    for(const p of items.slice(0,10)){
      const it=mk("div","noc-item");
      it.appendChild(mk("span","noc-dot "+(p.sev==="down"?"down":"slow")));
      it.appendChild(document.createTextNode(p.d.name||p.d.ip||"—"));
      card.appendChild(it);
    }
    if(items.length>10) card.appendChild(mk("div","meta","+"+(items.length-10)+" جهاز"));
    map.appendChild(card);
  }
  $("noc-updated").textContent = "آخر تحديث: " + new Date().toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY")) + (state.paused?" · متوقف مؤقتاً":" · مباشر");
  const sb=$("noc-sound"); if(sb){ sb.textContent = (soundEnabled()?"🔔 الصوت مفعّل":"🔕 الصوت مكتوم"); }
  } catch(e) { console.error("renderNoc", e); }
}
if($("nocbtn")) $("nocbtn").addEventListener("click", ()=> setNoc(!document.body.classList.contains("noc-mode")));
if($("noc-exit")) $("noc-exit").addEventListener("click", ()=> setNoc(false));
if($("noc-sound")) $("noc-sound").addEventListener("click", ()=>{ setSoundEnabled(!soundEnabled()); renderNoc(); if(soundEnabled()) playAlertBeep(); });
let KIOSK_TIMER = null;
function startKiosk(){
  if (KIOSK_TIMER) return;
  const views = ["devices","map","incidents","alerts"];
  let i = 0;
  KIOSK_TIMER = setInterval(() => {
    i = (i + 1) % views.length;
    try { if (typeof setView === 'function') setView(views[i]); } catch(e) {}
  }, 15000);
}
try{
  const params = new URLSearchParams(location.search);
  const qnoc = params.get("noc");
  const qkiosk = params.get("kiosk");
  const qdev = params.get("device");
  if (qdev) state.pendingDevice = qdev;
  if (location.pathname === "/kiosk" || qkiosk === "1") { setNoc(true); startKiosk(); }
  else if (location.pathname === "/noc" || qnoc === "1") setNoc(true);
  else if (localStorage.getItem(NOCKEY)==="1") setNoc(true);
}catch(e){}

// ===== Responsive nav (mobile) =====
(function(){
  const btn = document.getElementById('nav-toggle');
  const nav = document.getElementById('views');
  const overlay = document.getElementById('nav-overlay');
  if(!btn || !nav) return;
  function setOpen(open){
    document.body.classList.toggle('nav-open', !!open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    if(overlay) overlay.hidden = !open;
  }
  btn.addEventListener('click', function(){ setOpen(!document.body.classList.contains('nav-open')); });
  if(overlay) overlay.addEventListener('click', function(){ setOpen(false); });
  nav.addEventListener('click', function(e){
    const t = e.target.closest('[data-view]');
    if(t && window.matchMedia('(max-width: 991.98px)').matches) setOpen(false);
  });
  window.addEventListener('resize', function(){ if(!window.matchMedia('(max-width: 991.98px)').matches) setOpen(false); });
  document.addEventListener('keydown', function(e){ if(e.key === 'Escape') setOpen(false); });
})();



async function loadApm(){
  const cards = $("apm-cards");
  try{
    const q = ($("apm-q") && $("apm-q").value || "").trim();
    const svc = ($("apm-service") && $("apm-service").value) || "";
    const kind = ($("apm-kind") && $("apm-kind").value) || "";
    const p = new URLSearchParams();
    if (q) p.set("q", q);
    if (svc) p.set("service", svc);
    if (kind) p.set("kind", kind);
    const r = await fetch('/api/otel/status' + (p.toString() ? ('?' + p.toString()) : ''), {cache:'no-store'});
    const j = await r.json().catch(()=>null);
    if (!r.ok || !j) throw new Error((j && j.error) || ('HTTP ' + r.status));
    state.apm = j; state.apmAt = Date.now();
    renderApm();
  }catch(e){
    if(cards) cards.replaceChildren(mk('div','msg bad','\u062a\u0639\u0630\u0631 \u062a\u062d\u0645\u064a\u0644 \u0628\u064a\u0627\u0646\u0627\u062a APM/OTel'));
  }
  loadCep();
}
async function loadCep(){
  try{
    const r = await fetch('/api/cep/status',{cache:'no-store'});
    const j = await r.json().catch(()=>null);
    if (!r.ok || !j) throw new Error((j && j.error) || ('HTTP ' + r.status));
    state.cep = j; renderCep();
  }catch(e){
    const box=$('cep-situations'); if(box) box.replaceChildren(mk('div','msg bad','\u062a\u0639\u0630\u0631 \u062a\u062d\u0645\u064a\u0644 CEP'));
  }
}
function renderCep(){
  const j = state.cep || {}; const st=j.stats||{};
  const cards=$('cep-cards');
  if(cards) cards.replaceChildren(
    bigCard('Events', String(st.events||0), 'neutral'),
    bigCard('Situations', String(st.situations||0), (st.situations? 'warn':'ok')),
    bigCard('Deduped', String(st.deduped||0), 'neutral'),
    bigCard('Suppressed', String(st.suppressed||0), 'neutral')
  );
  const box=$('cep-situations'); if(!box) return;
  box.replaceChildren();
  const items = Array.isArray(j.active_situations) ? j.active_situations : [];
  if(!items.length){ box.appendChild(mk('div','hint','\u0644\u0627 \u062a\u0648\u062c\u062f \u062d\u0627\u0644\u0627\u062a \u0645\u0631\u062a\u0628\u0637\u0629 \u0628\u0639\u062f.')); return; }
  items.slice(0,15).forEach(s=>{
    const row=mk('div','alert ' + ((s.count||0)>3?'warning':'info'));
    row.appendChild(mk('span','sev ' + ((s.count||0)>3?'warning':'info'), (s.count||0)>3?'situation':'event'));
    const b=mk('div','msg');
    b.appendChild(mk('b','', (s.root_cause||s.id||'situation')));
    const meta = `kind=${(s.kind||'-')} count=${s.count||0} children=${(s.children||[]).slice(0,3).join(', ')}`;
    b.appendChild(mk('div','meta', meta));
    row.appendChild(b); box.appendChild(row);
  });
}
function renderApm(){
  const j = state.apm || {};
  const c = j.counts || {};
  const cards = $("apm-cards");
  if(cards) cards.replaceChildren(
    bigCard('Traces', String(c.traces||0), 'neutral'),
    bigCard('Metrics', String(c.metrics||0), 'neutral'),
    bigCard('Logs', String(c.logs||0), 'neutral'),
    bigCard('Errors', String(c.errors||0), (c.errors? 'bad':'ok'))
  );
  const limits = j.limits || {};
  const lim = $("apm-limits");
  if (lim) lim.textContent = `Retention: in-memory ring buffer (آخر ${limits.traces||500} trace / ${limits.metrics||500} metric / ${limits.logs||500} log)`;
  const meta = $("apm-meta");
  if (meta) meta.textContent = j.last_ts ? ("آخر استقبال: " + new Date(j.last_ts*1000).toLocaleString((window.NabdI18n?NabdI18n.locale():"ar-SY"))) : "لم يتم استقبال بيانات بعد";
  const svcSel = $("apm-service");
  if (svcSel) {
    const cur = svcSel.value || ((j.filters||{}).service || "");
    const opts = [""].concat(Array.isArray(j.services)?j.services:[]);
    svcSel.replaceChildren();
    const o0=document.createElement('option'); o0.value=''; o0.textContent='كل الخدمات'; svcSel.appendChild(o0);
    opts.filter(Boolean).forEach(sv=>{ const o=document.createElement('option'); o.value=sv; o.textContent=sv; if(sv===cur) o.selected=true; svcSel.appendChild(o); });
  }
  const traces = $("apm-traces"), logs=$("apm-logs"), metrics=$("apm-metrics");
  const linkMeta = (it) => [it.service?`service=${it.service}`:'', it.host?`host=${it.host}`:'', it.device?`device=${it.device}`:'', it.traceId?`trace=${it.traceId}`:'', it.spanId?`span=${it.spanId}`:''].filter(Boolean).join(' · ');
  if(traces){ traces.replaceChildren(); const items=(j.recent&&j.recent.traces)||[]; if(!items.length) traces.appendChild(mk('div','hint','\u0644\u0627 \u062a\u0648\u062c\u062f traces \u0628\u0639\u062f.')); 
    items.slice(0,30).forEach(t=>{ const row=mk('div','alert info'); row.appendChild(mk('span','sev info','trace')); const b=mk('div','msg'); b.appendChild(mk('b','',t.name||'(span)')); b.appendChild(mk('div','meta', linkMeta(t) || '-')); row.appendChild(b); traces.appendChild(row); }); }
  if(logs){ logs.replaceChildren(); const items=(j.recent&&j.recent.logs)||[]; if(!items.length) logs.appendChild(mk('div','hint','\u0644\u0627 \u062a\u0648\u062c\u062f logs \u0628\u0639\u062f.')); 
    items.slice(0,30).forEach(l=>{ const isErr = String(l.severity||'').toUpperCase().includes('ERROR') || String(l.severity||'')==='17'; const row=mk('div','alert ' + (isErr?'critical':'info')); row.appendChild(mk('span','sev ' + (isErr?'critical':'info'), l.severity||'log')); const b=mk('div','msg'); b.appendChild(mk('b','',(l.body||'').slice(0,160)||'log')); b.appendChild(mk('div','meta', linkMeta(l) || '-')); row.appendChild(b); logs.appendChild(row); }); }
  if(metrics){ metrics.replaceChildren(); const items=(j.recent&&j.recent.metrics)||[]; if(!items.length) metrics.appendChild(mk('div','hint','\u0644\u0627 \u062a\u0648\u062c\u062f metrics \u0628\u0639\u062f.')); 
    items.slice(0,30).forEach(m=>{ const row=mk('div','alert info'); row.appendChild(mk('span','sev info', m.type||'metric')); const b=mk('div','msg'); b.appendChild(mk('b','',m.name||'metric')); b.appendChild(mk('div','meta',[m.unit?('unit='+m.unit):'', m.service?('service='+m.service):'', m.host?('host='+m.host):'', m.device?('device='+m.device):''].filter(Boolean).join(' · ') || '-')); row.appendChild(b); metrics.appendChild(row); }); }
}
document.addEventListener('click',(e)=>{ const b=e.target.closest && e.target.closest('#apm-refresh'); if(b) loadApm(); const c=e.target.closest && e.target.closest('#cep-refresh'); if(c) loadCep(); });
let _apmT=null;
document.addEventListener('input',(e)=>{ if(e.target && e.target.id==='apm-q'){ clearTimeout(_apmT); _apmT=setTimeout(()=>loadApm(), 300); } });
document.addEventListener('change',(e)=>{ if(e.target && (e.target.id==='apm-service' || e.target.id==='apm-kind')) loadApm(); });

/* Web Push: اشتراك هذا الجهاز في تنبيهات المتصفح */
function pushMsg(t, cls){ msg("push-msg", t, cls); }
function urlB64ToBytes(s){
  const pad = "=".repeat((4 - s.length % 4) % 4);
  const raw = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
async function pushRegistration(){
  if (!("serviceWorker" in navigator) || !("PushManager" in window))
    throw new Error("المتصفح لا يدعم إشعارات Push");
  return navigator.serviceWorker.ready;
}
if ($("push-enable")) $("push-enable").addEventListener("click", async () => {
  try {
    const perm = await Notification.requestPermission();
    if (perm !== "granted") throw new Error("لم يُمنح إذن الإشعارات");
    const reg = await pushRegistration();
    const {key} = await fetch("/api/push/key").then(r => r.json());
    const sub = await reg.pushManager.subscribe({
      userVisibleOnly: true, applicationServerKey: urlB64ToBytes(key)});
    await postJSON("/api/push/subscribe", sub.toJSON());
    pushMsg("فُعّلت إشعارات هذا الجهاز ✓", "ok");
  } catch(e){ pushMsg(e.message, "err"); }
});
if ($("push-disable")) $("push-disable").addEventListener("click", async () => {
  try {
    const reg = await pushRegistration();
    const sub = await reg.pushManager.getSubscription();
    if (sub){
      await postJSON("/api/push/unsubscribe", {endpoint: sub.endpoint});
      await sub.unsubscribe();
    }
    pushMsg("أُوقفت إشعارات هذا الجهاز", "ok");
  } catch(e){ pushMsg(e.message, "err"); }
});
if ($("push-test")) $("push-test").addEventListener("click", async () => {
  try {
    const j = await postJSON("/api/push/test", {});
    pushMsg(j.ok ? "أُرسل الاختبار إلى " + j.sent + " جهاز" :
      "لا أجهزة مشتركة بعد — فعّل الإشعارات أولاً", j.ok ? "ok" : "err");
  } catch(e){ pushMsg(e.message, "err"); }
});

/* فحص التحديثات من الإعدادات */
if ($("update-check")) $("update-check").addEventListener("click", async () => {
  msg("update-msg", "جارٍ الفحص…");
  try {
    const j = await fetch("/api/update-check").then(r => r.json());
    if ($("about-version"))
      $("about-version").textContent = "الإصدار الحالي: " + j.current;
    if (j.update_available)
      msg("update-msg", "يتوفر إصدار جديد: " + j.latest + " — " + j.url, "ok");
    else if (j.latest)
      msg("update-msg", "أنت على أحدث إصدار (" + j.current + ")", "ok");
    else
      msg("update-msg", "تعذر الوصول إلى GitHub للتحقق من التحديثات", "err");
  } catch(e){ msg("update-msg", e.message, "err"); }
});

/* تفضيلات الدور على الخادم: اللغة والثيم يتبعان المستخدم عبر الأجهزة */
let prefsLoaded = false;
async function loadServerPrefs(){
  try {
    const j = await fetch("/api/prefs").then(r => r.json());
    prefsLoaded = true;
    if (j.theme && document.documentElement.dataset.theme !== j.theme){
      document.documentElement.dataset.theme = j.theme;
      try { localStorage.setItem("nabd.theme", j.theme); } catch(e){}
    }
    if (j.language && window.NabdI18n && NabdI18n.lang !== j.language)
      NabdI18n.setLang(j.language);
  } catch(e){}
}
function saveServerPrefs(patch){
  if (!prefsLoaded) return;
  fetch("/api/prefs", {method: "PUT",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(patch)}).catch(() => {});
}
document.addEventListener("nabd:langchange", (e) =>
  saveServerPrefs({language: e.detail.lang}));
if ($("themebtn")) $("themebtn").addEventListener("click", () =>
  saveServerPrefs({theme: document.documentElement.dataset.theme}));
loadServerPrefs();

/* حسابات المستخدمين (للمدير) */
async function loadUsers(){
  const box = $("users-list"); if (!box) return;
  try {
    const j = await fetch("/api/users").then(r => r.json());
    box.textContent = "";
    if (!j.users || !j.users.length){
      box.textContent = "لا حسابات بعد — الدخول بكلمة مرور الدور فقط.";
      return;
    }
    for (const u of j.users){
      const row = document.createElement("div");
      row.className = "row-flex";
      const label = document.createElement("span");
      label.textContent = u.username + " — " + u.role +
        (j.me === u.username ? " (أنت)" : "");
      const del = document.createElement("button");
      del.type = "button"; del.className = "btn mini ghost";
      del.textContent = "حذف";
      del.addEventListener("click", async () => {
        if (!confirm("حذف حساب " + u.username + "؟")) return;
        await fetch("/api/users/" + encodeURIComponent(u.username),
                    {method: "DELETE"});
        loadUsers();
      });
      row.append(label, del); box.append(row);
    }
  } catch(e){}
}
if ($("user-add")) $("user-add").addEventListener("click", async () => {
  const msg = $("users-msg");
  const r = await fetch("/api/users", {method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({username: $("user-name").value.trim(),
      password: $("user-pass").value, role: $("user-role").value})});
  const j = await r.json().catch(() => ({}));
  msg.hidden = false;
  msg.textContent = r.ok ? "أُضيف المستخدم." : (j.error || "تعذّرت الإضافة");
  if (r.ok){ $("user-name").value = ""; $("user-pass").value = ""; loadUsers(); }
});
loadUsers();

/* تسجيل مفتاح مرور للحساب الحالي */
function pkB64ToBytes(s){const b=atob(s.replace(/-/g,"+").replace(/_/g,"/"));const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;}
function pkBytesToB64(buf){let s="";for(const b of new Uint8Array(buf))s+=String.fromCharCode(b);return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
if ($("passkey-add")) $("passkey-add").addEventListener("click", async () => {
  const msg = $("users-msg"); msg.hidden = false; msg.textContent = "";
  try {
    const opts = await fetch("/api/passkeys/register/options", {method:"POST",
      headers:{"Content-Type":"application/json"}, body:"{}"}).then(r => r.json());
    if (!opts.challenge) throw new Error(opts.error || "");
    opts.challenge = pkB64ToBytes(opts.challenge);
    opts.user.id = pkB64ToBytes(opts.user.id);
    const cred = await navigator.credentials.create({publicKey: opts});
    const r = await fetch("/api/passkeys/register/verify", {method:"POST",
      headers:{"Content-Type":"application/json"},
      body: JSON.stringify({
        attestationObject: pkBytesToB64(cred.response.attestationObject),
        clientDataJSON: pkBytesToB64(cred.response.clientDataJSON)})});
    const j = await r.json().catch(() => ({}));
    msg.textContent = r.ok ? "سُجّل مفتاح المرور — يمكنك الدخول به من صفحة الدخول."
                           : (j.error || "تعذر تسجيل المفتاح");
    if (r.ok) loadUsers();
  } catch(e){ msg.textContent = e.message || "تعذر تسجيل المفتاح"; }
});
