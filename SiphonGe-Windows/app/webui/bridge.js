/* bridge.js — 把设计稿的演示状态接到 SiphonGe 内核控制面。
 *
 * 数据来源（全部经本地宿主代理，同源、无需 CORS，secret 不下发到页面）：
 *   GET  /api/configs           模式 / 端口 / allow-lan / tun 状态
 *   GET  /api/proxies           策略组 + 节点 + 延迟 history
 *   GET  /api/connections       活跃连接（track.Default 快照）
 *   GET  /api/rules             编译后的规则表（只读）
 *   GET  /api/memory            堆内存 / retained / 协程数
 *   GET  /api/traffic           每秒增量（chunked NDJSON，不是 SSE）
 *   GET  /api/logs?level=info   日志（NDJSON，先回放环形缓冲）
 *   GET  /api/providers/proxies | /api/providers/rules
 *   GET  /host/info|status      配置文件、内核 PID
 *   POST /host/kernel/{start,stop,restart}
 *   GET|POST /host/sysproxy     读/写 Windows 系统代理（注册表 + WinINet 刷新）
 *
 * 内核没有的能力（订阅写入、规则编辑、IP 情报）一律明确提示，
 * 不做"看起来成功"的假动作。
 */
(function () {
  'use strict';

  // 宿主注入的实例令牌：只用于 /host/* 的变更请求，页面脚本之外拿不到（不落盘、不进 URL）
  var HOST_TOKEN = (function () {
    var m = document.querySelector('meta[name="siphon-token"]');
    return m ? String(m.getAttribute('content') || '') : '';
  })();

  if (!window.lucide) window.lucide = { createIcons: function () {} };
  var hasChart = function () { return typeof window.Chart !== 'undefined'; };

  var UI = {
    online: false,
    info: null,
    lastUp: 0,
    lastDown: 0,
    lastRenderAt: {},
    dashboardSig: '',
    logDirty: false,
    connTimerBusy: false,
    coreTimerBusy: false,
    subscription: null,
    streams: [],
    // 同步健康度：界面所有"陈旧感"都能追溯到这两个值
    lastOkAt: 0,
    rtt: 0,
    fails: 0,
    tickBusy: false,
    tickTimer: null,
    totalConns: 0,
    proc: null,
    // 服务的 readiness 八态与出口缓存：proxy_path_ready 不等于"网络正常"
    readiness: {},
    egress: {},
    egressBusy: false,
    // 出口 IP 情报（宿主经内核 mixed-port 直查，不编造）
    ipinfo: null,
    ipBusy: false,
    ipAt: 0
  };

  // 首帧不要闪一下演示数据：先落到"正在连接内核"，真实数据回来再填
  state.groups = [{ id: 'boot', name: '正在连接内核…', type: 'Direct', activeNodeId: 'BOOT', pinned: false, nodes: ['BOOT'] }];
  state.nodes = [{ id: 'BOOT', name: '等待 siphonge-core 控制面就绪', region: '', protocol: '—', udp: false, alive: false, latency: '—', load: 0, traffic: '—', provider: '', dialerProxy: '' }];
  state.connections = [];
  state.proxyProviders = [];
  state.ruleProviders = [];
  state.profiles = [];
  state.logs = [];
  state.rules = [];
  state.downloadSpeed = 0;
  state.uploadSpeed = 0;
  state.trafficHistory = new Array(12).fill(0);
  state.trafficLabels = new Array(12).fill('--:--');
  state.memory.inuseMB = 0;
  state.memory.sysMB = 0;
  state.memory.retained = 0;
  state.memory.goroutines = 0;
  state.sysProxyEnabled = false;
  state.tunEnabled = false;

  // ---------------- HTTP ----------------

  // 内核/宿主都可能卡住（写循环、提权进程没起）。没有超时的 fetch 会让轮询永久挂死：
  // 上一次请求不返回 → busy 永远为 true → 界面此后不再更新，看起来就是"不同步"。
  function timedFetch(url, init, ms) {
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = null;
    if (ctrl) {
      init.signal = ctrl.signal;
      timer = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, ms || 5000);
    }
    return fetch(url, init).then(function (res) {
      if (timer) clearTimeout(timer);
      return res;
    }, function (err) {
      if (timer) clearTimeout(timer);
      if (err && (err.name === 'AbortError')) throw new Error('请求超时（' + ((ms || 5000) / 1000) + 's）');
      throw err;
    });
  }

  function req(path, opts) {
    opts = opts || {};
    var init = {
      method: opts.method || 'GET',
      headers: { 'X-Siphon-UI': '1', 'X-Siphon-Token': HOST_TOKEN },
      cache: 'no-store'
    };
    if (opts.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
    }
    return timedFetch('/api' + path, init, opts.timeout || 5000).then(function (res) {
      if (res.status === 204) return null;
      return res.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        if (!res.ok) {
          var msg = (data && (data.message || data.error)) || ('HTTP ' + res.status);
          throw new Error(msg);
        }
        return data;
      });
    });
  }

  function host(path, method, body, ms) {
    var init = { method: method || 'GET', headers: { 'X-Siphon-UI': '1', 'X-Siphon-Token': HOST_TOKEN }, cache: 'no-store' };
    if (body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    return timedFetch('/host' + path, init, ms || 6000).then(function (res) {
      return res.text().then(function (t) {
        var d = null;
        try { d = t ? JSON.parse(t) : null; } catch (e) { d = null; }
        if (!res.ok) throw new Error((d && (d.message || d.error)) || ('HTTP ' + res.status));
        return d;
      });
    });
  }

  function fail(e) {
    showToast(String(e && e.message ? e.message : e), 'warn');
  }

  // ---------------- 格式化 ----------------

  function fmtBytes(n) {
    n = Number(n) || 0;
    var u = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i += 1; }
    return (i === 0 ? Math.round(n) : n.toFixed(n >= 100 ? 0 : 1)) + ' ' + u[i];
  }

  function fmtSpeed(bps) { return fmtBytes(bps) + '/s'; }

  function clock() { return new Date().toTimeString().slice(0, 8); }

  // ---------------- 数据映射 ----------------

  function applyConfigs(cfg) {
    if (!cfg) return;
    state.mode = cfg.mode || 'rule';
    state.tunEnabled = !!(cfg.tun && cfg.tun.enable);
    // 系统代理不由内核控制面提供，状态以宿主 /host/sysproxy 为准（loadSysProxy 轮询）
    state.settings.mixedPort = cfg['mixed-port'] || cfg.port || 0;
    state.settings.bindAddress = cfg['bind-address'] || '127.0.0.1';
    state.settings.allowLan = !!cfg['allow-lan'];
    state.settings.ipv6 = !!cfg.ipv6;
    if (cfg.tun && cfg.tun.device) state.settings.tun.device = cfg.tun.device;
    if (cfg['log-level']) state.settings.logLevel = cfg['log-level'];
  }

  function applyMemory(m) {
    if (!m) return;
    state.memory.inuseMB = m.inuse || 0;
    state.memory.sysMB = m.sys || 0;
    state.memory.retained = m.retained || 0;
    state.memory.goroutines = m.goroutines || 0;
  }

  function syncProxies(payload) {
    var proxies = (payload && payload.proxies) || {};
    var groups = [];
    var nodes = [];
    var byId = {};

    Object.keys(proxies).forEach(function (name) {
      var p = proxies[name] || {};
      var all = Array.isArray(p.all) ? p.all : [];
      if (all.length) {
        groups.push({
          id: name,
          name: name,
          type: p.type || 'Selector',
          activeNodeId: p.now || all[0],
          pinned: p.type === 'Selector' || p.type === 'Relay',
          nodes: all.slice()
        });
        return;
      }
      if (name === 'DIRECT' || name === 'REJECT') return;
      var hist = Array.isArray(p.history) ? p.history : [];
      var last = hist.length ? hist[hist.length - 1] : null;
      var delay = last && Number(last.delay) ? Number(last.delay) : 0;
      var node = {
        id: name,
        name: name,
        region: '',
        protocol: String(p.type || '').toLowerCase(),
        udp: !!p.udp,
        alive: delay > 0,
        latency: delay > 0 ? delay : '—',
        load: 0,
        traffic: '—',
        provider: '',
        dialerProxy: ''
      };
      nodes.push(node);
      byId[name] = node;
    });

    // 交互入口：DIRECT 永远在，保证 getNode() 不会拿到 undefined
    var direct = { id: 'DIRECT', name: 'DIRECT · 本地直连', region: 'CN', protocol: 'Direct', udp: true, alive: true, latency: 1, load: 0, traffic: '—', provider: '', dialerProxy: '' };
    nodes.push(direct);
    byId.DIRECT = direct;

    // 组成员可能嵌套（组里套组），补占位节点，避免策略组面板空掉
    groups.forEach(function (g) {
      g.nodes.forEach(function (m) {
        if (byId[m]) return;
        var np = proxies[m] || {};
        var placeholder = {
          id: m, name: m, region: '',
          protocol: String(np.type || 'group').toLowerCase(),
          // 嵌套组没有自己的延迟，给 0 会让「媒体解锁 / 漏网之鱼」显示 0ms 假数据
          udp: !!np.udp, alive: false, latency: '—', load: 0,
          traffic: '—', provider: '', dialerProxy: ''
        };
        nodes.push(placeholder);
        byId[m] = placeholder;
      });
    });

    if (!groups.length) {
      groups.push({ id: 'DIRECT', name: 'DIRECT', type: 'Direct', activeNodeId: 'DIRECT', pinned: false, nodes: ['DIRECT'] });
    }

    state.nodes = nodes;
    state.groups = groups;
    if (!groups.some(function (g) { return g.id === state.selectedGroupId; })) {
      // 默认落在主选择组上：机场配置里通常是「🚀节点选择」这种 Selector，
      // 落到 url-test 组上点节点只会改自动测速的代理，用户会以为没生效
      var primary = groups.filter(function (g) { return g.type === 'Selector' && /节点选择|proxy|select/i.test(g.name); })[0] ||
        groups.filter(function (g) { return g.type === 'Selector'; })[0] ||
        groups[0];
      state.selectedGroupId = primary.id;
    }
  }

  function mapConnections(raw) {
    var items = (raw && raw.connections) || [];
    return items.slice(0, 300).map(function (c) {
      var md = c.metadata || {};
      var hostName = md.host || md.destinationIP || '—';
      var port = md.destinationPort;
      var chains = Array.isArray(c.chains) && c.chains.length ? c.chains : ['DIRECT'];
      var srcIp = md.sourceIP || '';
      var inbound = /^198\.(18|19)\./.test(srcIp) ? 'TUN' : 'Mixed';
      var start = c.start ? new Date(c.start) : null;
      var secs = start ? Math.max(0, Math.floor((Date.now() - start.getTime()) / 1000)) : 0;
      var mm = String(Math.floor(secs / 60)).padStart(2, '0');
      var ss = String(secs % 60).padStart(2, '0');
      return {
        id: c.id,
        host: hostName,
        network: String(md.network || 'tcp').toLowerCase(),
        inbound: inbound,
        chains: chains,
        node: chains[chains.length - 1],
        down: fmtSpeed(c.downloadSpeed || 0),
        up: fmtSpeed(c.uploadSpeed || 0),
        rule: c.rule || '—',
        rulePayload: c.rulePayload || '',
        duration: mm + 'm ' + ss + 's',
        total: fmtBytes((c.upload || 0) + (c.download || 0)),
        src: srcIp ? srcIp + ':' + (md.sourcePort || '') : '—',
        dst: md.destinationIP ? md.destinationIP + ':' + (port || '') : hostName + (port ? ':' + port : ''),
        dialerProxy: c.dialerProxy || ''
      };
    });
  }

  function syncRules(payload) {
    var items = (payload && payload.rules) || [];
    state.rules = items.map(function (r, i) {
      return {
        id: i + 1,
        type: r.type || 'MATCH',
        payload: r.payload === undefined ? '' : String(r.payload),
        policy: r.proxy || 'DIRECT',
        hits: 0,
        enabled: true
      };
    });
  }

  function syncProviders(px, ru) {
    var p = (px && px.providers) || {};
    state.proxyProviders = Object.keys(p).map(function (k) {
      var it = p[k] || {};
      return {
        name: k,
        type: String(it.vehicleType || it.type || 'HTTP').toLowerCase(),
        count: it.count || 0,
        updated: shortTime(it.updatedAt),
        filter: '',
        status: it.lastError ? 'error' : 'ready',
        error: it.lastError || ''
      };
    });
    var r = (ru && ru.providers) || {};
    state.ruleProviders = Object.keys(r).map(function (k) {
      var it = r[k] || {};
      return {
        name: k,
        behavior: it.behavior || '—',
        format: it.format || '—',
        count: it.count || 0,
        updated: shortTime(it.updatedAt),
        error: it.lastError || ''
      };
    });
    // 顶栏下拉与订阅页的"配置"列表以 provider 为准
    state.profiles = state.proxyProviders.map(function (pv, i) {
      return {
        id: 'pv' + i,
        name: pv.name,
        url: '',
        nodeCount: pv.count,
        usedGB: 0,
        totalGB: 1,
        expire: '',
        updated: pv.updated,
        interval: '',
        crc32: ''
      };
    });
  }

  function shortTime(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return '—';
    var now = new Date();
    if (d.toDateString() === now.toDateString()) {
      return d.toTimeString().slice(0, 5);
    }
    return (d.getMonth() + 1) + '/' + d.getDate() + ' ' + d.toTimeString().slice(0, 5);
  }

  // ---------------- 就地绘制（避免整页重绘把图表打回原形） ----------------

  // index.html 里的实例是 `let trafficChartInstance`，顶层 let 不会挂到 window 上，
  // 所以之前 `window.trafficChartInstance` 永远是 undefined —— paintTraffic 直接跳过，
  // 图表数据在变、canvas 一次都没重绘（实测像素数恒定 8782）。这里按画布反查实例。
  function chartOf() {
    if (!hasChart()) return null;
    var c = document.getElementById('trafficChart');
    if (!c) return null;
    try {
      return window.Chart.getChart(c) || window.trafficChartInstance || null;
    } catch (e) {
      return null;
    }
  }

  function rateParts(bps) {
    var n = Number(bps) || 0;
    if (n < 1024) return { v: Math.round(n).toString(), u: 'B/s' };
    if (n < 1048576) return { v: (n / 1024).toFixed(1), u: 'KB/s' };
    return { v: (n / 1048576).toFixed(2), u: 'MB/s' };
  }

  function kpiHtml(bps) {
    var p = rateParts(bps);
    return p.v + ' <span class="text-xs font-normal text-zinc-500">' + p.u + '</span>';
  }

  function paintTraffic() {
    if (state.currentView !== 'dashboard') return;
    var kd = document.getElementById('kpiDown');
    var ku = document.getElementById('kpiUp');
    if (kd) kd.innerHTML = kpiHtml(UI.lastDown);
    if (ku) ku.innerHTML = kpiHtml(UI.lastUp);

    var ch = chartOf();
    if (!ch) return;
    // 整页重绘会换掉 canvas，历史数组也得重新挂上去
    ch.data.datasets[0].data = state.trafficHistory;
    ch.data.labels = state.trafficLabels;
    ch.update('none');
  }

  function paintKpis() {
    paintTraffic();
    paintMemory();
    paintConnCount();
    paintDashboardLive();
  }

  function paintMemory() {
    var el = document.getElementById('kpiMem');
    if (!el) return;
    var procMB = UI.proc && UI.proc.core ? Number(UI.proc.core.ws) : 0;
    var heap = Number(state.memory.inuseMB) || 0;
    var shown = procMB > 0 ? procMB : heap;
    el.innerHTML = shown + ' <span class="text-xs font-normal text-zinc-500">MB</span>';
    // 口径写清楚：KPI 是进程工作集（任务管理器口径），堆只是 Go 运行时的一小块
    el.title = '内核进程工作集 ' + (procMB || '—') + ' MB · 私有 ' +
      ((UI.proc && UI.proc.core && UI.proc.core.priv) || '—') + ' MB\n' +
      'Go 堆 inuse ' + heap + ' MB · sys ' + state.memory.sysMB + ' MB · goroutines ' + state.memory.goroutines;
  }

  // 顶栏的同步徽标：显示最近一次成功拉取的数据年龄和往返耗时，而不是没意义的 retained
  function paintSyncChip() {
    var badge = document.getElementById('svcStatusBadge');
    if (!badge) return;
    if (!UI.online) {
      badge.textContent = '内核离线';
      badge.className = 'hidden lg:inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono border bg-rose-500/10 text-rose-300 border-rose-500/25';
      return;
    }
    var age = UI.lastOkAt ? Math.round((Date.now() - UI.lastOkAt) / 1000) : -1;
    var stale = age < 0 || age > Math.max(8, Math.ceil(currentInterval() / 1000) * 3);
    var egl = egressLabel();
    var egressSuffix = '';
    var egressBad = false;
    if (UI.readiness && UI.readiness.proxy_path_ready) {
      if ((UI.egress || {}).result === 'failed') { egressSuffix = ' · 出口未通'; egressBad = true; }
      else if ((UI.egress || {}).result !== 'ok') { egressSuffix = ' · 出口未验证'; }
    }
    badge.textContent = (stale ? ('内核在线 · 数据滞后 ' + age + 's') : ('内核在线 · ' + UI.rtt + 'ms')) + egressSuffix;
    badge.className = 'hidden lg:inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono border ' +
      (stale || egressBad
        ? 'bg-amber-400/10 text-amber-300 border-amber-400/25'
        : 'bg-white/[0.04] text-zinc-400 border-white/[0.07]');
    badge.title = '最近一次成功同步：' + (UI.lastOkAt ? new Date(UI.lastOkAt).toTimeString().slice(0, 8) : '—') +
      ' · 轮询间隔 ' + currentInterval() + 'ms · 失败次数 ' + UI.fails +
      '\n出口：' + egl.text + (UI.egress && UI.egress.error ? '（' + UI.egress.error + '）' : '');
  }

  // 策略组/节点名/延迟就地刷新，避免每 15 秒整页重建把图表、滚动、悬停全打掉
  function paintDashboardLive() {
    if (state.currentView !== 'dashboard') return;
    var g0 = state.groups[0];
    if (g0) {
      var primary = getNode(g0.activeNodeId);
      if (primary) {
        var nm = document.getElementById('dashNodeName');
        if (nm) nm.textContent = primary.name;
        var lat = document.getElementById('dashLatencyValue');
        if (lat) lat.textContent = latencyText(primary.latency) + (latencyText(primary.latency) === '—' ? '' : ' ms');
      }
    }
    state.groups.forEach(function (g) {
      var node = getNode(g.activeNodeId);
      if (!node) return;
      var row = document.querySelector('[data-glat="' + cssEsc(g.id) + '"]');
      if (row) {
        var t = latencyText(node.latency);
        row.textContent = t === '—' ? '—' : t + 'ms';
      }
      var nameEl = document.querySelector('[data-gnode="' + cssEsc(g.id) + '"]');
      if (nameEl) nameEl.textContent = node.name;
      var dot = document.querySelector('[data-gdot="' + cssEsc(g.id) + '"]');
      if (dot) {
        dot.className = 'w-1.5 h-1.5 rounded-full shrink-0 ' + latencyDotClass(node.latency);
      }
    });
  }

  function latencyText(v) {
    return (v === '—' || v === null || v === undefined || v === '') ? '—' : String(v);
  }

  function cssEsc(s) {
    return String(s).replace(/"/g, '\\"');
  }

  function pushTrafficPoint(downMB) {
    state.downloadSpeed = Math.round(downMB * 100) / 100;
    state.uploadSpeed = Math.round((UI.lastUp / 1048576) * 100) / 100;
    state.trafficHistory.shift();
    state.trafficHistory.push(state.downloadSpeed);
    state.trafficLabels.shift();
    // 之前用 slice(3,8)，取到的是「分:秒」（54:32），不是时钟
    state.trafficLabels.push(new Date().toTimeString().slice(0, 8));
  }

  // ---------------- 对模板的接管 ----------------

  var _syncChrome = window.syncChrome;
  window.syncChrome = function () {
    _syncChrome();
    ensurePowerButton();
    paintSyncChip();
    paintEgressChip();
    var ver = document.querySelector('#coreVersionBadge span:last-child');
    if (ver) ver.textContent = state.svc.version;
    var lbl = document.getElementById('sgPowerLabel');
    if (lbl) lbl.textContent = UI.online ? '停止内核' : '启动内核';
    paintSettingsChrome();
  };

  // 设置页正在输入时不整页重绘，只把这几个真实值补上
  function paintSettingsChrome() {
    if (state.currentView !== 'settings') return;
    var main = document.getElementById('mainContent');
    if (!main) return;
    main.querySelectorAll('p').forEach(function (p) {
      if (p.textContent.trim().indexOf('IPC:') === 0) p.textContent = 'IPC: ' + state.svc.ipcPath;
    });
    main.querySelectorAll('span').forEach(function (s) {
      var t = s.textContent.trim();
      if (/^PID\s/.test(t) && String(s.className).indexOf('emerald') >= 0) {
        s.textContent = 'PID ' + (state.svc.corePid || '—');
      }
    });
    var btn = main.querySelector('#settingsRestartCoreBtn');
    if (btn) btn.textContent = '重启内核（PID ' + (state.svc.corePid || '—') + '）';
    var api = main.querySelector('#setApiAddr');
    if (api && document.activeElement !== api) api.value = state.settings.apiAddr;
  }

  // 头栏插一个内核电源键：设计稿里没有启停入口，但这是唯一必须有的原生动作
  function ensurePowerButton() {
    if (document.getElementById('sgPowerBtn')) return;
    var bar = document.querySelector('#topHeader .ml-auto');
    if (!bar) return;
    var btn = document.createElement('button');
    btn.id = 'sgPowerBtn';
    btn.title = '启动 / 停止 siphonge-core（UAC 提权）';
    btn.className = 'px-2.5 py-1.5 rounded-xl bg-[#141414] border border-white/[0.12] hover:border-white/30 text-[11px] font-mono text-zinc-200 flex items-center gap-1.5 transition';
    btn.innerHTML = '<i data-lucide="power" class="w-3.5 h-3.5"></i><span id="sgPowerLabel">' +
      (UI.online ? '停止内核' : '启动内核') + '</span>';
    bar.insertBefore(btn, bar.firstChild);
    if (window.lucide) window.lucide.createIcons();
  }

  // 下拉里的"配置"来自 proxy-providers；不做假的按量/到期数据
  window.syncProfileDropdown = function () {
    var cnt = document.getElementById('activeProfileCount');
    if (cnt) cnt.textContent = String(state.nodes.filter(function (n) { return n.id !== 'DIRECT'; }).length);
    var box = document.getElementById('profileDropdownItems');
    if (!box) return;
    var rows = [{
      name: state.activeProfile,
      meta: '内核配置文件',
      count: state.nodes.length,
      active: true,
      provider: ''
    }].concat(state.proxyProviders.map(function (p) {
      return {
        name: p.name,
        meta: p.type.toUpperCase() + ' · ' + p.count + ' 节点 · ' + p.updated,
        count: p.count,
        active: false,
        provider: p.name
      };
    }));
    box.innerHTML = rows.map(function (p) {
      return '' +
        '<button data-provider="' + p.provider + '" class="profile-option w-full text-left p-2.5 rounded-xl border transition ' +
        (p.active
          ? 'bg-white/[0.1] border-white/30 text-white'
          : 'bg-[#0B0B0B]/70 border-white/[0.06] text-zinc-300 hover:bg-white/[0.06] hover:border-white/15') + '">' +
        '<div class="flex items-center justify-between gap-2">' +
        '<div class="flex items-center gap-2 min-w-0">' +
        '<span class="w-1.5 h-1.5 rounded-full ' + (p.active ? 'bg-emerald-400' : 'bg-zinc-600') + ' shrink-0"></span>' +
        '<span class="text-xs font-mono font-semibold truncate">' + esc(p.name) + '</span></div>' +
        '<span class="shrink-0 px-1.5 py-0.5 rounded-md text-[10px] font-mono ' +
        (p.active ? 'bg-white text-black font-semibold' : 'bg-white/[0.06] text-zinc-400') + '">' + p.count + ' 节点</span></div>' +
        '<div class="mt-2 text-[10px] font-mono text-zinc-500 truncate">' + esc(p.meta) + '</div>' +
        '</button>';
    }).join('');
    box.querySelectorAll('[data-provider]').forEach(function (el) {
      el.addEventListener('click', function () {
        document.getElementById('profileDropdownMenu').classList.add('hidden');
        if (!el.dataset.provider) return;
        refreshProvider(el.dataset.provider);
      });
    });
  };

  // 订阅页：可导入（宿主下载 + 合并 + 用内核 -stats 校验 + 热重载，失败回滚）
  window.renderProfilesBody = function (container, tabHeader) {
    tabHeader = tabHeader || '';
    var isUrlTab = state.profileImportTab !== 'local';
    var confPath = (UI.info && UI.info.configPath) || 'bin/config.yaml';
    var sub = UI.subscription || {};
    var subMeta = sub.configured
      ? ('上次导入 ' + esc(sub.importedAt || '—') + ' · ' + (sub.nodes || 0) + ' 个节点')
      : '还没有导入订阅：填链接后会把节点/分组/规则并进配置，本机端口与 TUN 保持不变';
    container.innerHTML = '' +
      '<div class="space-y-5 pt-4 max-w-5xl mx-auto">' + tabHeader +
      '<div class="hero-card rounded-3xl p-5 sm:p-6 shadow-xl">' +
      '<div class="flex flex-wrap items-center justify-between gap-3">' +
      '<div><h2 class="text-sm sm:text-base font-bold text-white">导入订阅与配置</h2>' +
      '<p class="text-[11px] text-zinc-400 mt-1 leading-relaxed">' +
      (isUrlTab
        ? '下载订阅 → 保留本机监听/API/TUN/Sniffer → 替换节点、分组、规则、DNS → 用内核自身解析器校验 → 备份 → 热重载。失败自动回滚。'
        : '本地 YAML 只作为<b class="text-zinc-200">候选</b>：先由 Service 诊断，确认后才走事务写入，绝不覆盖活动配置。') +
      '</p></div>' +
      '<div class="flex items-center gap-2">' +
      '<div class="flex items-center gap-1 bg-[#0A0A0A] p-1 rounded-xl border border-white/[0.08]">' +
      '<button id="tabImportUrl" class="px-3 py-1 rounded-lg text-xs font-medium transition ' + (isUrlTab ? 'bg-white text-black font-semibold' : 'text-zinc-400 hover:text-white') + '">订阅链接</button>' +
      '<button id="tabImportLocal" class="px-3 py-1 rounded-lg text-xs font-medium transition ' + (!isUrlTab ? 'bg-white text-black font-semibold' : 'text-zinc-400 hover:text-white') + '">本地 / 剪贴板</button>' +
      '</div>' +
      (isUrlTab ? '<button id="headerReloadBtnInline" class="px-3.5 py-2 rounded-xl bg-white/[0.08] hover:bg-white/[0.16] text-xs text-zinc-100">热重载配置</button>' : '') +
      '</div>' +
      '</div>' +
      (isUrlTab
        ? '<div class="mt-4 flex flex-col sm:flex-row gap-2">' +
          '<input id="subImportUrl" spellcheck="false" placeholder="https://…/api/v1/pq/…" value="' + esc(sub.url || '') + '" ' +
          'class="flex-1 bg-[#080808] border border-white/[0.12] rounded-xl px-3 py-2.5 text-xs font-mono text-white focus:outline-none focus:border-white/30 placeholder:text-zinc-600" />' +
          '<button id="subImportBtn" class="px-4 py-2.5 rounded-xl bg-white text-black text-xs font-semibold hover:bg-zinc-200 transition">导入并热重载</button>' +
          (sub.configured ? '<button id="subRefreshBtn" class="px-4 py-2.5 rounded-xl bg-white/[0.08] hover:bg-white/[0.16] text-xs text-zinc-100 transition">重新拉取</button>' : '') +
          '</div>'
        : '<div class="mt-4 space-y-3">' +
          '<textarea id="yamlPasteInput" rows="3" placeholder="粘贴 YAML 内容…" class="w-full bg-[#080808] border border-white/[0.1] rounded-xl p-3 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:border-white/40 focus:outline-none"></textarea>' +
          '<div class="flex items-center justify-between gap-2">' +
          '<label class="px-3 py-1.5 rounded-xl bg-white/[0.06] hover:bg-white/[0.12] text-xs text-zinc-200 cursor-pointer flex items-center gap-1.5 transition">' +
          '<span>选择 .yaml 文件</span>' +
          '<input id="yamlFileInput" type="file" accept=".yaml,.yml,.txt" class="hidden" />' +
          '</label>' +
          '<button id="importPasteBtn" class="px-4 py-1.5 rounded-xl bg-white hover:bg-zinc-200 text-black text-xs font-semibold transition">暂存为候选</button>' +
          '</div>' +
          (window.SG && SG.cfgCandidateHtml ? SG.cfgCandidateHtml() : '') +
          '</div>') +
      '<div class="mt-3 text-[11px] font-mono text-zinc-500">' + subMeta + '</div>' +
      '<div class="mt-1 text-[11px] font-mono text-zinc-600">当前配置：' + esc(confPath) + '</div>' +
      '</div>' +

      '<div class="rounded-3xl bg-[#111111] border border-white/[0.08] p-5">' +
      '<div class="flex items-center justify-between mb-3">' +
      '<h3 class="text-sm font-semibold text-white">Proxy Providers</h3>' +
      '<span class="text-[11px] font-mono text-zinc-500">GET /providers/proxies · ' + state.proxyProviders.length + ' 个</span></div>' +
      (state.proxyProviders.length ? '<div class="grid grid-cols-1 md:grid-cols-2 gap-3">' +
        state.proxyProviders.map(function (pv) {
          return '<div class="rounded-2xl bg-[#0B0B0B] border border-white/[0.06] px-4 py-3 flex items-center justify-between gap-3">' +
            '<div class="min-w-0"><div class="text-xs font-mono font-semibold text-white truncate">' + esc(pv.name) +
            ' <span class="text-zinc-500 font-normal">(' + pv.type + ')</span></div>' +
            '<div class="text-[11px] font-mono ' + (pv.error ? 'text-rose-400' : 'text-zinc-500') + ' mt-0.5 truncate">' +
            (pv.error ? esc(pv.error) : pv.count + ' 节点 · ' + pv.updated) + '</div></div>' +
            '<button data-refresh-provider="' + esc(pv.name) + '" class="shrink-0 px-3 py-1 rounded-lg bg-white/[0.07] hover:bg-white hover:text-black text-[11px] font-medium text-zinc-200 transition">更新</button>' +
            '</div>';
        }).join('') + '</div>'
        : '<div class="py-8 text-center text-xs text-zinc-500">没有配置 proxy-providers（节点写死在 proxies 里）</div>') +
      '</div>' +

      '<div class="rounded-3xl bg-[#111111] border border-white/[0.08] p-5">' +
      '<div class="flex items-center justify-between mb-3">' +
      '<h3 class="text-sm font-semibold text-white">Rule Providers</h3>' +
      '<span class="text-[11px] font-mono text-zinc-500">GET /providers/rules · ' + state.ruleProviders.length + ' 个</span></div>' +
      (state.ruleProviders.length ? '<div class="grid grid-cols-1 md:grid-cols-3 gap-3">' +
        state.ruleProviders.map(function (rp) {
          return '<div class="rounded-xl bg-[#0B0B0B] border border-white/[0.07] p-3.5 flex items-center justify-between gap-2">' +
            '<div class="min-w-0"><div class="flex items-center gap-1.5">' +
            '<span class="text-xs font-mono font-semibold text-white truncate">' + esc(rp.name) + '</span>' +
            '<span class="px-1.5 py-0.5 rounded bg-white/[0.07] text-[10px] font-mono text-zinc-300">' + rp.format + '</span></div>' +
            '<div class="text-[11px] font-mono text-zinc-500 mt-1">' + rp.behavior + ' · ' + rp.count + ' 条 · ' + rp.updated + '</div></div>' +
            '<button data-refresh-ruleprov="' + esc(rp.name) + '" class="shrink-0 px-2.5 py-1.5 rounded-lg bg-white/[0.07] hover:bg-white hover:text-black text-[11px] font-medium text-zinc-200 transition">更新</button>' +
            '</div>';
        }).join('') + '</div>'
        : '<div class="py-8 text-center text-xs text-zinc-500">没有配置 rule-providers</div>') +
      '</div></div>';

    var reloadBtn = document.getElementById('headerReloadBtnInline');
    if (reloadBtn) reloadBtn.addEventListener('click', function () { reloadConfig('手动热重载'); });

    var tabUrl = document.getElementById('tabImportUrl');
    var tabLocal = document.getElementById('tabImportLocal');
    if (tabUrl) tabUrl.addEventListener('click', function () {
      state.profileImportTab = 'url';
      renderCurrentView();
    });
    if (tabLocal) tabLocal.addEventListener('click', function () {
      state.profileImportTab = 'local';
      renderCurrentView();
    });

    // 本地 YAML：只暂存为候选（Service 诊断），不碰活动配置
    var pasteBtn = document.getElementById('importPasteBtn');
    if (pasteBtn) pasteBtn.addEventListener('click', function () {
      var ta = document.getElementById('yamlPasteInput');
      var text = ta ? ta.value.trim() : '';
      if (!text) { showToast('请先粘贴 YAML 内容', 'warn'); return; }
      cfgStageText('pasted-' + Date.now() + '.yaml', text);
    });
    var yamlFile = document.getElementById('yamlFileInput');
    if (yamlFile) yamlFile.addEventListener('change', function (e) {
      var file = e.target.files && e.target.files[0];
      if (!file) return;
      cfgStageFile(file).then(function (text) {
        return cfgStageText(file.name, text);
      }).catch(function (err) {
        showToast('读取文件失败：' + (err && err.message ? err.message : err), 'warn');
      });
    });
  };

  // 出口 IP 由宿主经内核 mixed-port 实测得到（GET /host/ipinfo）。
  // 宿主没有返回之前显示"未检测"，不拿假数据占位；纯净度这类没有可靠数据源的
  // 评分一律不编，直接显示 —。
  window.getIpDetectionData = function () {
    var d = UI.ipinfo;
    if (!d || !d.ip) {
      return {
        ip: UI.ipBusy ? '检测中…' : '未接入',
        asn: UI.ipBusy ? '正在经节点查询出口 IP' : '点击右侧 ⟳ 检测出口 IP',
        domain: '',
        range: '',
        humanPct: 0,
        botPct: 0,
        source: '—',
        sourceTone: 'amber',
        attr: '—',
        attrTone: 'amber',
        purity: 0,
        purityLabel: '—',
        geo: [['—', '尚未检测']]
      };
    }
    var isp = d.isp || '';
    var asn = d.asn || '';
    var asnText = [asn, isp].filter(Boolean).join(' ');
    var where = [d.country, d.region, d.city].filter(Boolean).join(' · ') || '未知位置';
    return {
      ip: d.ip,
      asn: asnText || '运营商未知',
      domain: '',
      range: '',
      humanPct: 0,
      botPct: 0,
      source: d.source === 'ip.sb' ? 'ip.sb' : (d.source === 'ip-api' ? 'ip-api' : (d.source || '宿主直查')),
      sourceTone: 'sky',
      attr: '未判定',
      attrTone: 'amber',
      purity: 0,
      purityLabel: '—',
      geo: [[d.country || '—', where]]
    };
  };

  function loadIpInfo(force) {
    if (UI.ipBusy) return Promise.resolve(null);
    if (!force && UI.ipinfo && Date.now() - UI.ipAt < 120000) return Promise.resolve(UI.ipinfo);
    UI.ipBusy = true;
    if (state.currentView === 'dashboard') maybeRender(true);
    return host('/ipinfo').then(function (d) {
      UI.ipBusy = false;
      if (d && d.ip) {
        UI.ipinfo = d;
        UI.ipAt = Date.now();
      }
      maybeRender(true);
      return d;
    }).catch(function (e) {
      UI.ipBusy = false;
      maybeRender(true);
      showToast('出口 IP 查询失败：' + (e && e.message ? e.message : e), 'warn');
      return null;
    });
  }
  window.sgLoadIpInfo = loadIpInfo;

  // 卡片上的 ⟳ 在原页面里是个 550ms 的假动画（setTimeout 后直接报"检测完成"）。
  // 这里在捕获阶段接管：真去问宿主，并阻止原处理函数再弹一次假 toast。
  document.addEventListener('click', function (ev) {
    var t = ev.target;
    var btn = t && t.closest ? t.closest('#refreshIpBtn') : null;
    if (!btn) return;
    ev.preventDefault();
    ev.stopPropagation();
    if (UI.ipBusy) return;
    loadIpInfo(true);
  }, true);

  var _triggerHotReload = window.triggerHotReload;
  window.triggerHotReload = function (reason) {
    reloadConfig(reason || '热重载');
  };

  // 图表初始化失败不能让整页渲染中断；初始化完再把实例挂到 window 供别处查
  var _initCharts = window.initDashboardCharts;
  window.initDashboardCharts = function () {
    if (!hasChart()) return;
    if (!document.getElementById('trafficChart')) return;
    try {
      _initCharts();
    } catch (e) { /* 图表失败不阻塞页面 */ }
    var ch = chartOf();
    if (ch) {
      window.trafficChartInstance = ch;
      ch.data.datasets[0].data = state.trafficHistory;
      ch.data.labels = state.trafficLabels;
      ch.update('none');
    }
  };

  // 未测速的节点显示"未知"而不是 0 ms / 红灯
  var _latencyDot = window.latencyDotClass;
  window.latencyDotClass = function (ms) {
    if (ms === '—' || !ms) return 'bg-zinc-500';
    return _latencyDot(ms);
  };

  var _renderSettings = window.renderSettings;
  window.renderSettings = function (container) {
    _renderSettings(container);
    try {
      // 没有 siphonge-svc 守护进程，这一栏实际是内核 HTTP 控制面，别照抄设计稿的服务叙事
      container.querySelectorAll('h2').forEach(function (h) {
        if (h.textContent.trim() === 'siphonge-svc 守护进程') h.textContent = '内核控制面（HTTP）';
      });
      var lock = function (id, note) {
        var el = container.querySelector('#' + id);
        if (!el) return;
        el.readOnly = true;
        el.classList.add('opacity-70', 'cursor-not-allowed');
        if (note) el.title = note;
      };
      lock('setTunDevice', '启动参数 -tun-name，需重启内核');
      lock('setTunIp', '启动参数 -tun-ip，需重启内核');
      lock('setTunMtu', '启动参数 -tun-mtu，需重启内核');
      lock('setTunFakeRange', '启动参数 -tun-fakeip-range，需重启内核');
      lock('setApiAddr', '控制面监听地址，需重启内核');
      lock('setApiSecret', '密钥来自 config.yaml，需重启内核');
      lock('setDoh', '由 config.yaml 的 dns 段决定，控制面不支持热改');

      var doh = container.querySelector('#setDoh');
      if (doh) { doh.value = ''; doh.placeholder = '由 config.yaml 的 dns 段决定（不支持热改）'; }
      var secret = container.querySelector('#setApiSecret');
      if (secret && state.settings.secret) secret.placeholder = '已在 config.yaml 中设置（不回显）';
      var tunDev = container.querySelector('#setTunDevice');
      if (tunDev && state.settings.tun.device) tunDev.value = state.settings.tun.device;
      paintSettingsChrome();
    } catch (e) { /* 装饰性修正失败不影响主体 */ }
  };

  window.runLatencyTest = function (groupName) {
    var g = state.groups.filter(function (x) { return x.name === groupName; })[0] ||
      state.groups.filter(function (x) { return x.id === state.selectedGroupId; })[0] ||
      state.groups[0];
    if (!g) return;

    // 内核的 /group/{name}/delay 只返回 0（桩），真正能测的是 /proxies/{node}/delay?url=
    var members = (g.nodes || []).filter(function (name) {
      return state.nodes.some(function (n) { return n.name === name && n.protocol && n.protocol !== 'selector' && n.protocol !== 'urltest' && n.protocol !== 'direct'; });
    });
    if (!members.length) {
      showToast('这个组里没有可测的节点', 'warn');
      return;
    }
    showToast('正在测速 ' + members.length + ' 个节点…');
    var target = encodeURIComponent('http://cp.cloudflare.com/generate_204');
    var idx = 0;
    var ok = 0;
    var done = 0;

    function one() {
      if (idx >= members.length) return Promise.resolve();
      var name = members[idx++];
      var node = state.nodes.filter(function (n) { return n.name === name; })[0];
      return req('/proxies/' + encodeURIComponent(name) + '/delay?timeout=5000&url=' + target)
        .then(function (r) {
          var d = Number(r && r.delay) || 0;
          if (node) { node.latency = d > 0 ? d : '—'; node.alive = d > 0; }
          if (d > 0) ok += 1;
        })
        .catch(function () {
          if (node) { node.latency = '—'; node.alive = false; }
        })
        .then(function () {
          done += 1;
          if (done === members.length || done % 12 === 0) renderKeepScroll();
          return one();
        });
    }

    var workers = [];
    for (var i = 0; i < Math.min(6, members.length); i += 1) workers.push(one());
    Promise.all(workers).then(function () {
      showToast('测速完成：' + ok + '/' + members.length + ' 个节点可达', 'success');
      renderKeepScroll();
    }).catch(fail);
  };

  // ---------------- 动作 ----------------

  function reloadConfig(reason) {
    showToast(reason + ' …');
    req('/configs', { method: 'PUT', body: {} }).then(function () {
      return refreshCore(true);
    }).then(function () {
      state.settings.lastUpdated = '今天 ' + new Date().toTimeString().slice(0, 5);
      showToast(reason + '完成（快照原子切换，不断流）', 'success');
    }).catch(function (e) {
      showToast('重载失败：' + e.message, 'warn');
    });
  }

  function refreshProvider(name) {
    req('/providers/proxies/' + encodeURIComponent(name), { method: 'PUT', body: {} })
      .then(function () {
        showToast('Provider ' + name + ' 已刷新', 'success');
        return loadProviders();
      })
      .then(function () { renderCurrentView(); })
      .catch(fail);
  }

  function refreshRuleProvider(name) {
    req('/providers/rules/' + encodeURIComponent(name), { method: 'PUT', body: {} })
      .then(function () {
        showToast('Rule provider ' + name + ' 已刷新', 'success');
        return loadProviders();
      })
      .then(function () { renderCurrentView(); })
      .catch(fail);
  }

  function loadSubscription() {
    return host('/subscription').then(function (s) {
      if (s) UI.subscription = s;
    }).catch(function () {});
  }

  function importSubscription(url) {
    var btn = document.getElementById('subImportBtn');
    if (!url) {
      showToast('先填订阅链接', 'warn');
      return Promise.resolve();
    }
    if (btn) { btn.disabled = true; btn.textContent = '导入中…'; }
    showToast('正在下载并校验订阅…（约 10-30 秒）');
    return host('/subscription/import', 'POST', { url: url })
      .then(function (r) {
        UI.subscription = r;
        showToast('已导入 ' + r.nodes + ' 个节点' + (r.reloaded ? '，配置已热重载' : '，重启内核后生效'), 'success');
        return Promise.all([refreshCore(true), loadProviders(), loadRules()]);
      })
      .then(function () {
        if (state.currentView === 'proxies' && state.proxiesTab === 'profiles') renderCurrentView();
      })
      .catch(function (e) {
        showToast('导入失败：' + e.message, 'warn');
      })
      .then(function () {
        if (btn) { btn.disabled = false; btn.textContent = '导入并热重载'; }
      });
  }

  var UNSUPPORTED = {
    subscription: '订阅请用上方链接导入；导入后节点与分组直接来自订阅',
    ruleEdit: '规则由 config.yaml 决定，控制面只读（改完热重载即可生效）',
    restartRequired: '该参数需要重启内核（启动参数），不能热改',
    ipv6: 'IPv6 接管需要重建网卡，请改启动参数后重启内核'
  };

  // ---------------- 轮询 ----------------
  //
  // 一条 tick 里并发拉 配置 / 节点 / 堆 / 连接 / 进程内存，成功后统一就地刷新。
  // 旧实现是四个独立 setInterval，各自 busy 锁、各自失败、各自节奏：
  // 任意一个挂住（fetch 没超时）就永久冻结，界面于是"显示和内核不同步"。

  function currentInterval() {
    if (!navigator.onLine) return 8000;
    if (UI.fails > 0) return Math.min(15000, 2500 * Math.pow(2, Math.min(UI.fails, 3)));
    // 后台标签页的定时器会被浏览器节流，主动放慢，回到前台立刻补一次
    return document.hidden ? 8000 : 2500;
  }

  function schedule() {
    if (UI.tickTimer) clearTimeout(UI.tickTimer);
    UI.tickTimer = setTimeout(function () { tick(false); }, currentInterval());
  }

  function applyConnections(raw, now) {
    if (!raw) return;
    var down = Number(raw.downloadTotal || 0);
    var up = Number(raw.uploadTotal || 0);
    // 内核的 /traffic 是"连接关闭时才累加"的批式计数，长连接期间恒 0；
    // 这里用 /connections 的累计字节做差分，才有真实的实时速率。
    if (UI.prevTotals && now > UI.prevTotals.t) {
      var dt = (now - UI.prevTotals.t) / 1000;
      if (dt >= 1) {
        UI.lastDown = Math.max(0, (down - UI.prevTotals.down) / dt);
        UI.lastUp = Math.max(0, (up - UI.prevTotals.up) / dt);
        pushTrafficPoint(UI.lastDown / 1048576);
      }
    }
    UI.prevTotals = { t: now, down: down, up: up };
    UI.totalConns = (raw.connections || []).length;
    state.connections = mapConnections(raw);
  }

  function tick(force) {
    // 已在飞：把同一个 promise 交回去。以前直接 resolve，动作后的 .then(render)
    // 会拿旧 state 渲染，看起来像"点了没生效"。
    if (UI.tickBusy) return UI.tickPromise || Promise.resolve();
    UI.tickBusy = true;
    var t0 = (window.performance && performance.now) ? performance.now() : Date.now();
    var now = Date.now();
    var p = Promise.all([
      req('/configs'),
      req('/proxies').catch(function () { return null; }),
      req('/memory').catch(function () { return null; }),
      req('/connections').catch(function () { return null; }),
      host('/metrics').catch(function () { return null; })
    ]).then(function (r) {
      var wasOnline = UI.online;
      applyConfigs(r[0]);
      if (r[1]) syncProxies(r[1]);
      if (r[2]) applyMemory(r[2]);
      applyConnections(r[3], now);
      if (r[4] && r[4].core) UI.proc = r[4];

      UI.online = true;
      UI.fails = 0;
      state.svc.coreReachable = true;
      state.svc.running = true;
      UI.rtt = Math.max(1, Math.round(((window.performance && performance.now) ? performance.now() : Date.now()) - t0));
      UI.lastOkAt = Date.now();
      if (!wasOnline && UI.info) state.svc.version = UI.info.version || state.svc.version;

      maybeRender(force);
      paintKpis();
      paintSyncChip();
      if (state.currentView === 'network' && state.networkTab === 'connections') {
        if (Date.now() - (UI.lastRenderAt.conns || 0) > 2000) {
          UI.lastRenderAt.conns = Date.now();
          renderKeepScroll();
        }
      }
    }).catch(function (e) {
      UI.fails += 1;
      var was = UI.online;
      UI.online = false;
      goOffline();
      if (was) showToast('内核不可达：' + (e && e.message ? e.message : e), 'warn');
      maybeRender(force);
      paintSyncChip();
    }).then(function () {
      UI.tickBusy = false;
      schedule();
    });
    UI.tickPromise = p;
    return p;
  }

  // 动作（切节点/改模式/重启内核）之后要的是一次"立刻、同步完成"的刷新：
  // 若有请求在飞，先等它落地，再补一次，避免用动作前的快照渲染
  function refreshCore(force) {
    if (!UI.tickBusy) return tick(force);
    return (UI.tickPromise || Promise.resolve()).then(function () { return tick(force); });
  }

  function refreshConnections() {
    return tick(false);
  }

  // 离线时不能继续展示上一次的演示/历史节点，否则会被当成"正在代理"
  function goOffline() {
    state.svc.coreReachable = false;
    state.svc.running = false;
    state.tunEnabled = false;
    state.connections = [];
    state.proxyProviders = [];
    state.ruleProviders = [];
    state.profiles = [];
    state.memory.inuseMB = 0;
    state.memory.sysMB = 0;
    state.memory.retained = 0;
    state.memory.goroutines = 0;
    UI.proc = null;
    UI.lastDown = 0;
    UI.lastUp = 0;
    UI.totalConns = 0;
    state.downloadSpeed = 0;
    state.uploadSpeed = 0;
    state.groups = [{
      id: 'offline', name: '内核未运行', type: 'Direct',
      activeNodeId: 'OFFLINE', pinned: false, nodes: ['OFFLINE']
    }];
    state.nodes = [{
      id: 'OFFLINE', name: '启动内核后加载节点', region: '', protocol: '—',
      udp: false, alive: false, latency: '—', load: 0, traffic: '—', provider: '', dialerProxy: ''
    }];
  }

  function paintConnCount() {
    if (state.currentView !== 'dashboard') return;
    var el = document.getElementById('kpiConns');
    if (el) {
      // 表格只渲染前 300 条，KPI 显示内核报的真实总数
      var total = (typeof UI.totalConns === 'number') ? UI.totalConns : state.connections.length;
      el.innerHTML = total + ' <span class="text-xs font-normal text-zinc-500">条</span>';
    }
  }

  function loadProviders() {
    return Promise.all([
      req('/providers/proxies').catch(function () { return null; }),
      req('/providers/rules').catch(function () { return null; })
    ]).then(function (r) {
      syncProviders(r[0], r[1]);
      syncProfileDropdown();
    });
  }

  function loadRules() {
    return req('/rules').then(function (r) {
      syncRules(r);
      if (state.currentView === 'network' && state.networkTab === 'rules') renderCurrentView();
    }).catch(function () {});
  }

  function loadHostInfo() {
    return host('/info').then(function (info) {
      UI.info = info;
      state.activeProfile = info.configName || 'config.yaml';
      state.settings.apiAddr = info.apiAddr || state.settings.apiAddr;
      state.settings.secret = info.secretSet ? '••••••••' : '';
      state.svc.version = info.version || state.svc.version;
      state.svc.ipcPath = (info.apiAddr || '127.0.0.1:19190') + ' · ' + (info.secretSet ? 'secret 已注入' : '无鉴权');
      state.svc.mode = 'http-control-plane';
      state.svc.pid = info.corePid || state.svc.pid;
      if (info.corePid) state.svc.corePid = info.corePid;
      // 设置页的 TUN 参数以 config.yaml 为准，不要再写死 1500
      if (info.tun) {
        if (info.tun.device) state.settings.tun.device = info.tun.device;
        if (info.tun.mtu) state.settings.tun.mtu = info.tun.mtu;
        if (info.tun.stack) state.settings.tun.stack = info.tun.stack;
      }
      return info;
    }).catch(function () { return null; });
  }

  function loadHostStatus() {
    return host('/status').then(function (s) {
      if (!s) return;
      state.svc.running = !!s.running;
      if (s.pid) {
        state.svc.corePid = s.pid;
        state.svc.pid = s.pid;
      } else {
        state.svc.pid = 0;
      }
      if (s.readiness) UI.readiness = s.readiness;
      if (s.egress) UI.egress = s.egress;
      paintEgressChip();
      paintSyncChip();
    }).catch(function () {});
  }

  // 出口状态严格按"验证结果"显示：没有探测过就写"未验证"，
  // 绝不把 proxy_path_ready 说成网络正常。
  function egressLabel() {
    var r = UI.readiness || {};
    var e = UI.egress || {};
    if (UI.egressBusy || e.checking) return { text: '出口检测中…', dot: 'bg-amber-400', tone: 'text-amber-300' };
    if (r.proxy_path_ready === false || r.state === 'degraded' || r.state === 'stopped' || r.state === 'blocked') {
      return { text: '出口未验证', dot: 'bg-zinc-600', tone: 'text-zinc-400' };
    }
    if (e.result === 'ok' && Number(e.age_seconds) >= 0 && Number(e.age_seconds) <= 180) {
      return { text: '出口已验证 · ' + (e.latency_ms || 0) + 'ms', dot: 'bg-emerald-400', tone: 'text-emerald-300' };
    }
    if (e.result === 'failed') return { text: '出口未通', dot: 'bg-rose-500', tone: 'text-rose-300' };
    return { text: '出口未验证', dot: 'bg-zinc-600', tone: 'text-zinc-400' };
  }

  function paintEgressChip() {
    var lab = document.getElementById('dashEgressValue');
    var dot = document.getElementById('dashEgressDot');
    if (!lab && !dot) return;
    var l = egressLabel();
    if (lab) {
      lab.textContent = l.text;
      lab.className = 'text-xs font-medium ' + l.tone;
    }
    if (dot) dot.className = 'w-1.5 h-1.5 rounded-full shrink-0 ' + l.dot;
    var btn = document.getElementById('dashEgressCard');
    if (btn) {
      var e = UI.egress || {};
      btn.title = '真实出口探测：' + (e.target || 'https://www.gstatic.com/generate_204') +
        '\n最近检测：' + (e.last_check_at || '从未') +
        '\n结果：' + (e.result || 'unknown') + (e.error ? '（' + e.error + '）' : '') +
        '\n点击立即检测，失败不会关闭代理或 TUN';
    }
  }

  function egressCheck() {
    if (UI.egressBusy) return Promise.resolve(null);
    UI.egressBusy = true;
    paintEgressChip();
    return host('/egress', 'POST').then(function (rep) {
      UI.egressBusy = false;
      if (rep) UI.egress = rep;
      var l = egressLabel();
      showToast('出口检测：' + l.text);
      return loadHostStatus().then(function () { return rep; });
    }).catch(function (e) {
      UI.egressBusy = false;
      paintEgressChip();
      fail(e);
      return null;
    });
  }

  // 系统代理状态来自宿主读的真实注册表，不猜
  function loadSysProxy() {
    return host('/sysproxy').then(function (p) {
      if (!p) return;
      UI.sysProxy = p;
      var want = !!p.ours;
      if (state.sysProxyEnabled !== want) {
        state.sysProxyEnabled = want;
        maybeRender(true);
      }
    }).catch(function () {});
  }

  function toggleSysProxy() {
    var enable = !state.sysProxyEnabled;
    if (enable && !UI.online) {
      showToast('先启动内核，再开系统代理', 'warn');
      return;
    }
    host('/sysproxy', 'POST', { enable: enable }).then(function (p) {
      UI.sysProxy = p;
      state.sysProxyEnabled = !!p.ours;
      showToast(enable ? ('系统代理已指向 127.0.0.1:' + p.port) : '系统代理已恢复原值', 'success');
      maybeRender(true);
    }).catch(function (e) {
      showToast(e.message, 'warn');
    });
  }

  // ---------------- 渲染节奏 ----------------

  function maybeRender(force) {
    var v = state.currentView;
    if (v === 'settings') return;                    // 输入中不重绘
    if (document.activeElement && document.activeElement.id === 'subImportUrl') return;
    var now = Date.now();
    var last = UI.lastRenderAt[v] || 0;
    if (v === 'dashboard') {
      var sig = state.groups.map(function (g) { return g.id + ':' + g.activeNodeId; }).join('|') +
        '|' + state.mode + '|' + state.tunEnabled + '|' + state.sysProxyEnabled + '|' + UI.online + '|' + state.nodes.length;
      var aged = now - last > 30000;
      if (!force && sig === UI.dashboardSig && !aged) {
        paintKpis();
        return;
      }
      UI.dashboardSig = sig;
    } else if (!force && (document.hidden || now - last < 5000)) {
      return;
    }
    UI.lastRenderAt[v] = now;
    syncChrome();
    // 其它页面保留滚动位置；之前每 2.5s 重建一次 DOM，列表会被弹回顶部
    if (v === 'dashboard') renderCurrentView();
    else renderKeepScroll();
  }

  function renderKeepScroll() {
    var main = document.getElementById('mainContent');
    var top = main ? main.scrollTop : 0;
    renderCurrentView();
    if (main) main.scrollTop = top;
  }

  // ---------------- 点击接管（捕获阶段，先于模板自身的 mock handler） ----------------

  function esc(s) {
    return String(s === undefined || s === null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  document.addEventListener('click', function (ev) {
    var el = ev.target.closest(
      '[data-inline-mode],[data-select-node],[data-kill-conn],[data-refresh-provider],[data-refresh-ruleprov],' +
      '#sgPowerBtn,#dashTunCard,#setTunEnableBtn,#dashSysProxyCard,#closeAllConnsBtn,#clearGroupPinBtn,' +
      '#dashRePingBtn,#proxiesTestAllBtn,#settingsRestartCoreBtn,#saveSettingsBtn,#updateSubBtn,#subImportBtn,#subRefreshBtn,' +
      '#saveTunBtn,#setAllowLanBtn,#setIpv6Btn,#setTunFakeIpBtn,#setTunDnsBypassBtn,' +
      '#drawerCloseConnBtn,[data-toggle-rule],[data-del-rule],[data-use-profile],[data-del-profile],' +
      '#dropdownRefreshAllBtn,#cfgApplyBtn,#cfgDryBtn,#cfgDropBtn,#cfgRollbackBtn,#cfgRefreshBtn'
    );
    if (!el) return;

    var stop = function () { ev.stopPropagation(); ev.preventDefault(); };

    if (el.id === 'cfgApplyBtn' || el.id === 'cfgDryBtn') {
      stop();
      if (state.cfg && state.cfg.busy) { showToast('已有事务在执行，等它结束', 'warn'); return; }
      cfgApply(el.id === 'cfgDryBtn');
      return;
    }

    if (el.id === 'cfgDropBtn') {
      stop();
      cfgSet({ candidate: null, lastApply: null });
      renderCurrentView();
      return;
    }

    if (el.id === 'cfgRollbackBtn') {
      stop();
      if (state.cfg && state.cfg.busy) { showToast('已有事务在执行，等它结束', 'warn'); return; }
      cfgRollback();
      return;
    }

    if (el.id === 'cfgRefreshBtn') {
      stop();
      cfgRefresh().then(function () { renderCurrentView(); });
      return;
    }

    if (el.id === 'sgPowerBtn') {
      stop();
      var act = UI.online ? 'stop' : 'start';
      showToast(act === 'stop' ? '正在停止内核…' : '正在启动内核（会弹一次 UAC）…');
      host('/kernel/' + act, 'POST', {}).then(function () {
        setTimeout(function () {
          refreshCore(true);
          loadHostStatus();
        }, act === 'start' ? 900 : 400);
      }).catch(fail);
      return;
    }

    if (el.matches('[data-inline-mode]')) {
      stop();
      var mode = el.dataset.inlineMode;
      req('/configs', { method: 'PATCH', body: { mode: mode } })
        .then(function () { state.mode = mode; showToast('PATCH /configs → mode=' + mode, 'success'); renderCurrentView(); })
        .catch(fail);
      return;
    }

    if (el.id === 'dashTunCard' || el.id === 'setTunEnableBtn') {
      stop();
      // 内核的 PATCH /configs 不支持热改 tun：发了也会被忽略，界面先翻再被 2.5s 后的
      // 轮询翻回来——这正是"点了没反应/状态对不上"的来源。这里如实说明，不做假动作。
      showToast('WinTun 由内核启动参数 -tun 决定：要关闭请先「停止内核」', 'warn');
      return;
    }

    if (el.id === 'dashSysProxyCard') {
      stop();
      toggleSysProxy();
      return;
    }

    if (el.matches('[data-select-node]')) {
      stop();
      var g = state.groups.filter(function (x) { return x.id === state.selectedGroupId; })[0] || state.groups[0];
      var name = el.dataset.selectNode;
      req('/proxies/' + encodeURIComponent(g.name), { method: 'PUT', body: { name: name } })
        .then(function () {
          g.activeNodeId = name;
          showToast('已切换 ' + g.name + ' → ' + name, 'success');
          return refreshCore(true);
        })
        .then(function () { renderCurrentView(); })
        .catch(fail);
      return;
    }

    if (el.id === 'clearGroupPinBtn') {
      stop();
      var gp = state.groups.filter(function (x) { return x.id === state.selectedGroupId; })[0];
      if (!gp) return;
      req('/proxies/' + encodeURIComponent(gp.name), { method: 'DELETE' })
        .then(function () { showToast('已恢复自动选路', 'success'); return refreshCore(true); })
        .then(function () { renderCurrentView(); })
        .catch(fail);
      return;
    }

    if (el.id === 'dashRePingBtn' || el.id === 'proxiesTestAllBtn') {
      stop();
      var gid = el.id === 'proxiesTestAllBtn'
        ? (state.groups.filter(function (x) { return x.id === state.selectedGroupId; })[0] || {}).name
        : (state.groups[0] || {}).name;
      runLatencyTest(gid);
      return;
    }

    if (el.matches('[data-kill-conn]')) {
      stop();
      var cid = el.dataset.killConn;
      req('/connections/' + encodeURIComponent(cid), { method: 'DELETE' })
        .then(function () {
          state.connections = state.connections.filter(function (c) { return c.id !== cid; });
          showToast('连接已断开', 'success');
          renderKeepScroll();
        })
        .catch(fail);
      return;
    }

    if (el.id === 'closeAllConnsBtn') {
      stop();
      req('/connections', { method: 'DELETE' })
        .then(function () {
          state.connections = [];
          showToast('DELETE /connections → 已断开全部连接', 'warn');
          renderKeepScroll();
        })
        .catch(fail);
      return;
    }

    if (el.id === 'drawerCloseConnBtn') {
      var sid = state.selectedConnId;
      if (!sid) return;
      stop();
      req('/connections/' + encodeURIComponent(sid), { method: 'DELETE' })
        .then(function () {
          state.connections = state.connections.filter(function (c) { return c.id !== sid; });
          closeConnDrawer();
          showToast('连接已断开', 'success');
        })
        .catch(fail);
      return;
    }

    if (el.matches('[data-refresh-provider]')) {
      stop();
      refreshProvider(el.dataset.refreshProvider);
      return;
    }

    if (el.id === 'subImportBtn' || el.id === 'updateSubBtn' || el.id === 'subRefreshBtn' || el.id === 'dropdownRefreshAllBtn') {
      stop();
      if (el.id === 'dropdownRefreshAllBtn') {
        var menu = document.getElementById('profileDropdownMenu');
        if (menu) menu.classList.add('hidden');
      }
      var input = document.getElementById('subImportUrl');
      var url = input ? input.value.trim() : '';
      if (!url) url = (UI.subscription && UI.subscription.url) || '';
      if (!url) {
        showToast('先填订阅链接', 'warn');
        return;
      }
      importSubscription(url);
      return;
    }

    if (el.matches('[data-refresh-ruleprov]')) {
      stop();
      refreshRuleProvider(el.dataset.refreshRuleprov);
      return;
    }

    if (el.id === 'settingsRestartCoreBtn') {
      stop();
      showToast('正在重启内核（会弹一次 UAC）…');
      host('/kernel/restart', 'POST', {}).then(function (r) {
        showToast('内核已重启' + (r && r.pid ? ' (PID ' + r.pid + ')' : ''), 'success');
        setTimeout(function () { refreshCore(true); loadHostStatus(); }, 1200);
      }).catch(fail);
      return;
    }

    if (el.id === 'saveSettingsBtn') {
      stop();
      var body = {
        'mixed-port': Number((document.getElementById('setMixedPort') || {}).value) || state.settings.mixedPort,
        'bind-address': ((document.getElementById('setBindAddr') || {}).value || '').trim() || '127.0.0.1',
        'allow-lan': !!state.settings.allowLan
      };
      req('/configs', { method: 'PATCH', body: body })
        .then(function () {
          showToast('监听已热换绑至 ' + (state.settings.allowLan ? (body['bind-address'] || '0.0.0.0') : '127.0.0.1') + ':' + body['mixed-port'], 'success');
          return refreshCore(true);
        })
        .then(function () { renderCurrentView(); })
        .catch(fail);
      return;
    }

    if (el.id === 'setAllowLanBtn') {
      stop();
      state.settings.allowLan = !state.settings.allowLan;
      req('/configs', { method: 'PATCH', body: { 'allow-lan': state.settings.allowLan } })
        .then(function () {
          showToast('allow-lan=' + state.settings.allowLan, 'success');
          return refreshCore(true);
        })
        .then(function () { renderCurrentView(); })
        .catch(function (e) { state.settings.allowLan = !state.settings.allowLan; fail(e); });
      return;
    }

    if (el.id === 'updateSubBtn') {
      stop();
      reloadConfig('PUT /configs');
      return;
    }

    if (el.id === 'saveTunBtn') {
      stop();
      showToast('网卡名 / MTU / 网段是启动参数，当前宿主只从配置启动；改启动参数后请重启内核', 'warn');
      return;
    }

    if (el.id === 'setTunFakeIpBtn' || el.id === 'setTunDnsBypassBtn') {
      stop();
      showToast(UNSUPPORTED.restartRequired, 'warn');
      return;
    }

    if (el.id === 'setIpv6Btn') {
      stop();
      showToast(UNSUPPORTED.ipv6, 'warn');
      return;
    }

    if (el.matches('[data-toggle-rule],[data-del-rule]')) {
      stop();
      showToast(UNSUPPORTED.ruleEdit, 'warn');
      return;
    }

    if (el.matches('[data-use-profile],[data-del-profile]')) {
      stop();
      showToast(UNSUPPORTED.subscription, 'warn');
      return;
    }
  }, true);

  // 表单类：订阅导入接真实接口，规则表单按设计稿保持只读
  document.addEventListener('submit', function (ev) {
    var form = ev.target;
    if (form.id === 'importUrlForm') {
      ev.preventDefault();
      ev.stopPropagation();
      var box = document.getElementById('subUrlInput');
      importSubscription(box ? box.value.trim() : '');
      return;
    }
    if (form.id === 'addRuleForm') {
      ev.preventDefault();
      ev.stopPropagation();
      showToast(UNSUPPORTED.ruleEdit, 'warn');
    }
  }, true);

  // ---------------- 流 ----------------

  function startStream(path, onLine) {
    var ctrl = new AbortController();
    UI.streams.push(ctrl);
    (function loop() {
      if (ctrl.signal.aborted) return;
      fetch('/api' + path, { headers: { 'X-Siphon-UI': '1' }, signal: ctrl.signal, cache: 'no-store' })
        .then(function (res) {
          if (!res.ok || !res.body) throw new Error('stream ' + res.status);
          var reader = res.body.getReader();
          var dec = new TextDecoder();
          var buf = '';
          function pump() {
            return reader.read().then(function (r) {
              if (r.done) throw new Error('stream closed');
              buf += dec.decode(r.value, { stream: true });
              var idx;
              while ((idx = buf.indexOf('\n')) >= 0) {
                var line = buf.slice(0, idx).trim();
                buf = buf.slice(idx + 1);
                if (!line) continue;
                try { onLine(JSON.parse(line)); } catch (e) { /* 忽略半行 */ }
              }
              return pump();
            });
          }
          return pump();
        })
        .catch(function () {
          if (ctrl.signal.aborted) return;
          setTimeout(loop, 1500);
        });
    })();
  }

  function onTraffic(d) {
    UI.lastUp = Number(d.up) || 0;
    UI.lastDown = Number(d.down) || 0;
    pushTrafficPoint(UI.lastDown / 1048576);
    paintTraffic();
  }

  function onLog(e) {
    var lvl = String((e && e.type) || 'info').toUpperCase();
    if (lvl === 'WARNING') lvl = 'WARN';
    var t = e && e.time ? new Date(e.time) : new Date();
    state.logs.unshift({
      time: isNaN(t.getTime()) ? clock() : t.toTimeString().slice(0, 8),
      level: lvl,
      msg: String((e && e.payload) || '')
    });
    if (state.logs.length > 300) state.logs.length = 300;
    if (state.currentView === 'network' && state.networkTab === 'logs') {
      if (Date.now() - (UI.lastRenderAt.logs || 0) > 1000) {
        UI.lastRenderAt.logs = Date.now();
        var main = document.getElementById('mainContent');
        var stick = main ? (main.scrollTop <= 40) : true;
        renderCurrentView();
        if (main && !stick) main.scrollTop = 0;
      }
    }
  }

  // ---------------- 启动 ----------------

  // ?view=proxies&tab=rules 之类的深链，方便直接开某一页（托盘/快捷方式会用到）
  function applyDeepLink() {
    var q = new URLSearchParams(location.search);
    var view = q.get('view');
    var tab = q.get('tab');
    if (view === 'dashboard' || view === 'proxies' || view === 'network' || view === 'settings') {
      state.currentView = view;
    }
    if (view === 'logs' || view === 'connections' || view === 'rules') {
      state.currentView = 'network';
      state.networkTab = view;
    }
    if (view === 'profiles' || view === 'nodes') {
      state.currentView = 'proxies';
      state.proxiesTab = view;
    }
    if (tab === 'rules' || tab === 'logs' || tab === 'connections') {
      state.currentView = 'network';
      state.networkTab = tab;
    }
    if (tab === 'profiles' || tab === 'nodes') {
      state.currentView = 'proxies';
      state.proxiesTab = tab;
    }
    syncChrome();
    renderCurrentView();
  }

  function start() {
    // 直接双击打开 HTML 时没有宿主：同源策略挡掉 127.0.0.1 的 API，必须明确引导
    if (location.protocol === 'file:') {
      document.body.insertAdjacentHTML('beforeend', '' +
        '<div style="position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,.74);display:flex;align-items:center;justify-content:center;padding:24px;font-family:Inter,system-ui,sans-serif">' +
        '<div style="max-width:560px;background:#111;border:1px solid rgba(255,255,255,.12);border-radius:20px;padding:28px 30px;color:#e4e4e7">' +
        '<div style="font:600 11px/1 ui-monospace,Consolas,monospace;letter-spacing:.14em;color:#fbbf24">FILE:// 模式</div>' +
        '<h2 style="margin:10px 0 8px;font-size:18px;font-weight:700;color:#fff">这份页面需要本地宿主才能连内核</h2>' +
        '<p style="margin:0 0 14px;font-size:12.5px;line-height:1.7;color:#a1a1aa">直接打开 HTML 时页面读不到 127.0.0.1 的控制面（同源策略），也不会带本地 UI 标头。请改用宿主启动：</p>' +
        '<pre style="margin:0 0 14px;padding:12px 14px;background:#080808;border:1px solid rgba(255,255,255,.08);border-radius:12px;font:12px/1.6 ui-monospace,Consolas,monospace;color:#d4d4d8;overflow:auto">cd SiphonGe-Windows\npython app\\webui_host.py</pre>' +
        '<p style="margin:0;font-size:11.5px;color:#71717a">会自动打开 http://127.0.0.1:17999/ 并建托盘图标；内核启停也在那里的「启动内核」。</p>' +
        '</div></div>');
      return;
    }

    // 先清掉演示数据，避免与真实数据混在一起
    state.logs = [];
    state.connections = [];
    // 60 点 × 2.5s ≈ 2.5 分钟窗口：12 点只有 30 秒，看着像"卡住了"
    state.trafficHistory = new Array(60).fill(0);
    state.trafficLabels = [];
    for (var li = 59; li >= 0; li -= 1) {
      state.trafficLabels.push(new Date(Date.now() - li * 2500).toTimeString().slice(0, 8));
    }
    state.settings.tun.device = 'siphonmi';
    state.settings.tun.mtu = 1500;
    state.settings.tun.fakeIpEnabled = false;   // 宿主不传 -tun-fakeip，默认关
    state.settings.tun.dnsBypass = false;       // 同上
    state.settings.lastUpdated = '今天 ' + new Date().toTimeString().slice(0, 5);
    ensurePowerButton();

    Promise.all([loadHostInfo(), loadHostStatus(), loadSysProxy(), loadSubscription()]).then(function () {
      return tick(true);
    }).then(function () {
      if (UI.online) {
        loadRules();
        loadProviders();
        startStream('/logs?level=debug', onLog);
      }
      applyDeepLink();
      // 首帧就把配置事务状态拉回来：面板不能靠"我上次点了什么"来显示
      cfgRefresh().then(function () { if (state.currentView === 'settings') renderCurrentView(); });
      paintKpis();
      paintSyncChip();
      // 出口 IP 单独排在首帧之后：它要经节点出网，不能让首屏等它
      setTimeout(function () { loadIpInfo(false); }, 1200);
    });

    // 自适应间隔 + 回到前台/恢复网络立刻补一次：后台节流是"画面停住"的常见来源
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden) tick(false);
    });
    window.addEventListener('focus', function () { tick(false); });
    window.addEventListener('online', function () { tick(true); });
    window.addEventListener('offline', function () { paintSyncChip(); });

    setInterval(function () { loadHostStatus(); loadSysProxy(); }, 5000);
    setInterval(function () {
      if (state.currentView === 'network' && state.networkTab === 'rules') loadRules();
      if (state.currentView === 'proxies' && state.proxiesTab === 'profiles') loadProviders();
    }, 12000);
  }

  // ---------------- 配置事务（Service 托管） ----------------
  //
  // 界面只做三件事：选文件 → 暂存候选 → 让 Service 跑事务。
  // 任何"界面自己覆盖 config.yaml / 自己热重载 / 自己回滚"的写法都不允许出现——
  // 那会绕过备份、校验、出网验证与失败回滚。

  function cfgSet(patch) {
    state.cfg = Object.assign({ candidate: null, busy: false, lastApply: null, state: null, error: '' }, state.cfg || {}, patch);
  }

  function cfgRefresh() {
    return host('/config/state', 'GET').then(function (st) {
      cfgSet({ state: st, error: '' });
      return st;
    }, function (e) {
      cfgSet({ error: (e && e.message) || String(e) });
      return null;
    });
  }

  function cfgStageFile(file) {
    return new Promise(function (resolve, reject) {
      var r = new FileReader();
      r.onload = function () { resolve(String(r.result || '')); };
      r.onerror = function () { reject(new Error('读取文件失败')); };
      r.readAsText(file);
    });
  }

  function cfgStageText(name, text) {
    if (!text) { showToast('候选内容为空', 'warn'); return Promise.resolve(null); }
    cfgSet({ busy: true });
    return host('/config/stage', 'POST', { name: name, content: text }, 30000).then(function (res) {
      cfgSet({ candidate: res, busy: false, lastApply: null, error: '' });
      var lv = ((res.diagnostics || {}).level || '').toLowerCase();
      if (!res.diagnostics) showToast('候选已暂存，但诊断不可用：' + (res.diagnostics_error || ''), 'warn');
      else if (lv === 'error') showToast('候选已暂存，但诊断发现 ERROR，禁止提交', 'warn');
      else if (lv === 'warning') showToast('候选已暂存，有 WARNING 需确认', 'warn');
      else showToast('候选已暂存并诊断通过（尚未提交）', 'success');
      renderCurrentView();
      return res;
    }, function (e) {
      cfgSet({ busy: false });
      showToast('暂存失败：' + ((e && e.message) || e), 'warn');
      renderCurrentView();
      return null;
    });
  }

  function cfgDiagList(diag) {
    var fs = (diag && diag.findings) || [];
    if (!fs.length) return '<div class="text-[11px] text-zinc-500">没有发现问题。</div>';
    return fs.map(function (f) {
      var sev = (f.severity || 'info').toLowerCase();
      var cls = sev === 'error' ? 'text-rose-300 border-rose-400/30 bg-rose-500/10'
        : sev === 'warning' ? 'text-amber-200 border-amber-400/30 bg-amber-500/10'
          : 'text-zinc-300 border-white/[0.08] bg-white/[0.04]';
      return '<div class="rounded-xl border ' + cls + ' px-2.5 py-2 text-[11px] leading-relaxed">' +
        '<span class="font-mono uppercase mr-1.5">' + esc(sev) + '</span>' +
        esc(f.message || '') +
        (f.affected_field ? '<span class="text-zinc-400"> · ' + esc(f.affected_field) + '</span>' : '') +
        (f.suggested_action ? '<div class="text-zinc-400 mt-1">建议：' + esc(f.suggested_action) + '</div>' : '') +
        '</div>';
    }).join('');
  }

  function cfgLevelChip(level) {
    var lv = String(level || '').toLowerCase();
    var map = {
      error: ['ERROR', 'text-rose-200 bg-rose-500/15 border-rose-400/30'],
      warning: ['WARNING', 'text-amber-200 bg-amber-500/15 border-amber-400/30'],
      info: ['INFO', 'text-zinc-300 bg-white/[0.06] border-white/[0.1]'],
      ok: ['OK', 'text-emerald-200 bg-emerald-500/10 border-emerald-400/30']
    };
    var m = map[lv] || [(lv || '未知').toUpperCase(), 'text-zinc-400 bg-white/[0.04] border-white/[0.08]'];
    return '<span class="px-1.5 py-0.5 rounded border text-[10px] font-mono ' + m[1] + '">' + esc(m[0]) + '</span>';
  }

  // 候选块：Proxies 的导入卡里显示（选文件/粘贴之后）
  function cfgCandidateHtml() {
    var c = state.cfg && state.cfg.candidate;
    if (!c) return '';
    var diag = c.diagnostics;
    return '' +
      '<div class="mt-3 rounded-xl border border-white/[0.1] bg-[#080808] p-3 space-y-2">' +
        '<div class="flex items-center justify-between gap-2">' +
          '<div class="min-w-0">' +
            '<div class="text-[11px] text-zinc-300 truncate font-mono">' + esc(c.name) + '</div>' +
            '<div class="text-[10px] text-zinc-500 font-mono">' + fmtBytes(c.bytes) + ' · sha256 ' + String(c.sha256 || '').slice(0, 12) + '…</div>' +
          '</div>' +
          '<div class="flex items-center gap-1.5 shrink-0">' + cfgLevelChip((diag || {}).level) +
            '<button id="cfgDropBtn" class="px-2 py-1 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-[10px] text-zinc-300">移除</button>' +
          '</div>' +
        '</div>' +
        '<div class="text-[10px] text-amber-200/80">候选已载入 ≠ 配置已提交。应用后才会进入 Service 事务。</div>' +
        (diag ? '<div class="space-y-1.5">' + cfgDiagList(diag) + '</div>'
              : '<div class="text-[11px] text-rose-300">诊断不可用：' + esc(c.diagnostics_error || '') + '</div>') +
        '<div class="flex items-center gap-2 pt-1">' +
          '<button id="cfgDryBtn" class="px-3 py-1.5 rounded-lg bg-white/[0.07] hover:bg-white/[0.14] text-[11px] text-zinc-200">试运行（不落盘）</button>' +
          '<button id="cfgApplyBtn"' + (String((diag || {}).level || '').toLowerCase() === 'error' ? ' disabled' : '') +
            ' class="px-3 py-1.5 rounded-lg text-[11px] font-semibold ' +
            (String((diag || {}).level || '').toLowerCase() === 'error'
              ? 'bg-white/15 text-black/50 cursor-not-allowed'
              : 'bg-white text-black hover:bg-zinc-200') + '">应用候选配置</button>' +
          '<span class="text-[10px] text-zinc-500">ERROR 禁止提交 · WARNING 需确认</span>' +
        '</div>' +
      '</div>';
  }

  // 事务面板：Settings 里完整展示（状态/结果/备份/last-good/回滚/恢复受阻）
  function cfgPanelHtml() {
    var cfg = state.cfg || {};
    var st = cfg.state || {};
    var rec = st.recovery || {};
    var busy = !!cfg.busy;
    var last = cfg.lastApply || st.last_tx || null;
    var lg = st.last_good || {};
    var steps = (last && last.steps) || [];
    var backups = st.backups || [];
    var head =
      '<div class="rounded-3xl bg-[#111111] border border-white/[0.08] p-5 space-y-4">' +
        '<div class="flex items-start justify-between gap-3">' +
          '<div>' +
            '<h2 class="text-sm sm:text-base font-semibold text-white">配置事务（Service 托管）</h2>' +
            '<p class="text-[11px] text-zinc-500 mt-1">备份 → 校验 → 热重载 → 出网验证 → 失败回滚，全部由 Windows Service 执行。</p>' +
          '</div>' +
          '<button id="cfgRefreshBtn" class="shrink-0 px-3 py-1.5 rounded-xl bg-white/[0.07] hover:bg-white/[0.14] text-[11px] text-zinc-200">刷新</button>' +
        '</div>';

    if (!st.service_up) {
      return head + '<div class="rounded-xl border border-amber-400/30 bg-amber-500/10 px-3 py-2.5 text-[11px] text-amber-100">Service 不可达：配置事务只能在服务运行时执行，界面不会假装成功。</div>' +
        (cfg.error ? '<div class="text-[11px] text-rose-300">' + esc(cfg.error) + '</div>' : '') + '</div>';
    }

    var block = rec.blocked
      ? '<div class="rounded-xl border border-rose-400/30 bg-rose-500/10 px-3 py-2.5 text-[11px] text-rose-100">' +
          '<div class="font-semibold mb-1">配置恢复受阻（recovery.blocked）</div>' +
          '<div>' + esc(rec.reason || '存在未完成的配置事务，需人工处理事务日志。') + '</div>' +
          '<div class="text-rose-200/80 mt-1">界面已禁用应用/回退。请按日志处理 C:\\ProgramData\\SiphonGe\\state\\config.transaction 后重启服务。</div>' +
        '</div>'
      : '<div class="rounded-xl border border-white/[0.08] bg-white/[0.03] px-3 py-2 text-[11px] text-zinc-400">恢复状态正常，可执行事务。</div>';

    var txHtml = '';
    if (last) {
      var res = String(last.result || '').toLowerCase();
      var resCls = res === 'failed' ? 'text-rose-200' : (res === 'rolled_back' ? 'text-amber-200' : 'text-emerald-200');
      txHtml =
        '<div class="rounded-xl border border-white/[0.08] bg-[#080808] p-3 space-y-2">' +
          '<div class="flex items-center justify-between text-[11px]">' +
            '<span class="font-mono text-zinc-300">' + esc(last.id || '—') + '</span>' +
            '<span class="font-mono ' + resCls + '">' + esc(last.phase || '') + ' · ' + esc(last.result || '') + '</span>' +
          '</div>' +
          (last.error ? '<div class="text-[11px] text-rose-300">' + esc(last.error) + '</div>' : '') +
          '<div class="text-[10px] text-zinc-500 font-mono">' + esc(last.started_at || '') + (last.sha256 ? ' · sha256 ' + String(last.sha256).slice(0, 12) + '…' : '') + '</div>' +
          (steps.length ? '<div class="space-y-1">' + steps.map(function (s) {
            return '<div class="flex items-start gap-2 text-[11px]">' +
              '<span class="font-mono ' + (s.ok ? 'text-emerald-300' : 'text-rose-300') + '">' + (s.ok ? '✓' : '✕') + '</span>' +
              '<span class="text-zinc-300">' + esc(s.name || '') + '</span>' +
              '<span class="text-zinc-500 flex-1">' + esc(s.detail || '') + '</span>' +
              '<span class="text-zinc-600 font-mono">' + (s.ms != null ? s.ms + 'ms' : '') + '</span>' +
            '</div>';
          }).join('') + '</div>' : '') +
          ((last.selection_restore && last.selection_restore.failed && last.selection_restore.failed.length)
            ? '<div class="text-[11px] text-amber-200">节点选择恢复失败：' + esc(last.selection_restore.failed.join('、')) + '</div>' : '') +
        '</div>';
    } else {
      txHtml = '<div class="text-[11px] text-zinc-500">本机还没有配置事务记录。</div>';
    }

    var lgHtml =
      '<div class="rounded-xl border border-white/[0.08] bg-white/[0.03] px-3 py-2 text-[11px] text-zinc-400 space-y-1">' +
        '<div class="flex items-center justify-between">' +
          '<span>last-good</span>' +
          '<span class="font-mono ' + (lg.exists ? 'text-emerald-200' : 'text-zinc-500') + '">' + (lg.exists ? (fmtBytes(lg.bytes) + ' · ' + esc(lg.mtime || '')) : '不存在') + '</span>' +
        '</div>' +
        '<div class="text-[10px] text-zinc-600 font-mono break-all">' + esc(lg.path || '') + '</div>' +
        '<button id="cfgRollbackBtn" class="mt-1 px-3 py-1.5 rounded-lg bg-white/[0.07] hover:bg-white/[0.14] text-[11px] text-zinc-200 ' +
          ((rec.blocked || busy || !lg.exists) ? 'opacity-40 cursor-not-allowed' : '') + '">回退到 last-good</button>' +
      '</div>';

    var bHtml = backups.length
      ? '<div class="space-y-1 max-h-44 overflow-auto pr-1">' + backups.map(function (b) {
          return '<div class="flex items-center justify-between text-[11px] text-zinc-400 font-mono">' +
            '<span class="truncate">' + esc(b.name || '') + '</span>' +
            '<span class="text-zinc-600 shrink-0 ml-2">' + fmtBytes(b.bytes) + ' · ' + esc((b.mtime || '').replace('T', ' ').slice(0, 19)) + '</span>' +
          '</div>';
        }).join('') + '</div>'
      : '<div class="text-[11px] text-zinc-500">还没有备份（第一次成功应用后生成）。</div>';

    return head + block +
      '<div class="grid grid-cols-1 md:grid-cols-2 gap-3">' +
        '<div class="space-y-2"><div class="text-[11px] text-zinc-400">最近一次事务</div>' + txHtml + '</div>' +
        '<div class="space-y-2"><div class="text-[11px] text-zinc-400">回退与备份</div>' + lgHtml +
          '<div class="text-[11px] text-zinc-400 mt-2">历史备份（最近 20 个）</div>' + bHtml + '</div>' +
      '</div>' +
      (cfg.error ? '<div class="text-[11px] text-rose-300">' + esc(cfg.error) + '</div>' : '') +
      '</div>';
  }

  function cfgSummaryLine(rep) {
    var res = String((rep && rep.result) || '');
    var map = {
      committed: '已提交并验证通过',
      rolled_back: '失败，已自动回滚',
      failed: '失败（未产生生效配置）',
      partially_rolled_back: '异常：部分回滚，需要人工检查',
      blocked: '被恢复保护阻止',
      unreachable: '服务不可达'
    };
    return map[res] || (res || '未知结果');
  }

  function cfgApply(dryRun) {
    var c = state.cfg && state.cfg.candidate;
    if (!c || !c.path) { showToast('先选择一个候选配置', 'warn'); return Promise.resolve(null); }
    var diag = c.diagnostics || {};
    var lv = String(diag.level || '').toLowerCase();
    if (lv === 'error') { showToast('诊断存在 ERROR，禁止提交', 'warn'); return Promise.resolve(null); }
    if (lv === 'warning' && !dryRun) {
      var warns = (diag.findings || []).filter(function (f) { return String(f.severity).toLowerCase() === 'warning'; });
      var text = warns.map(function (f, i) { return (i + 1) + '. ' + (f.message || '') + (f.suggested_action ? '（建议：' + f.suggested_action + '）' : ''); }).join('\n');
      if (!window.confirm('该配置有 ' + warns.length + ' 条 WARNING：\n\n' + text + '\n\n仍要通过 Service 事务应用到系统代理吗？')) return Promise.resolve(null);
    }
    if (!dryRun && !window.confirm('将执行：备份当前配置 → 校验候选 → 热重载 → 真实出网验证 → 失败自动回滚。\n\n继续？')) {
      return Promise.resolve(null);
    }
    cfgSet({ busy: true });
    return host('/config/apply', 'POST', { path: c.path, sha256: c.sha256 || '', verify_seconds: 15, dry_run: !!dryRun }, 220000).then(function (rep) {
      cfgSet({ busy: false, lastApply: rep });
      showToast((dryRun ? '试运行：' : '事务：') + cfgSummaryLine(rep), rep && /committed/.test(String(rep.result)) ? 'success' : 'warn');
      cfgRefresh().then(function () { renderCurrentView(); });
      return rep;
    }, function (e) {
      cfgSet({ busy: false });
      showToast('事务请求失败：' + ((e && e.message) || e), 'warn');
      renderCurrentView();
      return null;
    });
  }

  function cfgRollback() {
    var st = (state.cfg && state.cfg.state) || {};
    if ((st.recovery || {}).blocked) { showToast('恢复受阻，先人工处理事务日志', 'warn'); return Promise.resolve(null); }
    if (!window.confirm('回退会把 last-good 重新走一遍 Service 事务（校验 → 热重载 → 出网验证）。继续？')) return Promise.resolve(null);
    cfgSet({ busy: true });
    return host('/config/rollback', 'POST', {}, 220000).then(function (rep) {
      cfgSet({ busy: false, lastApply: rep });
      showToast('回退：' + cfgSummaryLine(rep), rep && /committed/.test(String(rep.result)) ? 'success' : 'warn');
      cfgRefresh().then(function () { renderCurrentView(); });
      return rep;
    }, function (e) {
      cfgSet({ busy: false });
      showToast('回退失败：' + ((e && e.message) || e), 'warn');
      renderCurrentView();
      return null;
    });
  }

  window.SG = {
    start: start,
    req: req,
    cfgRefresh: cfgRefresh,
    cfgStageText: cfgStageText,
    cfgStageFile: cfgStageFile,
    cfgApply: cfgApply,
    cfgRollback: cfgRollback,
    cfgCandidateHtml: cfgCandidateHtml,
    cfgPanelHtml: cfgPanelHtml,
    cfgClearCandidate: function () { cfgSet({ candidate: null, lastApply: null, error: '' }); renderCurrentView(); },
    cfgBusy: function () { return !!(state.cfg && state.cfg.busy); },
    tick: function () { paintKpis(); },
    egressCheck: egressCheck,
    egressLabel: egressLabel,
    // 现场诊断：控制台执行 SG.debug() 就能看到同步链路是否健康
    debug: function () {
      return {
        online: UI.online,
        lastOkAgeMs: UI.lastOkAt ? Date.now() - UI.lastOkAt : null,
        lastOkAt: UI.lastOkAt ? new Date(UI.lastOkAt).toTimeString().slice(0, 8) : null,
        rttMs: UI.rtt,
        fails: UI.fails,
        intervalMs: currentInterval(),
        busy: UI.tickBusy,
        downBps: Math.round(UI.lastDown),
        upBps: Math.round(UI.lastUp),
        conns: UI.totalConns,
        chart: !!chartOf(),
        chartPoints: state.trafficHistory.length,
        chartTail: state.trafficHistory.slice(-5),
        procMB: UI.proc && UI.proc.core ? UI.proc.core.ws : null,
        heapInuseMB: state.memory.inuseMB,
        groups: state.groups.length,
        nodes: state.nodes.length,
        readiness: UI.readiness && UI.readiness.state,
        egress: UI.egress && UI.egress.result
      };
    }
  };

  window.addEventListener('DOMContentLoaded', function () {
    try { start(); } catch (e) { showToast('初始化失败：' + e.message, 'warn'); }
  });
})();

