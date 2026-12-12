/* host-panel.js — 宿主能力面板：就绪态横幅、TUN 安全事务、订阅导入、开机自启、诊断导出。
 *
 * 为什么单独一个文件而不是塞进 bridge.js：
 *   bridge.js 负责"内核数据 → 设计稿组件"的映射，已经有 2000+ 行；宿主侧能力是另一条线
 *   （命名管道 → svc），混进去会让两边都难改。这里只依赖两样东西：
 *     - <meta name="siphon-token"> 里的实例令牌
 *     - /host/* 契约（bridge 已在使用同一套，字段完全一致）
 *
 * 所有请求都带 X-Siphon-UI 与 X-Siphon-Token：M3 起 /host 的非 GET 一律强校验，
 * 漏头会直接 403 —— 这里不做"失败重试"，403 就明确告诉用户令牌没注入。
 */
(function () {
  'use strict';

  var TOKEN = (function () {
    var m = document.querySelector('meta[name="siphon-token"]');
    return m ? String(m.getAttribute('content') || '') : '';
  })();

  function api(path, method, body, ms) {
    var init = {
      method: method || 'GET',
      headers: { 'X-Siphon-UI': '1', 'X-Siphon-Token': TOKEN },
      cache: 'no-store'
    };
    if (body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = null;
    if (ctrl) {
      init.signal = ctrl.signal;
      timer = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, ms || 8000);
    }
    return fetch(path, init).then(function (res) {
      if (timer) clearTimeout(timer);
      return res.text().then(function (t) {
        var data = null;
        try { data = t ? JSON.parse(t) : null; } catch (e) { data = null; }
        if (!res.ok) {
          var msg = (data && (data.message || data.error)) || ('HTTP ' + res.status);
          if (res.status === 403) msg = '实例令牌无效（页面 meta 未注入 X-Siphon-Token）';
          var err = new Error(msg);
          err.status = res.status;
          throw err;
        }
        return data;
      });
    }, function (e) {
      if (timer) clearTimeout(timer);
      if (e && e.name === 'AbortError') throw new Error('请求超时');
      throw e;
    });
  }

  var LEVELS = {
    ready: { color: '#22c55e', text: '出口就绪' },
    healthy: { color: '#22c55e', text: '出口就绪' },
    degraded: { color: '#f59e0b', text: '降级运行' },
    blocked: { color: '#ef4444', text: '已阻断' },
    failed: { color: '#ef4444', text: '失败' },
    stopped: { color: '#94a3b8', text: '服务未运行' }
  };

  var el = function (tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };

  // ---------------- 顶部就绪态横幅 ----------------

  var banner = el('div');
  banner.id = 'sgReadyBanner';
  banner.style.cssText = [
    'position:sticky', 'top:0', 'z-index:40', 'display:none', 'align-items:center', 'gap:10px',
    'padding:8px 16px', 'font-size:13px', 'color:#fff', 'backdrop-filter:blur(8px)'
  ].join(';');
  var bannerDot = el('span');
  bannerDot.style.cssText = 'width:8px;height:8px;border-radius:50%;background:#fff;flex:0 0 auto';
  var bannerText = el('span');
  bannerText.style.cssText = 'flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap';
  var bannerActs = el('span');
  bannerActs.style.cssText = 'display:flex;gap:8px;flex:0 0 auto';
  banner.appendChild(bannerDot);
  banner.appendChild(bannerText);
  banner.appendChild(bannerActs);

  function mkBtn(label, fn, style) {
    var b = el('button', null, label);
    b.style.cssText = 'border:0;border-radius:6px;padding:4px 10px;font-size:12px;cursor:pointer;' +
      (style || 'background:rgba(255,255,255,.18);color:#fff');
    b.onclick = fn;
    return b;
  }

  var lastLevel = '';

  function paintReadiness(st) {
    var rd = (st && st.readiness) || {};
    var level = String(rd.level || rd.state || 'unknown');
    var base = LEVELS[level] || { color: '#64748b', text: level || '未知' };
    var reason = rd.reason || rd.summary || '';
    var tunFail = st && st.service && st.service.tun_fail;
    var extra = '';
    if (tunFail && (tunFail.reason || tunFail.at)) {
      extra = ' · TUN 上次失败：' + (tunFail.reason || tunFail.at);
    }
    if (level === 'stopped' || level === 'blocked' || level === 'failed' || level === 'degraded') {
      banner.style.display = 'flex';
      banner.style.background = base.color;
      bannerText.textContent = 'SiphonGe · ' + base.text + (reason ? '：' + reason : '') + extra;
    } else {
      banner.style.display = 'none';
    }
    bannerActs.innerHTML = '';
    if (level === 'stopped') {
      bannerActs.appendChild(mkBtn('启动服务', function () {
        api('/host/kernel/start', 'POST', {}).then(refresh, showErr);
      }));
    }
    if (level === 'degraded' || level === 'failed') {
      bannerActs.appendChild(mkBtn('重启内核', function () {
        api('/host/kernel/restart', 'POST', {}).then(refresh, showErr);
      }));
    }
    if (level === 'blocked') {
      bannerActs.appendChild(mkBtn('回退 last-good', function () {
        api('/host/config/rollback', 'POST', {}).then(refresh, showErr);
      }));
    }
    if (level !== lastLevel) {
      lastLevel = level;
      // 状态变化同步到托盘灯色（宿主侧另有 3s 轮询，这里只是让它更快）
      try { document.title = 'SiphonGe · ' + base.text; } catch (e) {}
    }
  }

  function showErr(e) {
    toast('操作失败：' + (e && e.message ? e.message : e));
  }

  function toast(msg, ms) {
    var t = el('div', null, msg);
    t.style.cssText = 'position:fixed;left:50%;bottom:32px;transform:translateX(-50%);z-index:9999;' +
      'background:rgba(15,23,42,.92);color:#fff;padding:10px 16px;border-radius:8px;font-size:13px;max-width:70vw';
    document.body.appendChild(t);
    setTimeout(function () { try { t.remove(); } catch (e) {} }, ms || 4000);
  }

  // ---------------- 宿主能力卡片（挂到设置页尾部） ----------------

  function card(title, desc) {
    var c = el('div');
    c.style.cssText = 'border:1px solid rgba(148,163,184,.25);border-radius:12px;padding:16px;margin:12px 0;background:rgba(15,23,42,.35)';
    var h = el('div', null, title);
    h.style.cssText = 'font-weight:600;font-size:14px;margin-bottom:4px';
    c.appendChild(h);
    if (desc) {
      var d = el('div', null, desc);
      d.style.cssText = 'font-size:12px;opacity:.7;margin-bottom:12px;line-height:1.5';
      c.appendChild(d);
    }
    return c;
  }

  function row(label) {
    var r = el('div');
    r.style.cssText = 'display:flex;align-items:center;gap:10px;margin:8px 0;font-size:13px;flex-wrap:wrap';
    var l = el('span', null, label);
    l.style.cssText = 'min-width:110px;opacity:.85';
    r.appendChild(l);
    return r;
  }

  var panelWrap = null;

  /// 面板只能挂在设置页正文里：之前挂到了侧边导航的 `[data-view="settings"]` 按钮上，
  /// 于是整块面板挤在那个 40×40 的图标里，左侧就出现一条又窄又碎的竖条。
  /// 旧页面每次渲染都重写 #mainContent.innerHTML，面板会被一起删掉，
  /// 所以这里用"节点复用 + MutationObserver 重新挂载"，不重建 DOM（输入不丢）。
  function panelHostReady() {
    return !!document.getElementById('setTunEnableBtn');
  }

  function mountPanel() {
    if (!panelWrap) return false;
    var main = document.getElementById('mainContent');
    if (!main) return false;
    if (!panelHostReady()) {
      if (panelWrap.parentNode) panelWrap.parentNode.removeChild(panelWrap);
      return false;
    }
    if (panelWrap.parentNode !== main || main.firstElementChild !== panelWrap) {
      main.insertBefore(panelWrap, main.firstChild);
    }
    return true;
  }

  function buildPanel() {
    if (panelWrap) return mountPanel();
    if (!panelHostReady()) return false;

    var wrap = el('div');
    wrap.id = 'sgHostPanel';

    // 1) TUN 安全事务
    var c1 = card('TUN 模式（安全事务）', '开启后先验证 10 秒出口：不通会自动回滚并说明原因，不会把机器留在"网卡起来了但上不了网"的状态。');
    var r1 = row('TUN 状态');
    var tunState = el('span', null, '读取中…');
    r1.appendChild(tunState);
    var tunBtn = mkBtn('安全开启', function () {
      if (!confirm('开启 TUN 会接管全部流量，并做 10 秒出口验证（期间网络可能短暂中断）。继续？')) return;
      runTunSafe();
    }, 'background:#2563eb;color:#fff;border-radius:6px;padding:6px 14px;border:0;cursor:pointer');
    var tunOffBtn = mkBtn('关闭 TUN', function () {
      api('/host/kernel/tun', 'POST', { enable: false }).then(function () { setTimeout(refresh, 500); }, showErr);
    }, 'background:rgba(148,163,184,.25);color:#fff;border-radius:6px;padding:6px 14px;border:0;cursor:pointer');
    r1.appendChild(tunBtn);
    r1.appendChild(tunOffBtn);
    c1.appendChild(r1);
    var prog = el('div');
    prog.style.cssText = 'height:4px;border-radius:2px;background:rgba(148,163,184,.25);overflow:hidden;display:none;margin-top:8px';
    var bar = el('div');
    bar.style.cssText = 'height:100%;width:0;background:#2563eb;transition:width .25s linear';
    prog.appendChild(bar);
    c1.appendChild(prog);
    var tunMsg = el('div');
    tunMsg.style.cssText = 'font-size:12px;margin-top:8px;opacity:.8;white-space:pre-wrap';
    c1.appendChild(tunMsg);
    wrap.appendChild(c1);

    function runTunSafe() {
      var secs = 10;
      prog.style.display = 'block';
      bar.style.width = '0%';
      tunMsg.textContent = '正在开启并验证出口（' + secs + 's）…';
      tunBtn.disabled = true;
      var t0 = Date.now();
      var timer = setInterval(function () {
        var p = Math.min(100, Math.round((Date.now() - t0) / (secs * 1000) * 100));
        bar.style.width = p + '%';
      }, 200);
      api('/host/tun/safe', 'POST', { enable: true, confirm_seconds: secs, dry_run: false }, 45000)
        .then(function (r) {
          clearInterval(timer);
          bar.style.width = '100%';
          tunMsg.textContent = 'TUN 已开启，出口验证通过。\n' + JSON.stringify(r, null, 0).slice(0, 400);
          setTimeout(refresh, 800);
        }, function (e) {
          clearInterval(timer);
          bar.style.width = '100%';
          bar.style.background = '#ef4444';
          tunMsg.textContent = '已回滚：' + (e.message || e);
          setTimeout(refresh, 800);
        })
        .then(function () { tunBtn.disabled = false; });
    }

    // 2) 订阅导入
    var c2 = card('订阅导入', '下载上限 8 MiB；导入前会临时切 direct 再复原，并通过配置事务验证（验证不过直接丢弃，不会写坏当前配置）。');
    var r2 = row('订阅 URL');
    var input = el('input');
    input.type = 'text';
    input.placeholder = 'https://example.com/sub?token=...';
    input.style.cssText = 'flex:1 1 320px;min-width:220px;background:rgba(2,6,23,.6);border:1px solid rgba(148,163,184,.3);border-radius:6px;padding:6px 10px;color:inherit;font-size:12px';
    var impBtn = mkBtn('导入', function () {
      var url = input.value.trim();
      if (!url) { toast('请填写订阅地址'); return; }
      if (!/^https?:\/\//i.test(url)) { toast('只支持 http/https 订阅地址'); return; }
      impBtn.disabled = true;
      diagMsg.textContent = '正在检查当前配置（DNS 自噬等）…';
      diagCheck(url).then(function (blocking) {
        if (blocking) {
          diagMsg.textContent = '配置存在 ERROR 级问题，已阻止导入；请先按建议修复。';
          impBtn.disabled = false;
          return;
        }
        impBtn.textContent = '导入中…';
        api('/host/subscription/import', 'POST', { url: url }, 60000).then(function (r) {
          impBtn.textContent = '导入';
          impBtn.disabled = false;
          subMsg.textContent = '已导入 ' + (r.nodes || 0) + ' 个节点，配置已重载。';
          toast('订阅导入成功：' + (r.nodes || 0) + ' 个节点');
          setTimeout(refresh, 800);
        }, function (e) {
          impBtn.textContent = '导入';
          impBtn.disabled = false;
          subMsg.textContent = '导入失败：' + (e.message || e);
        });
      });
    }, 'background:#2563eb;color:#fff;border-radius:6px;padding:6px 14px;border:0;cursor:pointer');
    r2.appendChild(input);
    r2.appendChild(impBtn);
    c2.appendChild(r2);
    var diagMsg = el('div');
    diagMsg.style.cssText = 'font-size:12px;margin-top:6px;opacity:.8;white-space:pre-wrap';
    c2.appendChild(diagMsg);
    var subMsg = el('div');
    subMsg.style.cssText = 'font-size:12px;margin-top:6px;opacity:.9;white-space:pre-wrap';
    c2.appendChild(subMsg);

    // Profile 卡片：当前订阅来源
    var pcard = el('div');
    pcard.style.cssText = 'margin-top:12px;padding:10px 12px;border:1px solid rgba(148,163,184,.25);border-radius:10px;font-size:12px;line-height:1.7;white-space:pre-line';
    c2.appendChild(pcard);
    wrap.appendChild(c2);

    // 3) 运维
    var c3 = card('运维', '开机自启只写当前用户 HKCU\\Run，不需要管理员；诊断包会脱敏配置（secret/密码/UUID/订阅 token 全部擦除）。');
    var r3 = row('开机自启');
    var autoSw = el('input');
    autoSw.type = 'checkbox';
    var autoState = el('span', null, '读取中…');
    autoSw.onchange = function () {
      api('/host/autostart', 'POST', { enable: autoSw.checked, minimized: true }).then(function (r) {
        autoState.textContent = r.enabled ? '已开启（启动时最小化到托盘）' : '已关闭';
      }, function (e) {
        autoSw.checked = !autoSw.checked;
        autoState.textContent = '写入失败：' + e.message;
      });
    };
    r3.appendChild(autoSw);
    r3.appendChild(autoState);
    c3.appendChild(r3);

    var r4 = row('诊断包');
    var expBtn = mkBtn('导出', function () {
      expBtn.disabled = true;
      api('/host/diagnostics/export', 'POST', {}, 20000).then(function (r) {
        expBtn.disabled = false;
        toast('已导出 ' + (r.files || 0) + ' 个文件到 ' + r.path, 8000);
      }, function (e) {
        expBtn.disabled = false;
        toast('导出失败：' + e.message);
      });
    }, 'background:rgba(148,163,184,.25);color:#fff;border-radius:6px;padding:6px 14px;border:0;cursor:pointer');
    r4.appendChild(expBtn);
    c3.appendChild(r4);

    var r5 = row('界面模式');
    var modeSw = el('select');
    modeSw.style.cssText = 'background:rgba(2,6,23,.6);border:1px solid rgba(148,163,184,.3);border-radius:6px;padding:4px 8px;color:inherit;font-size:12px';
    ['standard', 'advanced'].forEach(function (v) {
      var o = el('option', null, v === 'standard' ? '标准（隐藏规则明细 / RAW YAML）' : '高级（全部暴露）');
      o.value = v;
      modeSw.appendChild(o);
    });
    modeSw.value = localStorage.getItem('sg.uiMode') || 'standard';
    modeSw.onchange = function () {
      localStorage.setItem('sg.uiMode', modeSw.value);
      applyMode();
    };
    r5.appendChild(modeSw);
    c3.appendChild(r5);
    wrap.appendChild(c3);

    // 4) 服务/管道信息
    var c4 = card('运行环境', '');
    var envMsg = el('div');
    envMsg.style.cssText = 'font-size:12px;line-height:1.8;opacity:.85;white-space:pre-wrap';
    c4.appendChild(envMsg);
    wrap.appendChild(c4);

    panelWrap = wrap;
    mountPanel();

    function applyMode() {
      var adv = (localStorage.getItem('sg.uiMode') || 'standard') === 'advanced';
      document.body.classList.toggle('sg-advanced', adv);
      // 标准模式：隐藏规则表与 RAW 编辑器一类"看一眼就可能改坏"的区域
      ['.sg-adv-only', '[data-advanced]'].forEach(function (sel) {
        Array.prototype.forEach.call(document.querySelectorAll(sel), function (n) {
          n.style.display = adv ? '' : 'none';
        });
      });
    }

    // 旧页面是 JS 按视图动态渲染的，初始化时那些容器还不存在，
    // 所以每次渲染后按语义特征打标记（不重构旧 DOM、不加 id）。
    function markAdvanced() {
      // 规则表：表头里有「匹配规则」
      Array.prototype.forEach.call(document.querySelectorAll('th'), function (th) {
        if ((th.textContent || '').indexOf('匹配规则') >= 0) {
          var t = th.closest('table');
          if (t) t.classList.add('sg-adv-only');
        }
      });
      // 「插入规则」入口卡片
      Array.prototype.forEach.call(document.querySelectorAll('button, a'), function (b) {
        if ((b.textContent || '').trim() !== '插入规则') return;
        var card = b.closest('[class*="rounded"]') || b.parentElement;
        if (card) card.classList.add('sg-adv-only');
      });
      // Fake-IP 网段输入 / 域名映射开关所在行
      ['setTunFakeRange', 'setTunFakeIpBtn'].forEach(function (id) {
        var n = document.getElementById(id);
        if (!n || !n.parentElement) return;
        var row = n.parentElement.parentElement || n.parentElement;
        row.classList.add('sg-adv-only');
      });
      // RAW YAML 文本框
      Array.prototype.forEach.call(document.querySelectorAll('textarea'), function (ta) {
        var box = ta.parentElement;
        if (box && /yaml/i.test(box.textContent || '')) box.classList.add('sg-adv-only');
      });
      applyMode();
    }

    var markTimer = null;
    function scheduleMark() {
      if (markTimer) return;
      markTimer = setTimeout(function () {
        markTimer = null;
        try { markAdvanced(); } catch (e) {}
      }, 200);
    }
    if (typeof MutationObserver !== 'undefined') {
      try {
        new MutationObserver(scheduleMark).observe(document.body, { childList: true, subtree: true });
      } catch (e) {}
    }
    markAdvanced();

    function diagCheck(fallbackPath) {
      return api('/host/config/diagnostics', 'GET', undefined, 8000).then(function (r) {
        var items = (r && (r.items || r.findings)) || [];
        var errs = items.filter(function (i) { return String(i.level || i.severity || '').toUpperCase() === 'ERROR'; });
        var warns = items.filter(function (i) { return String(i.level || i.severity || '').toUpperCase() === 'WARNING'; });
        var txt = [];
        errs.concat(warns).slice(0, 3).forEach(function (i) {
          txt.push('· [' + (i.level || i.severity) + '] ' + (i.message || i.title || '') +
            (i.suggested_action ? ' → ' + i.suggested_action : ''));
        });
        diagMsg.textContent = txt.length ? txt.join('\n') : '配置诊断：未发现阻断性问题。';
        return errs.length > 0;
      }, function (e) {
        // 服务不支持诊断接口时不能当阻断：只提示，不拦住导入
        diagMsg.textContent = '配置诊断不可用（' + e.message + '），继续导入。';
        return false;
      });
    }

    // 刷新：读 /host/status + /host/info + /host/subscription + /host/autostart
    function refresh() {
      api('/host/status', 'GET', undefined, 6000).then(function (st) {
        paintReadiness(st);
        var svc = (st && st.service) || {};
        tunState.textContent = svc.tun === true || (svc.tun && svc.tun.enable === true) ? '已开启' : '未开启';
        return api('/host/info', 'GET', undefined, 6000).then(function (info) {
          envMsg.textContent =
            '宿主：' + ((info.shell && info.shell.version) || '?') + '（' + ((info.shell && info.shell.kind) || 'webview2') + '）\n' +
            '服务管道：' + ((info.service && info.service.socket) || '?') + '\n' +
            '服务可达：' + ((info.service && info.service.reachable) ? '是' : '否') + ' · 模式：' + ((svc.mode && JSON.stringify(svc.mode)) || '—') + '\n' +
            '配置：' + (info.configPath || '?') + '\n' +
            '内核：' + (info.kernelPath || '?') + (info.corePid ? '（pid ' + info.corePid + '）' : '');
        }, function () {});
      }).catch(function (e) {
        banner.style.display = 'flex';
        banner.style.background = '#ef4444';
        bannerText.textContent = 'SiphonGe · 宿主不可达：' + (e.message || e);
      });

      api('/host/subscription', 'GET', undefined, 5000).then(function (s) {
        if (s && s.configured) {
          pcard.innerHTML = '';
          var t = el('div', null, '当前订阅');
          t.style.cssText = 'font-weight:600;margin-bottom:4px';
          pcard.appendChild(t);
          pcard.appendChild(el('div', null, (s.url || '?') + '\n导入时间：' + (s.importedAt || '—') + '\n节点数：' + (s.nodes || 0)));
          var refreshBtn = mkBtn('刷新订阅', function () {
            if (!s.urlRaw) { toast('缺少原始订阅地址，请重新粘贴导入'); return; }
            refreshBtn.disabled = true;
            refreshBtn.textContent = '刷新中…';
            api('/host/subscription/import', 'POST', { url: s.urlRaw }, 60000).then(function (r) {
              toast('已刷新：' + (r.nodes || 0) + ' 个节点');
              setTimeout(refresh, 600);
            }, function (e) {
              refreshBtn.disabled = false;
              refreshBtn.textContent = '刷新订阅';
              toast('刷新失败：' + e.message);
            });
          }, 'background:rgba(148,163,184,.25);color:#fff;border:0;border-radius:6px;padding:4px 10px;margin-top:8px;cursor:pointer');
          pcard.appendChild(refreshBtn);
        } else {
          pcard.textContent = '尚未导入订阅。导入后这里会显示来源、更新时间与节点数。';
        }
      }, function () {});

      api('/host/autostart', 'GET', undefined, 4000).then(function (a) {
        autoSw.checked = !!a.enabled;
        autoState.textContent = a.enabled ? '已开启（启动时最小化到托盘）' : '已关闭';
      }, function () { autoState.textContent = '读取失败'; });

      applyMode();
    }
    wrap.__sgRefresh = refresh;
    return true;
  }

  // ---------------- 首启引导 ----------------

  function maybeGuide(st) {
    if (document.getElementById('sgGuide') || localStorage.getItem('sg.guideDone') === '1') return;
    var nodes = 0;
    try { nodes = (window.state && window.state.nodes || []).filter(function (n) { return n && n.id !== 'BOOT'; }).length; } catch (e) {}
    var sub = null;
    try { sub = window.state && window.state.profiles; } catch (e) {}
    if (nodes > 0) return;

    var box = el('div');
    box.id = 'sgGuide';
    box.style.cssText = 'position:fixed;right:24px;bottom:24px;z-index:9998;max-width:340px;background:rgba(15,23,42,.96);' +
      'border:1px solid rgba(148,163,184,.3);border-radius:12px;padding:16px;color:#e2e8f0;font-size:13px;line-height:1.7';
    box.innerHTML = '<div style="font-weight:600;margin-bottom:8px">三步开始使用</div>' +
      '<div>1. 在「设置 → 订阅导入」粘贴订阅地址<br>2. 在「代理」页测速并选中节点<br>3. 打开系统代理或 TUN</div>';
    var go = mkBtn('去导入订阅', function () {
      var b = document.querySelector('[data-view="settings"]');
      if (b) b.click();
      setTimeout(mountPanel, 60);
      if (panelWrap && panelWrap.scrollIntoView) {
        panelWrap.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }, 'background:#2563eb;color:#fff;border:0;border-radius:6px;padding:6px 12px;margin-top:10px;cursor:pointer');
    var close = mkBtn('知道了', function () {
      localStorage.setItem('sg.guideDone', '1');
      try { box.remove(); } catch (e) {}
    }, 'background:rgba(148,163,184,.25);color:#fff;border:0;border-radius:6px;padding:6px 12px;margin:10px 0 0 8px;cursor:pointer');
    box.appendChild(go);
    box.appendChild(close);
    document.body.appendChild(box);
  }

  // ---------------- 启动 ----------------

  function boot() {
    var shell = document.getElementById('appShell');
    if (shell) shell.insertBefore(banner, shell.firstChild);
    else document.body.insertBefore(banner, document.body.firstChild);

    var tries = 0;
    var timer = setInterval(function () {
      tries += 1;
      if (buildPanel() || tries > 40) {
        clearInterval(timer);
        if (!panelWrap) {
          // 设置页还没渲染出来：退化成"只保留横幅 + 一个浮动入口"
          var fab = mkBtn('宿主面板', function () {
            if (buildPanel()) fab.remove();
          }, 'position:fixed;right:20px;bottom:88px;z-index:9000;background:#2563eb;color:#fff;border:0;border-radius:999px;padding:10px 16px;cursor:pointer');
          document.body.appendChild(fab);
        }
      }
    }, 250);

    // 页面每次切视图都会重写 #mainContent：面板节点被摘掉后要挂回去
    var mainEl = document.getElementById('mainContent');
    if (mainEl && typeof MutationObserver !== 'undefined') {
      new MutationObserver(function () { mountPanel(); })
        .observe(mainEl, { childList: true });
    }

    var tick = 0;
    var loop = setInterval(function () {
      api('/host/status', 'GET', undefined, 5000).then(function (st) {
        paintReadiness(st);
        if (tick === 0) maybeGuide(st);
        tick += 1;
      }, function () {});
      if (panelWrap && panelWrap.__sgRefresh && tick % 4 === 0) {
        try { panelWrap.__sgRefresh(); } catch (e) {}
      }
    }, 3000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
