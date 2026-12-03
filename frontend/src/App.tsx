import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  Copy,
  Cpu,
  Play,
  RotateCcw,
  ShieldCheck,
  Square,
  Wifi,
  X
} from 'lucide-react';
import type { ClashScripts, NICType, PortalAccount, TelemetrySnapshot } from './types';

function formatRate(bps: number): string {
  const mbps = (bps * 8) / 1_000_000;
  if (mbps >= 1) return `${mbps.toFixed(1)} Mbps`;
  const kbps = bps / 1024;
  return `${kbps.toFixed(0)} KB/s`;
}

const typeLabel: Record<NICType, string> = {
  physical_ethernet: '千兆有线',
  hyperv_fission: '虚拟裂变',
  wifi: 'Wi-Fi',
  usb_tethering: 'USB 共享',
  unknown: '其他'
};

async function postJSON<T = unknown>(url: string, body?: unknown): Promise<T> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body !== undefined ? JSON.stringify(body) : '{}'
  });
  if (!res.ok) {
    throw new Error((await res.text()) || `HTTP ${res.status}`);
  }
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export default function App() {
  const [snap, setSnap] = useState<TelemetrySnapshot>({
    running: false,
    mode: 'clash',
    totalRxBps: 0,
    totalTxBps: 0,
    totalActiveConn: 0,
    nics: [],
    conflicts: { processes: [], tunInterfaces: [], hasClash: false, hasConflict: false },
    fissionLogs: []
  });
  const [mode, setMode] = useState<'clash' | 'standalone'>('clash');
  const [selectedAdapter, setSelectedAdapter] = useState('');
  const [fissionCount, setFissionCount] = useState(2);
  const [allowUnlock, setAllowUnlock] = useState(false);
  const [hypervStatus, setHypervStatus] = useState<string>('待检测');
  const [accounts, setAccounts] = useState<PortalAccount[]>([
    { id: 'acc-1', username: '', password: '', maxSlots: 2 }
  ]);
  const [showClashModal, setShowClashModal] = useState(false);
  const [routeDirect, setRouteDirect] = useState(true);
  const [portalGw, setPortalGw] = useState('');
  const [scripts, setScripts] = useState<ClashScripts>({ jsOverride: '', yamlSnippet: '' });
  const [copied, setCopied] = useState<'js' | 'yaml' | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [showNoCredModal, setShowNoCredModal] = useState(false);
  const [showTosModal, setShowTosModal] = useState(
    () => localStorage.getItem('hydramux_tos_accepted') !== '1'
  );

  useEffect(() => {
    const poll = async () => {
      try {
        const res = await fetch('/api/telemetry');
        if (!res.ok) return;
        const data: TelemetrySnapshot = await res.json();
        setSnap(data);
        if (!selectedAdapter && data.nics.length > 0) {
          const phys = data.nics.find((n) => n.type === 'physical_ethernet') ?? data.nics[0];
          if (phys) setSelectedAdapter(phys.name);
        }
      } catch {
        // ignore transient polling errors
      }
    };
    poll();
    const timer = setInterval(poll, 1000);
    return () => clearInterval(timer);
  }, [selectedAdapter]);

  const toggleMux = async () => {
    try {
      if (snap.running) {
        await postJSON('/api/mux/stop');
      } else {
        await postJSON('/api/mux/start', { mode });
      }
    } catch (e) {
      setNotice(String(e));
    }
  };

  const handleCheckHyperV = async () => {
    try {
      const res = await fetch('/api/hyperv/check');
      const data = await res.json();
      setHypervStatus(data.message);
    } catch (e) {
      setNotice(String(e));
    }
  };

  const executeFission = async () => {
    if (!selectedAdapter) return;
    try {
      await postJSON('/api/accounts', accounts.filter((a) => a.username.trim() !== ''));
      await postJSON('/api/hyperv/fission', {
        adapterName: selectedAdapter,
        count: fissionCount,
        allowUnlock
      });
    } catch (e) {
      setNotice(String(e));
    }
  };

  const handleStartFission = async () => {
    if (!selectedAdapter) return;
    const hasValidCred = accounts.some((a) => a.username.trim() !== '' && a.password.trim() !== '');
    if (!hasValidCred) {
      setShowNoCredModal(true);
      return;
    }
    await executeFission();
  };

  const handleRollback = async () => {
    try {
      await postJSON('/api/hyperv/rollback');
      setNotice('已回滚并销毁所有裂变虚拟网卡');
    } catch (e) {
      setNotice(String(e));
    }
  };

  const updateNICConfig = async (ifIndex: number, enabled: boolean, weight: number) => {
    try {
      await postJSON('/api/nic/config', { ifIndex, enabled, weight });
    } catch (e) {
      setNotice(String(e));
    }
  };

  useEffect(() => {
    if (!showClashModal) return;
    postJSON<ClashScripts>('/api/clash/scripts', {
      socks5Port: 10800,
      routeDirect,
      portalGatewayIp: portalGw,
      healthInterval: 20
    })
      .then(setScripts)
      .catch((e) => setNotice(String(e)));
  }, [showClashModal, routeDirect, portalGw]);

  const copyText = async (kind: 'js' | 'yaml', text: string) => {
    await navigator.clipboard.writeText(text);
    setCopied(kind);
    setTimeout(() => setCopied(null), 1500);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 space-y-6">
      {/* 1. 顶部总览栏 */}
      <header className="flex flex-wrap items-center justify-between gap-4 bg-slate-900/80 border border-slate-800 rounded-2xl p-5">
        <div className="flex items-center gap-3">
          <img
            src="/logo.svg"
            alt="HydraMux"
            className="w-10 h-10 object-contain drop-shadow"
          />
          <div>
            <h1 className="text-lg font-semibold tracking-tight">HydraMux</h1>
            <p className="text-xs text-slate-400">多线聚合 · Hyper-V 裂变 · 门户认证 · Clash 联动</p>
          </div>
        </div>

        <div className="flex items-center gap-6">
          <div className="flex items-center gap-2 text-sm">
            <ArrowDown className="w-4 h-4 text-emerald-400" />
            <span className="font-mono font-semibold">{formatRate(snap.totalRxBps)}</span>
          </div>
          <div className="flex items-center gap-2 text-sm">
            <ArrowUp className="w-4 h-4 text-sky-400" />
            <span className="font-mono font-semibold">{formatRate(snap.totalTxBps)}</span>
          </div>
          <div className="flex items-center gap-2 text-sm text-slate-300">
            <Activity className="w-4 h-4 text-amber-400" />
            <span>活跃连接: {snap.totalActiveConn}</span>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <select
            value={mode}
            disabled={snap.running}
            onChange={(e) => setMode(e.target.value as 'clash' | 'standalone')}
            className="bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
          >
            <option value="clash">Clash 联动模式 (推荐)</option>
            <option value="standalone">独立接管系统代理</option>
          </select>

          <button
            onClick={() => setShowTosModal(true)}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-300"
          >
            使用条款
          </button>

          <button
            onClick={() => setShowClashModal(true)}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs flex items-center gap-1.5"
          >
            <ShieldCheck className="w-4 h-4 text-sky-400" />
            Clash 联动向导
          </button>

          <button
            onClick={toggleMux}
            className={`px-4 py-2 rounded-lg text-xs font-medium flex items-center gap-1.5 transition ${
              snap.running
                ? 'bg-rose-600 hover:bg-rose-500 text-white'
                : 'bg-emerald-600 hover:bg-emerald-500 text-white'
            }`}
          >
            {snap.running ? <Square className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            {snap.running ? '停止聚合' : '启动聚合'}
          </button>

          <button
            onClick={() => {
              postJSON('/api/app/quit').finally(() => window.close());
            }}
            title="退出程序并恢复系统代理"
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-rose-600/80 border border-slate-700 text-xs text-slate-300"
          >
            退出
          </button>
        </div>
      </header>

      {notice && (
        <div className="flex items-center justify-between bg-amber-500/10 border border-amber-500/30 text-amber-200 px-4 py-2.5 rounded-xl text-xs">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)}>
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {snap.conflicts.hasConflict && (
        <div className="flex items-center gap-2 bg-sky-500/10 border border-sky-500/30 text-sky-200 px-4 py-2.5 rounded-xl text-xs">
          <AlertTriangle className="w-4 h-4 text-sky-400 shrink-0" />
          <span>
            检测到运行中的代理/TUN 组件：{snap.conflicts.processes.join(', ')}{' '}
            {snap.conflicts.tunInterfaces.join(', ')}。建议使用「Clash 联动模式」并通过 Clash 向导注入
            dialer-proxy。
          </span>
        </div>
      )}

      {/* 2. 虚拟网卡裂变与认证管理区 */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <Cpu className="w-4 h-4 text-emerald-400" />
              单网口 Hyper-V 虚拟网卡裂变
            </h2>
            <button
              onClick={handleCheckHyperV}
              className="text-xs px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700"
            >
              检测 Hyper-V
            </button>
          </div>

          <p className="text-xs text-slate-400">
            环境状态：{hypervStatus}{' '}
            {hypervStatus.includes('https://npcap.com') && (
              <a
                href="https://npcap.com"
                target="_blank"
                rel="noreferrer"
                className="text-sky-400 underline ml-1"
              >
                前往下载 Npcap
              </a>
            )}
          </p>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">目标千兆物理网卡</label>
              <select
                value={selectedAdapter}
                onChange={(e) => setSelectedAdapter(e.target.value)}
                className="w-full bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-xs"
              >
                {snap.nics.map((n) => (
                  <option key={n.ifIndex} value={n.name}>
                    {n.alias} ({n.ipv4})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">
                裂变数量：{fissionCount} 张（创建交换机时将短暂断网 2~5 秒）
              </label>
              <input
                type="range"
                min={1}
                max={allowUnlock ? 8 : 4}
                value={fissionCount}
                onChange={(e) => setFissionCount(Number(e.target.value))}
                className="w-full accent-emerald-500 mt-2"
              />
              <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-400 mt-1">
                <input
                  type="checkbox"
                  checked={allowUnlock}
                  onChange={(e) => setAllowUnlock(e.target.checked)}
                />
                解锁上限至 8 张
              </label>
            </div>
          </div>

          <div className="flex items-center gap-3 pt-1">
            <button
              onClick={handleStartFission}
              className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium"
            >
              渐进创建并自动认证
            </button>
            <button
              onClick={handleRollback}
              className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-rose-600/80 border border-slate-700 text-xs flex items-center gap-1.5"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              一键回滚销毁
            </button>
          </div>

          {snap.fissionLogs.length > 0 && (
            <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-3 max-h-32 overflow-y-auto space-y-1 text-xs font-mono">
              {snap.fissionLogs.map((ev, idx) => (
                <div key={idx} className="flex items-center gap-2">
                  <span className="text-slate-500">[{ev.vnic}]</span>
                  <span className="text-sky-400">{ev.mac}</span>
                  <span className="text-slate-300">{ev.message}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* 校园网多账号槽位管理 */}
        <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <Wifi className="w-4 h-4 text-sky-400" />
              校园网账号槽位池（DPAPI 加密落盘）
            </h2>
            <button
              onClick={() =>
                setAccounts((prev) => [
                  ...prev,
                  { id: `acc-${prev.length + 1}`, username: '', password: '', maxSlots: 2 }
                ])
              }
              className="text-xs px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700"
            >
              + 添加账号
            </button>
          </div>

          <div className="space-y-2.5 max-h-48 overflow-y-auto">
            {accounts.map((acc, idx) => (
              <div key={acc.id} className="grid grid-cols-12 gap-2 items-center">
                <input
                  placeholder="学号"
                  value={acc.username}
                  onChange={(e) =>
                    setAccounts((p) => p.map((x, i) => (i === idx ? { ...x, username: e.target.value } : x)))
                  }
                  className="col-span-4 bg-slate-800 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs"
                />
                <input
                  type="password"
                  placeholder="密码"
                  value={acc.password}
                  onChange={(e) =>
                    setAccounts((p) => p.map((x, i) => (i === idx ? { ...x, password: e.target.value } : x)))
                  }
                  className="col-span-4 bg-slate-800 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs"
                />
                <input
                  type="number"
                  min={1}
                  max={10}
                  title="最大在线设备槽位"
                  value={acc.maxSlots}
                  onChange={(e) =>
                    setAccounts((p) =>
                      p.map((x, i) => (i === idx ? { ...x, maxSlots: Number(e.target.value) } : x))
                    )
                  }
                  className="col-span-2 bg-slate-800 border border-slate-700 rounded-lg px-2 py-1.5 text-xs text-center"
                />
                <button
                  onClick={() => setAccounts((p) => p.filter((_, i) => i !== idx))}
                  className="col-span-2 text-xs text-rose-400 hover:text-rose-300"
                >
                  移除
                </button>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 3. 网卡池实时遥测表格 */}
      <section className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5">
        <h2 className="text-sm font-semibold mb-4">聚合网卡池（SOCKS5 :10800 / HTTP :10801）</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="text-slate-400 border-b border-slate-800">
                <th className="py-2 pr-3">参与</th>
                <th className="py-2 pr-3">网卡</th>
                <th className="py-2 pr-3">类型</th>
                <th className="py-2 pr-3">IPv4 / MAC</th>
                <th className="py-2 pr-3">门户状态</th>
                <th className="py-2 pr-3">权重</th>
                <th className="py-2 pr-3">下行 / 上行</th>
                <th className="py-2">连接数</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {snap.nics.map((nic) => (
                <tr key={nic.ifIndex} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-3">
                    <input
                      type="checkbox"
                      checked={nic.enabled}
                      onChange={(e) => updateNICConfig(nic.ifIndex, e.target.checked, nic.weight)}
                    />
                  </td>
                  <td className="py-2.5 pr-3 font-medium">
                    {nic.alias} <span className="text-slate-500">#{nic.ifIndex}</span>
                  </td>
                  <td className="py-2.5 pr-3">
                    <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-[11px]">
                      {typeLabel[nic.type]}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">
                    <div>{nic.ipv4}</div>
                    <div className="text-[11px] text-slate-500">{nic.mac}</div>
                  </td>
                  <td className="py-2.5 pr-3">
                    <span
                      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] ${
                        nic.authState === 'ONLINE'
                          ? 'bg-emerald-500/15 text-emerald-400'
                          : nic.authState === 'PORTAL_REQUIRED'
                          ? 'bg-amber-500/15 text-amber-400'
                          : 'bg-rose-500/15 text-rose-400'
                      }`}
                    >
                      <span className="w-1.5 h-1.5 rounded-full bg-current" />
                      {nic.authState}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3">
                    <input
                      type="number"
                      min={1}
                      max={10}
                      value={nic.weight}
                      onChange={(e) => updateNICConfig(nic.ifIndex, nic.enabled, Number(e.target.value))}
                      className="w-14 bg-slate-800 border border-slate-700 rounded px-2 py-1 text-center"
                    />
                  </td>
                  <td className="py-2.5 pr-3 font-mono">
                    <span className="text-emerald-400">{formatRate(nic.rxBps)}</span> /{' '}
                    <span className="text-sky-400">{formatRate(nic.txBps)}</span>
                  </td>
                  <td className="py-2.5 font-mono">{nic.activeConns}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* 4. Clash 联动向导弹窗 */}
      {showClashModal && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-3xl w-full p-6 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold">Clash Verge Rev / Mihomo Party 联动向导</h3>
              <button onClick={() => setShowClashModal(false)}>
                <X className="w-5 h-5 text-slate-400" />
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-4 text-xs">
              <label className="inline-flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={routeDirect}
                  onChange={(e) => setRouteDirect(e.target.checked)}
                />
                将 DIRECT 流量也转发至 HydraMux 聚合出口（自动排除局域网与本程序）
              </label>
              <input
                placeholder="校园网网关 IP（可选，如 172.16.1.1）"
                value={portalGw}
                onChange={(e) => setPortalGw(e.target.value)}
                className="bg-slate-800 border border-slate-700 rounded px-2.5 py-1 text-xs w-64"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-xs text-slate-300 font-medium">全局扩展脚本（JavaScript）</span>
                <button
                  onClick={() => copyText('js', scripts.jsOverride)}
                  className="text-xs px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 flex items-center gap-1"
                >
                  {copied === 'js' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied === 'js' ? '已复制' : '复制 JS 脚本'}
                </button>
              </div>
              <pre className="bg-slate-950 border border-slate-800 rounded-xl p-3 text-[11px] font-mono overflow-x-auto max-h-56">
                {scripts.jsOverride}
              </pre>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-xs text-slate-300 font-medium">Mihomo 原始 YAML 片段</span>
                <button
                  onClick={() => copyText('yaml', scripts.yamlSnippet)}
                  className="text-xs px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 flex items-center gap-1"
                >
                  {copied === 'yaml' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied === 'yaml' ? '已复制' : '复制 YAML'}
                </button>
              </div>
              <pre className="bg-slate-950 border border-slate-800 rounded-xl p-3 text-[11px] font-mono overflow-x-auto max-h-40">
                {scripts.yamlSnippet}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* 5. 未填学号密码提醒弹窗 */}
      {showNoCredModal && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-amber-500/40 rounded-2xl max-w-md w-full p-6 space-y-4">
            <h3 className="text-sm font-semibold text-amber-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4" />
              未填写校园网学号与密码
            </h3>
            <p className="text-xs text-slate-300 leading-relaxed">
              您尚未在右侧账号槽位池中填写学号和密码。若当前处于需要校园网网页认证（如深澜 SRun）的环境，新建的虚拟网卡将无法通过认证并会自动回滚。
            </p>
            <p className="text-xs text-slate-400">
              如果您连接的是免认证普通路由器或实验室直通网络，可选择继续尝试。
            </p>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowNoCredModal(false)}
                className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium"
              >
                去填写账号密码
              </button>
              <button
                onClick={() => {
                  setShowNoCredModal(false);
                  executeFission();
                }}
                className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-300"
              >
                无认证网络，继续尝试
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 6. 免责声明与使用条款弹窗 */}
      {showTosModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-lg w-full p-6 space-y-4">
            <h3 className="text-base font-semibold">HydraMux 使用条款与免责声明</h3>
            <div className="text-xs text-slate-300 space-y-2 leading-relaxed max-h-64 overflow-y-auto pr-1">
              <p>1. 本软件仅用于计算机网络研究、多链路聚合测试与个人合法授权的带宽优化场景。</p>
              <p>2. 使用虚拟网卡裂变与门户自动认证功能时，请严格遵守所在学校、单位或网络服务商的使用规范（AUP）及相关法律法规。</p>
              <p>3. 请勿使用超出账号授权范围的并发设备数，因违反网络管理规定导致的账号封禁、限速或断网等后果由使用者自行承担。</p>
              <p>4. 所有校园网凭据均通过 Windows DPAPI 在本地加密保存，本软件不向任何第三方服务器上传用户凭据或流量数据。</p>
            </div>
            <div className="flex justify-end pt-2">
              <button
                onClick={() => {
                  localStorage.setItem('hydramux_tos_accepted', '1');
                  setShowTosModal(false);
                }}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium"
              >
                我已知晓并同意
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
