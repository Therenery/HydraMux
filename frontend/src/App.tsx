import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  HelpCircle,
  Loader2,
  Network,
  Play,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldCheck,
  Square,
  UserCheck,
  X
} from 'lucide-react';
import type { ClashScripts, NICType, PortalAccount, TelemetrySnapshot } from './types';

type TabKey = 'pool' | 'fission' | 'portal' | 'clash' | 'help';

function formatRate(bps: number): string {
  const mbps = (bps * 8) / 1_000_000;
  if (mbps >= 1) return `${mbps.toFixed(1)} Mbps`;
  const kbps = bps / 1024;
  return `${kbps.toFixed(0)} KB/s`;
}

const typeLabel: Record<string, string> = {
  physical_ethernet: '有线网卡',
  hyperv_fission: '虚拟裂变',
  hyper_v_fission: '虚拟裂变',
  wifi: '无线 Wi-Fi',
  usb_tethering: 'USB 共享',
  unknown: '其他网卡'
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
  const [activeTab, setActiveTab] = useState<TabKey>('pool');
  const [snap, setSnap] = useState<TelemetrySnapshot>({
    running: false,
    fissioning: false,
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
  const [fissionBusy, setFissionBusy] = useState(false);
  const [refreshingNics, setRefreshingNics] = useState(false);
  const [envStatus, setEnvStatus] = useState<string>('点击「检测环境」查看 Npcap / Hyper-V 就绪状态');

  const [accounts, setAccounts] = useState<PortalAccount[]>([
    { id: 'acc-1', username: '', password: '', maxSlots: 2 }
  ]);
  const [visiblePwdIds, setVisiblePwdIds] = useState<Record<string, boolean>>({});
  const [routeDirect, setRouteDirect] = useState(true);
  const [portalGw, setPortalGw] = useState('');

  const [showNoCredModal, setShowNoCredModal] = useState(false);
  const [scripts, setScripts] = useState<ClashScripts>({ jsOverride: '', yamlSnippet: '' });
  const [copied, setCopied] = useState<'js' | 'yaml' | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const fissionAdapters = useMemo(
    () =>
      snap.nics.filter(
        (n) => (n.type === 'physical_ethernet' || n.type === 'wifi') && n.enabled !== false
      ),
    [snap.nics]
  );

  const effectiveAdapter = useMemo(() => {
    if (fissionAdapters.length === 0) return '';
    return fissionAdapters.some((n) => n.name === selectedAdapter)
      ? selectedAdapter
      : (fissionAdapters.find((n) => n.type === 'physical_ethernet') ?? fissionAdapters[0]).name;
  }, [fissionAdapters, selectedAdapter]);

  useEffect(() => {
    fetch('/api/accounts')
      .then((r) => (r.ok ? r.json() : []))
      .then((list: PortalAccount[]) => {
        if (Array.isArray(list) && list.length > 0) setAccounts(list);
      })
      .catch(() => {});

    fetch('/api/settings')
      .then((r) => (r.ok ? r.json() : null))
      .then((s) => {
        if (!s) return;
        if (s.mode === 'clash' || s.mode === 'standalone') setMode(s.mode);
        if (typeof s.routeDirect === 'boolean') setRouteDirect(s.routeDirect);
        if (typeof s.portalGatewayIp === 'string') setPortalGw(s.portalGatewayIp);
        if (typeof s.fissionCount === 'number' && s.fissionCount >= 1) setFissionCount(s.fissionCount);
        if (typeof s.allowUnlock === 'boolean') setAllowUnlock(s.allowUnlock);
        if (typeof s.selectedAdapter === 'string' && s.selectedAdapter) setSelectedAdapter(s.selectedAdapter);
      })
      .catch(() => {});
  }, []);

  const persistSettings = (
    patch?: Partial<{
      mode: 'clash' | 'standalone';
      routeDirect: boolean;
      portalGatewayIp: string;
      fissionCount: number;
      allowUnlock: boolean;
      selectedAdapter: string;
    }>
  ) => {
    postJSON('/api/settings', {
      mode: patch?.mode ?? mode,
      routeDirect: patch?.routeDirect ?? routeDirect,
      portalGatewayIp: patch?.portalGatewayIp ?? portalGw,
      fissionCount: patch?.fissionCount ?? fissionCount,
      allowUnlock: patch?.allowUnlock ?? allowUnlock,
      selectedAdapter: patch?.selectedAdapter ?? selectedAdapter
    }).catch(() => {});
  };

  useEffect(() => {
    const poll = async () => {
      try {
        const res = await fetch('/api/telemetry');
        if (!res.ok) return;
        const data: TelemetrySnapshot = await res.json();
        setSnap(data);
        if (!data.fissioning) setFissionBusy(false);
      } catch {
        // ignore transient polling errors
      }
    };
    poll();
    const timer = setInterval(poll, 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (fissionAdapters.length === 0) {
      if (selectedAdapter !== '') setSelectedAdapter('');
      return;
    }
    if (!fissionAdapters.some((n) => n.name === selectedAdapter)) {
      const phys = fissionAdapters.find((n) => n.type === 'physical_ethernet') ?? fissionAdapters[0];
      setSelectedAdapter(phys.name);
    }
  }, [fissionAdapters, selectedAdapter]);

  useEffect(() => {
    if (activeTab !== 'clash') return;
    postJSON<ClashScripts>('/api/clash/scripts', {
      socks5Port: 10800,
      routeDirect,
      portalGatewayIp: portalGw,
      healthInterval: 20
    })
      .then(setScripts)
      .catch((e) => setNotice(String(e)));
  }, [activeTab, routeDirect, portalGw]);

  const toggleMux = async () => {
    try {
      if (snap.running) {
        await postJSON('/api/mux/stop');
      } else {
        persistSettings({ mode });
        await postJSON('/api/mux/start', { mode });
      }
    } catch (e) {
      setNotice(String(e));
    }
  };

  const handleRefreshNics = async () => {
    setRefreshingNics(true);
    try {
      const data = await postJSON<TelemetrySnapshot>('/api/nics/refresh');
      if (data) setSnap(data);
    } catch (e) {
      setNotice(String(e));
    } finally {
      setTimeout(() => setRefreshingNics(false), 300);
    }
  };

  const handleCheckEnv = async () => {
    try {
      const res = await fetch('/api/hyperv/check');
      const data = await res.json();
      setEnvStatus(data.message);
    } catch (e) {
      setNotice(String(e));
    }
  };

  const handleSaveAccounts = async () => {
    try {
      const valid = accounts.filter((a) => a.username.trim() !== '');
      await postJSON('/api/accounts', valid);
      setNotice('校园网账号已加密保存，下次启动会自动记住');
    } catch (e) {
      setNotice(String(e));
    }
  };

  const executeFission = async () => {
    if (!effectiveAdapter || fissionBusy || snap.fissioning) return;
    setFissionBusy(true);
    persistSettings({ selectedAdapter: effectiveAdapter });
    try {
      await postJSON('/api/accounts', accounts.filter((a) => a.username.trim() !== ''));
      await postJSON('/api/hyperv/fission', {
        adapterName: effectiveAdapter,
        count: fissionCount,
        allowUnlock
      });
    } catch (e) {
      setNotice(String(e));
    } finally {
      setFissionBusy(false);
    }
  };

  const handleStartFission = async () => {
    if (!effectiveAdapter || fissionBusy || snap.fissioning) return;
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
      setNotice('已销毁所有裂变虚拟网卡并恢复网络状态');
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

  const copyText = async (kind: 'js' | 'yaml', text: string) => {
    await navigator.clipboard.writeText(text);
    setCopied(kind);
    setTimeout(() => setCopied(null), 1500);
  };

  const isFissionRunning = fissionBusy || snap.fissioning;

  const navItems: { key: TabKey; label: string; icon: React.ReactNode }[] = [
    { key: 'pool', label: '网络聚合', icon: <Network className="w-4 h-4" /> },
    { key: 'fission', label: '虚拟裂变', icon: <Cpu className="w-4 h-4" /> },
    { key: 'portal', label: '校园网认证', icon: <UserCheck className="w-4 h-4" /> },
    { key: 'clash', label: 'Clash 与代理', icon: <ShieldCheck className="w-4 h-4" /> },
    { key: 'help', label: '使用说明', icon: <HelpCircle className="w-4 h-4" /> }
  ];

  return (
    <div
      className="h-screen flex bg-[#141414] text-[#f3f3f3] select-none overflow-hidden"
      style={{ fontFamily: '"Segoe UI Variable", "Segoe UI", "Microsoft YaHei", sans-serif' }}
    >
      {/* Windows 设置风格左侧导航栏 */}
      <aside className="w-56 shrink-0 bg-[#1a1a1a] border-r border-white/[0.07] flex flex-col p-3">
        <div className="flex items-center gap-3 px-2 py-2.5 mb-3">
          <img src="/logo.svg" alt="HydraMux" className="w-8 h-8 object-contain" />
          <div className="min-w-0">
            <div className="text-[14px] font-semibold text-white leading-tight">HydraMux</div>
            <div className="text-[11px] text-[#8d8d8d] truncate">带宽叠加与虚拟裂变</div>
          </div>
        </div>

        <nav className="space-y-1 flex-1">
          {navItems.map((item) => {
            const active = activeTab === item.key;
            return (
              <button
                key={item.key}
                onClick={() => setActiveTab(item.key)}
                className={`w-full flex items-center gap-3 px-3 py-2 rounded-md text-[13px] relative transition ${
                  active
                    ? 'bg-white/[0.07] text-white font-medium'
                    : 'text-[#b8b8b8] hover:bg-white/[0.04] hover:text-white'
                }`}
              >
                {active && (
                  <span className="absolute left-0 top-2 bottom-2 w-[3px] rounded-full bg-[#4cc2ff]" />
                )}
                <span className={active ? 'text-[#4cc2ff]' : 'text-[#9e9e9e]'}>{item.icon}</span>
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* 侧边栏底部快捷状态卡 */}
        <div className="bg-[#222222] border border-white/[0.06] rounded-lg p-3 space-y-2.5">
          <div className="flex items-center justify-between text-xs">
            <span className="text-[#9e9e9e]">引擎状态</span>
            <span className={snap.running ? 'text-[#6ccb5f] font-medium' : 'text-[#9e9e9e]'}>
              {snap.running ? '运行中' : '未启动'}
            </span>
          </div>
          <button
            onClick={toggleMux}
            className={`w-full py-1.5 rounded-md text-xs font-medium flex items-center justify-center gap-1.5 transition ${
              snap.running
                ? 'bg-[#c42b1c] hover:bg-[#d13438] text-white'
                : 'bg-[#0078d4] hover:bg-[#1084d9] text-white'
            }`}
          >
            {snap.running ? <Square className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            {snap.running ? '停止聚合' : '启动聚合'}
          </button>
        </div>
      </aside>

      {/* 右侧主内容区 */}
      <main className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* 顶部实时遥测条 */}
        <header className="h-14 shrink-0 border-b border-white/[0.07] bg-[#181818] px-6 flex items-center justify-between">
          <h2 className="text-[16px] font-semibold text-white">
            {navItems.find((n) => n.key === activeTab)?.label}
          </h2>
          <div className="flex items-center gap-5 text-xs">
            <div className="flex items-center gap-1.5">
              <ArrowDown className="w-3.5 h-3.5 text-[#4cc2ff]" />
              <span className="text-[#9e9e9e]">下载</span>
              <span className="font-mono font-semibold">{formatRate(snap.totalRxBps)}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <ArrowUp className="w-3.5 h-3.5 text-[#6ccb5f]" />
              <span className="text-[#9e9e9e]">上传</span>
              <span className="font-mono font-semibold">{formatRate(snap.totalTxBps)}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-[#fce100]" />
              <span className="text-[#9e9e9e]">连接</span>
              <span className="font-mono font-semibold">{snap.totalActiveConn}</span>
            </div>
          </div>
        </header>

        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {notice && (
            <div className="flex items-center justify-between bg-[#2b220d] border border-[#fce100]/30 text-[#fce100] px-4 py-2 rounded-lg text-xs">
              <span>{notice}</span>
              <button onClick={() => setNotice(null)}>
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {snap.conflicts.hasConflict && activeTab === 'pool' && (
            <div className="flex items-center gap-2 bg-[#162738] border border-[#4cc2ff]/30 text-[#b8e5ff] px-4 py-2 rounded-lg text-xs">
              <AlertTriangle className="w-4 h-4 text-[#4cc2ff] shrink-0" />
              <span>
                检测到代理/TUN 组件（{snap.conflicts.processes.join(', ')}{' '}
                {snap.conflicts.tunInterfaces.join(', ')}）。请保持「Clash 联动模式」并在「Clash 与代理」页复制扩展脚本。
              </span>
            </div>
          )}

          {/* 分页 1：网络聚合 */}
          {activeTab === 'pool' && (
            <section className="bg-[#1f1f1f] border border-white/[0.08] rounded-xl p-5 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-semibold text-white">可用网卡列表</h3>
                  <p className="text-xs text-[#9e9e9e] mt-0.5 font-mono">
                    SOCKS5 127.0.0.1:10800 · HTTP 127.0.0.1:10801（每 3 秒自动同步插拔）
                  </p>
                </div>
                <button
                  onClick={handleRefreshNics}
                  className="px-3 py-1.5 rounded-md bg-[#2b2b2b] hover:bg-[#353535] border border-white/[0.08] text-xs flex items-center gap-1.5 transition"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${refreshingNics ? 'animate-spin' : ''}`} />
                  刷新网卡
                </button>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="text-[#9e9e9e] border-b border-white/[0.08]">
                      <th className="py-2 pr-3 font-medium">启用</th>
                      <th className="py-2 pr-3 font-medium">接口名称</th>
                      <th className="py-2 pr-3 font-medium">类型</th>
                      <th className="py-2 pr-3 font-medium">IPv4 / MAC</th>
                      <th className="py-2 pr-3 font-medium">状态</th>
                      <th className="py-2 pr-3 font-medium">权重</th>
                      <th className="py-2 pr-3 font-medium">下行 / 上行</th>
                      <th className="py-2 font-medium">连接</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.05]">
                    {snap.nics.map((nic) => (
                      <tr key={nic.ifIndex} className="hover:bg-white/[0.03]">
                        <td className="py-2.5 pr-3">
                          <input
                            type="checkbox"
                            checked={nic.enabled}
                            className="accent-[#0078d4] w-3.5 h-3.5"
                            onChange={(e) => updateNICConfig(nic.ifIndex, e.target.checked, nic.weight)}
                          />
                        </td>
                        <td className="py-2.5 pr-3 font-medium text-white">
                          {nic.alias} <span className="text-[#787878] font-normal">#{nic.ifIndex}</span>
                        </td>
                        <td className="py-2.5 pr-3">
                          <span className="px-2 py-0.5 rounded bg-[#2b2b2b] border border-white/[0.08] text-[11px] text-[#e0e0e0]">
                            {typeLabel[nic.type as NICType] ?? '虚拟网卡'}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[#d0d0d0]">
                          <div>{nic.ipv4}</div>
                          <div className="text-[11px] text-[#787878]">{nic.mac || '-'}</div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <span
                            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] ${
                              nic.authState === 'ONLINE'
                                ? 'bg-[#0f5132]/40 text-[#75b798]'
                                : nic.authState === 'PORTAL_REQUIRED'
                                ? 'bg-[#4d3800]/50 text-[#fce100]'
                                : 'bg-[#58151c]/50 text-[#f1aeb5]'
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
                            onChange={(e) =>
                              updateNICConfig(nic.ifIndex, nic.enabled, Number(e.target.value))
                            }
                            className="w-14 bg-[#2b2b2b] border border-white/[0.08] rounded px-2 py-1 text-center text-xs outline-none"
                          />
                        </td>
                        <td className="py-2.5 pr-3 font-mono">
                          <span className="text-[#4cc2ff]">{formatRate(nic.rxBps)}</span>
                          <span className="text-[#666] mx-1">/</span>
                          <span className="text-[#6ccb5f]">{formatRate(nic.txBps)}</span>
                        </td>
                        <td className="py-2.5 font-mono text-[#d0d0d0]">{nic.activeConns}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* 分页 2：虚拟裂变 */}
          {activeTab === 'fission' && (
            <section className="bg-[#1f1f1f] border border-white/[0.08] rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 bg-[#181818] border border-white/[0.06] rounded-lg px-3.5 py-2.5 text-xs">
                <span className="text-[#b8b8b8]">
                  {envStatus}{' '}
                  {envStatus.includes('https://npcap.com') && (
                    <a
                      href="https://npcap.com"
                      target="_blank"
                      rel="noreferrer"
                      className="text-[#4cc2ff] underline ml-1"
                    >
                      下载 Npcap
                    </a>
                  )}
                </span>
                <button
                  onClick={handleCheckEnv}
                  className="px-2.5 py-1 rounded bg-[#2b2b2b] hover:bg-[#353535] border border-white/[0.08] text-xs"
                >
                  检测环境
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="block text-xs text-[#9e9e9e]">
                      目标物理网卡（有线直通 / Wi-Fi Proxy-MAC）
                    </label>
                    <button
                      onClick={handleRefreshNics}
                      disabled={refreshingNics || isFissionRunning}
                      className="text-[11px] text-[#60cdff] hover:text-[#99e0ff] disabled:opacity-40 inline-flex items-center gap-1"
                    >
                      <RefreshCw className={`w-3 h-3 ${refreshingNics ? 'animate-spin' : ''}`} />
                      刷新网卡
                    </button>
                  </div>
                  {fissionAdapters.length > 0 ? (
                    <select
                      value={effectiveAdapter}
                      disabled={isFissionRunning}
                      onChange={(e) => {
                        setSelectedAdapter(e.target.value);
                        persistSettings({ selectedAdapter: e.target.value });
                      }}
                      className="w-full bg-[#2b2b2b] border border-white/[0.08] rounded-md px-3 py-2 text-xs outline-none"
                    >
                      {fissionAdapters.map((n) => (
                        <option key={n.ifIndex} value={n.name}>
                          {n.alias} ({n.ipv4}) {n.type === 'wifi' ? '[Wi-Fi Proxy-MAC]' : '[有线直通]'}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <div className="bg-[#2b220d]/60 border border-[#fce100]/25 rounded-md px-3 py-2 text-xs text-[#f0d878]">
                      未检测到可用的物理网卡，请点击「网络聚合 → 刷新网卡」。
                    </div>
                  )}
                </div>

                <div>
                  <label className="block text-xs text-[#9e9e9e] mb-1.5">
                    裂变数量：{fissionCount} 张（每张独立取址并认证）
                  </label>
                  <input
                    type="range"
                    min={1}
                    max={allowUnlock ? 8 : 4}
                    disabled={isFissionRunning}
                    value={fissionCount}
                    onChange={(e) => {
                      const c = Number(e.target.value);
                      setFissionCount(c);
                      persistSettings({ fissionCount: c });
                    }}
                    className="w-full accent-[#0078d4] mt-1"
                  />
                  <label className="inline-flex items-center gap-1.5 text-[11px] text-[#9e9e9e] mt-1">
                    <input
                      type="checkbox"
                      disabled={isFissionRunning}
                      checked={allowUnlock}
                      onChange={(e) => {
                        setAllowUnlock(e.target.checked);
                        persistSettings({ allowUnlock: e.target.checked });
                      }}
                    />
                    解锁上限至 8 张
                  </label>
                </div>
              </div>

              <div className="flex items-center gap-2.5">
                <button
                  onClick={handleStartFission}
                  disabled={isFissionRunning || fissionAdapters.length === 0}
                  className="px-4 py-2 rounded-md bg-[#0078d4] hover:bg-[#1084d9] disabled:bg-[#2b2b2b] disabled:text-[#787878] disabled:cursor-not-allowed text-xs font-medium flex items-center gap-1.5 transition"
                >
                  {isFissionRunning && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  {isFissionRunning ? '正在创建与认证...' : '渐进创建并自动认证'}
                </button>
                <button
                  onClick={handleRollback}
                  disabled={isFissionRunning}
                  className="px-3.5 py-2 rounded-md bg-[#2b2b2b] hover:bg-[#3a2525] disabled:opacity-50 border border-white/[0.08] text-xs flex items-center gap-1.5 transition"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  一键销毁还原
                </button>
              </div>

              {snap.fissionLogs.length > 0 && (
                <div className="bg-[#141414] border border-white/[0.06] rounded-lg p-3 max-h-56 overflow-y-auto space-y-1 text-xs font-mono">
                  {snap.fissionLogs.map((ev, idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <span className="text-[#787878]">[{ev.vnic}]</span>
                      <span className="text-[#4cc2ff]">{ev.mac}</span>
                      <span className="text-[#d4d4d4]">{ev.message}</span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {/* 分页 3：校园网认证 */}
          {activeTab === 'portal' && (
            <section className="bg-[#1f1f1f] border border-white/[0.08] rounded-xl p-5 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-semibold text-white">校园网账号与槽位池</h3>
                  <p className="text-xs text-[#9e9e9e] mt-0.5">
                    使用 Windows DPAPI 本地加密保存，下次打开自动加载
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() =>
                      setAccounts((prev) => [
                        ...prev,
                        { id: `acc-${prev.length + 1}`, username: '', password: '', maxSlots: 2 }
                      ])
                    }
                    className="text-xs px-3 py-1.5 rounded-md bg-[#2b2b2b] hover:bg-[#353535] border border-white/[0.08]"
                  >
                    + 添加账号
                  </button>
                  <button
                    onClick={handleSaveAccounts}
                    className="text-xs px-3.5 py-1.5 rounded-md bg-[#0078d4] hover:bg-[#1084d9] text-white flex items-center gap-1.5"
                  >
                    <Save className="w-3.5 h-3.5" />
                    保存账号
                  </button>
                </div>
              </div>

              <div className="space-y-2.5">
                {accounts.map((acc, idx) => {
                  const showPwd = !!visiblePwdIds[acc.id];
                  return (
                    <div key={acc.id} className="grid grid-cols-12 gap-2 items-center">
                      <input
                        placeholder="学号 / 账号"
                        value={acc.username}
                        onChange={(e) =>
                          setAccounts((p) =>
                            p.map((x, i) => (i === idx ? { ...x, username: e.target.value } : x))
                          )
                        }
                        className="col-span-4 bg-[#2b2b2b] border border-white/[0.08] rounded-md px-3 py-2 text-xs outline-none"
                      />
                      <div className="col-span-4 relative flex items-center">
                        <input
                          type={showPwd ? 'text' : 'password'}
                          placeholder="密码"
                          value={acc.password}
                          onChange={(e) =>
                            setAccounts((p) =>
                              p.map((x, i) => (i === idx ? { ...x, password: e.target.value } : x))
                            )
                          }
                          className="w-full bg-[#2b2b2b] border border-white/[0.08] rounded-md pl-3 pr-8 py-2 text-xs outline-none"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            setVisiblePwdIds((prev) => ({ ...prev, [acc.id]: !prev[acc.id] }))
                          }
                          title={showPwd ? '隐藏密码' : '显示密码'}
                          className="absolute right-2 text-[#9e9e9e] hover:text-white"
                        >
                          {showPwd ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                        </button>
                      </div>
                      <input
                        type="number"
                        min={1}
                        max={10}
                        title="最大在线设备数"
                        value={acc.maxSlots}
                        onChange={(e) =>
                          setAccounts((p) =>
                            p.map((x, i) => (i === idx ? { ...x, maxSlots: Number(e.target.value) } : x))
                          )
                        }
                        className="col-span-2 bg-[#2b2b2b] border border-white/[0.08] rounded-md px-2 py-2 text-xs text-center outline-none"
                      />
                      <button
                        onClick={() => setAccounts((p) => p.filter((_, i) => i !== idx))}
                        className="col-span-2 text-xs text-[#f1aeb5] hover:underline"
                      >
                        移除
                      </button>
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {/* 分页 4：Clash 与代理 */}
          {activeTab === 'clash' && (
            <section className="bg-[#1f1f1f] border border-white/[0.08] rounded-xl p-5 space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs text-[#9e9e9e] mb-1.5">代理运行模式</label>
                  <select
                    value={mode}
                    disabled={snap.running}
                    onChange={(e) => {
                      const m = e.target.value as 'clash' | 'standalone';
                      setMode(m);
                      persistSettings({ mode: m });
                    }}
                    className="w-full bg-[#2b2b2b] border border-white/[0.08] rounded-md px-3 py-2 text-xs outline-none"
                  >
                    <option value="clash">Clash 联动模式（不改系统代理，推荐）</option>
                    <option value="standalone">接管系统代理（无 Clash 时使用）</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-[#9e9e9e] mb-1.5">校园网网关 IP（可选，防回环）</label>
                  <input
                    placeholder="如 172.16.1.1"
                    value={portalGw}
                    onChange={(e) => {
                      setPortalGw(e.target.value);
                      persistSettings({ portalGatewayIp: e.target.value });
                    }}
                    className="w-full bg-[#2b2b2b] border border-white/[0.08] rounded-md px-3 py-2 text-xs outline-none"
                  />
                </div>
              </div>

              <label className="inline-flex items-center gap-2 text-xs text-[#d0d0d0]">
                <input
                  type="checkbox"
                  checked={routeDirect}
                  onChange={(e) => {
                    setRouteDirect(e.target.checked);
                    persistSettings({ routeDirect: e.target.checked });
                  }}
                />
                将 DIRECT 流量也转发至 HydraMux 聚合出口（自动排除局域网与本程序）
              </label>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs text-[#d0d0d0] font-medium">
                    Clash Verge Rev / Mihomo Party 全局扩展脚本（JavaScript）
                  </span>
                  <button
                    onClick={() => copyText('js', scripts.jsOverride)}
                    className="text-xs px-2.5 py-1 rounded bg-[#0078d4] hover:bg-[#1084d9] flex items-center gap-1"
                  >
                    {copied === 'js' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copied === 'js' ? '已复制' : '复制 JS 脚本'}
                  </button>
                </div>
                <pre className="bg-[#141414] border border-white/[0.06] rounded-lg p-3 text-[11px] font-mono overflow-x-auto max-h-52">
                  {scripts.jsOverride}
                </pre>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs text-[#d0d0d0] font-medium">Mihomo 原始 YAML 片段</span>
                  <button
                    onClick={() => copyText('yaml', scripts.yamlSnippet)}
                    className="text-xs px-2.5 py-1 rounded bg-[#2b2b2b] hover:bg-[#353535] border border-white/[0.08] flex items-center gap-1"
                  >
                    {copied === 'yaml' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copied === 'yaml' ? '已复制' : '复制 YAML'}
                  </button>
                </div>
                <pre className="bg-[#141414] border border-white/[0.06] rounded-lg p-3 text-[11px] font-mono overflow-x-auto max-h-40">
                  {scripts.yamlSnippet}
                </pre>
              </div>
            </section>
          )}

          {/* 分页 5：使用说明 */}
          {activeTab === 'help' && (
            <section className="bg-[#1f1f1f] border border-white/[0.08] rounded-xl p-5 space-y-4 text-xs text-[#d0d0d0] leading-relaxed">
              <div>
                <h3 className="text-sm font-semibold text-white mb-1">1. 它能解决什么问题？</h3>
                <p className="text-[#b0b0b0]">
                  部分校园网对单个 IP/MAC 施加软件级百兆限速，但墙口网线本身支持千兆。HydraMux 可在单根物理网线上裂变出多张虚拟网卡分别认证，并将有线、Wi-Fi 与手机 USB 网络叠加聚合。
                </p>
              </div>
              <div>
                <h3 className="text-sm font-semibold text-white mb-1">2. 三步上手</h3>
                <ul className="list-disc pl-4 space-y-1 text-[#b0b0b0]">
                  <li>在「校园网认证」页填入账号密码并保存。</li>
                  <li>在「虚拟裂变」页选择物理网卡，点击「渐进创建并自动认证」（需安装 Npcap）。</li>
                  <li>在左下角点击「启动聚合」；若电脑开了 Clash，在「Clash 与代理」页复制 JS 扩展脚本到 Clash 即可。</li>
                </ul>
              </div>
              <div>
                <h3 className="text-sm font-semibold text-white mb-1">3. 无线网（WLAN）Proxy-MAC 模式说明</h3>
                <p className="text-[#b0b0b0]">
                  选择 WLAN 时，HydraMux 会启用与 VMware 桥接相同的 Proxy-MAC 模式。若校园网无线 DHCP 支持同 MAC 携带不同 Client-ID 分配多个独立 IP 即可正常裂变认证；若学校 AP 严格限制单 MAC 单 IP，则需使用有线网口裂变或直接叠加 WLAN + 手机 USB。
                </p>
              </div>
            </section>
          )}
        </div>
      </main>

      {/* 未填学号密码提醒弹窗 */}
      {showNoCredModal && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="bg-[#1f1f1f] border border-[#fce100]/40 rounded-xl max-w-md w-full p-6 space-y-4 shadow-2xl">
            <h3 className="text-sm font-semibold text-[#fce100] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4" />
              未填写校园网学号与密码
            </h3>
            <p className="text-xs text-[#d0d0d0] leading-relaxed">
              您尚未在「校园网认证」页填写学号和密码。若当前处于需要网页认证的校园网环境，新建虚拟网卡将无法通过认证并自动回滚。
            </p>
            <div className="flex justify-end gap-2 pt-1">
              <button
                onClick={() => {
                  setShowNoCredModal(false);
                  setActiveTab('portal');
                }}
                className="px-3.5 py-1.5 rounded-md bg-[#0078d4] hover:bg-[#1084d9] text-xs font-medium"
              >
                去填写账号密码
              </button>
              <button
                onClick={() => {
                  setShowNoCredModal(false);
                  executeFission();
                }}
                className="px-3.5 py-1.5 rounded-md bg-[#2b2b2b] hover:bg-[#353535] border border-white/[0.08] text-xs text-[#d0d0d0]"
              >
                无认证网络，继续尝试
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
