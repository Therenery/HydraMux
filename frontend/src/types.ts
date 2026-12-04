export type NICType =
  | 'physical_ethernet'
  | 'hyperv_fission'
  | 'wifi'
  | 'usb_tethering'
  | 'unknown';

export type AuthState = 'UNKNOWN' | 'ONLINE' | 'PORTAL_REQUIRED' | 'OFFLINE';

export interface NICTelemetryRow {
  ifIndex: number;
  name: string;
  alias: string;
  type: NICType;
  mac: string;
  ipv4: string;
  metric: number;
  enabled: boolean;
  weight: number;
  authState: AuthState;
  activeConns: number;
  rxBps: number;
  txBps: number;
  latencyMs: number;
}

export interface ConflictReport {
  processes: string[];
  tunInterfaces: string[];
  hasClash: boolean;
  hasConflict: boolean;
}

export interface FissionStepEvent {
  step: number;
  vnic: string;
  mac: string;
  ipv4?: string;
  status: string;
  message: string;
}

export interface TelemetrySnapshot {
  running: boolean;
  fissioning: boolean;
  mode: 'clash' | 'standalone';
  totalRxBps: number;
  totalTxBps: number;
  totalActiveConn: number;
  nics: NICTelemetryRow[];
  conflicts: ConflictReport;
  fissionLogs: FissionStepEvent[];
}

export interface PortalAccount {
  id: string;
  username: string;
  password: string;
  maxSlots: number;
}

export interface ClashScripts {
  jsOverride: string;
  yamlSnippet: string;
}
