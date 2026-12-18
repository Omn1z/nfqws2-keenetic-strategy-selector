export interface ARPBlockSegment {
  id: string;
  name: string;
  address: string;
  members: string[];
  ssids: string[];
  enabled: boolean;
  active?: boolean;
  peer_isolation?: boolean;
  up: boolean;
  eligible: boolean;
  reason: string;
  home: boolean;
}

export interface ARPBlockView {
  platform: string;
  supported: boolean;
  reason: string;
  revision: string;
  segments: ARPBlockSegment[];
  checked_at: number;
}

export interface IsolationRequest {
  segment: string;
  enabled: boolean;
  revision: string;
}
