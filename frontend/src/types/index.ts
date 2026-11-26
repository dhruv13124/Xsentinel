// ==============================
// Flow / network metadata
// ==============================

export interface FlowMeta {
  flow_uid?: string | number;

  src_ip?: string | null;
  dst_ip?: string | null;

  src_port?: number | null;
  dst_port?: number | null;

  protocol?: number | null;

  timestamp?: string | null;

  duration_seconds?: number | null;

  forward_packets?: number | null;
  backward_packets?: number | null;
  total_packets?: number | null;

  completion_reason?: string | null;
}


// ==============================
// Stage predictions
// ==============================

export interface Stage1Prediction {
  label: string;

  class_id: number;

  malicious_confidence: number;
}


export interface Stage2Prediction {
  label: string;

  class_id: number;

  confidence: number;
}


// ==============================
// Risk / response
// ==============================

export interface FlowRisk {
  predicted_class?: string;

  stage1_confidence?: number;

  stage2_confidence?: number | null;

  attack_severity?: number;

  risk_score?: number;

  risk_level?: string;

  recommended_action?: string;
}


export interface FlowResponse {
  mode?: string;

  action?: string;

  priority?: string;

  containment_recommended?: boolean;

  status?: string;

  description?: string;

  timestamp_utc?: string;
}


// ==============================
// Temporary containment record
// ==============================

export interface TemporaryContainmentBlock {
  block_id?: string;

  ip_address?: string;

  attack_label?: string;

  risk_score?: number;

  risk_level?: string;

  reason?: string;

  created_at?: string;

  expires_at?: string;

  status?: string;

  mode?: string;

  released_at?: string | null;

  release_reason?: string | null;
}


// ==============================
// PF firewall dry-run plan
// ==============================

export interface FirewallPlan {
  action?:
    | "BLOCK"
    | "RELEASE"
    | string;

  target_ip?: string | null;

  duration_seconds?: number;

  created_at?: string;

  expires_at?: string;

  adapter_mode?:
    | "DRY_RUN"
    | string;

  anchor_name?: string;

  table_name?: string;

  master_switch_enabled?: boolean;

  execution_allowed?: boolean;

  executed?: boolean;

  blocked?: boolean;

  reason?: string;
}


// ==============================
// Containment safety
// ==============================

export interface FlowContainment {
  // --------------------------------
  // Response policy
  // --------------------------------

  // Did the response policy recommend
  // containment for this detection?
  recommended?: boolean;


  // --------------------------------
  // Safety decision
  // --------------------------------

  // True only when every containment
  // safety check has passed.
  eligible?: boolean;

  // Human-readable explanation of why
  // containment was allowed or denied.
  reason?: string;


  // --------------------------------
  // Endpoint identity
  // --------------------------------

  // Remote IP evaluated by the
  // containment safety layer.
  source_ip?: string | null;

  // Final IP that would be supplied to
  // the firewall adapter.
  target_ip?: string | null;

  // Whether the local/remote endpoint
  // identity could be safely resolved.
  endpoint_resolved?: boolean;

  // Direction relative to this machine.
  connection_direction?:
    | "INBOUND"
    | "OUTBOUND"
    | "LOCAL"
    | "UNRESOLVED"
    | string;


  // --------------------------------
  // Risk information
  // --------------------------------

  risk_score?: number;

  risk_level?: string;


  // --------------------------------
  // Network protection
  // --------------------------------

  // Indicates that gateway/DNS/local
  // infrastructure protection is active.
  network_protection_enabled?: boolean;

  // Number of currently protected
  // infrastructure addresses.
  protected_ip_count?: number;


  // --------------------------------
  // Temporary containment simulation
  // --------------------------------

  // True when a temporary simulation
  // record was created.
  simulated_block_created?: boolean;

  // True when the IP already had an
  // active simulation record.
  simulated_block_duplicate?: boolean;

  simulated_block?:
    | TemporaryContainmentBlock
    | null;


  // --------------------------------
  // PF firewall planning
  // --------------------------------

  // Proposed PF action.
  //
  // This is NOT proof that the operating
  // system firewall executed the action.
  firewall_plan?:
    | FirewallPlan
    | null;

  firewall_adapter_mode?: string;

  firewall_master_switch?: boolean;

  firewall_execution_allowed?: boolean;


  // --------------------------------
  // Overall containment state
  // --------------------------------

  // Currently expected to be SIMULATION.
  mode?: string;

  // Application-level blocking state.
  blocking_enabled?: boolean;

  // Real firewall enforcement state.
  firewall_enabled?: boolean;

  // True only if the firewall adapter
  // actually executed an OS operation.
  firewall_executed?: boolean;

  // True only when an actual OS-level
  // firewall block has been confirmed.
  blocked?: boolean;
}


// ==============================
// XAI payload
// ==============================

export interface FlowExplanation {
  stage1?: unknown;

  stage2?: unknown;
}


// ==============================
// Live / held-out replay flow
// ==============================

export interface StreamFlow {
  type: string;

  // --------------------------------
  // Traffic source
  // --------------------------------

  traffic_source?:
    | "LIVE_NETWORK"
    | "HELD_OUT_REPLAY"
    | string;

  interface?: string;


  // --------------------------------
  // Flow identity
  // --------------------------------

  flow_uid:
    | string
    | number;


  // --------------------------------
  // Ground truth
  // --------------------------------

  // Held-out replay contains ground truth.
  // Genuine live traffic does not.
  true_label:
    | string
    | null;


  // --------------------------------
  // Final prediction
  // --------------------------------

  predicted_label: string;

  correct:
    | boolean
    | null;

  confidence: number;

  p_malicious?: number;

  p_class?: number | null;


  // --------------------------------
  // Stage predictions
  // --------------------------------

  stage1?: Stage1Prediction;

  stage2?:
    | Stage2Prediction
    | null;


  // --------------------------------
  // Risk
  // --------------------------------

  risk_score:
    | number
    | null;

  risk_level:
    | string
    | null;

  risk?: FlowRisk;


  // --------------------------------
  // Response
  // --------------------------------

  response?: FlowResponse;


  // --------------------------------
  // XAI
  // --------------------------------

  explanation?:
    | FlowExplanation
    | null;


  // --------------------------------
  // Model features
  // --------------------------------

  features?: Record<
    string,
    number
  >;


  // --------------------------------
  // Network metadata
  // --------------------------------

  meta: FlowMeta;


  // --------------------------------
  // Containment
  // --------------------------------

  containment?: FlowContainment;
}


// ==============================
// Prediction response
// ==============================

export interface PredictResponse {
  predicted_label: string;

  confidence: number;

  risk_score:
    | number
    | null;

  risk_level:
    | string
    | null;

  stage1_malicious_prob: number;

  p_malicious?: number;

  p_class?: number | null;

  stage1?: Stage1Prediction;

  stage2?:
    | Stage2Prediction
    | null;
}


// ==============================
// Security incident
// ==============================

export interface Incident {
  id: number;

  flow_uid:
    | string
    | number;

  attack_type: string;

  severity?:
    | number
    | null;

  risk_score: number;

  status: string;

  created_at: string;
}


// ==============================
// Evaluation metrics
// ==============================

export interface OverallMetrics {
  accuracy: number;

  precision_macro: number;

  recall_macro: number;

  f1_macro: number;

  precision_weighted?: number;

  recall_weighted?: number;

  f1_weighted?: number;
}


export interface Stage1Metrics {
  accuracy: number;

  precision: number;

  recall: number;

  f1: number;
}


export interface Stage2OracleMetrics {
  n_malicious: number;

  f1_macro: number;

  per_class?: Record<
    string,
    unknown
  >;
}


export interface SelectedModel {
  stage1: string;

  stage2: string;

  pipeline: string;

  selection_split: string;

  selection_metric: string;

  validation_f1_macro: number;

  test_used_for_selection: boolean;
}


export interface TestMetrics {
  evaluation_type: string;

  selected_model?: SelectedModel;

  n_test: number;

  n_features: number;

  overall: OverallMetrics;

  stage1_binary?: Stage1Metrics;

  stage2_oracle?: Stage2OracleMetrics;

  per_class?: Record<
    string,
    unknown
  >;

  confusion_matrix?: {
    labels: string[];

    matrix: number[][];
  };
}


export interface MetricsPayload {
  validation?: Record<
    string,
    unknown
  >;

  selected?: SelectedModel;

  test?: TestMetrics;
}