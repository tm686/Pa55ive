// Pa55ive – Shared TypeScript types

export interface TrafficEntry {
  id:               string
  timestamp?:       string
  host:             string
  method:           string
  url:              string
  path:             string
  status:           number
  content_type:     string
  request_headers:  Record<string, string>
  response_headers: Record<string, string>
  request_body:     string
  response_body?:   string
}

export interface Finding {
  id:             string
  traffic_id:     string
  attack:         string
  confidence:     'high' | 'medium' | 'low'
  reason:         string
  details:        Record<string, unknown>
  false_positive: boolean
  host?:          string
  url?:           string
}

export interface ScanRequest {
  id:               string
  traffic_id:       string
  module:           string          // 'sqli' | 'sqli-t3' | 'param_miner'
  method:           string
  url:              string
  param:            string
  payload:          string
  status:           number | null
  response_ms:      number | null
  response_snippet: string
  timestamp:        string
}

export interface QueueItem {
  host:    string
  port:    number
  https:   boolean
  method:  string
  url:     string
  path:    string
  headers: Record<string, string>
  body:    string
}

export interface SQLiResult {
  id:           string
  traffic_id:   string
  tier:         1 | 2 | 3
  param:        string
  payload:      string | null
  db_type:      string | null
  status:       number | null
  confidence:   'high' | 'medium' | 'low'
  response_ms:  number | null
}

export interface DOMFinding {
  id:          string
  traffic_id:  string
  kind:        'source' | 'sink' | 'postmessage_handler'
  name:        string
  attack:      string
  confidence:  'high' | 'medium' | 'low'
  source_url:  string
  line:        number
  snippet:     string
}

export interface ParamResult {
  id:                string
  traffic_id:        string
  kind:              'param' | 'header'
  name:              string
  method:            string
  url:               string
  baseline_status:   number
  candidate_status:  number
  baseline_length:   number
  candidate_length:  number
  confidence:        'high' | 'medium' | 'low'
}

export interface AIResult {
  id:          string
  traffic_id:  string
  model:       string
  analysis:    string
  done:        boolean
}

export interface JSFinding {
  id:                    string
  traffic_id:            string
  type:                  'source' | 'sink' | 'secret' | 'network' | 'auth' | 'library' | 'endpoint' | 'obfuscation' | string
  name:                  string
  attack:                string
  description:           string
  confidence:            'high' | 'medium' | 'low'
  score:                 number
  likely_false_positive: boolean
  source_url:            string
  line:                  number
  snippet:               string
  source:                'python' | 'jsanalyziz'
  match?:                string      // exact regex match for inline highlight (sources, sinks)
  tainted?:              boolean
  preview?:              string
  endpoint?:             string
  method?:               string      // HTTP method for endpoint-type findings
  has_auth?:             boolean     // whether auth header detected nearby
  sensitive?:            boolean     // path matches sensitive keywords
  version?:              string
  raw?:                  Record<string, unknown>
}

export interface BlindProbe {
  id:            string
  traffic_id:    string
  param:         string
  location:      'url' | 'body'
  payload:       string
  sleep_seconds: number
  baseline_ms:   number
  probe_ms:      number
  time_diff_ms:  number
  suspected:     boolean
  orig_status:   number | null
  probe_status:  number | null
  orig_size:     number
  probe_size:    number
  size_diff:     number
  orig_request:  string
  probe_request: string
  orig_response: string
  probe_response:string
  timestamp:     string
}

export interface StackHit {
  tech:       string
  category:   string   // server | language | framework | cms | db | waf | cdn | js_lib | api | cloud
  confidence: 'high' | 'medium'
  evidence:   string
}

export interface AttackRec {
  attack:   string
  why:      string
  priority: 'high' | 'medium' | 'low'
  sample:   string
}

export interface HostStack {
  hits: StackHit[]
  recs: AttackRec[]
}

export interface ModuleMap {
  logger:      boolean
  rule_engine: boolean
  sqli:        boolean
  sqli_tier3:  boolean
  js_analysis: boolean
  param_miner: boolean
  ai:          boolean
}

export interface HealthResponse {
  status:      string
  traffic:     number
  findings:    number
  connections: number
  modules:     ModuleMap
  scope:       string[]
}

export interface HarvestedEndpoint {
  id:            string
  method:        string
  host:          string
  path:          string
  tags:          string[]
  count:         number
  last_seen:     string
  introspection?: boolean
  alt_versions?: string[]
}

export interface MethodSwitchResult {
  method:       string
  status:       number | null
  response_ms:  number | null
  size:         number
  body_snippet: string
  interesting:  boolean
}

export interface AttackTestResult {
  id:               string
  traffic_id:       string
  finding_id:       string
  module:           string
  method:           string
  url:              string
  param:            string
  payload:          string
  probe_type:       'xss' | 'ssti' | 'sqli' | 'cors' | 'ssrf' | 'open_redirect' | 'generic' | 'baseline'
  status:           number | null
  response_ms:      number
  response_size:    number
  response_snippet: string
  hit:              boolean
  timestamp:        string
}

export interface ReflectedParam {
  param:            string
  location:         'url_param' | 'body_param' | 'json_field' | 'header' | 'cookie'
  original_value:   string
  canary:           string
  reflected:        boolean
  context:          'html_body' | 'js_context' | 'attribute' | 'url_attribute' | 'not_reflected'
  redirect_chain:   string[]
  final_url:        string
  status:           number | null
  response_snippet: string
}

export interface XssProbeResult {
  param:            string
  location:         string
  payload:          string
  payload_type:     'xss' | 'ssti'
  engine:           string | null
  reflected:        boolean
  hit:              boolean
  status:           number | null
  response_ms:      number
  response_snippet: string
}

export interface ReflectionResult {
  id:             string
  traffic_id:     string
  url:            string
  host:           string
  method:         string
  timestamp:      string
  params:         ReflectedParam[]
  reflected_count: number
  xss_probes:     XssProbeResult[]
  xss_probe_done: boolean
}

// WebSocket event shape
export interface WSEvent<T = unknown> {
  type: string
  data: T
}
