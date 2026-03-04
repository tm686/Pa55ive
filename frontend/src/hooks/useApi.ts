/**
 * useApi – thin REST helpers for the Pa55ive backend.
 */

const BASE = '/api'

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...options?.headers },
    ...options,
  })
  if (!res.ok) {
    const text = await res.text()
    throw new Error(`${res.status} ${res.statusText}: ${text}`)
  }
  return res.json() as Promise<T>
}

export const api = {
  get:    <T>(path: string)                   => request<T>(path),
  post:   <T>(path: string, body: unknown)    => request<T>(path, { method: 'POST',   body: JSON.stringify(body) }),
  patch:  <T>(path: string, body: unknown)    => request<T>(path, { method: 'PATCH',  body: JSON.stringify(body) }),
  delete: <T>(path: string, body?: unknown)   => request<T>(path, { method: 'DELETE', body: body ? JSON.stringify(body) : undefined }),

  // Typed shortcuts
  health:        ()                    => api.get('/health'),
  getTraffic:    (qs = '')             => api.get(`/traffic${qs}`),
  getFindings:   (qs = '')             => api.get(`/findings${qs}`),
  getModules:    ()                    => api.get('/modules'),
  setModule:     (name: string, enabled: boolean) =>
                   api.post('/modules', { name, enabled }),
  getScope:      ()                    => api.get('/scope'),
  addScope:      (host: string)        => api.post('/scope', { host }),
  removeScope:   (host: string)        => api.delete('/scope', { host }),
  getSQLi:       (qs = '')             => api.get(`/sqli/results${qs}`),
  triggerSQLi:   (traffic_id: string)  => api.post('/sqli/scan', { traffic_id }),
  getDOMFindings:(qs = '')             => api.get(`/dom/findings${qs}`),
  getParams:     (qs = '')             => api.get(`/params/results${qs}`),
  triggerParams: (traffic_id: string)  => api.post('/params/mine', { traffic_id }),
  getAI:         (qs = '')             => api.get(`/ai/results${qs}`),
  triggerAI:     (traffic_id: string, model = 'mistral') =>
                   api.post('/ai/analyze', { traffic_id, model }),
}
