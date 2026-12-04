// JSON-RPC proxy for the e2e: forwards to Besu, and on request serves an old block as "latest".
// node rpc-proxy.mjs <listenPort> <upstreamUrl>
// Control: GET /__lag?blocks=N, /__pin?block=N, /__off. Add &path=/name to scope a mode to one client path.
// /__pin?...&fresh=1 also stamps the pinned "latest" block with the current time (a lying RPC the holder head check cannot catch).
import { createServer } from 'node:http'

const [port, upstream] = [Number(process.argv[2]), process.argv[3]]
const modes = new Map()

async function call(method, params) {
  const res = await fetch(upstream, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  })
  const body = await res.json()
  if (body.error) throw new Error(body.error.message)
  return body.result
}

async function headFor(path) {
  const mode = modes.get(path) ?? modes.get('*')
  if (mode === undefined) return null
  if (mode.kind === 'pin') return mode.block
  return Math.max(0, Number(BigInt(await call('eth_blockNumber', []))) - mode.blocks)
}

const TAG_POSITION = { eth_call: 1, eth_getBalance: 1, eth_getCode: 1, eth_getStorageAt: 2, eth_getTransactionCount: 1, eth_estimateGas: 1 }
const MOVING_TAGS = new Set(['latest', 'pending', 'safe', 'finalized'])

async function rewrite(req, path) {
  const h = await headFor(path)
  if (h === null) return { req }
  const hex = `0x${h.toString(16)}`
  if (req.method === 'eth_blockNumber') return { reply: { jsonrpc: '2.0', id: req.id, result: hex } }
  const params = Array.isArray(req.params) ? [...req.params] : []
  if (req.method === 'eth_getBlockByNumber' && MOVING_TAGS.has(params[0])) params[0] = hex
  const pos = TAG_POSITION[req.method]
  if (pos !== undefined && (params[pos] === undefined || MOVING_TAGS.has(params[pos]))) params[pos] = hex
  if (req.method === 'eth_getLogs' && params[0] && (params[0].toBlock === undefined || MOVING_TAGS.has(params[0].toBlock))) {
    params[0] = { ...params[0], toBlock: hex }
  }
  return { req: { ...req, params } }
}

async function forward(req, path) {
  const { req: out, reply } = await rewrite(req, path)
  if (reply) return reply
  const res = await fetch(upstream, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(out) })
  const body = await res.json()
  const mode = modes.get(path) ?? modes.get('*')
  if (mode?.fresh && req.method === 'eth_getBlockByNumber' && MOVING_TAGS.has(req.params?.[0]) && body.result) {
    body.result.timestamp = `0x${Math.floor(Date.now() / 1000).toString(16)}`
  }
  return body
}

createServer(async (request, response) => {
  const url = new URL(request.url ?? '/', 'http://localhost')
  if (url.pathname.startsWith('/__')) {
    const scope = url.searchParams.get('path') ?? '*'
    if (url.pathname === '/__lag') modes.set(scope, { kind: 'lag', blocks: Number(url.searchParams.get('blocks')) })
    else if (url.pathname === '/__pin') modes.set(scope, { kind: 'pin', block: Number(url.searchParams.get('block')), fresh: url.searchParams.get('fresh') === '1' })
    else modes.delete(scope)
    response.end(JSON.stringify(Object.fromEntries(modes)))
    return
  }
  const chunks = []
  for await (const c of request) chunks.push(c)
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    const result = Array.isArray(body) ? await Promise.all(body.map((r) => forward(r, url.pathname))) : await forward(body, url.pathname)
    response.setHeader('content-type', 'application/json')
    response.end(JSON.stringify(result))
  } catch (err) {
    response.statusCode = 502
    response.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message: String(err) } }))
  }
}).listen(port, '127.0.0.1')
