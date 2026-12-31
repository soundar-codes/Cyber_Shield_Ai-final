// Private read-only staging handler. No public identity headers are trusted.
// Bind isolated identity, rate and audit services before enabling staging.
const roles = new Set(['owner','analyst','approver','support'])
function reply(status,payload={}) {
  return Response.json(payload,{status,headers:{
    'Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'",
    'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'
  }})
}
export default {
  async fetch(req,env) {
    try {
      if (env.STAGE!=='staging' || !env.IDENTITY || !env.RATE || !env.AUDIT) return reply(503)
      if (req.url!=='https://admin.example.invalid/api/status') return reply(404)
      if (req.method!=='GET' || req.body!==null || req.headers.has('cookie') ||
          req.headers.has('content-length') || req.headers.has('origin') &&
          req.headers.get('origin')!=='https://admin.example.invalid') return reply(400)
      if (await env.RATE.allow('status')!==true) return reply(429)
      const token=req.headers.get('authorization')??''
      if (!/^Bearer [A-Za-z0-9._~-]{20,2048}$/.test(token)) return reply(401)
      // Private binding validates issuer, audience, MFA, expiration and single-use token.
      const id=await env.IDENTITY.consume(token.slice(7))
      if (!id || id.tenant!=='lab' || id.mfa!==true || !roles.has(id.role)) return reply(403)
      if (await env.AUDIT.record({action:'status.read',role:id.role})!==true) return reply(503)
      return reply(200,{release:'blocked',telemetry:false,channel:'staging'})
    } catch { return reply(503) }
  }
}
