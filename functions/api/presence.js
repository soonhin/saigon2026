const TTL=120000;
const headers={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
const reply=(body,status=200)=>new Response(JSON.stringify(body),{status,headers});
export async function onRequest({request,env}){
 if(request.method!=='POST')return reply({ok:false,error:'method'},405);
 const origin=request.headers.get('Origin'),site=request.headers.get('Sec-Fetch-Site');
 if((origin&&origin!==new URL(request.url).origin)||(site&&site!=='same-origin'&&site!=='none'))return reply({ok:false,error:'origin'},403);
 if(!env.PRESENCE_DB)return reply({ok:false,error:'not_configured'},503);
 try{
 const raw=await request.text();if(raw.length>256)return reply({ok:false,error:'size'},413);
 let data;try{data=JSON.parse(raw)}catch(_){return reply({ok:false,error:'json'},400)}
 const {id,action}=data||{};if(typeof id!=='string'||!(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id))||!['beat','leave'].includes(action))return reply({ok:false,error:'invalid'},400);
 const db=env.PRESENCE_DB,now=Date.now(),cutoff=now-TTL;
 const change=action==='beat'?db.prepare('INSERT INTO presence_sessions (id,last_seen) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen').bind(id,now):db.prepare('DELETE FROM presence_sessions WHERE id=?').bind(id);
 const result=await db.batch([db.prepare('DELETE FROM presence_sessions WHERE last_seen <= ?').bind(cutoff),change,db.prepare('SELECT COUNT(*) AS count FROM presence_sessions WHERE last_seen > ?').bind(cutoff)]);
 const count=Number(result[2]?.results?.[0]?.count);if(!Number.isSafeInteger(count)||count<0)return reply({ok:false,error:'unavailable'},503);
 return reply({ok:true,count});
 }catch(_){return reply({ok:false,error:'unavailable'},503)}
}
