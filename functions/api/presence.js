// Preserve the existing two-column D1 schema. Each tab owns one short-lived
// v2:<browser UUID>:<page UUID> row. Group in D1 before returning any data.
const TTL=90000, LIMIT=50;
const headers={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
const reply=(body,status=200)=>new Response(JSON.stringify(body),{status,headers});
const uuid=s=>typeof s==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(s);
const colors=['Sunny','Blue','Coral','Lime','Mint','Ruby','Lilac','Golden','Peach','Jade','Aqua','Silver','Mango','Sky','Amber','Indigo'];
const pals=['Panda','Otter','Tiger','Koala','Owl','Dolphin','Fox','Bunny','Bear','Cat','Turtle','Toucan','Puppy','Lynx','Penguin','Deer'];
function nickname(key){
 const n=parseInt(key.slice(0,8),16);
 return colors[n%16]+' '+pals[(n>>>4)%16]+' '+String((n>>>8)%1000).padStart(3,'0');
}
export async function onRequest({request,env}){
 if(request.method!=='POST')return reply({ok:false,error:'method'},405);
 const origin=request.headers.get('Origin'),site=request.headers.get('Sec-Fetch-Site');
 if((origin&&origin!==new URL(request.url).origin)||(site&&site!=='same-origin'&&site!=='none'))return reply({ok:false,error:'origin'},403);
 const db=env.PRESENCE_DB;
 if(!db)return reply({ok:false,error:'not_configured'},503);
 try{
  const raw=await request.text();if(raw.length>256)return reply({ok:false,error:'size'},413);
  let data;try{data=JSON.parse(raw)}catch(_){return reply({ok:false,error:'json'},400)}
  const {id,device,action,list}=data||{};
  if(!uuid(id)||!['beat','leave'].includes(action))return reply({ok:false,error:'invalid'},400);
  const now=Date.now(),cutoff=now-TTL;
  // Old pages cannot be deduplicated. Don't mix them with the new count.
  if(device===undefined)return reply({ok:false,error:'refresh_required'},409);
  if(!uuid(device))return reply({ok:false,error:'invalid'},400);
  const key='v2:'+device+':'+id;
  // A negative time retains a closed-tab marker for one TTL, so even a late
  // in-flight heartbeat cannot bring a closed page back into the count.
  const ops=[
   db.prepare('DELETE FROM presence_sessions WHERE last_seen BETWEEN ? AND ?').bind(-cutoff,cutoff),
   db.prepare('INSERT INTO presence_sessions (id,last_seen) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen WHERE presence_sessions.last_seen>0').bind(key,action==='leave'?-now:now)
  ];
  const active=" FROM presence_sessions WHERE id LIKE 'v2:%' AND last_seen>?";
  if(action==='beat'){
   ops.push(db.prepare('SELECT COUNT(DISTINCT substr(id,4,36)) AS count'+active).bind(cutoff));
   if(list===true)ops.push(db.prepare('SELECT substr(id,4,36) AS device'+active+' GROUP BY device ORDER BY (device=?) DESC,device LIMIT ?').bind(cutoff,device,LIMIT));
  }
  const result=await db.batch(ops);
  if(action==='leave')return reply({ok:true});
  const count=Number(result[2].results[0].count);
  if(!Number.isSafeInteger(count)||count<1)return reply({ok:false,error:'unavailable'},503);
  const body={ok:true,count};
  if(list===true)body.devices=result[3].results.map(row=>({name:nickname(row.device),self:row.device===device}));
  return reply(body);
 }catch(_){return reply({ok:false,error:'unavailable'},503)}
}
