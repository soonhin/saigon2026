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
// A browser's pseudonym and coarse network attributes expire with presence.
// No phone, family role, link, full IP, browser fingerprint or coordinates.
let initialized;
async function ensure(db){
 if(initialized===db)return;
 await db.batch([
  db.prepare('CREATE TABLE IF NOT EXISTS presence_summary67 (device TEXT PRIMARY KEY,os TEXT,country TEXT,network TEXT,seen INTEGER NOT NULL)'),
  // Clear ephemeral location data from the retired map-sharing feature.
  db.prepare('CREATE TABLE IF NOT EXISTS presence_pin66 (page TEXT PRIMARY KEY,session TEXT NOT NULL,lat REAL,lng REAL,accuracy INTEGER,seen INTEGER NOT NULL)'),
  db.prepare('UPDATE presence_pin66 SET lat=NULL,lng=NULL,accuracy=NULL,seen=0 WHERE lat IS NOT NULL OR lng IS NOT NULL'),
  db.prepare('DELETE FROM presence_pin66 WHERE seen=0')
 ]);
 initialized=db;
}
function mask(ip){
 if(typeof ip!=='string')return '';
 const v4=ip.match(/^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i);
 if(v4&&v4.slice(1).every(n=>Number(n)<=255))return v4[1]+'.'+v4[2]+'.×.×';
 if(!/^[a-f0-9:]+$/i.test(ip)||!ip.includes(':'))return '';
 // Keep at most the first two 16-bit groups. Suppress everything after them.
 const parts=ip.split('::');if(parts.length>2)return '';
 const left=parts[0]?parts[0].split(':'):[],right=parts.length===2&&parts[1]?parts[1].split(':'):[];
 if(![...left,...right].every(n=>/^[a-f0-9]{1,4}$/i.test(n)))return '';
 if(parts.length===2&&left.length+right.length>=8||parts.length===1&&left.length!==8)return '';
 const groups=parts.length===2?[...left,...Array(8-left.length-right.length).fill('0'),...right]:left;
 return groups.slice(0,2).map(n=>parseInt(n,16).toString(16)).join(':')+':…';
}
function os(agent){
 return /iPhone|iPod/.test(agent)?'iOS':/iPad/.test(agent)?'iPadOS':/Android/.test(agent)?'Android':/Windows/.test(agent)?'Windows':/CrOS/.test(agent)?'ChromeOS':/Macintosh/.test(agent)?'macOS / iPadOS':/Linux/.test(agent)?'Linux':'OS unknown';
}
export async function onRequest({request,env}){
 if(request.method!=='POST')return reply({ok:false,error:'method'},405);
 const origin=request.headers.get('Origin'),site=request.headers.get('Sec-Fetch-Site');
 if((origin&&origin!==new URL(request.url).origin)||(site&&site!=='same-origin'&&site!=='none'))return reply({ok:false,error:'origin'},403);
 const db=env.PRESENCE_DB;if(!db)return reply({ok:false,error:'not_configured'},503);
 try{
  const raw=await request.text();if(raw.length>512)return reply({ok:false,error:'size'},413);
  let data;try{data=JSON.parse(raw)}catch(_){return reply({ok:false,error:'json'},400)}
  const {id,device,action,list}=data||{};
  if(!['beat','leave'].includes(action))return reply({ok:false,error:'retired_or_invalid'},400);
  if(device===undefined)return reply({ok:false,error:'refresh_required'},409);
  if(!uuid(device)||!uuid(id))return reply({ok:false,error:'invalid'},400);
  await ensure(db);
  const now=Date.now(),cutoff=now-TTL,key='v2:'+device+':'+id;
  const q=(sql,...args)=>db.prepare(sql).bind(...args);
  const active=" FROM presence_sessions WHERE id LIKE 'v2:%' AND last_seen>?";
  const ops=[
   q('DELETE FROM presence_sessions WHERE last_seen BETWEEN ? AND ?',-cutoff,cutoff),
   q('INSERT INTO presence_sessions (id,last_seen) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen WHERE presence_sessions.last_seen>0',key,action==='leave'?-now:now),
   q('DELETE FROM presence_summary67 WHERE seen<=?',cutoff)
  ];
  if(action==='leave'){
   ops.push(q('DELETE FROM presence_summary67 WHERE device=? AND NOT EXISTS(SELECT 1 FROM presence_sessions WHERE id LIKE ? AND last_seen>?)',device,'v2:'+device+':%',cutoff));
   await db.batch(ops);return reply({ok:true});
  }
  const cc=request.cf?.country||request.headers.get('CF-IPCountry')||'';
  const country=/^[A-Z]{2}$/.test(cc)&&!['XX','T1'].includes(cc)?cc:'';
  ops.push(q('INSERT OR REPLACE INTO presence_summary67(device,os,country,network,seen) SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM presence_sessions WHERE id=? AND last_seen>?)',device,os(request.headers.get('User-Agent')||''),country,mask(request.headers.get('CF-Connecting-IP')),now,key,cutoff));
  ops.push(q('SELECT COUNT(DISTINCT substr(id,4,36)) AS count'+active,cutoff));
  if(list===true)ops.push(q('SELECT a.device,a.seen,m.os,m.country,m.network FROM (SELECT substr(id,4,36) AS device,MAX(last_seen) AS seen'+active+' GROUP BY device) a LEFT JOIN presence_summary67 m ON a.device=m.device ORDER BY (a.device=?) DESC,a.device LIMIT ?',cutoff,device,LIMIT));
  const result=await db.batch(ops);
  const count=Number(result[4].results[0].count);
  if(!Number.isSafeInteger(count)||count<1)return reply({ok:false,error:'unavailable'},503);
  const body={ok:true,count};
  if(list===true)body.devices=result[5].results.map(row=>({name:nickname(row.device),self:row.device===device,os:row.os||'OS unknown',network:row.network||'',country:row.country||'',age:Math.max(0,Math.floor((now-row.seen)/1000))}));
  return reply(body);
 }catch(_){return reply({ok:false,error:'unavailable'},503)}
}
