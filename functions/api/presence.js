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
// Verify signed membership using the public P-256 key only. The private
// signing key is offline. No contact data or per-member verifiers here.
const publicKey='MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpcEvA6fltyui2jOEChfMDOGMBCatVKWis9rRK20aghGN5iE6r36VD9/4aIzNM2Gc9dNS3T1GOSllYlATXlcl6g==';
async function signedMember(data){
 if(!['Dad','Mum','Girl','Boy'].includes(data.member)||typeof data.signature!=='string'||!/^[a-f0-9]{128}$/.test(data.signature))return null;
 const key=await crypto.subtle.importKey('spki',Uint8Array.from(atob(publicKey),c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
 const message=new TextEncoder().encode('our-saigon-family-v1|'+data.member);
 const signature=Uint8Array.from(data.signature.match(/../g),n=>parseInt(n,16));
 return await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,message)?data.member:null;
}
const cookieName='__Host-sg-family';
const duration=14*86400;
const schema=[
 'CREATE TABLE IF NOT EXISTS presence_links65 (session TEXT PRIMARY KEY,device TEXT NOT NULL,role TEXT NOT NULL,expires INTEGER NOT NULL)',
 'CREATE TABLE IF NOT EXISTS presence_info65 (device TEXT PRIMARY KEY,role TEXT,alias TEXT,platform TEXT,country TEXT,network TEXT,seen INTEGER NOT NULL)'
];
let initialized;
async function ensure(db){
 if(initialized===db)return;
 await db.batch(schema.map(q=>db.prepare(q)));
 initialized=db;
}
async function digest(value){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
const isToken=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function cookie(value){
 return new Response(JSON.stringify({ok:true}),{headers:{...headers,'Set-Cookie':cookieName+'='+value+'; Max-Age='+(value?duration:0)+'; Secure; HttpOnly; SameSite=Strict; Path=/'}});
}
function network(ip){
 if(!ip)return '';
 const v4=ip.match(/^(?:\:\:ffff\:)?(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}$/i);
 if(v4)return v4[1]+'.×.×';
 if(!/^[0-9a-f:]+$/i.test(ip)||!ip.includes(':'))return '';
 const [a,b]=ip.split(':');return (a||'0')+':'+(b||'0')+':…';
}
function platform(agent){
 const os=/iPhone|iPod/.test(agent)?'iPhone':/iPad/.test(agent)?'iPad':/Android/.test(agent)?'Android':/Windows/.test(agent)?'Windows':/Macintosh/.test(agent)?'Mac or iPad':/CrOS/.test(agent)?'ChromeOS':/Linux/.test(agent)?'Linux':'Device';
 const browser=/Edg(e|A|iOS)?\//.test(agent)?'Edge':/SamsungBrowser/.test(agent)?'Samsung Internet':/Firefox|FxiOS/.test(agent)?'Firefox':/OPR\//.test(agent)?'Opera':/Chrome|CriOS/.test(agent)?'Chrome':/Safari/.test(agent)?'Safari':'';
 return [os,browser].filter(Boolean).join(' · ');
}
export async function onRequest({request,env}){
 if(request.method!=='POST')return reply({ok:false,error:'method'},405);
 const origin=request.headers.get('Origin'),site=request.headers.get('Sec-Fetch-Site');
 if((origin&&origin!==new URL(request.url).origin)||(site&&site!=='same-origin'&&site!=='none'))return reply({ok:false,error:'origin'},403);
 const db=env.PRESENCE_DB;
 if(!db)return reply({ok:false,error:'not_configured'},503);
 try{
  const raw=await request.text();if(raw.length>512)return reply({ok:false,error:'size'},413);
  let data;try{data=JSON.parse(raw)}catch(_){return reply({ok:false,error:'json'},400)}
  const {id,device,action,list}=data||{};
  if(device===undefined)return reply({ok:false,error:'refresh_required'},409);
  if(!uuid(device)||!uuid(id)||!['link','unlink','beat','leave'].includes(action))return reply({ok:false,error:'invalid'},400);
  await ensure(db);
  const now=Date.now(),cutoff=now-TTL;
  const token=(request.headers.get('Cookie')||'').split(/;\s*/).find(v=>v.startsWith(cookieName+'='))?.slice(cookieName.length+1);
  const session=isToken(token)?await digest(token):'';
  const q=(sql,...args)=>db.prepare(sql).bind(...args);
  if(action==='link'||action==='unlink'){
   if(!origin||site==='none')return reply({ok:false,error:'origin'},403);
   const ops=[q('DELETE FROM presence_links65 WHERE session=? OR expires<=?',session,now),q('DELETE FROM presence_info65 WHERE device=?',device)];
   let value='';
   if(action==='link'){
    const role=await signedMember(data);
    if(!role)return reply({ok:false,error:'incorrect'},403);
    value=Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
    ops.push(q('INSERT INTO presence_links65(session,device,role,expires) VALUES (?,?,?,?)',await digest(value),device,role,now+duration*1000));
   }
   await db.batch(ops);return cookie(value);
  }
  const key='v2:'+device+':'+id;
  const active=" FROM presence_sessions WHERE id LIKE 'v2:%' AND last_seen>?";
  const ops=[
   q('DELETE FROM presence_sessions WHERE last_seen BETWEEN ? AND ?',-cutoff,cutoff),
   q('INSERT INTO presence_sessions (id,last_seen) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen WHERE presence_sessions.last_seen>0',key,action==='leave'?-now:now),
   q('DELETE FROM presence_info65 WHERE seen<=?',cutoff),
   q('DELETE FROM presence_links65 WHERE expires<=?',now)
  ];
  if(action==='leave'){
   ops.push(q('DELETE FROM presence_info65 WHERE device=? AND NOT EXISTS(SELECT 1 FROM presence_sessions WHERE id LIKE ? AND last_seen>?)',device,'v2:'+device+':%',cutoff));
   await db.batch(ops);return reply({ok:true});
  }
  const alias=typeof data.alias==='string'&&/^[\p{L}\p{M} -]{1,24}$/u.test(data.alias)?data.alias.trim():'';
  const cc=request.cf?.country||request.headers.get('CF-IPCountry')||'';
  const country=/^[A-Z]{2}$/.test(cc)&&cc!=='XX'?cc:'';
  const client=platform(request.headers.get('User-Agent')||'');
  const masked=network(request.headers.get('CF-Connecting-IP'));
  const auth='SELECT role FROM presence_links65 WHERE session=? AND device=? AND expires>?';
  ops.push(q('INSERT OR REPLACE INTO presence_info65 (device,role,alias,platform,country,network,seen) SELECT ?,('+auth+'),?,?,?,?,? WHERE EXISTS (SELECT 1 FROM presence_sessions WHERE id=? AND last_seen>?)',device,session,device,now,alias,client,country,masked,now,key,cutoff));
  ops.push(q('SELECT COUNT(DISTINCT substr(id,4,36)) AS count,('+auth+') AS viewer'+active,session,device,now,cutoff));
  if(list===true)ops.push(q('SELECT a.device,a.seen,m.role,m.alias,m.platform,m.country,m.network FROM (SELECT substr(id,4,36) AS device,MAX(last_seen) AS seen'+active+' GROUP BY device) a LEFT JOIN presence_info65 m ON a.device=m.device ORDER BY (a.device=?) DESC,a.device LIMIT ?',cutoff,device,LIMIT));
  const result=await db.batch(ops);
  const {viewer,count}=result[5].results[0];
  if(!Number.isSafeInteger(count)||count<1)return reply({ok:false,error:'unavailable'},503);
  const body={ok:true,count,viewer:viewer||null};
  if(list===true)body.devices=result[6].results.map(row=>{
   const self=row.device===device,paired=!!(viewer&&row.role);
   const item={name:nickname(row.device),self,age:Math.max(0,Math.floor((now-row.seen)/1000))};
   if(self||viewer){item.platform=row.platform||'Device';item.country=row.country||''}
   if(paired)item.role=row.role;
   if((self||paired)&&row.alias)item.alias=row.alias;
   if(viewer==='Dad'&&data.network===true&&row.network)item.network=row.network;
   return item;
  });
  return reply(body);
 }catch(_){return reply({ok:false,error:'unavailable'},503)}
}
