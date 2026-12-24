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
const publicKey='MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdTcsMSv3d9tlXpphtx3j62lQ6ZowzACm1i20gCCn/F8f3rJRsIpbcNobMZZFtpXQYsmFY8Wm/J3j4uZJCfwCOQ==';
async function signedMember(data){
 if(!['Dad','Mum','Girl','Boy'].includes(data.member)||typeof data.nonce!=='string'||!/^[a-f0-9]{32}$/.test(data.nonce)||typeof data.signature!=='string'||!/^[a-zA-Z0-9_-]{86}$/.test(data.signature))return null;
 const key=await crypto.subtle.importKey('spki',Uint8Array.from(atob(publicKey),c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
 const message=new TextEncoder().encode('our-saigon-invite-v2|'+data.member+'|'+data.nonce);
 const signature=Uint8Array.from(atob(data.signature.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
 return await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,message)?data.member:null;
}
const cookieName='__Host-sg-family';
const duration=14*86400;
const schema=[
 'CREATE TABLE IF NOT EXISTS presence_invite66 (nonce TEXT PRIMARY KEY,claim TEXT NOT NULL)',
 'CREATE TABLE IF NOT EXISTS presence_pin66 (page TEXT PRIMARY KEY,session TEXT NOT NULL,lat REAL,lng REAL,accuracy INTEGER,seen INTEGER NOT NULL)',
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
  if(!uuid(device)||!uuid(id)||!['link','unlink','beat','leave','pins','unshare'].includes(action))return reply({ok:false,error:'invalid'},400);
  await ensure(db);
  const now=Date.now(),cutoff=now-TTL;
  const token=(request.headers.get('Cookie')||'').split(/;\s*/).find(v=>v.startsWith(cookieName+'='))?.slice(cookieName.length+1);
  const session=isToken(token)?await digest(token):'';
  const q=(sql,...args)=>db.prepare(sql).bind(...args);
  if(action==='link'||action==='unlink'){
   if(!origin||site==='none')return reply({ok:false,error:'origin'},403);
   if(action==='unlink'){
    await db.batch([q('DELETE FROM presence_pin66 WHERE session=?',session),
     q('DELETE FROM presence_info65 WHERE device=? AND EXISTS(SELECT 1 FROM presence_links65 WHERE session=? AND device=?)',device,session,device),
     q('DELETE FROM presence_links65 WHERE session=?',session)]);
    return cookie('');
   }
   const role=await signedMember(data);
   if(!role)return reply({ok:false,error:'incorrect'},403);
   const value=Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
   const claim=await digest(value);
   // Claim and issue a cookie in a single batch. Replays cannot issue a session.
   const out=await db.batch([
    q('INSERT OR IGNORE INTO presence_invite66 (nonce,claim) SELECT ?,? WHERE NOT EXISTS (SELECT 1 FROM presence_links65 WHERE session=? AND expires>?)',data.nonce,claim,session,now),
    q('INSERT INTO presence_links65 (session,device,role,expires) SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM presence_invite66 WHERE nonce=? AND claim=?)',claim,device,role,now+duration*1000,data.nonce,claim),
    q('SELECT role FROM presence_links65 WHERE session=?',claim)
   ]);
   if(!out[2].results.length)return reply({ok:false,error:'used'},409);
   return cookie(value);
  }
  const pinCut=now-45000;
  const cleanPins=q('DELETE FROM presence_pin66 WHERE seen BETWEEN ? AND ?',-pinCut,pinCut);
  const readRole='SELECT role FROM presence_links65 WHERE session=? AND device=? AND expires>?';
  if(action==='pins'||action==='unshare'){
   if(!origin||!session)return reply({ok:false,error:'private'},403);
   const ops=[cleanPins,q(readRole,session,device,now)];
   if(data.fix||action==='unshare'){
    if(!uuid(data.share))return reply({ok:false,error:'invalid'},400);
    const pin=session+':'+data.share;
    if(action==='unshare'){
     // A short-lived closed marker prevents a delayed GPS update from restoring a stopped share.
     ops.push(q('INSERT OR REPLACE INTO presence_pin66(page,session,seen) SELECT ?,?,? WHERE EXISTS ('+readRole+')',pin,session,-now,session,device,now));
    }else{
     const {lat,lng,accuracy}=data.fix;
     if(![lat,lng,accuracy].every(Number.isFinite)||Math.abs(lat)>90||Math.abs(lng)>180||accuracy<0||accuracy>1000)return reply({ok:false,error:'fix'},400);
     ops.push(q('INSERT INTO presence_pin66(page,session,lat,lng,accuracy,seen) SELECT ?,?,?,?,?,? WHERE EXISTS ('+readRole+') ON CONFLICT(page) DO UPDATE SET lat=excluded.lat,lng=excluded.lng,accuracy=excluded.accuracy,seen=excluded.seen WHERE presence_pin66.seen>0',
      pin,session,+lat.toFixed(5),+lng.toFixed(5),Math.ceil(accuracy),now,session,device,now));
    }
   }
   if(action==='pins')ops.push(q('SELECT l.role,m.alias,l.device,p.lat,p.lng,p.accuracy,p.seen FROM presence_pin66 p JOIN presence_links65 l ON l.session=p.session LEFT JOIN presence_info65 m ON m.device=l.device WHERE p.seen>? AND l.expires>? AND EXISTS ('+readRole+') ORDER BY p.seen DESC LIMIT 32',pinCut,now,session,device,now));
   const out=await db.batch(ops);
   if(!out[1].results.length)return reply({ok:false,error:'private'},403);
   if(action==='unshare')return reply({ok:true});
   const devices=new Set(),pins=[];
   for(const row of out.at(-1).results){
    if(devices.has(row.device))continue;
    devices.add(row.device);
    pins.push({role:row.role,alias:row.alias||'',self:device===row.device,lat:row.lat,lng:row.lng,accuracy:row.accuracy,age:Math.max(0,now-row.seen)});
   }
   return reply({ok:true,pins});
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
  ops.push(cleanPins);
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
