// Saigon2026 retired 2027-01-01. No database or visitor tracking.
export function onRequest(){return new Response(JSON.stringify({retired:true}),{status:410,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}})}
