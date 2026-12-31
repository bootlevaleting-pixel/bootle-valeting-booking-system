const securityHeaders = { 'X-Content-Type-Options':'nosniff', 'Referrer-Policy':'strict-origin-when-cross-origin', 'X-Frame-Options':'DENY', 'Cache-Control':'no-store' };
const json = (data, status=200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type':'application/json; charset=utf-8', ...securityHeaders } });
const fail = (message,status=400) => json({ error: message },status);
const uid = () => crypto.randomUUID();
const DEPARTMENTS = new Set(['valeting','mechanical','bodywork','tyres']);
const CAPACITY = { valeting:3, mechanical:3, bodywork:3, tyres:6 };
const DEPOSIT = { valeting:500, mechanical:500, bodywork:500, tyres:0 };
const pad = n => String(n).padStart(2,'0');
function londonWallTimeToUtc(date,time){
 const [y,m,d]=date.split('-').map(Number),[h,min]=time.split(':').map(Number);
 const target=Date.UTC(y,m-1,d,h,min,0);
 let guess=target;
 const fmt=new Intl.DateTimeFormat('en-GB',{timeZone:'Europe/London',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
 for(let i=0;i<3;i++){
  const parts=Object.fromEntries(fmt.formatToParts(new Date(guess)).filter(p=>p.type!=='literal').map(p=>[p.type,Number(p.value)]));
  const represented=Date.UTC(parts.year,parts.month-1,parts.day,parts.hour,parts.minute,0);
  guess+=target-represented;
 }
 const check=Object.fromEntries(fmt.formatToParts(new Date(guess)).filter(p=>p.type!=='literal').map(p=>[p.type,Number(p.value)]));
 if(check.year!==y||check.month!==m||check.day!==d||check.hour!==h||check.minute!==min)return null;
 return new Date(guess);
}
function validDateTime(date,time){
 if(!/^\d{4}-\d{2}-\d{2}$/.test(date)||!/^\d{2}:\d{2}$/.test(time)) return false;
 const [y,m,d]=date.split('-').map(Number),[h,min]=time.split(':').map(Number);
 const dateCheck=new Date(Date.UTC(y,m-1,d));
 if(dateCheck.getUTCFullYear()!==y||dateCheck.getUTCMonth()+1!==m||dateCheck.getUTCDate()!==d) return false;
 if(min%30!==0||h<8||h>18||(h===8&&min!==30)||(h===18&&min!==0)) return false;
 const requested=londonWallTimeToUtc(date,time);if(!requested)return false;
 const now=new Date(),earliest=new Date(now.getTime()+45*60000),latest=new Date(now.getTime()+30*86400000);
 return requested>=earliest&&requested<=latest;
}
async function slotCount(db,date,time,department){
 const row=await db.prepare("SELECT COUNT(*) AS n FROM bv_bookings WHERE booking_date=? AND booking_time=? AND department=? AND (status='confirmed' OR (status='pending_payment' AND created_at>datetime('now','-40 minutes')))").bind(date,time,department).first();
 return Number(row?.n||0);
}
function b64(bytes){return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');}
async function hashPassword(password,salt){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:new TextEncoder().encode(salt),iterations:210000,hash:'SHA-256'},key,256);return b64(bits);}
async function hmac(secret,value){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(value)));}
async function adminId(req,env){const cookie=req.headers.get('Cookie')||'';const raw=cookie.split(';').map(x=>x.trim()).find(x=>x.startsWith('bv_admin='))?.slice(9);if(!raw||!env.SESSION_SECRET)return null;const [token,sig]=raw.split('.');if(!token||!sig||await hmac(env.SESSION_SECRET,token)!==sig)return null;const tokenHash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token));const hash=b64(tokenHash);const row=await env.DB.prepare("SELECT admin_id FROM bv_admin_sessions WHERE id_hash=? AND expires_at>datetime('now')").bind(hash).first();return row?.admin_id||null;}
async function sendEmail(env,to,subject,textBody){if(!env.RESEND_API_KEY)return;await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:`Bearer ${env.RESEND_API_KEY}`,'Content-Type':'application/json'},body:JSON.stringify({from:env.EMAIL_FROM||'Bootle Valeting <onboarding@resend.dev>',to:[to],subject,text:textBody})});}
async function createCheckout(env,booking){if(!env.STRIPE_SECRET_KEY)throw new Error('Card payments are not configured yet.');const form=new URLSearchParams({mode:'payment','success_url':`${env.PUBLIC_BASE_URL}/booking-success?session_id={CHECKOUT_SESSION_ID}`,'cancel_url':`${env.PUBLIC_BASE_URL}/booking-cancelled`,'line_items[0][price_data][currency]':'gbp','line_items[0][price_data][unit_amount]':'500','line_items[0][price_data][product_data][name]':'Non-refundable booking deposit','line_items[0][quantity]':'1','metadata[booking_id]':booking.id,'payment_intent_data[metadata][booking_id]':booking.id});const r=await fetch('https://api.stripe.com/v1/checkout/sessions',{method:'POST',headers:{Authorization:`Bearer ${env.STRIPE_SECRET_KEY}`,'Content-Type':'application/x-www-form-urlencoded'},body:form});const data=await r.json();if(!r.ok)throw new Error(data.error?.message||'Unable to start card payment.');return data;}
async function verifyStripeSignature(raw, header, secret){
 if(!header||!secret) return false;
 const parts=Object.fromEntries(header.split(',').map(x=>x.split('=',2)));
 const ts=Number(parts.t); if(!Number.isFinite(ts)||Math.abs(Date.now()/1000-ts)>300) return false;
 const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const sig=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(`${ts}.${raw}`));
 const expected=[...new Uint8Array(sig)].map(x=>x.toString(16).padStart(2,'0')).join('');
 return (header.match(/(?:^|,)v1=([0-9a-f]+)/g)||[]).some(v=>v.split('=')[1]===expected);
}
async function confirmStripeCheckout(event,env){
 const session=event.data?.object;
 if(!session?.id||session.payment_status!=='paid'||session.mode!=='payment'||session.currency!=='gbp'||Number(session.amount_total)!==500) return;
 const bookingId=session.metadata?.booking_id;
 if(!bookingId) return;
 const booking=await env.DB.prepare('SELECT id,status,stripe_session_id FROM bv_bookings WHERE id=?').bind(bookingId).first();
 if(!booking||booking.stripe_session_id!==session.id||booking.status!=='pending_payment') return;
 const eventInsert=await env.DB.prepare('INSERT OR IGNORE INTO bv_payment_events(id,booking_id,stripe_event_id,event_type) VALUES(?,?,?,?)').bind(uid(),bookingId,event.id,event.type).run();
 if(!eventInsert.meta?.changes)return;
 await env.DB.prepare("UPDATE bv_bookings SET status='confirmed',payment_status='paid',stripe_payment_intent_id=?,updated_at=datetime('now') WHERE id=? AND stripe_session_id=? AND status='pending_payment'").bind(session.payment_intent||null,bookingId,session.id).run();
 const row=await env.DB.prepare('SELECT c.full_name,c.email,b.booking_date,b.booking_time,b.service_name FROM bv_bookings b JOIN bv_customers c ON c.id=b.customer_id WHERE b.id=?').bind(bookingId).first();
 if(row?.email) await sendEmail(env,row.email,'Your Bootle Valeting appointment is confirmed',`Hello ${row.full_name},\nYour £5 deposit has been received and your appointment is confirmed.\nService: ${row.service_name}\nDate: ${row.booking_date}\nTime: ${row.booking_time}`);
 if(env.BUSINESS_EMAIL) await sendEmail(env,env.BUSINESS_EMAIL,'New paid booking confirmed',`${row?.full_name||'Customer'}: ${row?.service_name||'Service'} on ${row?.booking_date||''} at ${row?.booking_time||''}. Booking ID: ${bookingId}`);
}
async function route(req,env){const url=new URL(req.url),path=url.pathname;
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:securityHeaders});
 if(path==='/api/health'&&req.method==='GET')return json({ok:true,service:'Bootle Valeting booking API',database:!!env.DB});
 if(path==='/api/stripe/webhook'&&req.method==='POST'){const raw=await req.text();if(!await verifyStripeSignature(raw,req.headers.get('Stripe-Signature'),env.STRIPE_WEBHOOK_SECRET))return fail('Invalid Stripe signature.',400);const event=JSON.parse(raw);if(event.type==='checkout.session.completed')await confirmStripeCheckout(event,env);return json({received:true});}
 if(path==='/api/availability'&&req.method==='GET'){
  const date=url.searchParams.get('date'),department=url.searchParams.get('department');if(!date||!DEPARTMENTS.has(department))return fail('Choose a valid date and department.');
  const slots=[];for(let h=8;h<=18;h++)for(const m of [0,30]){if((h===8&&m===0)||(h===18&&m===30))continue;const time=`${pad(h)}:${pad(m)}`;if(!validDateTime(date,time))continue;const used=await slotCount(env.DB,date,time,department);slots.push({time,capacity:CAPACITY[department],remaining:Math.max(0,CAPACITY[department]-used)});}return json({date,department,slots});
 }
 if(path==='/api/booking'&&req.method==='POST'){
  const b=await req.json().catch(()=>null);if(!b)return fail('Invalid request.');
  if(!DEPARTMENTS.has(b.department)||b.department==='tyres')return fail('Use the tyre price request form for tyre services.');
  for(const k of ['fullName','phone','serviceName','date','time'])if(!String(b[k]||'').trim())return fail(`Please provide ${k}.`);
  if(!validDateTime(b.date,b.time))return fail('That appointment time is outside the booking rules.');
  const customerId=uid(),bookingId=uid();const inserted=await env.DB.batch([
   env.DB.prepare('INSERT INTO bv_customers(id,full_name,phone,email,vehicle_reg,vehicle_make,vehicle_model) VALUES(?,?,?,?,?,?,?)').bind(customerId,b.fullName.trim(),b.phone.trim(),b.email||null,b.vehicleReg||null,b.vehicleMake||null,b.vehicleModel||null),
   env.DB.prepare("INSERT INTO bv_bookings(id,customer_id,department,service_name,booking_date,booking_time,status,deposit_pence,payment_status,customer_notes) SELECT ?,?,?,?,?,?,'pending_payment',500,'unpaid',? WHERE (SELECT COUNT(*) FROM bv_bookings WHERE booking_date=? AND booking_time=? AND department=? AND (status='confirmed' OR (status='pending_payment' AND created_at>datetime('now','-40 minutes'))) ) < ?").bind(bookingId,customerId,b.department,b.serviceName,b.date,b.time,b.notes||null,b.date,b.time,b.department,CAPACITY[b.department])
  ]);if(!inserted?.[1]?.meta?.changes){await env.DB.prepare('DELETE FROM bv_customers WHERE id=?').bind(customerId).run();return fail('That time has just become full. Please choose another slot.',409);}
  try{const session=await createCheckout(env,{id:bookingId});await env.DB.prepare('UPDATE bv_bookings SET stripe_session_id=? WHERE id=?').bind(session.id,bookingId).run();return json({checkoutUrl:session.url,bookingId});}catch(e){await env.DB.prepare("UPDATE bv_bookings SET status='cancelled' WHERE id=?").bind(bookingId).run();return fail(e.message,503);}
 }
 if(path==='/api/tyre-request'&&req.method==='POST'){
  const b=await req.json().catch(()=>null);if(!b)return fail('Invalid request.');for(const k of ['fullName','phone','tyreSize','quantity','preference'])if(!String(b[k]??'').trim())return fail(`Please provide ${k}.`);
  const customerId=uid(),requestId=uid();await env.DB.batch([
   env.DB.prepare('INSERT INTO bv_customers(id,full_name,phone,email,vehicle_reg,vehicle_make,vehicle_model) VALUES(?,?,?,?,?,?,?)').bind(customerId,b.fullName.trim(),b.phone.trim(),b.email||null,b.vehicleReg||null,b.vehicleMake||null,b.vehicleModel||null),
   env.DB.prepare('INSERT INTO bv_tyre_requests(id,customer_id,tyre_size,quantity,preference,notes) VALUES(?,?,?,?,?,?)').bind(requestId,customerId,b.tyreSize.trim(),Number(b.quantity),b.preference,b.notes||null)
  ]);
  await sendEmail(env,env.BUSINESS_EMAIL||'Bootle.valeting@gmail.com','New tyre price request',`Name: ${b.fullName}\nPhone: ${b.phone}\nTyre size: ${b.tyreSize}\nQuantity: ${b.quantity}\nPreference: ${b.preference}\nVehicle: ${b.vehicleReg||''} ${b.vehicleMake||''} ${b.vehicleModel||''}\nNotes: ${b.notes||''}`);
  return json({ok:true,requestId,message:'Your tyre price request has been received. We will contact you to discuss price and availability.'},201);
 }
 if(path==='/api/admin/setup'&&req.method==='POST'){
  const secret=req.headers.get('X-Setup-Secret');if(!env.ADMIN_SETUP_SECRET||secret!==env.ADMIN_SETUP_SECRET)return fail('Setup not authorised.',403);
  const b=await req.json().catch(()=>null);if(!b||!b.password||String(b.password).length<14)return fail('Set a password of at least 14 characters.');
  const salt=b64(crypto.getRandomValues(new Uint8Array(24))),hash=await hashPassword(b.password,salt);try{await env.DB.prepare('INSERT INTO bv_admin_users(id,username,password_hash,password_salt) VALUES(?,?,?,?)').bind(uid(),'admin',hash,salt).run();}catch{return fail('Admin account already exists.');}return json({ok:true,message:'Admin account created. Remove the setup secret after this step.'},201);
 }
 if(path==='/api/admin/login'&&req.method==='POST'){
  const ip=req.headers.get('CF-Connecting-IP')||'unknown';const recent=await env.DB.prepare("SELECT COUNT(*) AS n FROM bv_admin_login_attempts WHERE ip_address=? AND attempted_at>datetime('now','-15 minutes')").bind(ip).first();if(Number(recent?.n||0)>=8)return fail('Too many sign-in attempts. Please wait 15 minutes and try again.',429);
  const b=await req.json().catch(()=>null);const user=await env.DB.prepare('SELECT * FROM bv_admin_users WHERE username=?').bind('admin').first();if(!user||!b?.password||await hashPassword(b.password,user.password_salt)!==user.password_hash){await env.DB.prepare('INSERT INTO bv_admin_login_attempts(id,ip_address) VALUES(?,?)').bind(uid(),ip).run();return fail('Incorrect login details.',401);}
  await env.DB.prepare('DELETE FROM bv_admin_login_attempts WHERE ip_address=?').bind(ip).run();const token=b64(crypto.getRandomValues(new Uint8Array(32))),sig=await hmac(env.SESSION_SECRET,token),hash=b64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token)));await env.DB.prepare("INSERT INTO bv_admin_sessions(id_hash,admin_id,expires_at) VALUES(?,?,datetime('now','+8 hours'))").bind(hash,user.id).run();await env.DB.prepare("UPDATE bv_admin_users SET last_login_at=datetime('now') WHERE id=?").bind(user.id).run();return new Response(JSON.stringify({ok:true}),{headers:{'Content-Type':'application/json','Set-Cookie':`bv_admin=${token}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`,...securityHeaders}});
 }
 if(path.startsWith('/api/admin/')){
  const aid=await adminId(req,env);if(!aid)return fail('Please sign in.',401);
  if(path==='/api/admin/overview'&&req.method==='GET'){
   const londonDate=new Intl.DateTimeFormat('en-CA',{timeZone:'Europe/London',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
   const [today,pending,tyres,paid]=await Promise.all([
    env.DB.prepare("SELECT b.*,c.full_name,c.phone,c.email FROM bv_bookings b JOIN bv_customers c ON c.id=b.customer_id WHERE b.booking_date=? AND b.status IN ('confirmed','pending_payment') ORDER BY b.booking_time").bind(londonDate).all(),
    env.DB.prepare("SELECT COUNT(*) n FROM bv_bookings WHERE status='pending_payment'").first(),
    env.DB.prepare("SELECT COUNT(*) n FROM bv_tyre_requests WHERE status IN ('awaiting_call','quoted')").first(),
    env.DB.prepare("SELECT COALESCE(SUM(deposit_pence),0) n FROM bv_bookings WHERE payment_status='paid'").first()
   ]);return json({today:today.results||[],pendingBookings:pending?.n||0,tyreRequestsAwaitingCall:tyres?.n||0,depositsReceivedPence:paid?.n||0});
  }
  if(path==='/api/admin/logout'&&req.method==='POST'){
   const cookie=req.headers.get('Cookie')||'';const raw=cookie.split(';').map(x=>x.trim()).find(x=>x.startsWith('bv_admin='))?.slice(9);if(raw){const token=raw.split('.')[0];if(token){const hash=b64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token)));await env.DB.prepare('DELETE FROM bv_admin_sessions WHERE id_hash=?').bind(hash).run();}}
   return new Response(JSON.stringify({ok:true}),{headers:{'Content-Type':'application/json','Set-Cookie':'bv_admin=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0',...securityHeaders}});
  }
  if(path==='/api/admin/bookings/cancel'&&req.method==='POST'){
   const b=await req.json().catch(()=>null);if(!b?.id)return fail('Booking ID is required.');
   const row=await env.DB.prepare('SELECT id,status,payment_status FROM bv_bookings WHERE id=?').bind(b.id).first();if(!row)return fail('Booking not found.',404);if(row.status==='completed')return fail('Completed bookings cannot be cancelled.');
   await env.DB.prepare("UPDATE bv_bookings SET status='cancelled',updated_at=datetime('now') WHERE id=?").bind(b.id).run();
   return json({ok:true,refundRequired:row.payment_status==='paid',message:row.payment_status==='paid'?'Booking cancelled. A manual Stripe refund decision is still required.':'Booking cancelled.'});
  }
  if(path==='/api/admin/tyre-requests'&&req.method==='GET'){const r=await env.DB.prepare('SELECT t.*,c.full_name,c.phone,c.email,c.vehicle_reg,c.vehicle_make,c.vehicle_model FROM bv_tyre_requests t JOIN bv_customers c ON c.id=t.customer_id ORDER BY t.created_at DESC LIMIT 200').all();return json({requests:r.results||[]});}
  if(path==='/api/admin/bookings'&&req.method==='GET'){const r=await env.DB.prepare('SELECT b.*,c.full_name,c.phone,c.email,c.vehicle_reg FROM bv_bookings b JOIN bv_customers c ON c.id=b.customer_id ORDER BY b.booking_date DESC,b.booking_time DESC LIMIT 300').all();return json({bookings:r.results||[]});}
  if(path==='/api/admin/tyre-requests/approve'&&req.method==='POST'){
   const b=await req.json();if(!b.id||!validDateTime(b.date,b.time))return fail('Choose an available appointment time.');if(await slotCount(env.DB,b.date,b.time,'tyres')>=CAPACITY.tyres)return fail('That tyre appointment slot is full.',409);
   const reqRow=await env.DB.prepare("SELECT t.*,c.full_name,c.phone,c.email FROM bv_tyre_requests t JOIN bv_customers c ON c.id=t.customer_id WHERE t.id=? AND t.status IN ('awaiting_call','quoted')").bind(b.id).first();if(!reqRow)return fail('Tyre request not found.',404);
   const bookingId=uid();const approved=await env.DB.batch([env.DB.prepare("INSERT INTO bv_bookings(id,customer_id,department,service_name,booking_date,booking_time,status,deposit_pence,payment_status,customer_notes) SELECT ?,?,'tyres','Tyre fitting',?,?,'confirmed',0,'not_required',? WHERE (SELECT COUNT(*) FROM bv_bookings WHERE booking_date=? AND booking_time=? AND department='tyres' AND status='confirmed') < ? AND EXISTS (SELECT 1 FROM bv_tyre_requests WHERE id=? AND status IN ('awaiting_call','quoted'))").bind(bookingId,reqRow.customer_id,b.date,b.time,`Approved from tyre request ${b.id}`,b.date,b.time,CAPACITY.tyres,b.id),env.DB.prepare("UPDATE bv_tyre_requests SET status='approved',agreed_date=?,agreed_time=?,updated_at=datetime('now') WHERE id=? AND status IN ('awaiting_call','quoted') AND EXISTS (SELECT 1 FROM bv_bookings WHERE id=?)").bind(b.date,b.time,b.id,bookingId)]);if(!approved?.[0]?.meta?.changes)return fail('That tyre slot is full or the request was already handled.',409);
   if(reqRow.email)await sendEmail(env,reqRow.email,'Your tyre appointment is confirmed',`Hello ${reqRow.full_name},\nYour tyre appointment is confirmed for ${b.date} at ${b.time}. No deposit is required.`);return json({ok:true,bookingId});
  }
  return fail('Admin endpoint not found.',404);
 }
 return env.ASSETS ? env.ASSETS.fetch(req) : fail('Not found.',404);
}
export default { async fetch(req,env){try{return await route(req,env);}catch(e){return json({error:'An unexpected server error occurred.'},500);}} };
