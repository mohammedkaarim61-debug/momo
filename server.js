'use strict';
const http=require('node:http'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const scrypt=require('node:util').promisify(crypto.scrypt);
try{process.loadEnvFile(path.join(__dirname,'.env'))}catch{}
const E=process.env,PROD=E.NODE_ENV!=='development',PORT=Number(E.PORT)||3000;
const ORIGIN=(E.APP_ORIGIN||'').replace(/\/$/,'');
if(PROD&&!ORIGIN.startsWith('https://')){console.error('APP_ORIGIN=https://... is required in production');process.exit(1)}
const COOKIE=PROD?'__Host-sid':'sid',TTL=7*864e5;

const db=new DatabaseSync(E.DB_PATH||path.join(__dirname,'users.db'));
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT NOT NULL,email TEXT NOT NULL UNIQUE,country TEXT,phone TEXT,pass TEXT,role TEXT NOT NULL DEFAULT 'user',created TEXT NOT NULL,notes TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires INTEGER NOT NULL);`);
const q=(sql)=>db.prepare(sql); // كل القيم بتتبعت كـ ? فقط

class Fail extends Error{constructor(status,msg){super(msg);this.status=status}}
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const KDF={N:32768,r:8,p:3,maxmem:64*1024*1024};
async function hashPw(pw,salt=crypto.randomBytes(16)){return salt.toString('hex')+'$'+(await scrypt(pw,salt,64,KDF)).toString('hex')}
async function checkPw(pw,stored){
  const [salt,h]=stored.split('$');
  const got=(await hashPw(pw,Buffer.from(salt,'hex'))).split('$')[1];
  return crypto.timingSafeEqual(Buffer.from(got,'hex'),Buffer.from(h,'hex'));
}
const DUMMY='00'.repeat(16)+'$'+'00'.repeat(64);

const hits=new Map();
function limit(key,max,ms){
  const now=Date.now();let h=hits.get(key);
  if(!h||h.reset<now)hits.set(key,h={n:0,reset:now+ms});
  if(++h.n>max)throw Object.assign(new Fail(429,'محاولات كتير، استنى شوية وجرّب تاني.'),{retry:Math.ceil((h.reset-now)/1000)});
}
setInterval(()=>{for(const[k,h]of hits)if(h.reset<Date.now())hits.delete(k)},6e4).unref();

const str=(v,max)=>{if(v===undefined||v===null)return'';if(typeof v!=='string'||v.length>max)throw new Fail(400,'بيانات غير صالحة.');return v.trim()};
const TEXT=/^[\p{L}\p{M}\p{N} .'_-]*$/u;
const vEmail=v=>{const e=str(v,254).toLowerCase();if(!/^[^\s@<>"',;]+@[^\s@<>"',;]+\.[^\s@<>"',;]+$/.test(e))throw new Fail(400,'البريد الإلكتروني غير صحيح.');return e};
const vName=v=>{const n=str(v,60);if(n.length<2||!TEXT.test(n))throw new Fail(400,'اكتب اسمك (حرفين على الأقل، من غير رموز).');return n};
const vCountry=v=>{const c=str(v,60);if(!TEXT.test(c))throw new Fail(400,'اسم البلد غير صالح.');return c};
const vPhone=v=>{const p=str(v,25).replace(/[٠-٩]/g,d=>d.charCodeAt(0)-1632).replace(/[\s()-]/g,'');if(p&&!/^\+?\d{7,15}$/.test(p))throw new Fail(400,'رقم الهاتف غير صحيح.');return p};
const vPass=v=>{if(typeof v!=='string'||v.length<8||v.length>128)throw new Fail(400,'كلمة المرور لازم تكون 8 أحرف على الأقل.');return v};

const today=()=>new Date().toLocaleDateString('en-CA',{timeZone:'Africa/Cairo'});
const COLS=['الاسم','البريد الإلكتروني','البلد','رقم الهاتف','تاريخ التسجيل','ملاحظات'];
// حماية من حقن معادلات Excel + الحفاظ على صفر و + في رقم الهاتف
const safe=(v,i)=>{const s=String(v??'');return s&&(i===3||/^[=+\-@\t\r]/.test(s))?'\t'+s:s};
const row=u=>[u.name,u.email,u.country,u.phone,u.created,u.notes].map(safe);
const csv=rows=>'\ufeff'+[COLS,...rows].map(r=>r.map(c=>'"'+c.replace(/"/g,'""')+'"').join(',')).join('\r\n')+'\r\n';
function sendWebhook(u){
  const url=E.EXCEL_WEBHOOK_URL,key=E.EXCEL_WEBHOOK_SECRET;
  if(!url||!key||(PROD&&!url.startsWith('https://')))return;
  const body=JSON.stringify(Object.fromEntries(row(u).map((v,i)=>[COLS[i],v])));
  fetch(url,{method:'POST',headers:{'content-type':'application/json','x-webhook-secret':key},body,redirect:'error',signal:AbortSignal.timeout(5000)})
    .then(r=>{if(!r.ok)console.error('webhook status',r.status)}).catch(()=>console.error('webhook failed'));
}
function createUser(u){
  q('INSERT INTO users(name,email,country,phone,pass,created,notes) VALUES(?,?,?,?,?,?,?)').run(u.name,u.email,u.country,u.phone,u.pass,today(),u.notes);
  const saved=q('SELECT * FROM users WHERE email=?').get(u.email);sendWebhook(saved);return saved;
}

let certs,certsAt=0;
async function verifyGoogle(token){
  const bad=new Fail(401,'تعذّر الدخول عبر Google.');
  if(!E.GOOGLE_CLIENT_ID||typeof token!=='string')throw bad;
  try{
    const [h,p,s]=token.split('.'),head=JSON.parse(Buffer.from(h,'base64url')),c=JSON.parse(Buffer.from(p,'base64url'));
    if(!certs||Date.now()-certsAt>36e5){certs=(await(await fetch('https://www.googleapis.com/oauth2/v3/certs',{signal:AbortSignal.timeout(5000)})).json()).keys;certsAt=Date.now()}
    const jwk=certs.find(k=>k.kid===head.kid);
    if(head.alg!=='RS256'||!jwk||!crypto.verify('RSA-SHA256',Buffer.from(h+'.'+p),crypto.createPublicKey({key:jwk,format:'jwk'}),Buffer.from(s,'base64url')))throw bad;
    if(c.aud!==E.GOOGLE_CLIENT_ID||!/^(https:\/\/)?accounts\.google\.com$/.test(c.iss)||c.exp*1000<Date.now()||c.email_verified!==true)throw bad;
    return c;
  }catch{throw bad}
}

const readCookie=req=>(req.headers.cookie||'').split(/;\s*/).map(c=>c.split('=')).find(c=>c[0]===COOKIE)?.[1];
const currentUser=req=>{const t=readCookie(req);return t&&q('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?').get(sha(t),Date.now())};
const cookie=(v,age)=>`${COOKIE}=${v}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${PROD?'; Secure':''}`;
function startSession(req,res,u){
  const old=readCookie(req);if(old)q('DELETE FROM sessions WHERE token=?').run(sha(old));
  q('DELETE FROM sessions WHERE expires<?').run(Date.now());
  const t=crypto.randomBytes(32).toString('hex');
  q('INSERT INTO sessions VALUES(?,?,?)').run(sha(t),u.id,Date.now()+TTL);
  res.setHeader('Set-Cookie',cookie(t,TTL/1000));
}
const pub=u=>u?{name:u.name,email:u.email,provider:u.pass?'email':'google'}:null;
function requireAdmin(req){const u=currentUser(req);if(!u)throw new Fail(401,'سجّل الدخول الأول.');if(u.role!=='admin')throw new Fail(403,'غير مسموح.');return u}

async function readJson(req){
  if(!/^application\/json/.test(req.headers['content-type']||''))throw new Fail(415,'نوع الطلب غير مدعوم.');
  let b='';for await(const c of req){b+=c;if(b.length>8192)throw new Fail(413,'الطلب كبير جدًا.')}
  try{const j=JSON.parse(b||'{}');if(j&&typeof j==='object'&&!Array.isArray(j))return j}catch{}
  throw new Fail(400,'بيانات غير صالحة.');
}
const AD=E.ADS==='0'?'':' https:'; // الإعلان مسموح افتراضيًا، و ADS=0 يمنعه
const CSP=["default-src 'self'","script-src 'self' 'unsafe-inline' 'unsafe-eval' https://www.googletagmanager.com https://accounts.google.com/gsi/client"+AD,
"worker-src 'self' blob:","style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://accounts.google.com/gsi/style","font-src https://fonts.gstatic.com",
"img-src 'self' data: blob: https://*.google-analytics.com https://www.googletagmanager.com"+AD,"connect-src 'self' https://*.google-analytics.com https://*.analytics.google.com https://*.googletagmanager.com https://accounts.google.com/gsi/"+AD,
"frame-src https://accounts.google.com/gsi/"+AD,"manifest-src 'self' blob:","object-src 'none'","base-uri 'self'","form-action 'self'","frame-ancestors 'none'"].join('; ');
const send=(res,status,body,type='application/json; charset=utf-8',extra={})=>{res.writeHead(status,{'content-type':type,'cache-control':'no-store',...extra});res.end(type.startsWith('application/json')?JSON.stringify(body):body)};

async function handle(req,res){
  res.setHeader('Content-Security-Policy',CSP);res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy','same-origin-allow-popups');
  const url=new URL(req.url,'http://local'),p=url.pathname,m=req.method;
  const proxy=E.TRUST_PROXY==='1';
  const ip=(proxy&&req.headers['x-forwarded-for']?.split(',').pop().trim())||req.socket.remoteAddress;
  if(PROD){
    if(!(req.socket.encrypted||(proxy&&req.headers['x-forwarded-proto']==='https'))){
      if(m==='GET'||m==='HEAD'){res.writeHead(308,{location:ORIGIN+p+url.search});return res.end()}
      throw new Fail(403,'HTTPS مطلوب.');
    }
    res.setHeader('Strict-Transport-Security','max-age=31536000; includeSubDomains');
  }
  // قائمة ملفات ثابتة فقط: .env وقاعدة البيانات والكود لا يمكن طلبهم
  const file={'/':['index.html','text/html'],'/index.html':['index.html','text/html'],'/sw.js':['sw.js','text/javascript']}[p];
  if(file&&(m==='GET'||m==='HEAD'))return send(res,200,fs.readFileSync(path.join(__dirname,file[0])),file[1]+'; charset=utf-8',{'cache-control':'no-cache'});

  if(p==='/admin'||p.startsWith('/admin/')||p.startsWith('/api/admin')){
    requireAdmin(req);
    if(m==='GET'&&p==='/admin')return send(res,200,'<!doctype html><meta charset="utf-8"><body dir="rtl"><h1>لوحة الأدمن</h1><a href="/api/admin/export.csv">تنزيل المستخدمين (CSV)</a>','text/html; charset=utf-8');
    if(m==='GET'&&p==='/api/admin/export.csv')return send(res,200,csv(q("SELECT * FROM users WHERE role='user' ORDER BY id").all().map(row)),'text/csv; charset=utf-8',{'content-disposition':'attachment; filename="users_export.csv"'});
    throw new Fail(404,'غير موجود.');
  }
  if(m==='GET'&&p==='/api/me')return send(res,200,{user:pub(currentUser(req)),googleClientId:E.GOOGLE_CLIENT_ID||''});
  if(m!=='POST'||!p.startsWith('/api/'))throw new Fail(404,'غير موجود.');

  if(req.headers.origin!==(PROD?ORIGIN:ORIGIN||'http://'+req.headers.host))throw new Fail(403,'مصدر الطلب مرفوض.');
  const b=await readJson(req);
  if(p==='/api/logout'){const t=readCookie(req);if(t)q('DELETE FROM sessions WHERE token=?').run(sha(t));res.setHeader('Set-Cookie',cookie('',0));return send(res,200,{ok:true})}
  if(p==='/api/register'){
    limit('reg:'+ip,5,36e5);
    const u={name:vName(b.name),email:vEmail(b.email),country:vCountry(b.country),phone:vPhone(b.phone),notes:'تسجيل بالبريد'};
    u.pass=await hashPw(vPass(b.password));
    if(q('SELECT 1 FROM users WHERE email=?').get(u.email))throw new Fail(409,'البريد ده مسجّل قبل كده. جرّب تسجيل الدخول.');
    const saved=createUser(u);startSession(req,res,saved);return send(res,201,{user:pub(saved)});
  }
  if(p==='/api/login'){
    limit('login:'+ip,20,9e5);
    const email=vEmail(b.email);limit('login:'+ip+':'+email,5,9e5);
    const pw=str(b.password,128)&&b.password,u=q('SELECT * FROM users WHERE email=?').get(email);
    const ok=await checkPw(pw||'',u?.pass||DUMMY);
    if(!u||!u.pass||!ok)throw new Fail(401,'البريد أو كلمة المرور غير صحيحة.');
    startSession(req,res,u);return send(res,200,{user:pub(u)});
  }
  if(p==='/api/google'){
    limit('google:'+ip,20,9e5);
    const c=await verifyGoogle(b.credential),email=vEmail(c.email);
    let u=q('SELECT * FROM users WHERE email=?').get(email);
    if(u?.role==='admin')throw new Fail(403,'غير مسموح.');
    if(u?.pass){ // Google أثبت ملكية البريد: نلغي أي كلمة سر/جلسات قديمة ممكن حد تاني عملها
      q('UPDATE users SET pass=NULL WHERE id=?').run(u.id);q('DELETE FROM sessions WHERE user_id=?').run(u.id);u.pass=null}
    u??=createUser({name:String(c.name||'').replace(/[^\p{L}\p{M}\p{N} .'_-]/gu,'').slice(0,60)||email.split('@')[0],email,country:'',phone:'',pass:null,notes:'تسجيل عبر Google'});
    startSession(req,res,u);return send(res,200,{user:pub(u)});
  }
  throw new Fail(404,'غير موجود.');
}

async function seedAdmin(){
  if(!E.ADMIN_EMAIL||!E.ADMIN_PASSWORD)return;
  if(E.ADMIN_PASSWORD.length<12){console.error('ADMIN_PASSWORD must be 12+ chars');process.exit(1)}
  const email=vEmail(E.ADMIN_EMAIL),hash=await hashPw(E.ADMIN_PASSWORD);
  q("INSERT INTO users(name,email,pass,role,created) VALUES('Admin',?,?,'admin',?) ON CONFLICT(email) DO UPDATE SET pass=excluded.pass,role='admin'").run(email,hash,today());
  q('DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE email=?)').run(email);
}
seedAdmin().then(()=>http.createServer((req,res)=>handle(req,res).catch(e=>{
  const known=e instanceof Fail;
  if(!known)console.error(new Date().toISOString(),e.message); // التفاصيل في سجل السيرفر فقط
  if(res.headersSent)return res.end();
  send(res,known?e.status:500,{error:known?e.message:'حصل خطأ غير متوقع.'},undefined,e.retry?{'retry-after':String(e.retry)}:{});
})).listen(PORT,()=>console.log('listening on',PORT)));
