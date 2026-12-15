const PROJECT = 'vps-tracker-dd5e5';
const OWNER_EMAIL = 'abobakrmarzouq@gmail.com';
const ROOT = `projects/${PROJECT}/databases/(default)/documents`;
const STORE = `https://firestore.googleapis.com/v1/${ROOT}`;
const MAX_DEVICES = 32;
const MAX_USERS = 100;
const json = (body, status = 200) => Response.json(body, {status, headers: {'Cache-Control': 'no-store'}});
// الويب بيكلم الـ Worker من المتصفح، فلازم CORS على أصول التطبيق بس (مش *)
const ALLOWED_ORIGINS = new Set(['https://vps-tracker-dd5e5.web.app','https://vps-tracker-dd5e5.firebaseapp.com']);
const corsHeaders = (origin) => ({
  'Access-Control-Allow-Origin': origin,
  'Vary': 'Origin',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Max-Age': '600'
});
const str = (v) => ({stringValue: v});
const sf = (d, n) => d?.fields?.[n]?.stringValue || '';
const active = (d) => d?.fields?.active?.booleanValue === true;
const emailOf = (d) => d.name.slice(d.name.lastIndexOf('/') + 1);
const path = (parts) => parts.map(encodeURIComponent).join('/');
const textEncode = new TextEncoder();
const base64url = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
const encode = (o) => base64url(textEncode.encode(JSON.stringify(o)));
let cachedAccess;

async function googleToken(env) {
  if (cachedAccess && cachedAccess.exp > Date.now() + 60000) return cachedAccess.token;
  const key = JSON.parse(env.VPST_GOOGLE_SERVICE_ACCOUNT);
  if (key.project_id !== PROJECT || !key.client_email || !key.private_key) throw Error('bad_service_account');
  const now = Math.floor(Date.now()/1000);
  const head = encode({alg:'RS256',typ:'JWT',kid:key.private_key_id});
  const claims = encode({iss:key.client_email, aud:'https://oauth2.googleapis.com/token', iat:now, exp:now+3600,
    scope:'https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/identitytoolkit'});
  const unsigned = `${head}.${claims}`;
  const der = Uint8Array.from(atob(key.private_key.replace(/-----[^-]+-----|\s/g,'')), c=>c.charCodeAt(0));
  const cryptoKey = await crypto.subtle.importKey('pkcs8',der,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
  const sig = base64url(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', cryptoKey, textEncode.encode(unsigned))));
  const res = await fetch('https://oauth2.googleapis.com/token', {method:'POST', body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion:`${unsigned}.${sig}`})});
  if (!res.ok) { await res.text(); throw Error('service_account_token_failed'); }
  const data = await res.json();
  if (!data.access_token) throw Error('service_account_token_failed');
  cachedAccess = {token:data.access_token, exp:Date.now()+data.expires_in*1000};
  return cachedAccess.token;
}

async function authenticatedUser(idToken, env) {
  const res = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(env.VPST_FIREBASE_WEB_API_KEY)}`, {
    method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({idToken})
  });
  if (res.status >= 500 || res.status === 429) { await res.text(); return 503; }
  if (!res.ok) { await res.text(); return 401; }
  const user = (await res.json()).users?.[0];
  if (!user) return 401;
  if (!user.email || !user.localId || user.disabled) return 403;
  return user;
}

// أي مستخدم مفعّل بيبعت تنبيهات. الهوية بتتأكد من توكن فايربيز، والحساب لازم يكون موجود ومفعّل.
async function authorize(idToken, env) {
  const user=await authenticatedUser(idToken,env);
  if(typeof user==='number') return user;
  if (user.email === OWNER_EMAIL) return user.localId === env.VPST_OWNER_UID ? user : 403;
  const token=await googleToken(env);
  const account=await google(`${STORE}/${path(['users',user.email.toLowerCase()])}`,token);
  let profile;
  if(account.status===404) await account.text(); else profile=await parse(account);
  return active(profile) ? user : 403;
}

function header(token) { return {'Authorization':`Bearer ${token}`,'Content-Type':'application/json'}; }
async function google(url, token, payload) {
  return fetch(url, {headers:header(token), ...(payload ? {method:'POST',body:JSON.stringify(payload)} : {})});
}
async function parse(res) {
  if (!res.ok) { await res.text(); throw Error(`upstream_${res.status}`); }
  return res.json();
}
async function recipients(token, to) {
  if (to !== '*') {
    const res = await google(`${STORE}/${path(['users',to])}`,token);
    if (res.status === 404) { await res.text(); return []; }
    const doc = await parse(res);
    return active(doc) ? [{email:emailOf(doc),name:sf(doc,'name')}] : [];
  }
  const data = await parse(await google(`${STORE}:runQuery`,token,{structuredQuery:{
    from:[{collectionId:'users'}], limit:MAX_USERS+1,
    where:{fieldFilter:{field:{fieldPath:'active'},op:'EQUAL',value:{booleanValue:true}}}
  }}));
  const users = data.filter(x=>x.document).map(x=>({email:emailOf(x.document),name:sf(x.document,'name')}));
  if (users.length > MAX_USERS) throw Error('too_many_users');
  return users;
}
async function save(token, users, id, title, body, recipient, sender) {
  const writes = users.map(({email})=>({update:{name:`${ROOT}/inboxes/${email}/alerts/${id}`,fields:{
    title:str(title), body:str(body), sender:str(sender), unread:{booleanValue:true}
  }},updateTransforms:[{fieldPath:'sentAt',setToServerValue:'REQUEST_TIME'}],currentDocument:{exists:false}}));
  writes.push({update:{name:`${ROOT}/alertEvents/${id}`,fields:{recipient:str(recipient), sender:str(sender), count:{integerValue:String(users.length)}}},
    updateTransforms:[{fieldPath:'sentAt',setToServerValue:'REQUEST_TIME'}],currentDocument:{exists:false}});
  const res = await google(`${STORE}:commit`,token,{writes});
  if (res.status === 409 || res.status === 400) {
    const e = await res.json();
    if (e.error?.status === 'ALREADY_EXISTS' || e.error?.status === 'FAILED_PRECONDITION') return false;
    throw Error('commit_conflict');
  }
  await parse(res);
  return true;
}
async function push(token, users, id, title, body, kind='', recipientUid='', registry='alertDevices') {
  const allowed = new Set(users.map(u=>u.email));
  const cutoff = new Date(Date.now() - 7*86400000).toISOString();
  const data=await parse(await google(`${STORE}:runQuery`,token,{structuredQuery:{from:[{collectionId:registry}],limit:401,
    where:{fieldFilter:{field:{fieldPath:'updatedAt'},op:'GREATER_THAN_OR_EQUAL',value:{timestampValue:cutoff}}}
  }}));
  const relevant=data.filter(x=>x.document).map(x=>x.document).filter(d=>allowed.has(sf(d,'email')) && sf(d,'token') && sf(d,'uid') && (!recipientUid || sf(d,'uid')===recipientUid));
  const unique = [...new Map(relevant.map(d=>[sf(d,'token'),d])).values()];
  let accepted = 0, failed = 0;
  const batch = unique.slice(0,MAX_DEVICES);
  for(let i=0;i<batch.length;i+=5) await Promise.all(batch.slice(i,i+5).map(async d=>{
    try {
      // Data-only lets the APK verify the current account before posting the actual alert text.
      const res=await google(`https://fcm.googleapis.com/v1/projects/${PROJECT}/messages:send`,token,{message:{
        token:sf(d,'token'), android:{priority:'HIGH',ttl:'86400s'},
        data:{alertId:id,recipientUid:sf(d,'uid'),title,body,...(kind?{kind}:{})}
      }});
      await res.text();
      if(res.ok) accepted++; else failed++;
    } catch (_) { failed++; }
  }));
  return {accepted, failed, skipped:Math.max(0,unique.length-MAX_DEVICES), truncated:data.filter(x=>x.document).length>400};
}

async function requestCreated(idToken,env) {
  const caller=await authenticatedUser(idToken,env);
  if(typeof caller==='number') return json({error:'not_authorized'},caller);
  if(caller.email===OWNER_EMAIL || caller.email.includes('/') || !/^[\w-]{1,128}$/.test(caller.localId))
    return json({error:'not_eligible'},403);
  const token=await googleToken(env);
  const req=await google(`${STORE}/${path(['requests',caller.email])}`,token);
  if(req.status===404) { await req.text(); return json({error:'no_pending_request'},404); }
  const doc=await parse(req);
  const attempt=sf(doc,'attemptId');
  if(attempt && !/^[a-f0-9-]{36}$/.test(attempt)) return json({error:'invalid_attempt'},403);
  const submitted=attempt?doc.fields?.submittedAt?.timestampValue:doc.createTime;
  const age=Date.now()-Date.parse(submitted);
  if(sf(doc,'email')!==caller.email || sf(doc,'requesterUid')!==caller.localId || sf(doc,'status')!=='pending'
      || doc.fields?.ownerNotificationClaimed?.booleanValue === true || !Number.isFinite(age) || age < -10000 || age>600000 || !doc.updateTime)
    return json({error:'not_a_fresh_pending_request'},403);

  // Claim the submitted attempt, not the account forever. Firestore preconditions stop duplicate sends.
  const id=crypto.randomUUID();
  const receipt=`${ROOT}/requestPushClaims/${caller.localId}${attempt?'_'+attempt:''}`;
  const claimed=await google(`${STORE}:commit`,token,{writes:[
    {update:{name:doc.name,fields:{ownerNotificationClaimed:{booleanValue:true}}},
     updateMask:{fieldPaths:["ownerNotificationClaimed"]},currentDocument:{updateTime:doc.updateTime}},
    {update:{name:receipt,fields:{eventId:str(id)}},currentDocument:{exists:false},
     updateTransforms:[{fieldPath:'claimedAt',setToServerValue:'REQUEST_TIME'}]}
  ]});
  if(!claimed.ok) {
    const conflict=await claimed.json();
    if(['ALREADY_EXISTS','FAILED_PRECONDITION','ABORTED'].includes(conflict.error?.status))
      return json({ok:true,skipped:true});
    return json({error:'push_claim_failed'},502);
  }
  await claimed.text();
  // Coalesce bursts of separate accounts into at most one owner ping per 30-second window.
  // Every saved request remains visible in the pending count and Users screen.
  const bucket=Math.floor(Date.now()/30000);
  const slot=await google(`${STORE}:commit`,token,{writes:[{
    update:{name:`${ROOT}/requestPushWindows/${bucket}`,fields:{}},currentDocument:{exists:false},
    updateTransforms:[{fieldPath:'claimedAt',setToServerValue:'REQUEST_TIME'}]
  }]});
  if(!slot.ok) {
    const conflict=await slot.json();
    if(['ALREADY_EXISTS','FAILED_PRECONDITION','ABORTED'].includes(conflict.error?.status))
      return json({ok:true,coalesced:true});
    return json({error:'push_window_failed'},502);
  }
  await slot.text();
  const counts=await push(token,[{email:OWNER_EMAIL}],id,'طلب صلاحية جديد',
    'فيه طلب جديد في VP Tracker. افتح الأدمن ثم المستخدمون عشان تراجعه.', 'access_request',env.VPST_OWNER_UID);
  return json({ok:true,...counts});
}

async function releaseForUser(idToken, env, requestInput) {
  const user=await authenticatedUser(idToken,env);
  if(typeof user==='number') return json({error:'not_authorized'},user);
  if(!/^[\w-]{1,128}$/.test(user.localId) || user.email.includes('/')) return json({error:'not_eligible'},403);
  const owner=user.email===OWNER_EMAIL && user.localId===env.VPST_OWNER_UID;
  const token=await googleToken(env);
  const profileResponse=await google(`${STORE}/${path(['users',user.email.toLowerCase()])}`,token);
  let profile;
  if(profileResponse.status===404) await profileResponse.text(); else profile=await parse(profileResponse);
  if(!owner && !active(profile)) return json({error:'not_eligible'},403);
  const response=await google(`${STORE}/appConfig/release`,token);
  if(response.status===404) {await response.text();return requestInput?json({error:'no_release'},404):json({versionCode:0});}
  const release=await parse(response);
  const versionCode=Number(release.fields?.versionCode?.integerValue);
  const versionName=sf(release,'versionName');
  if(!Number.isSafeInteger(versionCode)||versionCode<1||versionCode>2147483647||!/^[0-9]+([.][0-9]+){1,3}$/.test(versionName))
    return json({error:'invalid_release'},502);
  // Viewers get metadata only, never a potentially private release URL.
  if(!requestInput)return json({versionCode,versionName});
  const {current,target}=requestInput;
  if(!Number.isSafeInteger(current)||current<1||target!==versionCode||current>=versionCode)
    return json({error:'release_changed_or_current'},409);
  const name=(sf(profile,'name')||user.email).replace(/[\u0000-\u001f\u007f]/g,' ').slice(0,150);
  const email=user.email.slice(0,254);
  const requestId=`${user.localId}_${versionCode}`;
  const id=crypto.randomUUID();
  const title='طلب تحديث التطبيق';
  const body=`${name} (${email}) طلب تحديث VP Tracker إلى v${versionName}.`;
  const res=await google(`${STORE}:commit`,token,{writes:[
    {update:{name:`${ROOT}/updateRequests/${requestId}`,fields:{name:str(name),email:str(email),versionName:str(versionName),
      versionCode:{integerValue:String(versionCode)}}},currentDocument:{exists:false},
     updateTransforms:[{fieldPath:'requestedAt',setToServerValue:'REQUEST_TIME'}]},
    {update:{name:`${ROOT}/inboxes/${OWNER_EMAIL}/alerts/${id}`,fields:{title:str(title),body:str(body),sender:str(email),unread:{booleanValue:true}}},
     currentDocument:{exists:false},updateTransforms:[{fieldPath:'sentAt',setToServerValue:'REQUEST_TIME'}]}
  ]});
  if(!res.ok) {
    const conflict=await res.json();
    if(['ALREADY_EXISTS','FAILED_PRECONDITION','ABORTED'].includes(conflict.error?.status)) {
      const written=await google(`${STORE}/updateRequests/${requestId}`,token);
      if(written.ok) {await written.text();return json({ok:true,duplicate:true});}
      await written.text();
    }
    return json({error:'request_not_saved'},502);
  }
  await res.text();
  try {
    const counts=await push(token,[{email:OWNER_EMAIL}],id,title,body,'update_request',env.VPST_OWNER_UID);
    return json({ok:true,...counts});
  } catch (_) {return json({ok:true,pushError:true});}
}

async function resolveApplicant(idToken, env, input) {
  const owner=await authenticatedUser(idToken,env);
  if(typeof owner==='number')return json({error:'not_authorized'},owner);
  if(owner.email!==OWNER_EMAIL||owner.localId!==env.VPST_OWNER_UID)return json({error:'not_owner'},403);
  const key=input?.key;
  if(typeof key!=='string'||!key||key.length>254||key.includes('/'))return json({error:'invalid_fields'},400);
  const token=await googleToken(env);
  const req=await google(`${STORE}/${path(['requests',key])}`,token);
  if(req.status===404){await req.text();return json({error:'no_request'},404);}
  const doc=await parse(req);
  if(!['pending','approved'].includes(sf(doc,'status')))return json({error:'not_eligible'},409);
  const supplied=sf(doc,'email')||(key.includes('@')?key:'');
  if(supplied)return json({email:supplied.trim().toLowerCase()});
  const uid=sf(doc,'requesterUid')||key;
  if(!/^[\w-]{1,128}$/.test(uid))return json({error:'invalid_uid'},400);
  const auth=await google(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT}/accounts:lookup`,token,{localId:[uid]});
  if(auth.status===403){await auth.text();return json({error:'legacy_uid_lookup_requires_firebase_auth_viewer'},403);}
  const account=(await parse(auth)).users?.[0];
  if(!account?.email||account.localId!==uid||account.disabled)return json({error:'no_active_auth_account'},404);
  return json({email:account.email.trim().toLowerCase()});
}

async function requestDecision(idToken, env, input) {
  const user=await authenticatedUser(idToken,env);
  if(typeof user==='number')return json({error:'not_authorized'},user);
  if(user.email!==OWNER_EMAIL || user.localId!==env.VPST_OWNER_UID)return json({error:'not_owner'},403);
  const email=input?.email, attempt=input?.attempt;
  if(typeof email!=='string'||email.length>254||!email||email.includes('/') ||
     typeof attempt!=='string'||(attempt&&!/^[a-f0-9-]{36}$/.test(attempt)))return json({error:'invalid_fields'},400);
  const token=await googleToken(env);
  const response=await google(`${STORE}/${path(['requests',email])}`,token);
  if(response.status===404){await response.text();return json({error:'no_request'},404);}
  const doc=await parse(response);
  const status=sf(doc,'status'), uid=sf(doc,'requesterUid');
  const age=Date.now()-Date.parse(doc.updateTime);
  if(!['approved','rejected'].includes(status)||sf(doc,'attemptId')!==attempt||!Number.isFinite(age)||age < -10000||age>600000)
    return json({error:'not_a_recent_decision'},409);
  if(!/^[\w-]{1,128}$/.test(uid))return json({ok:true,noRecipient:true});
  const id=crypto.randomUUID();
  const legacy=String(doc.createTime||'').replace(/[^0-9]/g,'');
  const res=await google(`${STORE}:commit`,token,{writes:[{update:{name:`${ROOT}/decisionPushClaims/${uid}_${attempt||legacy}_${status}`,
    fields:{decision:str(status)}},currentDocument:{exists:false},updateTransforms:[{fieldPath:'claimedAt',setToServerValue:'REQUEST_TIME'}]}]});
  if(!res.ok){const e=await res.json();if(['ALREADY_EXISTS','FAILED_PRECONDITION','ABORTED'].includes(e.error?.status))return json({ok:true,duplicate:true});return json({error:'claim_failed'},502);}
  await res.text();
  const recipient=sf(doc,'email')||email;
  const counts=await push(token,[{email:recipient}],id,'حالة طلب الصلاحية',status==='approved'?'طلبك اتقبل. افتح VP Tracker وسجّل دخول.':'طلبك اترفض. افتح VP Tracker عشان تتابع الحالة.', 'request_decision',uid,'requestDevices');
  return json({ok:true,...counts});
}

async function handle(req, env) {
    const url = new URL(req.url);
    const configured = Boolean(env.VPST_GOOGLE_SERVICE_ACCOUNT && env.VPST_FIREBASE_WEB_API_KEY && env.VPST_OWNER_UID);
    if(req.method==='GET' && url.pathname==='/health') return json({service:'vp-tracker-push',configured},configured?200:503);
    const listing=req.method==='GET' && url.pathname==='/recipients';
    const requestNotify=req.method==='POST' && url.pathname==='/request-created';
    const releaseInfo=req.method==='GET' && url.pathname==='/release';
    const updateNotify=req.method==='POST' && url.pathname==='/request-update';
    const decisionNotify=req.method==='POST' && url.pathname==='/request-decision';
    const resolver=req.method==='POST' && url.pathname==='/resolve-applicant';
    if(!listing && !requestNotify && !releaseInfo && !updateNotify && !decisionNotify && !resolver && (req.method!=='POST' || url.pathname!=='/send')) return json({error:'not_found'},404);
    if(!configured) return json({error:'not_configured'},503);
    const auth=req.headers.get('authorization')||'';
    if(!/^Bearer [\w.-]{30,8192}$/.test(auth)) return json({error:'missing_token'},401);
    if(requestNotify) {
      try {return await requestCreated(auth.slice(7),env);}
      catch(_) {return json({error:'request_push_unavailable'},502);}
    }
    if(releaseInfo) {
      try {return await releaseForUser(auth.slice(7),env,null);}
      catch(_) {return json({error:'release_unavailable'},502);}
    }
    let inData;
    if(!listing) try {
      const reader = req.body.getReader();
      const chunks=[]; let len=0;
      while(true){const {done,value}=await reader.read();if(done)break;len+=value.length;if(len>10000){await reader.cancel();return json({error:'too_large'},413);}chunks.push(value);}
      const buffer=new Uint8Array(len);let offset=0;for(const chunk of chunks){buffer.set(chunk,offset);offset+=chunk.length;}
      inData=JSON.parse(new TextDecoder().decode(buffer));
    } catch (_) {return json({error:'invalid_json'},400);}
    if(resolver) {
      try{return await resolveApplicant(auth.slice(7),env,inData);}
      catch(_){return json({error:'applicant_lookup_unavailable'},502);}
    }
    if(decisionNotify) {
      try{return await requestDecision(auth.slice(7),env,inData);}
      catch(_){return json({error:'decision_notification_unavailable'},502);}
    }
    if(updateNotify) {
      if(!inData||typeof inData!=='object'||Array.isArray(inData))return json({error:'invalid_fields'},400);
      try {return await releaseForUser(auth.slice(7),env,inData);}
      catch(_) {return json({error:'update_request_unavailable'},502);}
    }
    const {id,recipient,title,body}=inData||{};
    if(!listing && (typeof id!=='string'||!/^[a-f0-9-]{36}$/.test(id)||typeof recipient!=='string'||!(recipient==='*'||/^[^/@\s]{1,128}@[a-z0-9.\-]{1,127}$/.test(recipient))||
      typeof title!=='string'||!title.trim()||title.length>200||typeof body!=='string'||!body.trim()||body.length>1000 || textEncode.encode(title+body).length>3500)) return json({error:'invalid_fields'},400);
    try {
      const caller = await authorize(auth.slice(7),env);
      if(typeof caller==='number') return json({error:'sender_not_authorized'},caller);
      const token=await googleToken(env);
      if(listing) return json({users:await recipients(token,'*')});
      const existing=await google(`${STORE}/alertEvents/${id}`,token);
      if(existing.ok) {
        const doc=await existing.json();
        if(sf(doc,'recipient')!==recipient || (sf(doc,'sender')||OWNER_EMAIL)!==caller.email) return json({error:'request_id_conflict'},409);
        return json({ok:true,inbox:Number(doc.fields.count.integerValue),duplicate:true});
      }
      if(existing.status!==404) await parse(existing);
      else await existing.text();
      const users=await recipients(token,recipient);
      if(!users.length) return json({error:'no_active_recipients'},404);
      const written=await save(token,users,id,title.trim(),body.trim(),recipient,caller.email);
      if(!written) return json({ok:true,inbox:users.length,duplicate:true});
      let counts;
      try { counts=await push(token,users,id,title.trim(),body.trim()); }
      catch (_) { counts={accepted:0,failed:0,skipped:0,truncated:false,pushError:true}; }
      return json({ok:true,inbox:users.length,...counts});
    } catch (e) {
      if (e.message==='too_many_users') return json({error:'too_many_users'},422);
      return json({error:'service_unavailable'},502);
    }
}

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin');
    const allowed = origin && ALLOWED_ORIGINS.has(origin) ? origin : null;
    if (req.method === 'OPTIONS') {
      if (!allowed) return json({error: 'origin_not_allowed'}, 403);
      return new Response(null, {status: 204, headers: corsHeaders(allowed)});
    }
    const res = await handle(req, env);
    if (allowed && res && res.headers) {
      const h = corsHeaders(allowed);
      for (const k in h) res.headers.set(k, h[k]);
    }
    return res;
  }
};
