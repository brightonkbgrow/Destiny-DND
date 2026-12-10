import {initializeApp} from 'https://www.gstatic.com/firebasejs/11.10.0/firebase-app.js';
import {getAuth,setPersistence,browserLocalPersistence,GoogleAuthProvider,signInWithPopup,signInWithEmailAndPassword,createUserWithEmailAndPassword,sendPasswordResetEmail,signInWithCustomToken,signOut,onAuthStateChanged} from 'https://www.gstatic.com/firebasejs/11.10.0/firebase-auth.js';
import {HUB,ORIGINS} from './sso-config.js';
const config={apiKey:'AIzaSyB8iCYxuTobnOCdj9VvtzM-yrufmh8lhYU',authDomain:'dnd-destiny.firebaseapp.com',projectId:'dnd-destiny',appId:'1:198730411044:web:fcd03267a06dbfd0053cb1'};
const auth=getAuth(initializeApp(config));
const central=location.origin===HUB;
const sidKey='vanguard-sso-session-v1', pendingKey='vanguard-sso-pending-v1', checkedKey='vanguard-sso-checked-v1';
const valid=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v);
const base64=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const random=()=>base64(crypto.getRandomValues(new Uint8Array(32)));
const hash=async v=>base64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(v)));
const sid=()=>localStorage.getItem(sidKey);
let active=false, initialized=false, pendingCheck=null, lastCheck=0, navigating=false, startupError=null;
// Always verify on a new document; throttle only repeated checks in this document.
const FOCUS_INTERVAL=60000, POLL_INTERVAL=300000;
const releaseCover=()=>window.vanguardReleaseCover?.();
const notify=()=>window.dispatchEvent(new CustomEvent('vanguard-auth-change',{detail:{user:active?auth.currentUser:null}}));
async function api(action,body={},useToken=true){
 const token=useToken?await auth.currentUser?.getIdToken():null;
 const res=await fetch(HUB+'/api/sso/'+action,{method:'POST',cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},body:JSON.stringify(body),signal:AbortSignal.timeout(15000)});
 const data=await res.json().catch(()=>({error:'invalid-server-response'}));
 if(!res.ok){const err=new Error(data.error||'sso-unavailable');err.status=res.status;err.code=data.error||'sso-unavailable';throw err;}
 return data;
}
async function clearLocal(){active=false;localStorage.removeItem(sidKey);await signOut(auth);notify();}
async function verify(){
 if(pendingCheck)return pendingCheck;
 pendingCheck=(async()=>{
  if(!auth.currentUser||!valid(sid())){active=false;notify();return false;}
  const currentSid=sid(), currentUid=auth.currentUser.uid;
  lastCheck=Date.now();
  try{
   const data=await api('status',{sid:currentSid});
   if(sid()!==currentSid||auth.currentUser?.uid!==currentUid)return false;
   if(!data.active){await clearLocal();return false;}
   active=true;startupError=null;notify();return true;
  }catch(e){
   if(sid()!==currentSid||auth.currentUser?.uid!==currentUid)return false;
   if(e.status===401&&['invalid-session','invalid-identity'].includes(e.code)){await clearLocal();return false;}
   // Network outages must not destroy local work or cached credentials. Fail closed for cloud requests.
   active=false;notify();throw e;
  }
 })().finally(()=>{pendingCheck=null;});
 return pendingCheck;
}
function here(){return location.pathname+location.search+location.hash;}
function safeReturn(raw){try{const u=new URL(raw||'/',HUB);return u.origin===HUB&&!u.pathname.startsWith('/api/')&&u.pathname!=='/auth'&&u.pathname!=='/auth/'?u.href:HUB+'/';}catch{return HUB+'/';}}
async function goLogin(silent=false){
 if(central){window.vanguardShowCover?.();location.assign(HUB+'/auth?return='+encodeURIComponent(safeReturn(here())));return;}
 if(!ORIGINS.includes(location.origin))throw Error('This deployment origin is not configured for Vanguard sign-in.');
 const state=random(), verifier=random();
 sessionStorage.setItem(pendingKey,JSON.stringify({state,verifier,return:here()}));
 sessionStorage.setItem(checkedKey,'1');
 const u=new URL(HUB+'/auth');u.searchParams.set('target',location.origin);u.searchParams.set('state',state);u.searchParams.set('challenge',await hash(verifier));if(silent)u.searchParams.set('silent','1');
 if(silent&&window.vanguardCoverTimedOut){sessionStorage.removeItem(pendingKey);return;}
 navigating=true;
 window.vanguardShowCover?.();
 // Automatic handoffs replace the temporary page so Back does not repeat the round trip.
 if(silent)location.replace(u.href);else location.assign(u.href);
}
async function callback(){
 if(central||!location.hash.startsWith('#vanguard-sso='))return false;
 const p=new URLSearchParams(location.hash.slice(1)), state=p.get('state'), code=p.get('vanguard-sso');
 let pending;try{pending=JSON.parse(sessionStorage.getItem(pendingKey)||'null');}catch{}
 sessionStorage.removeItem(pendingKey);sessionStorage.setItem(checkedKey,'1');
 const original=pending?.return||location.pathname+location.search;
 let restore;try{restore=new URL(original,location.origin);}catch{restore=new URL('/',location.origin);}
 if(restore.origin!==location.origin)restore=new URL('/',location.origin);
 history.replaceState(null,'',restore.href);
 if(!pending||!valid(state)||state!==pending.state||!valid(pending.verifier))throw Error('Sign-in response did not match this browser. Please retry.');
 if(code==='guest'){await clearLocal();return true;}
 if(code==='unavailable'){active=false;throw Error('Central sign-in is temporarily unavailable. Select Sign in to retry.');}
 if(!valid(code))throw Error('Invalid sign-in response. Please retry.');
 const data=await api('exchange',{code,verifier:pending.verifier},false);
 if(!valid(data.sid)||typeof data.token!=='string')throw Error('Invalid sign-in exchange.');
 await signInWithCustomToken(auth,data.token);localStorage.setItem(sidKey,data.sid);
 await verify();return true;
}
async function establish(action,email,password){
 if(!central)throw Error('Sign in through Vanguard Archive.');
 // Initiate the provider popup directly in the user's click handler; initialization is already complete.
 if(action==='google')await signInWithPopup(auth,new GoogleAuthProvider());
 else if(action==='signin')await signInWithEmailAndPassword(auth,email,password);
 else if(action==='register')await createUserWithEmailAndPassword(auth,email,password);
 else throw Error('Unknown sign-in method.');
 try{const data=await api('start');if(!valid(data.sid))throw Error('Invalid central session.');localStorage.setItem(sidKey,data.sid);active=true;notify();}
 catch(e){active=false;localStorage.removeItem(sidKey);notify();throw e;}
}
async function logout(){
 if(valid(sid())&&auth.currentUser)await api('logout',{sid:sid()});
 sessionStorage.setItem(checkedKey,'1');await clearLocal();
}
const readyPromise=(async()=>{
 await setPersistence(auth,browserLocalPersistence);
 await new Promise((resolve,reject)=>{let stop=onAuthStateChanged(auth,()=>{stop();resolve();},reject);});
 try{
  const returned=await callback();
  if(!returned&&valid(sid())&&auth.currentUser)await verify();
  else if(!returned&&!valid(sid())&&auth.currentUser)await clearLocal();
  if(!central&&!returned&&!active&&!sessionStorage.getItem(checkedKey)&&!window.vanguardCoverTimedOut&&navigator.onLine&&ORIGINS.includes(location.origin))await goLogin(true);
 }catch(e){startupError=e;active=false;console.warn('Vanguard sign-in:',e.message);window.dispatchEvent(new CustomEvent('vanguard-auth-error',{detail:e.message}));}
 finally{initialized=true;notify();if(!navigating)releaseCover();}
})();
readyPromise.catch(e=>{if(!navigating)releaseCover();console.warn('Vanguard sign-in:',e.message);window.dispatchEvent(new CustomEvent('vanguard-auth-error',{detail:e.message}));});
// Central revocation remains enforced on every protected Guardian API call.
// Coalesce focus/pageshow/visibility bursts; recover immediately after going online.
const recheck=(force=false)=>{
 if(!initialized||navigating||!auth.currentUser||!valid(sid())||!navigator.onLine||document.hidden)return;
 if(force||Date.now()-lastCheck>=FOCUS_INTERVAL)verify().catch(()=>{});
};
window.addEventListener('focus',()=>recheck());
window.addEventListener('pageshow',()=>recheck());
window.addEventListener('online',()=>recheck(true));
document.addEventListener('visibilitychange',()=>{if(!document.hidden)recheck();});
window.addEventListener('storage',e=>{if(e.key===sidKey){if(!e.newValue)clearLocal().catch(()=>{});else {lastCheck=0;recheck(true);}}});
setInterval(()=>recheck(),POLL_INTERVAL);
export const ready=()=>readyPromise;
export const initialError=()=>startupError;
export async function retry(){await readyPromise;if(auth.currentUser&&valid(sid())){try{if(await verify())return true;}catch(e){startupError=e;}}return false;}
export const user=()=>active?auth.currentUser:null;
export const signIn=()=>goLogin(false);
export const signout=logout;
export const token=async()=>{await readyPromise;return active&&auth.currentUser?auth.currentUser.getIdToken():null;};
export async function finishCentral(guest=false){
 if(!central)throw Error('Incorrect authentication hub.');
 const q=new URLSearchParams(location.search),target=q.get('target'),state=q.get('state'),challenge=q.get('challenge');
 if(!target){location.replace(safeReturn(q.get('return')));return;}
 if(!ORIGINS.includes(target)||target===HUB||!valid(state)||!valid(challenge))throw Error('Invalid application return request.');
 const dest=new URL('/',target);
 let code='guest';
 if(!guest){if(!active||!auth.currentUser)throw Error('Sign in first.');code=(await api('authorize',{sid:sid(),target,challenge})).code;if(!valid(code))throw Error('Invalid authorization response.');}
 dest.hash=new URLSearchParams({'vanguard-sso':code,state}).toString();location.replace(dest.href);
}
export {establish};
export const reset=email=>sendPasswordResetEmail(auth,email);
