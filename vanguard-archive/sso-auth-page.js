import {HUB,ORIGINS} from './sso-config.js';
const status=document.getElementById('status'),controls=[...document.querySelectorAll('button')];
const show=x=>status.textContent=x;
const reveal=()=>{document.getElementById('sso-connecting').hidden=true;document.getElementById('sso-form').hidden=false;};

const busy=x=>controls.forEach(b=>b.disabled=x);
(async()=>{
 try{
  const q=new URLSearchParams(location.search);
  const target=q.get('target');
  const label=target==='https://destiny-dnd-guardian-staging.pages.dev'?'Guardian Creator (staging)':target==='https://destiny-dnd-guardian.pages.dev'?'Guardian Creator':target==='https://destiny-dnd-interactive-map.pages.dev'?'Interactive Map':'Vanguard Archive';
  document.getElementById('sso-connection-status').textContent='Connecting to Vanguard…';
  const S=await import('./sso-client.js');await S.ready();if(S.initialError())throw S.initialError();
  if(S.user()){await S.finishCentral();return;}
  if(q.get('silent')==='1'&&q.has('target')){await S.finishCentral(true);return;}
  reveal();busy(false);show('Choose how to sign in.');
  const login=async(action)=>{busy(true);show('Signing in…');try{await S.establish(action,document.getElementById('email').value.trim(),document.getElementById('password').value);document.getElementById('password').value='';document.getElementById('sso-form').hidden=true;document.getElementById('sso-connecting').hidden=false;await S.finishCentral();}catch(e){reveal();show('Sign-in unavailable: '+(e.code||e.message)+'. Retry sign-in or reload this page.');busy(false);}};
  document.getElementById('google').addEventListener('click',()=>void login('google'));
  document.getElementById('email-form').addEventListener('submit',e=>{e.preventDefault();void login('signin');});
  document.getElementById('register').addEventListener('click',()=>{if(document.getElementById('email-form').reportValidity())void login('register');});
  document.getElementById('reset').addEventListener('click',async()=>{const e=document.getElementById('email');if(!e.reportValidity())return;busy(true);try{await S.reset(e.value.trim());show('If this account exists, check your email for recovery instructions.');}catch(e){show('Recovery unavailable: '+(e.code||e.message));}finally{busy(false);}});
  document.getElementById('guest').addEventListener('click',()=>S.finishCentral(true).catch(e=>show(e.message)));
 }catch(e){reveal();show('Authentication unavailable: '+(e.code||e.message)+'. Local tools are still available.');document.getElementById('sso-fallback').hidden=false;
  const q=new URLSearchParams(location.search),target=q.get('target'),state=q.get('state');
  const guest=()=>{if(target&&ORIGINS.includes(target)&&target!==HUB&&/^[A-Za-z0-9_-]{43}$/.test(state||'')){const u=new URL('/',target);u.hash=new URLSearchParams({'vanguard-sso':'guest',state}).toString();location.replace(u.href);}else location.replace(HUB+'/');};
  document.getElementById('guest').disabled=false;document.getElementById('guest').addEventListener('click',guest);
  if(q.get('silent')==='1'&&target&&ORIGINS.includes(target)&&target!==HUB&&/^[A-Za-z0-9_-]{43}$/.test(state||'')){const u=new URL('/',target);u.hash=new URLSearchParams({'vanguard-sso':'unavailable',state}).toString();location.replace(u.href);}
  else {const retry=document.createElement('button');retry.type='button';retry.textContent='Retry connection';retry.addEventListener('click',()=>location.reload());document.getElementById('sso-fallback').prepend(retry);}
 }
})();
