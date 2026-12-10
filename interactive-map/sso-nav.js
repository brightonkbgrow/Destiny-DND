const account=document.getElementById('vanguard-account');
if(account){
 let S=null, busy=false, initialized=false, error=null;
 const draw=()=>{const u=S?.user();account.textContent=u?'Sign out':'Sign in';account.title=u?'Signed in as '+(u.email||u.displayName||'Vanguard user'):error?'Sign-in needs a retry: '+error.message:'Sign in with Google through Vanguard Archive';if(account.tagName==='A')account.href=u?'#vanguard-signout':'/auth';account.setAttribute('aria-label',u?'Sign out':'Sign in');};
 const load=async()=>{S=await import('./sso-client.js');await S.ready();initialized=true;error=S.initialError();draw();};
 const loading=load().catch(e=>{error=e;draw();});
 window.addEventListener('vanguard-auth-change',()=>{if(S?.user())error=null;draw();});
 account.addEventListener('click',async e=>{e.preventDefault();if(busy)return;busy=true;try{await loading;if(!initialized){location.reload();return;}if(S.user()){await S.signout();error=null;draw();}else{if(error&&await S.retry()){error=null;draw();return;}await S.signIn();}}catch(err){error=err;draw();window.alert('Account action unavailable: '+err.message+'. You can select Sign in again.');}finally{busy=false;}});
}
