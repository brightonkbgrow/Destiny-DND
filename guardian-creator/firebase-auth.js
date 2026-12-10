import * as S from './sso-client.js';
window.DestinyAuth={uid:()=>S.user()?.uid||null,token:S.token,signin:S.signIn,register:S.signIn,reset:S.signIn,google:S.signIn,signout:S.signout};
export const ready=S.ready;
