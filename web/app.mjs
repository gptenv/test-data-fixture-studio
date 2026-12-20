import {pack} from '../core.mjs';
const $=id=>document.getElementById(id);
const key=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
function sample(){return {key:key(),tables:[{name:'customers',csv:'id,email\n1,alice@example.com\n2,bob@example.com',rules:{id:{action:'pseudonymize',namespace:'customer'}}},{name:'orders',csv:'customer_id,amount\n1,42\n2,19',rules:{customer_id:{action:'pseudonymize',namespace:'customer'}}}]}}
function read(){return JSON.parse($('input').value)}
function act(f){return async()=>{try{await f()}catch(e){$('status').textContent=e.message}}}
function save(b64){const bytes=Uint8Array.from(atob(b64),c=>c.charCodeAt(0));const url=URL.createObjectURL(new Blob([bytes],{type:'application/zip'}));const a=document.createElement('a');a.href=url;a.download='fixtures.zip';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}
$('sample').onclick=()=>{$('input').value=JSON.stringify(sample(),null,2)};
$('keygen').onclick=act(()=>{const v=read();v.key=key();$('input').value=JSON.stringify(v,null,2)});
$('files').onchange=async()=>{try{const tables=[];for(const f of $('files').files){if(tables.length>=5||f.size>2097152)throw Error('File limit exceeded');const name=f.name.replace(/\.[^.]+$/,'').replace(/[^a-zA-Z0-9_-]/g,'_'),s=await f.text();tables.push(f.name.toLowerCase().endsWith('.json')?{name,rows:JSON.parse(s)}:{name,csv:s})}$('input').value=JSON.stringify({key:key(),tables},null,2)}catch(e){$('status').textContent=e.message}};
$('local').onclick=act(async()=>{const v=read();v.tables=v.tables.slice(0,1);const r=await pack(v,1);save(r.zipBase64);$('status').textContent=JSON.stringify(r.manifest,null,2)});
async function post(path,session){const r=await fetch(path,{method:'POST',headers:{'content-type':'application/json',...(session?{'stripe-checkout-session':session}:{})},body:JSON.stringify(read())});const j=await r.json();if(!r.ok)throw Error(j.error||'Request failed');return j}
$('paid').onclick=act(async()=>{const r=await post('/v1/checkout');$('pay').href=r.checkoutUrl;$('pay').hidden=false;$('session').value=r.sessionId});
$('verify').onclick=act(async()=>{const r=await post('/v1/stripe-report',$('session').value);save(r.zipBase64);$('status').textContent=JSON.stringify(r.manifest,null,2)});
$('sample').click();
