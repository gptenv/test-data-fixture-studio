import {zipSync,strToU8} from 'fflate';
const enc=new TextEncoder();
export function parseCSV(s){
 const rows=[];let row=[],field='',quoted=false,closed=false;
 for(let i=0;i<s.length;i++){const c=s[i];
  if(quoted){if(c==='"'){if(s[i+1]==='"'){field+='"';i++}else{quoted=false;closed=true}}else field+=c;continue}
  if(c==='"'&&!field&&!closed){quoted=true;continue}
  if(c===','||c==='\n'||c==='\r'){row.push(field);field='';closed=false;if(c!==','){if(c==='\r'&&s[i+1]==='\n')i++;rows.push(row);row=[]}continue}
  if(closed||c==='"')throw Error('Invalid CSV quoting');field+=c;
 }
 if(quoted)throw Error('Unclosed CSV quote');
 if(field||row.length||closed){row.push(field);rows.push(row)}
 if(!rows.length)return [];const heads=rows.shift();if(new Set(heads).size!==heads.length||heads.some(x=>!x))throw Error('Invalid CSV headers');
 return rows.map(r=>{if(r.length!==heads.length)throw Error('CSV column count mismatch');return Object.fromEntries(heads.map((h,i)=>[h,r[i]]))});
}
export function csv(rows){
 const heads=[...new Set(rows.flatMap(r=>Object.keys(r)))];
 const cell=v=>{let s=v==null?'':String(v);if(/^\s*[=+@-]/.test(s))s="'"+s;return '"'+s.replaceAll('"','""')+'"'};
 return [heads.map(cell).join(','),...rows.map(r=>heads.map(h=>cell(r[h])).join(','))].join('\r\n');
}
export function to64(bytes){let s='';for(let i=0;i<bytes.length;i+=8192)s+=String.fromCharCode(...bytes.subarray(i,i+8192));return btoa(s)}
const sensitive=/email|phone|ssn|password|address|secret|token|passport|credit.?card|full.?name/i;
export async function transform(input,limit=5){
 if(!Array.isArray(input?.tables)||!input.tables.length||input.tables.length>limit)throw Error('Invalid table count');
 let total=0;const names=new Set(),reports=[],files={};
 let key;
 if(input.key){if(!/^[a-fA-F0-9]{64}$/.test(input.key))throw Error('Key must be 32 bytes in hex');key=await crypto.subtle.importKey('raw',Uint8Array.from(input.key.match(/../g),x=>parseInt(x,16)),{name:'HMAC',hash:'SHA-256'},false,['sign'])}
 for(const t of input.tables){
  if(!t||!/^([a-zA-Z0-9_-]{1,64})$/.test(t.name)||names.has(t.name))throw Error('Invalid or duplicate table name');names.add(t.name);
  let rows=typeof t.csv==='string'?parseCSV(t.csv):t.rows;
  if(!Array.isArray(rows)||rows.length>10000)throw Error('Invalid rows');
  total+=enc.encode(JSON.stringify(t)).length;if(total>2097152)throw Error('Batch exceeds 2 MiB');
  const counts=Object.create(null),out=[];
  for(const row of rows){if(!row||typeof row!=='object'||Array.isArray(row))throw Error('Expected flat objects');const dest=Object.create(null);
   for(const [col,val] of Object.entries(row)){
    if(['__proto__','constructor','prototype'].includes(col)||val!==null&&!['string','number','boolean'].includes(typeof val))throw Error('Invalid field');
    const rule=Object.hasOwn(t.rules??{},col)?t.rules[col]:undefined;
    const action=typeof rule==='string'?rule:rule?.action??(sensitive.test(col)?'redact':'keep');
    counts[action]=(counts[action]??0)+1;
    if(action==='remove')continue;
    if(action==='redact'){dest[col]=val==null?null:'[REDACTED]';continue}
    if(action==='keep'){dest[col]=val;continue}
    if(action==='pseudonymize'){
     if(!key)throw Error('Pseudonymization requires a 32-byte hex key');
     const ns=typeof rule==='object'?rule.namespace??col:col;
     if(val==null){dest[col]=null;continue}
     const sig=new Uint8Array(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify([ns,String(val)]))));
     dest[col]='p_'+Array.from(sig,b=>b.toString(16).padStart(2,'0')).join('');continue;
    }
    throw Error('Unknown action');
   }out.push(dest);
  }
  reports.push({name:t.name,rows:out.length,actions:counts});
  files[t.name+'.json']=strToU8(JSON.stringify(out,null,2));files[t.name+'.csv']=strToU8(csv(out));
 }
 const manifest={tables:reports,warnings:['Pseudonymization does not guarantee anonymity. Review remaining fields and re-identification risks.','CSV export prefixes potentially executable spreadsheet values.']};
 files['manifest.json']=strToU8(JSON.stringify(manifest,null,2));
 return {manifest,files};
}
export async function pack(input,limit){const r=await transform(input,limit);return {manifest:r.manifest,zipBase64:to64(zipSync(r.files))}}
