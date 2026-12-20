import test from 'node:test';
import assert from 'node:assert/strict';
import {parseCSV,csv,transform,pack} from './core.mjs';
import worker from './worker.mjs';
test('CSV handles quotes and rejects malformed records',()=>{
 assert.deepEqual(parseCSV('a,b\r\n"hello, world","a""b"\r\n'),[{a:'hello, world',b:'a"b'}]);
 assert.throws(()=>parseCSV('a,b\n1'));assert.throws(()=>parseCSV('a\n"oops'));
 assert.match(csv([{a:'=1+1'}]),/\'=1/);
});
test('shared namespaces preserve joins and redact sensitive fields',async()=>{
 const r=await transform({key:'ab'.repeat(32),tables:[
 {name:'a',rows:[{id:1,email:'a@example.com'}],rules:{id:{action:'pseudonymize',namespace:'user'}}},
 {name:'b',rows:[{user_id:1}],rules:{user_id:{action:'pseudonymize',namespace:'user'}}}]});
 const dec=new TextDecoder(),a=JSON.parse(dec.decode(r.files['a.json'])),b=JSON.parse(dec.decode(r.files['b.json']));
 assert.equal(a[0].id,b[0].user_id);assert.equal(a[0].email,'[REDACTED]');
});
test('limits, missing key and preview',async()=>{
 await assert.rejects(()=>pack({tables:[{name:'x',rows:[{id:1}],rules:{id:'pseudonymize'}}]},1));
 const input={tables:[{name:'a',csv:'id\n1'},{name:'b',csv:'id\n2'}]};
 await assert.rejects(()=>pack(input,1));
 const r=await worker.fetch(new Request('https://example.com/v1/preview',{method:'POST',body:JSON.stringify({tables:input.tables.slice(0,1)})}));
 assert.equal(r.status,200);assert.ok((await r.json()).zipBase64);
});
