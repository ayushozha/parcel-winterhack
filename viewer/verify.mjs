import {secp256k1} from '@noble/curves/secp256k1.js';
import {bech32} from '@scure/base';
import {sha256} from '@noble/hashes/sha2.js';
const guard='agent1qt67f4m36g9tcslwph4pnry6tv78d070lq5haw8qj9pyrsw89w2fjtzhend';
const unpack=s=>bech32.fromWords(bech32.decode(s,200).words);
const encode=x=>new TextEncoder().encode(x);
// Match Python json.dumps with sort_keys, ensure_ascii and compact delimiters.
function canonical(v) {
  if(Array.isArray(v))return '['+v.map(canonical).join(',')+']';
  if(v && typeof v==='object')return '{'+Object.keys(v).sort().map(k=>canonical(k)+':'+canonical(v[k])).join(',')+'}';
  return JSON.stringify(v).replace(/[^\x20-\x7e]/g,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));
}
const hash=v=>Array.from(sha256(encode(canonical(v))),b=>b.toString(16).padStart(2,'0')).join('');
globalThis.verifyParcel=(proof,masked,reply)=>{
 try{
  const {signature,...message}=proof;
  return signature.startsWith('sig1') && message.masked_hash===hash(masked) && message.reply_hash===hash(reply) &&
  secp256k1.verify(unpack(signature),encode(canonical(message)),unpack(guard),{lowS:false});
 }catch{return false}
};
