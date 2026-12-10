const http=require('http'),fs=require('fs'),zlib=require('zlib'),path=require('path'),crypto=require('crypto');
const {WebSocketServer}=require('ws');
const PAGINA=['public/index.html','index.html'].map(f=>path.join(__dirname,f)).find(f=>fs.existsSync(f));
if(!PAGINA){ console.error('FALTA O index.html: envie ele para o GitHub'); process.exit(1); }
const html=fs.readFileSync(PAGINA), gz=zlib.gzipSync(html);
const URLBD=process.env.DATABASE_URL, SEGREDO=process.env.SEGREDO||URLBD||crypto.randomBytes(32).toString('hex');
let pool=null; const ARQ=path.join(__dirname,'contas.json'); let local={};
if(URLBD){ const {Pool}=require('pg'); pool=new Pool({connectionString:URLBD,ssl:{rejectUnauthorized:false}}); pool.on('error',e=>console.error(e.message)); }
else { try{ local=JSON.parse(fs.readFileSync(ARQ)); }catch(e){} }
const hash=(s,sal)=>crypto.scryptSync(s,sal,32).toString('hex');
const assina=n=>crypto.createHmac('sha256',SEGREDO).update(n).digest('hex');
async function conta(nome,senha){
  const id=nome.toLowerCase(), sal=crypto.randomBytes(16).toString('hex'), nova={nome,sal,h:hash(senha,sal)};
  let c, criada=false;
  if(pool){
    const r=await pool.query('insert into contas(id,nome,sal,h) values($1,$2,$3,$4) on conflict do nothing',[id,nome,sal,nova.h]);
    criada=r.rowCount===1;
    c=(await pool.query('select nome,sal,h from contas where id=$1',[id])).rows[0];
  } else {
    const k='u:'+id; if(!local[k]){ local[k]=nova; criada=true; fs.writeFileSync(ARQ,JSON.stringify(local)); } c=local[k];
  }
  return criada||hash(senha,c.sal)===c.h?c.nome:null;
}
const tentativas=new Map(); setInterval(()=>tentativas.clear(),60000);
const srv=http.createServer((q,r)=>{
  const json=(s,o)=>{ r.writeHead(s,{'Content-Type':'application/json'}); r.end(JSON.stringify(o)); };
  if(q.url==='/health') return r.end('ok');
  if(q.url==='/conta'&&q.method==='POST'){
    const ip=(q.headers['x-forwarded-for']||q.socket.remoteAddress||'').split(',').pop().trim();
    const n=(tentativas.get(ip)||0)+1; tentativas.set(ip,n);
    if(n>15) return json(429,{erro:'Muitas tentativas, espere 1 minuto'});
    let t=''; q.on('data',c=>{ t+=c; if(t.length>500) q.destroy(); });
    q.on('end',async()=>{ try{
      const o=JSON.parse(t), nome=String(o.nome||'').trim(), senha=String(o.senha||'');
      if(!/^[\p{L}\p{N}_ ]{3,16}$/u.test(nome)) return json(400,{erro:'Nome: 3 a 16 letras ou números'});
      if(senha.length<4||senha.length>40) return json(400,{erro:'Senha: no mínimo 4 caracteres'});
      const ok=await conta(nome,senha);
      if(!ok) return json(401,{erro:'Senha errada (ou nome já usado)'});
      json(200,{nome:ok,token:assina(ok)});
    }catch(e){ console.error(e.message); json(500,{erro:'Erro no servidor'}); } });
    return;
  }
  const z=/gzip/.test(q.headers['accept-encoding']||'');
  r.writeHead(200,Object.assign({'Content-Type':'text/html; charset=utf-8'},z?{'Content-Encoding':'gzip'}:{}));
  r.end(z?gz:html);
});
const wss=new WebSocketServer({server:srv,maxPayload:16384});
let prox=1;
const todos=(de,msg)=>{ for(const c of wss.clients) if(c!==de&&c.readyState===1&&c.bufferedAmount<200000) c.send(msg); };
wss.on('connection',(ws,req)=>{
  ws.on('error',()=>{});
  const p=new URL(req.url,'http://x').searchParams, nome=p.get('n')||'';
  if(p.get('t')!==assina(nome)) return ws.close(4001);
  if(wss.clients.size>12) return ws.close();
  ws.id=prox++; ws.vivo=true;
  ws.on('pong',()=>ws.vivo=true);
  ws.on('message',m=>{ try{ const o=JSON.parse(m); o.id=ws.id; o.nome=nome; delete o.saiu; todos(ws,JSON.stringify(o)); }catch(e){} });
  ws.on('close',()=>todos(ws,JSON.stringify({id:ws.id,saiu:1})));
});
setInterval(()=>{ for(const c of wss.clients){ if(!c.vivo){ c.terminate(); continue; } c.vivo=false; c.ping(); } },20000);
(async()=>{
  if(pool) await pool.query('create table if not exists contas(id text primary key,nome text,sal text,h text)');
  srv.listen(process.env.PORT||3000,()=>console.log('Servidor no ar'));
})().catch(e=>{ console.error(e); process.exit(1); });
