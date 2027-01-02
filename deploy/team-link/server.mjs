import {createServer} from 'node:https';
import {allowed,summary} from './status.mjs';

function validPort(port) {
  return Number.isInteger(port) && port>=0 && port<=65535;
}

// Local synchronous providers expose the latest policy and observation only.
// Never route into Studio, accept forwarded identity headers or start on import.
export function listen({enabled,policy,observation,ca,key,cert,port=0}) {
  if (enabled!==true || !ca || !key || !cert || typeof policy!=='function' ||
      typeof observation!=='function' || policy()?.enabled!==true ||
      !validPort(port)) throw new Error('Team status disabled');
  const server=createServer({
    key,cert,ca,minVersion:'TLSv1.3',requestCert:true,rejectUnauthorized:true,
    handshakeTimeout:3000,headersTimeout:4000,requestTimeout:5000,maxHeaderSize:4096
  },(request,response)=>{
    const reply=(code,data)=>{
      response.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store',
        'X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'",
        Connection:'close'});
      response.end(JSON.stringify(data));
    };
    if (request.method!=='GET' || request.url!=='/status' ||
        request.headers['transfer-encoding'] || Number(request.headers['content-length']??0)!==0)
      return reply(404,{state:'DENY'});
    try {
      const socket=request.socket;
      const peer=socket.authorized && socket.getPeerX509Certificate()?.fingerprint256
        .replaceAll(':','').toLowerCase();
      const current=policy();
      if (!allowed(current,peer,'viewer',Date.now())) return reply(403,{state:'DENY'});
      const frame=summary(current,peer,observation(),Date.now());
      return reply(frame.state==='DENY'?403:frame.state==='REFRESH'?503:200,frame);
    } catch {
      return reply(503,{state:'REFRESH'});
    }
  });
  server.maxConnections=16;
  server.maxRequestsPerSocket=1;
  server.setTimeout(5000);
  return server.listen(port,'127.0.0.1');
}
