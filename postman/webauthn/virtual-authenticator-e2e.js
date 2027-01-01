// WebAuthn end-to-end check using a Chrome virtual authenticator (no hardware key).
// Usage: start the app on :8080, then `node virtual-authenticator-e2e.js`.
// Drives register -> secure login -> secure replay (rejected) -> vuln login -> vuln replay (accepted).
const {chromium}=require('playwright');
(async()=>{
  const b=await chromium.launch(); const ctx=await b.newContext(); const p=await ctx.newPage();
  const cdp=await ctx.newCDPSession(p);
  await cdp.send('WebAuthn.enable');
  const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  const logs=[]; p.on('console',m=>logs.push(m.text()));
  await p.goto('http://localhost:8080/webauthn');
  const run=async fn=>{ await p.evaluate(fn); await p.waitForTimeout(700); };
  await p.fill('#u','asha');
  await run(()=>window.register());
  await run(()=>window.loginSecure());
  await run(()=>window.replaySecure());
  await run(()=>window.loginVuln());
  await run(()=>window.replayVuln());
  await p.waitForTimeout(500);
  console.log(await p.$eval('#log',e=>e.textContent));
  await b.close();
})().catch(e=>{console.error('ERR',e);process.exit(1)});
