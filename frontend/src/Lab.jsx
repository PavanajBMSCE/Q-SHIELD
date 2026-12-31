import {useState} from "react";
import {AlertTriangle, CheckCircle2, ClipboardCheck, Download, FileArchive, KeyRound, RefreshCw, ShieldCheck, XCircle} from "lucide-react";

// Modules 7.3 to 7.9. Every button calls its API; nothing here is simulated in the browser.
const TABS=[["operations","Post-quantum operations"],["review","Signature review"],["policy","Migration policy"]];
const DEMOS=[
 {id:"kem",title:"Key establishment",sub:"ML-KEM-768, HKDF-SHA256 and AES-256-GCM",path:"/api/crypto-lab/ml-kem/round-trip",body:m=>({plaintext:m}),
  checks:d=>[["Both sides derive the same secret",d.shared_secrets_match],["Decrypted text equals the input",d.plaintext_match]],
  facts:d=>[["Public key",`${d.public_key_bytes} bytes`],["KEM ciphertext",`${d.kem_ciphertext_bytes} bytes`]]},
 {id:"sig",title:"Signatures side by side",sub:"RSA-3072, ECDSA P-256 and ML-DSA-65",path:"/api/crypto-lab/signature-migration/round-trip",body:m=>({message:m}),
  checks:d=>(d.results||[]).map(r=>[`${r.algorithm}: valid accepted, altered rejected`,r.all_checks_passed]),
  facts:d=>(d.results||[]).map(r=>[r.algorithm,`signature ${r.signature_bytes} bytes, public key ${r.public_key_bytes} bytes`])},
 {id:"cert",title:"Certificate chain",sub:"RSA chain with a separate ML-DSA-65 signature over a migration manifest",path:"/api/crypto-lab/certificate-migration/demonstrate",body:()=>({}),
  checks:d=>Object.entries(d.checks||{}).map(([k,v])=>[label(k),v]),
  facts:d=>[["Certificates","signed with RSA, not with ML-DSA"],["Manifest signature",`${d.migration_manifest?.signature_bytes} bytes, ML-DSA-65`]]},
 {id:"hybrid",title:"Hybrid signature policy",sub:"RSA-PSS and ML-DSA-65 over the same message",path:"/api/crypto-lab/hybrid-signatures/demonstrate",body:m=>({message:m}),
  checks:d=>Object.entries(d.checks||{}).map(([k,v])=>[label(k),v]),
  facts:d=>[["Both signatures",`${(d.algorithms?.classical?.signature_bytes||0)+(d.algorithms?.post_quantum?.signature_bytes||0)} bytes`]]},
];
const label=k=>{const t=k.replaceAll("_"," ").replace(/\bmldsa\b/g,"ML-DSA").replace(/\bpqc\b/g,"post-quantum").replace(/\brsa\b/g,"RSA").replace(/\bca\b/g,"CA");return t[0].toUpperCase()+t.slice(1)};
const Check=({ok,children})=><li className={ok?"lab-ok":"lab-bad"}>{ok?<CheckCircle2 size={15}/>:<XCircle size={15}/>}<span>{children}</span></li>;

export default function Lab({api}){
 const [tab,setTab]=useState("operations"),[message,setMessage]=useState("Q-SHIELD test message"),[runs,setRuns]=useState({}),[busy,setBusy]=useState(""),[error,setError]=useState("");
 const [file,setFile]=useState(null),[review,setReview]=useState(null),[profile,setProfile]=useState("TRANSITION"),[policy,setPolicy]=useState(null),[draft,setDraft]=useState({}),[notice,setNotice]=useState("");
 const call=async(name,path,options)=>{setBusy(name);setError("");setNotice("");
  try{const r=await fetch(api+path,options);const d=await r.json().catch(()=>({error:`Unexpected response (HTTP ${r.status})`}));if(!r.ok)throw new Error(d.error||`HTTP ${r.status}`);return d}
  catch(e){setError(e.message==="Failed to fetch"?"The backend cannot be reached. Start it with python app.py.":e.message);return null}finally{setBusy("")}};
 const json=body=>({method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
 const run=async d=>{const r=await call(d.id,d.path,json(d.body(message)));if(r)setRuns(x=>({...x,[d.id]:r}))};
 const upload=async(name,path,extra)=>{const f=new FormData();f.append("file",file);Object.entries(extra||{}).forEach(([k,v])=>f.append(k,v));setDraft({});return call(name,path,{method:"POST",body:f})};
 const decideReview=async(id,decision)=>{const d=await call("decision",`/api/project-migration/signature/${review.job_id}/decisions`,json({decisions:[{finding_id:id,decision}]}));if(d)setReview(r=>({...r,decisions:[...r.decisions,...d.decisions_recorded]}))};
 const decidePolicy=async id=>{const x=draft[id]||{};const entry={finding_id:id,decision:x.decision||"APPROVE_REMEDIATION_PLAN",note:x.note||""};if(entry.decision==="ACCEPT_TIME_BOUND_EXCEPTION")entry.exception_expiry=x.expiry||"";
  const d=await call("decision",`/api/crypto-lab/migration-policy/${policy.job_id}/decisions`,json({actor:"Local reviewer",decisions:[entry]}));
  if(d){const fresh=await call("decision",`/api/crypto-lab/migration-policy/${policy.job_id}`);if(fresh)setPolicy(fresh);setNotice("Decision recorded. No source code was changed.")}};
 const change=(id,k,v)=>setDraft(x=>({...x,[id]:{...x[id],[k]:v}}));
 const picker=<label className="lab-file"><FileArchive size={20}/><span>{file?file.name:"Choose a project ZIP"}</span><input type="file" accept=".zip,application/zip" onChange={e=>{setFile(e.target.files?.[0]||null);setReview(null);setPolicy(null)}}/></label>;
 return <section className="pqc-lab lab-modules" id="lab-modules">
  <div className="lab-heading"><div><h2><KeyRound size={22}/> Operations, signatures and policy</h2><p>Run the installed cryptography, review the signatures of a project, and record migration decisions.</p></div></div>
  <div className="tabs lab-tabs" role="tablist">{TABS.map(([id,t])=><button key={id} role="tab" aria-selected={tab===id} className={tab===id?"active":""} onClick={()=>{setTab(id);setError("");setNotice("")}}>{t}</button>)}</div>
  {error&&<div className="error" role="alert"><AlertTriangle size={17}/>{error}</div>}{notice&&<div className="lab-notice" role="status">{notice}</div>}
  {tab==="operations"&&<>
   <div className="lab-warning"><AlertTriangle size={17}/> These runs test the cryptography installed with Q-SHIELD. They say nothing about an uploaded project.</div>
   <label className="lab-field"><span>Message</span><input value={message} maxLength={500} onChange={e=>setMessage(e.target.value)}/></label>
   <div className="lab-grid">{DEMOS.map(d=>{const r=runs[d.id];return <article key={d.id} data-demo={d.id}><h3>{d.title}</h3><p>{d.sub}</p><button className="primary" disabled={!!busy||!message.trim()} onClick={()=>run(d)}>{busy===d.id?<><RefreshCw className="spin" size={16}/> Running…</>:"Run"}</button>
    {r&&<><ul>{d.checks(r).map(([t,ok])=><Check key={t} ok={ok}>{t}</Check>)}</ul><dl>{d.facts(r).map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>{r.limitations&&<details><summary>Limits of this demonstration</summary><ul className="lab-limits">{r.limitations.map(x=><li key={x}>{x}</li>)}</ul></details>}</>}</article>})}</div></>}
  {tab==="review"&&<>
   <div className="lab-controls">{picker}<button className="primary" disabled={!file||!!busy} onClick={async()=>{const d=await upload("review","/api/project-migration/signature/analyze");if(d)setReview(d)}}><ClipboardCheck size={17}/> Find signing code</button></div>
   {review&&<><div className="lab-summary"><b>{review.finding_count} possible signature locations</b> in {review.source_files_scanned} files. None is rewritten automatically: keys, signature format and verifiers have to change together. <a href={`${api}/api/project-migration/signature/${review.job_id}/report`}><Download size={14}/> Download review</a></div>
    <div className="lab-list">{review.findings.slice(0,200).map(f=>{const done=review.decisions.find(x=>x.finding_id===f.finding_id);return <div className="lab-row" key={f.finding_id}><div><b>{f.title}</b><code>{f.file}:{f.line}</code><p>{f.recommended_design}</p></div><div className="lab-actions">{done?<span className="lab-done">{done.decision==="defer"?"Deferred":"Plan approved"}</span>:<><button disabled={!!busy} onClick={()=>decideReview(f.finding_id,"approve_migration_plan")}>Approve plan</button><button disabled={!!busy} onClick={()=>decideReview(f.finding_id,"defer")}>Defer</button></>}</div></div>})}{review.findings.length>200&&<p>The first 200 are shown. The download contains all.</p>}</div></>}</>}
  {tab==="policy"&&<>
   <div className="lab-controls">{picker}<label className="lab-field"><span>Profile</span><select value={profile} onChange={e=>{setProfile(e.target.value);setPolicy(null)}}><option value="TRANSITION">Transition: planned migration is allowed</option><option value="STRICT">Strict: every item needs a review</option></select></label><button className="primary" disabled={!file||!!busy} onClick={async()=>{const d=await upload("policy","/api/crypto-lab/migration-policy/evaluate",{policy_profile:profile});if(d)setPolicy(d)}}><ShieldCheck size={17}/> Check policy</button></div>
   {policy&&<><div className="lab-summary"><b>{policy.findings.length} items</b> in {policy.scanned_files.length} files, profile {policy.policy_profile.toLowerCase()}. This supports a decision; it does not certify compliance.</div>
    <div className="lab-list">{policy.findings.slice(0,100).map(f=>{const x=draft[f.finding_id]||{};return <div className="lab-row" key={f.finding_id}><div><b>{f.algorithm} <small>{label(f.policy_status.toLowerCase())}</small></b><code>{f.file}:{f.line_number}</code><p>{f.target_guidance}. {f.policy_rationale}</p></div>
     <div className="lab-actions">{f.decision!=="PENDING"?<span className="lab-done">{label(f.decision.toLowerCase())}</span>:<><select aria-label="Decision" value={x.decision||"APPROVE_REMEDIATION_PLAN"} onChange={e=>change(f.finding_id,"decision",e.target.value)}><option value="APPROVE_REMEDIATION_PLAN">Approve plan</option><option value="ACCEPT_TIME_BOUND_EXCEPTION">Accept until a date</option><option value="DEFER_WITH_RATIONALE">Defer</option></select>{x.decision==="ACCEPT_TIME_BOUND_EXCEPTION"&&<input type="date" aria-label="Exception ends" value={x.expiry||""} onChange={e=>change(f.finding_id,"expiry",e.target.value)}/>}<input placeholder="Reason (at least 8 characters)" aria-label="Reason" value={x.note||""} onChange={e=>change(f.finding_id,"note",e.target.value)}/><button disabled={!!busy||(x.note||"").trim().length<8} onClick={()=>decidePolicy(f.finding_id)}>Record</button></>}</div></div>})}{policy.findings.length>100&&<p>The first 100 are shown.</p>}</div></>}</>}
 </section>;
}
