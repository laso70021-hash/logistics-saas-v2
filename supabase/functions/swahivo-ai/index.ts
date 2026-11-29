// No external SDK dependency. User JWT is used for ALL operational report reads.
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, apikey, content-type, x-client-info","Access-Control-Allow-Methods":"POST, OPTIONS","Cache-Control":"no-store"};
const respond=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:{...cors,"Content-Type":"application/json"}});
const topics=new Set(["shipments","fleet","warehouse","finance","demand","support"]);
Deno.serve(async req=>{
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers:cors});
 if(req.method!=="POST")return respond({error:"POST required"},405);
 try{
 const token=req.headers.get("Authorization");
 if(!token||!/^Bearer [^\s]+$/.test(token))return respond({error:"Authentication required"},401);
 const url=Deno.env.get("SUPABASE_URL");
 const anon=Deno.env.get("SUPABASE_ANON_KEY");
 if(!url||!anon)return respond({error:"Server authentication configuration unavailable"},503);
 const userHeaders={Authorization:token,apikey:anon,"Content-Type":"application/json"};
 const auth=await fetch(url+"/auth/v1/user",{headers:userHeaders,signal:AbortSignal.timeout(10000)});
 if(!auth.ok)return respond({error:"Session invalid"},401);
 const user=await auth.json();
 if(!user.id||user.is_anonymous)return respond({error:"Registered account required"},403);
 const raw=await req.text();if(raw.length>6000)return respond({error:"Request too large"},413);
 let body;try{body=JSON.parse(raw)}catch{return respond({error:"Invalid JSON"},400)}
 if(!body||typeof body!=="object"||!topics.has(body.topic)||!(body.org_id==null||typeof body.org_id==="string"&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(body.org_id)))return respond({error:"Invalid report topic or scope"},400);
 // Only predefined questions. Never forward arbitrary user text, customer names, record IDs, GPS or documents.
 const questions:Record<string,string>={summary:"Summarize the recorded metrics.",risks:"Identify operational risks supported by these metrics.",actions:"Recommend practical human-reviewed next steps from these metrics."};
 const intent=body.intent;
 if(!Object.hasOwn(questions,intent))return respond({error:"Unsupported analysis intent"},400);
 if(body.consent!==true)return respond({error:"Explicit consent to send aggregate metrics to the configured model is required"},400);
 const result=await fetch(url+"/rest/v1/rpc/swv_ai_report",{method:"POST",headers:userHeaders,body:JSON.stringify({p_topic:body.topic,p_org:body.org_id??null}),signal:AbortSignal.timeout(10000)});
 if(!result.ok)return respond({error:"Report unavailable or permission denied"},403);
 const report=await result.json();
 const key=Deno.env.get("SWAHIVO_OPENAI_API_KEY"),model=Deno.env.get("SWAHIVO_AI_MODEL");
 if(!key||!model)return respond({report,mode:"database",message:"AI model not configured. Database report available."});
 const service=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
 if(!service)return respond({error:"AI quota service unavailable"},503);
 // Privileged key is used ONLY for append-only quota accounting, never for retrieving operational data.
 const quota=await fetch(url+"/rest/v1/ai_usage_events",{method:"POST",headers:{apikey:service,Authorization:"Bearer "+service,"Content-Type":"application/json",Prefer:"return=minimal"},body:JSON.stringify({user_id:user.id,org_id:body.org_id??null,topic:body.topic}),signal:AbortSignal.timeout(10000)});
 if(!quota.ok)return respond({report,mode:"database",message:"AI usage limit reached or accounting unavailable. No model call was made."});
 const ai=await fetch("https://api.openai.com/v1/responses",{method:"POST",headers:{Authorization:"Bearer "+key,"Content-Type":"application/json"},signal:AbortSignal.timeout(25000),body:JSON.stringify({model,store:false,max_output_tokens:800,instructions:"You are SWAHIVO Logistics' read-only operational analyst. Use only the supplied aggregate data. Distinguish measured facts from recommendations. Never invent figures, individual records, ETA, causes or forecasts. GPS staleness is not proof of delay. Do not mix currencies. Empty or null fields mean unavailable or no matching records, not assumptions. Demand counts are historical, not predictions. Do not claim to execute actions. Give concise plain text in English, with short headings and bullets.",input:JSON.stringify({question:questions[intent],report})})});
 if(!ai.ok)return respond({report,mode:"database",message:"Model provider unavailable. The verified database report is shown instead."});
 const output=await ai.json();
 const answer=(output.output||[]).flatMap((item:any)=>item.type==="message"?(item.content||[]):[]).filter((c:any)=>c.type==="output_text"&&typeof c.text==="string").map((c:any)=>c.text).join("\n").trim().slice(0,10000);
 if(!answer)return respond({report,mode:"database",message:"No model analysis returned. Database report available."});
 return respond({report,mode:"ai",analysis:answer,model});
 }catch{return respond({error:"Analysis service unavailable. Retry or use the database report."},503)}
});