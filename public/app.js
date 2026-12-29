let currentUser=null,csrfToken=null,questions=[],protocolQuestions=[];
const $=s=>document.querySelector(s);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(url,options={}){const headers={"Content-Type":"application/json",...(options.headers||{})};if(csrfToken&&options.method&&options.method!=="GET")headers["x-csrf-token"]=csrfToken;const r=await fetch(url,{...options,headers});const data=await r.json().catch(()=>({}));if(!r.ok)throw new Error(data.error||"حدث خطأ.");return data}
function showApp(){ $("#loginView").classList.add("hidden");$("#appView").classList.remove("hidden");$("#userbar").classList.remove("hidden");$("#who").textContent=`${currentUser.username} • ${currentUser.role==="admin"?"الإدارة":"عضو الأكاديمية"}`;if(currentUser.role==="admin")document.querySelectorAll(".admin-only").forEach(x=>x.classList.remove("hidden"));}
function showLogin(){ $("#loginView").classList.remove("hidden");$("#appView").classList.add("hidden");$("#userbar").classList.add("hidden");}
