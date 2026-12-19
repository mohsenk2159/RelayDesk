const el=id=>document.getElementById(id);
function openEditor(b){
 const form=el('account'),actions=el('actions');
 form.reset();
 actions.hidden=!b;
 el('title').textContent=b?'Manage subscriber':'Add subscriber';
 form.elements.id.value=actions.elements.id.value=b?.edit||'';
 if(b){
   for(const key of ['name','size','date'])form.elements[key].value=b[key];
   actions.querySelector('button').textContent=b.action;
 }
 el('editor').showModal();
}
document.addEventListener('click',async e=>{
 const t=e.target, b=t.dataset;
 if(t.matches('.close'))t.closest('dialog').close();
 if(['route','start'].includes(t.id))el('routing').showModal();
 if(t.id==='add'||b.edit)openEditor(b.edit?b:null);
 if(b.op && confirm(t.textContent+' for '+el('account').elements.name.defaultValue.replace(/^$/, 'this account')+'?')){
   el('actions').elements.op.value=b.op;
   el('actions').submit();
 }
 if(b.share){
   el('code').src='/qr/'+b.key;
   el('uri').value=b.share;
   el('copy').textContent='Copy link';
   el('share').showModal();
 }
 if(t.id==='copy'){
   try{await navigator.clipboard.writeText(el('uri').value);t.textContent='Copied'}
   catch{el('uri').select();t.textContent='Press Ctrl+C'}
 }
});
el('find')?.addEventListener('input',e=>document.querySelectorAll('tbody tr').forEach(r=>r.hidden=!r.dataset.name.toLowerCase().includes(e.target.value.toLowerCase())));
