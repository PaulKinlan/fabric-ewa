async function s(t){const a=new URL(t.manifest.code,t.href),e=await fetch(a).catch(n=>n);if(!(e instanceof Response&&e.ok))throw new Error(`${t.manifest.name}'s code at ${a.pathname} didn't load (${e instanceof Response?`answered ${e.status}`:e.message}). Check you are online, then try again`);return`${t.source}
${await e.text()}`}export{s as whole};
