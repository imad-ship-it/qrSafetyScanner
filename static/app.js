const el = id => document.getElementById(id);
el('link').onsubmit = () => { el('url-profile').value = el('profile').value; };
let stream;
function stopCamera(){
  stream?.getTracks().forEach(t => t.stop());
  stream = null;
  el('camera').querySelector('video').srcObject = null;
  el('snap').disabled = true;
}
window.addEventListener('pagehide', stopCamera);
const tabs = document.querySelectorAll('[data-panel]');
tabs.forEach(btn => btn.onclick = () => {
  stopCamera();
  tabs.forEach(t => {
    el(t.dataset.panel).hidden = t !== btn;
    t.classList.toggle('active', t === btn);
  });
});
tabs[0].click();
el('start').onclick = async () => {
  stopCamera();
  try {
    stream = await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'}}});
    if(el('camera').hidden) return stopCamera();
    const video = document.querySelector('video');
    video.srcObject = stream;
    await video.play();
    el('snap').disabled = false;
    el('feedback').textContent = 'Center one code in the frame.';
  } catch {
    stopCamera();
    el('feedback').textContent = 'Allow camera access on localhost or HTTPS, or upload a photo.';
  }
};
el('stop').onclick = stopCamera;
function setFiles(files){
  el('image').files = files;
  tabs[0].click();
}
el('snap').onclick = () => {
  const video = document.querySelector('video'), canvas = document.createElement('canvas');
  canvas.width = video.videoWidth;
  canvas.height = video.videoHeight;
  canvas.getContext('2d').drawImage(video,0,0);
  stopCamera();
  canvas.toBlob(blob => {
    const files = new DataTransfer();
    files.items.add(new File([blob],'camera.jpg',{type:'image/jpeg'}));
    setFiles(files.files);
    el('upload').requestSubmit();
  },'image/jpeg',.9);
};
el('drop').ondragover = e => e.preventDefault();
el('drop').ondrop = e => {e.preventDefault(); setFiles(e.dataTransfer.files)};
el('theme').onclick = () => {
  const light = document.body.classList.toggle('light');
  el('theme').textContent = light ? 'Dark mode' : 'Light mode';
  sessionStorage.setItem('theme',light?'light':'dark');
};
if(sessionStorage.getItem('theme')==='light') el('theme').click();
if(el('print')) el('print').onclick = () => window.print();

const labels = {Safe:'No strong warning',Suspicious:'Suspicious',Dangerous:'Dangerous'};
let session = JSON.parse(sessionStorage.getItem('qrshield') || 'null') || {
  counts:{Safe:0,Suspicious:0,Dangerous:0}, hosts:[], remember:false
};
const remember = el('remember');
remember.checked = session.remember;
if (performance.getEntriesByType('navigation')[0]?.type !== 'back_forward') {
  document.querySelectorAll('.report').forEach(report => {
    const tier = report.querySelector('[data-verdict]').dataset.verdict;
    session.counts[tier]++;
    if(session.remember) session.hosts.unshift(report.dataset.host+' · '+labels[tier]);
  });
}
function render(){
  session.hosts = session.remember ? session.hosts.slice(0,6) : [];
  sessionStorage.setItem('qrshield', JSON.stringify(session));
  el('stats').replaceChildren();
  const total = Object.values(session.counts).reduce((a,b)=>a+b,0);
  el('stats').textContent = total+' successful scans';
  for(const [tier, count] of Object.entries(session.counts)){
    const row = document.createElement('div'), meter = document.createElement('meter');
    row.textContent = labels[tier]+' · '+count;
    meter.max = total || 1;
    meter.value = count;
    meter.setAttribute('aria-label',labels[tier]);
    row.append(meter);
    el('stats').append(row);
  }
  el('history').replaceChildren();
  if(!session.hosts.length) el('history').textContent = 'No saved hosts';
  session.hosts.forEach(host=>{
    const li = document.createElement('li');
    li.textContent = host;
    el('history').append(li);
  });
}
remember.onchange = () => {session.remember = remember.checked; render()};
el('clear').onclick = () => {
  session.counts = {Safe:0,Suspicious:0,Dangerous:0};
  session.hosts = [];
  render();
};
render();
