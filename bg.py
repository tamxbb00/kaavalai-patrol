import re
from pathlib import Path

p = Path("pro.py")
s = p.read_text(encoding="utf-8-sig")

HERO = """function Hero(){const[step,setStep]=useState(0),[src,setSrc]=useState();
 useEffect(()=>{fetch('/hero.mp4').then(r=>r.ok&&r.blob()).then(b=>b&&setSrc(URL.createObjectURL(b)));
  const id=setInterval(()=>setStep(n=>(n+1)%3),5000);return()=>clearInterval(id)},[]);
 const c=[['Protect citizens from online fraud','Turn daily complaints into clear, linked evidence.'],['Find the scam behind the link','Extract phones, UPI IDs and websites, then flag look-alikes.'],['Officers stay in control','AI suggests. A person reviews and decides.']][step];
 return h('section',{className:'hero'},h('div',{className:'stick'},h('video',{src,autoPlay:true,loop:true,muted:true,playsInline:true}),h('div',{className:'shade'}),
  h('div',{className:'copy',key:step},h('span',{className:'tag'},'Built for cyber patrolling'),h('h1',null,c[0]),h('p',null,c[1]),h('a',{className:'btn',href:'#work'},'Upload complaints ↗'))))}
"""

s, n = re.subn(r"function Hero\(\)\{.*?(?=function App\(\)\{)", lambda m: HERO, s, flags=re.S)
assert n == 1, "Hero section not found"
s = s.replace(".hero{height:320vh}", ".hero{height:100vh}")
s = s.replace("position:sticky;top:0;height:100vh", "position:relative;height:100vh")
s = s.replace("#05050aee,#05050a22 70%", "#05050acc,#05050a00 65%")
p.write_text(s, encoding="utf-8")
print("Done")