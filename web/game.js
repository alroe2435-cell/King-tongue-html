(() => {
"use strict";
const canvas = document.getElementById("game");
const ctx = canvas.getContext("2d", { alpha:false });
const hint = document.getElementById("hint");
const BASE_W = 960, BASE_H = 540;
let W=BASE_W,H=BASE_H,dpr=1,scale=1,offsetX=0,offsetY=0;
function resize(){
  dpr=Math.min(2,window.devicePixelRatio||1);
  const vw=window.innerWidth, vh=window.innerHeight;
  canvas.width=Math.round(vw*dpr); canvas.height=Math.round(vh*dpr);
  const s=Math.min(vw/BASE_W,vh/BASE_H); scale=s;
  W=BASE_W;H=BASE_H;offsetX=(vw-BASE_W*s)/2;offsetY=(vh-BASE_H*s)/2;
  ctx.setTransform(dpr,0,0,dpr,0,0);
}
window.addEventListener("resize",resize);resize();
const assets={};
const spriteIndex=fetch("./assets/asset-index.json").then(r=>{if(!r.ok)throw new Error("Sprite index unavailable");return r.json();});
function loadSpriteName(key,name,last=true){const im=new Image();assets[key]=im;return spriteIndex.then(index=>{const found=index.sprite_names[name];const file=Array.isArray(found)?found[last?found.length-1:0]:found;if(!file)throw new Error("Missing sprite "+name);im.src="./assets/"+file;}).catch(err=>console.error("Asset load:",err));}
Promise.all([
  loadSpriteName("heroIdle","kt"),loadSpriteName("heroShoot","kt_shoot"),
  loadSpriteName("heroKick","kt_kick"),loadSpriteName("heroPunch","kt_punch"),
  loadSpriteName("heroDeath","kt_death"),loadSpriteName("heroTracted","kt_tracted"),
  loadSpriteName("logo","Logo"),loadSpriteName("playButton","play"),
  loadSpriteName("levelsButton","levels"),loadSpriteName("infoButton","info"),
  loadSpriteName("musicButton","music_on"),loadSpriteName("sfxButton","sfx_on"),
  loadSpriteName("homeButton","home"),loadSpriteName("enemy","banatak03"),
  loadSpriteName("coin","banana"),loadSpriteName("tongue","tongue"),
  loadSpriteName("background","background_0")
]);
const input={left:false,right:false,jump:false};
const world={gravity:1450,ground:472,camX:0,score:0,lives:3,level:1,mode:"title",time:0,shake:0,musicOn:true,sfxOn:true};
const player={x:145,y:400,vx:0,vy:0,r:25,face:1,onGround:false,rope:null,shoot:null,invuln:0};
let enemies=[],anchors=[],particles=[],coins=[],last=0;
function resetLevel(){
  player.x=145;player.y=world.ground-34;player.vx=0;player.vy=0;player.rope=null;player.shoot=null;player.invuln=1;
  enemies=[
    {x:510,y:world.ground-31,vx:0,alive:true,type:0},
    {x:760,y:world.ground-31,vx:0,alive:true,type:1},
    {x:1030,y:world.ground-31,vx:0,alive:true,type:0}
  ];
  anchors=[{x:310,y:165},{x:600,y:115},{x:870,y:185},{x:1110,y:130},{x:1370,y:175}];
  coins=[{x:360,y:320,taken:false},{x:680,y:270,taken:false},{x:930,y:325,taken:false},{x:1240,y:300,taken:false}];
  world.camX=0;world.time=0;
}
resetLevel();
function start(){world.mode="play";world.score=0;world.lives=3;world.level=1;resetLevel();hint.textContent="Tap an enemy or glowing hook to latch on · tap again to release";}
function worldPoint(sx,sy){return {x:(sx-offsetX)/scale+world.camX,y:(sy-offsetY)/scale};}
function screenPoint(e){const r=canvas.getBoundingClientRect();return {x:e.clientX-r.left,y:e.clientY-r.top};}
function shootAt(x,y){
  if(world.mode!=="play")return;
  if(player.rope){player.rope=null;player.shoot=null;return;}
  let target=null, best=Infinity;
  for(const a of anchors){const d=Math.hypot(a.x-x,a.y-y);if(d<best&&d<125){best=d;target=a;}}
  for(const en of enemies){if(!en.alive)continue;const d=Math.hypot(en.x-x,en.y-y);if(d<best&&d<105){best=d;target=en;}}
  const end=target?{x:target.x,y:target.y}: {x:Math.max(player.x+70,Math.min(player.x+420,x)),y:Math.max(55,Math.min(390,y))};
  player.rope={x:end.x,y:end.y,len:Math.max(75,Math.hypot(end.x-player.x,end.y-player.y)),target};
  player.shoot=null;
}
let activePointer=null;
function setTouchControl(p,down){
  const x=(p.x-offsetX)/scale, y=(p.y-offsetY)/scale;
  if(y>H-112){
    // Match the actual on-screen button rectangles drawn in draw().
    // Keep the three hit areas separate so the right button never triggers left.
    const left=x>=24&&x<=100;
    const right=x>=112&&x<=188;
    const jump=x>=W-104&&x<=W-22;
    input.left=down&&left;
    input.right=down&&right;
    input.jump=down&&jump;
    return left||right||jump;
  }
  input.left=false;input.right=false;input.jump=false;
  return false;
}
canvas.addEventListener("pointerdown",e=>{
  e.preventDefault();const p=screenPoint(e);activePointer=e.pointerId;
  canvas.setPointerCapture(e.pointerId);
  const ux=(p.x-offsetX)/scale, uy=(p.y-offsetY)/scale;
  if(world.mode==="title"){
    if(Math.hypot(ux-480,uy-425)<78){start();return;}
    if(Math.hypot(ux-345,uy-425)<55){world.mode="levels";return;}
    if(Math.hypot(ux-610,uy-425)<48){world.musicOn=!world.musicOn;return;}
    if(Math.hypot(ux-690,uy-425)<48){world.sfxOn=!world.sfxOn;return;}
    return;
  }
  if(world.mode==="levels"){
    if(Math.hypot(ux-75,uy-75)<70){world.mode="title";return;}
    world.level=1;start();return;
  }
  if(world.mode==="over"){start();return;}
  if(setTouchControl(p,true))return;
  const wp=worldPoint(p.x,p.y);shootAt(wp.x,wp.y);
});
canvas.addEventListener("pointermove",e=>{
  if(activePointer!==e.pointerId||world.mode!=="play")return;
  setTouchControl(screenPoint(e),true);
});
function clearTouch(){input.left=false;input.right=false;input.jump=false;activePointer=null;}
canvas.addEventListener("pointerup",e=>{if(activePointer===e.pointerId)clearTouch();});
canvas.addEventListener("pointercancel",clearTouch);
window.addEventListener("blur",clearTouch);
function key(e,on){const k=e.key.toLowerCase();if(["arrowleft","a"].includes(k))input.left=on;if(["arrowright","d"].includes(k))input.right=on;if([" ","arrowup","w"].includes(k))input.jump=on;if(k==="enter"&&on&&world.mode!=="play")start();if(k===" "||k.startsWith("arrow"))e.preventDefault();}
window.addEventListener("keydown",e=>key(e,true));window.addEventListener("keyup",e=>key(e,false));
function bindButton(id,prop){const el=document.getElementById(id);if(!el)return;el.addEventListener("pointerdown",e=>{e.preventDefault();input[prop]=true;el.setPointerCapture(e.pointerId);});for(const ev of ["pointerup","pointercancel","lostpointercapture"])el.addEventListener(ev,()=>input[prop]=false);}
function clamp(v,a,b){return Math.max(a,Math.min(b,v));}
function update(dt){
  world.time+=dt;player.invuln=Math.max(0,player.invuln-dt);
  const dir=(input.right?1:0)-(input.left?1:0);
  if(dir){player.vx+=dir*1100*dt;player.face=dir;}else player.vx*=Math.pow(.08,dt);
  player.vx=clamp(player.vx,-300,300);
  if(input.jump&&player.onGround){player.vy=-560;player.onGround=false;}
  player.vy+=world.gravity*dt;player.x+=player.vx*dt;player.y+=player.vy*dt;
  if(player.rope){
    const r=player.rope;const dx=player.x-r.x,dy=player.y-r.y;const d=Math.hypot(dx,dy)||1;
    if(d>r.len){const nx=dx/d,ny=dy/d;player.x=r.x+nx*r.len;player.y=r.y+ny*r.len;const radial=player.vx*nx+player.vy*ny;player.vx-=radial*nx;player.vy-=radial*ny;}
    if(r.target&&"alive" in r.target&&!r.target.alive)player.rope=null;
  }
  player.onGround=false;
  if(player.y+player.r>world.ground){player.y=world.ground-player.r;player.vy=0;player.onGround=true;}
  if(player.x<30){player.x=30;player.vx=0;}
  for(const en of enemies){if(!en.alive)continue;
    const d=Math.hypot(player.x-en.x,player.y-en.y);
    if(d<player.r+28&&player.invuln<=0){if(Math.abs(player.vx)>140||player.rope){en.alive=false;world.score+=100;world.shake=.18;for(let i=0;i<15;i++)particles.push({x:en.x,y:en.y,vx:(Math.random()-.5)*400,vy:-Math.random()*330,life:.7});}else{player.vx=-player.face*250;player.vy=-300;player.invuln=1.2;world.lives--;if(world.lives<=0)world.mode="over";}}
  }
  for(const c of coins){if(!c.taken&&Math.hypot(player.x-c.x,player.y-c.y)<38){c.taken=true;world.score+=25;}}
  if(enemies.every(e=>!e.alive)){world.level++;resetLevel();}
  if(player.y>H+150){world.lives--;if(world.lives<=0)world.mode="over";else{player.x=world.camX+140;player.y=world.ground-60;player.vx=0;player.vy=0;player.rope=null;player.invuln=1.5;}}
  world.camX+=(clamp(player.x-BASE_W*.36,0,Math.max(0,1450-BASE_W)) - world.camX)*Math.min(1,dt*5);
  world.shake=Math.max(0,world.shake-dt);
  particles=particles.filter(p=>p.life>0);
  for(const p of particles){p.x+=p.vx*dt;p.y+=p.vy*dt;p.vy+=700*dt;p.life-=dt;}
}
function drawImage(key,x,y,w,h,flip=false){const im=assets[key];if(!im||!im.complete||!im.naturalWidth)return false;ctx.save();if(flip){ctx.translate(x+w,y);ctx.scale(-1,1);ctx.drawImage(im,0,0,w,h);}else ctx.drawImage(im,x,y,w,h);ctx.restore();return true;}
function draw(){
  ctx.setTransform(dpr,0,0,dpr,0,0);ctx.fillStyle="#10182b";ctx.fillRect(0,0,innerWidth,innerHeight);
  ctx.save();ctx.translate(offsetX,offsetY);ctx.scale(scale,scale);
  const shake=world.shake?((Math.random()-.5)*world.shake*18):0;ctx.translate(shake,0);
  if(!drawImage("background",0,0,W,H)){
    const g=ctx.createLinearGradient(0,0,0,H);g.addColorStop(0,"#172a50");g.addColorStop(.7,"#304c76");g.addColorStop(1,"#192b45");ctx.fillStyle=g;ctx.fillRect(0,0,W,H);
  }
  // Level floor
  ctx.fillStyle="#1d2d43";ctx.fillRect(0,world.ground,W,H-world.ground);ctx.fillStyle="#facc15";ctx.fillRect(0,world.ground,W,8);
  ctx.fillStyle="#344e6b";for(let x=-((world.camX*1.0)%80);x<W;x+=80){ctx.fillRect(x,world.ground+18,58,8);ctx.fillRect(x+18,world.ground+42,44,5);}
  ctx.save();ctx.translate(-world.camX,0);
  // platforms and hooks
  for(const a of anchors){ctx.strokeStyle="#7dd3fc";ctx.lineWidth=4;ctx.beginPath();ctx.arc(a.x,a.y,13,0,Math.PI*2);ctx.stroke();ctx.fillStyle="#fef08a";ctx.beginPath();ctx.arc(a.x,a.y,5,0,Math.PI*2);ctx.fill();}
  // rope
  if(player.rope){ctx.strokeStyle="#ff8aab";ctx.lineWidth=8;ctx.lineCap="round";ctx.beginPath();ctx.moveTo(player.x,player.y-5);ctx.lineTo(player.rope.x,player.rope.y);ctx.stroke();ctx.strokeStyle="#fff0f4";ctx.lineWidth=2;ctx.stroke();}
  for(const c of coins){if(c.taken)continue;ctx.save();ctx.translate(c.x,c.y);ctx.rotate(Math.sin(world.time*5+c.x)*.15);drawImage("coin",-18,-18,36,36);ctx.restore();}
  for(const en of enemies){if(!en.alive)continue;const key=en.type?"enemy2":"enemy";if(!drawImage(key,en.x-34,en.y-36,68,72)) {ctx.fillStyle="#facc15";ctx.beginPath();ctx.arc(en.x,en.y,25,0,7);ctx.fill();}}
  for(const p of particles){ctx.globalAlpha=clamp(p.life/.7,0,1);ctx.fillStyle="#fde68a";ctx.beginPath();ctx.arc(p.x,p.y,4,0,7);ctx.fill();ctx.globalAlpha=1;}
  if(!(player.invuln>0&&Math.floor(world.time*15)%2===0)){const key=player.invuln>0&&world.lives<=0?"heroDeath":player.rope?"heroShoot":Math.abs(player.vx)>180?"heroKick":"heroIdle";if(!drawImage(key,player.x-38,player.y-42,76,84,player.face<0)){ctx.fillStyle="#fb7185";ctx.beginPath();ctx.arc(player.x,player.y,player.r,0,7);ctx.fill();}}
  ctx.restore();
  // Mobile controls
  ctx.globalAlpha=.72;
  const controls=[{x:24,label:"◀"},{x:112,label:"▶"},{x:W-104,label:"JUMP"}];
  for(const c of controls){ctx.fillStyle="#0b1224";roundRect(c.x,H-91,c.label==="JUMP"?82:76,68,18);ctx.fill();ctx.strokeStyle="#93c5fd";ctx.lineWidth=2;ctx.stroke();ctx.fillStyle="#fff";ctx.font=c.label==="JUMP"?"bold 13px system-ui":"bold 30px system-ui";ctx.textAlign="center";ctx.fillText(c.label,c.x+(c.label==="JUMP"?41:38),H-48);}
  ctx.textAlign="left";ctx.globalAlpha=1;
  // HUD
  if(world.mode==="play"){
    ctx.fillStyle="#0b1224cc";roundRect(18,16,245,54,13);ctx.fill();ctx.strokeStyle="#64748b";ctx.stroke();
    ctx.fillStyle="#fff";ctx.font="bold 18px system-ui";ctx.fillText("KING TONGUE",32,39);ctx.font="13px system-ui";ctx.fillStyle="#fde68a";ctx.fillText("SCORE "+world.score+"   LIVES "+ "♥".repeat(Math.max(0,world.lives)),32,58);
    ctx.fillStyle="#dbeafe";ctx.font="bold 15px system-ui";ctx.textAlign="right";ctx.fillText("WORLD "+world.level, W-24,34);ctx.textAlign="left";
  }
  if(world.mode==="title"||world.mode==="levels"||world.mode==="over"){
    ctx.fillStyle="#08122588";ctx.fillRect(0,0,W,H);ctx.textAlign="center";
    if(world.mode==="title"){
      drawImage("logo",W/2-220,42,440,205);
      drawImage("heroIdle",W/2-64,232,128,140);
      drawImage("levelsButton",W/2-175,386,66,66);
      drawImage("playButton",W/2-48,378,96,96);
      drawImage("musicButton",W/2+95,389,58,58);
      drawImage("sfxButton",W/2+166,389,58,58);
      ctx.fillStyle="#fff";ctx.font="bold 15px system-ui";ctx.fillText("LEVELS",W/2-142,474);
      ctx.fillText("MUSIC",W/2+124,474);ctx.fillText("SFX",W/2+195,474);
      ctx.fillStyle="#facc15";ctx.font="bold 16px system-ui";ctx.fillText("TAP PLAY TO START",W/2,510);
      if(!world.musicOn){ctx.strokeStyle="#fb7185";ctx.lineWidth=4;ctx.beginPath();ctx.moveTo(W/2+98,392);ctx.lineTo(W/2+150,444);ctx.stroke();}
      if(!world.sfxOn){ctx.strokeStyle="#fb7185";ctx.lineWidth=4;ctx.beginPath();ctx.moveTo(W/2+169,392);ctx.lineTo(W/2+221,444);ctx.stroke();}
    }else if(world.mode==="levels"){
      drawImage("homeButton",28,28,92,92);
      drawImage("logo",W/2-160,55,320,150);
      ctx.fillStyle="#fff";ctx.font="900 34px system-ui";ctx.fillText("SELECT WORLD",W/2,260);
      ctx.fillStyle="#facc15";roundRect(W/2-130,300,260,95,18);ctx.fill();
      ctx.fillStyle="#40230b";ctx.font="bold 25px system-ui";ctx.fillText("WORLD 1",W/2,357);
      ctx.fillStyle="#fff";ctx.font="16px system-ui";ctx.fillText("TAP TO ENTER",W/2,450);
    }else{
      ctx.fillStyle="#fb7185";ctx.font="900 48px system-ui";ctx.fillText("GAME OVER",W/2,250);
      ctx.fillStyle="#fff";ctx.font="20px system-ui";ctx.fillText("Score: "+world.score,W/2,292);
      ctx.fillStyle="#86efac";ctx.fillText("TAP TO TRY AGAIN",W/2,350);
    }
    ctx.textAlign="left";
  }
  ctx.restore();
}
function roundRect(x,y,w,h,r){ctx.beginPath();ctx.roundRect(x,y,w,h,r);}
function frame(t){const dt=Math.min(.033,(t-last)/1000||0);last=t;if(world.mode==="play")update(dt);draw();requestAnimationFrame(frame);}
requestAnimationFrame(frame);
})();
