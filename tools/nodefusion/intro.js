/* Prism Water-Droplet WebGL Boot Intro (adapted from PrismDropletIntro.vue)
 * Renders the signature falling iridescent droplet, liquid mirror ripples,
 * editorial typography mask reveal, and radial pure-white melt wash into the studio dashboard.
 */
function mountDropletIntro(meta, isLive, onEnter) {
  const overlay = document.getElementById('dropletIntro');
  if (!overlay) { onEnter?.(); return { replay: () => {} }; }
  const params = new URLSearchParams(location.search);
  const wantIntro = params.has('intro');
  if (!wantIntro || isLive) {
    overlay.classList.add('intro-gone');
    onEnter?.();
    return { replay: () => startIntro(true) };
  }

  const canvas = document.getElementById('introGlCanvas');
  const editorial = document.getElementById('introEditorial');
  const enterBtn = document.getElementById('introEnterBtn');
  const skipBtn = document.getElementById('introSkipBtn');
  const masks = overlay.querySelectorAll('.reveal-mask');
  const metaEl = document.getElementById('introMeta');

  // Populate dynamic metadata onto the cover
  const projLabel = meta.project === 'code_all' && meta.stage !== null && meta.stage !== undefined
    ? `MaQueOS 统一内核 · Stage ${meta.stage}`
    : `MaQueOS · ${meta.project || '内核观测'}`;
  const modeLabel = isLive
    ? '实时观测模式'
    : meta.recording_mode === 'targeted'
      ? `定点追踪 · ${meta.target_program || ('PID ' + meta.target_pid)}`
      : '通用全景录制';
  const totalInsns = meta.total_dispatches || meta.analytics?.privilege?.total_insns || 0;
  const subEl = document.getElementById('introSubtitle');
  if (subEl) {
    subEl.textContent = isLive
      ? `${projLabel} · QEMU 11 LoongArch64 TCG 实时内核遥测`
      : `${projLabel} · ${modeLabel}${totalInsns ? ' · 共观测 ' + Number(totalInsns).toLocaleString() + ' 条指令' : ''}`;
  }
  const mProj = document.getElementById('introMetaProject');
  const mMode = document.getElementById('introMetaMode');
  const mArch = document.getElementById('introMetaArch');
  if (mProj) mProj.textContent = projLabel;
  if (mMode) mMode.textContent = modeLabel;
  if (mArch) mArch.textContent = 'LoongArch64 · QEMU 11 TCG · DWARF';

  const VERT_SRC = `
attribute vec2 aPos;
void main() { gl_Position = vec4(aPos, 0.0, 1.0); }
`;

  const FRAG_SRC = `
precision highp float;
uniform vec2 uRes;
uniform float uTime;
uniform float uMeltTime;
uniform vec4 uClicks[4];
const float PI = 3.14159265359;
const float T_DROP_START = 0.20;
const float T_IMPACT = 0.98;

float smin(float a, float b, float k) {
  float h = clamp(0.5 + 0.5 * (b - a) / k, 0.0, 1.0);
  return mix(b, a, h) - k * h * (1.0 - h);
}
vec3 prismSpectrum(float t) {
  vec3 c = 0.54 + 0.46 * cos(6.28318 * (t + vec3(0.00, 0.31, 0.65)));
  c = pow(clamp(c, 0.0, 1.0), vec3(0.82));
  float luma = dot(c, vec3(0.299, 0.587, 0.114));
  return clamp(mix(vec3(luma), c, 1.08), 0.0, 1.0);
}
void getDropletState(float t, out vec3 center, out vec3 radii, out float blendK) {
  float r = 0.44;
  blendK = 0.08;
  if (t < T_IMPACT) {
    float u = clamp((t - T_DROP_START) / (T_IMPACT - T_DROP_START), 0.0, 1.0);
    float fall = u * u * u * 0.35 + u * u * 0.65;
    float y = mix(3.4, 0.08, fall);
    float stretch = 1.0 + 0.22 * u;
    float squeeze = 1.0 / sqrt(stretch);
    center = vec3(0.0, y, 0.0);
    radii = vec3(r * squeeze, r * stretch, r * squeeze);
    blendK = mix(0.02, 0.22, smoothstep(0.82, 1.0, u));
  } else {
    float dt = t - T_IMPACT;
    float rise = smoothstep(0.0, 0.48, dt);
    float bounce1 = exp(-dt * 1.45) * sin(dt * 4.4) * 0.55;
    float settleY = 0.40 + 0.022 * sin(dt * 1.8) * smoothstep(2.2, 3.5, dt);
    float y = mix(0.02, settleY, rise) + max(0.0, bounce1) * smoothstep(0.05, 0.25, dt);
    float osc = exp(-dt * 2.1) * cos(dt * 11.5) * 0.14;
    float ry = r * (1.0 + osc);
    float rxz = r / sqrt(1.0 + osc);
    center = vec3(0.0, max(0.05, y), 0.0);
    radii = vec3(rxz, ry, rxz);
    blendK = mix(0.32, 0.11, smoothstep(0.0, 0.65, dt));
  }
  if (uMeltTime >= 0.0) {
    float mdt = max(0.0, t - uMeltTime);
    float sink = smoothstep(0.0, 0.60, mdt);
    float sinkEase = sink * sink * (3.0 - 2.0 * sink);
    center.y = mix(center.y, -0.42, sinkEase);
    radii.x *= mix(1.0, 1.38, sinkEase);
    radii.z *= mix(1.0, 1.38, sinkEase);
    radii.y *= mix(1.0, 0.52, sinkEase);
    blendK = mix(blendK, 0.55, smoothstep(0.0, 0.45, mdt));
  }
}
float waterHeight(vec2 p, float t) {
  float r = length(p);
  float h = 0.0;
  if (t > T_IMPACT) {
    float dt = t - T_IMPACT;
    float waveFront = dt * 3.15;
    float env = smoothstep(waveFront + 0.2, waveFront - 1.15, r) * exp(-r * 0.26) * exp(-dt * 0.34);
    float w1 = sin(r * 6.8 - dt * 11.0) * 0.095 * env;
    float dt2 = max(0.0, dt - 0.55);
    float wf2 = dt2 * 2.45;
    float env2 = smoothstep(wf2 + 0.15, wf2 - 0.95, r) * exp(-r * 0.32) * exp(-dt2 * 0.45);
    float w2 = sin(r * 9.2 - dt2 * 13.5) * 0.048 * env2;
    float ambientEnv = smoothstep(2.6, 4.2, dt) * exp(-r * 0.35);
    float wAmb = sin(r * 5.2 - dt * 2.4) * 0.013 * ambientEnv;
    float meniscusFade = uMeltTime >= 0.0 ? (1.0 - smoothstep(0.1, 0.65, t - uMeltTime)) : 1.0;
    float meniscus = -0.095 * exp(-r * r * 2.3) * smoothstep(0.0, 0.45, dt) * meniscusFade;
    h += w1 + w2 + wAmb + meniscus;
  }
  if (uMeltTime >= 0.0) {
    float mdt = max(0.0, t - uMeltTime);
    float mwf = mdt * 4.4;
    float menv = exp(-pow((r - mwf) * 1.6, 2.0)) * exp(-mdt * 0.9);
    h += sin(r * 5.5 - mdt * 12.0) * 0.075 * menv;
  }
  for (int i = 0; i < 4; i++) {
    if (uClicks[i].w > 0.5) {
      float cdt = t - uClicks[i].z;
      if (cdt > 0.0 && cdt < 5.0) {
        float cr = length(p - uClicks[i].xy);
        float cwf = cdt * 3.0;
        float cenv = smoothstep(cwf + 0.15, cwf - 0.9, cr) * exp(-cr * 0.42) * exp(-cdt * 0.72);
        h += sin(cr * 8.5 - cdt * 13.0) * 0.055 * cenv;
      }
    }
  }
  return h;
}
float sdEllipsoid(vec3 p, vec3 r) {
  float k0 = length(p / r);
  float k1 = length(p / (r * r));
  return k0 * (k0 - 1.0) / max(k1, 0.0001);
}
vec2 mapScene(vec3 p, float t) {
  vec3 dc, dr; float k;
  getDropletState(t, dc, dr, k);
  float dWater = p.y - waterHeight(p.xz, t);
  float dDrop = sdEllipsoid(p - dc, dr);
  float d = smin(dWater, dDrop, k);
  float mat = smoothstep(-0.04, 0.04, dWater - dDrop);
  return vec2(d, mat);
}
vec3 calcNormal(vec3 p, float t) {
  vec2 e = vec2(0.0022, 0.0);
  return normalize(vec3(
    mapScene(p + e.xyy, t).x - mapScene(p - e.xyy, t).x,
    mapScene(p + e.yxy, t).x - mapScene(p - e.yxy, t).x,
    mapScene(p + e.yyx, t).x - mapScene(p - e.yyx, t).x
  ));
}
vec3 studioEnv(vec3 rd, float t) {
  vec3 col = mix(vec3(0.94, 0.958, 0.99), vec3(1.0, 1.0, 1.0), smoothstep(-0.1, 0.68, rd.y));
  float horizonBand = exp(-pow((rd.y + 0.03) * 5.0, 2.0));
  col = mix(col, vec3(0.14, 0.17, 0.24), horizonBand * 0.62);
  float bandY = exp(-pow((rd.y - 0.22) * 3.8, 2.0));
  vec3 spec = prismSpectrum(rd.y * 2.45 + rd.x * 0.36 - t * 0.045);
  col = mix(col, mix(vec3(1.0), spec, 0.84), bandY * 0.66);
  float lowBand = exp(-pow((rd.y + 0.26) * 4.5, 2.0));
  vec3 specLow = prismSpectrum(-rd.y * 2.8 + rd.x * 0.4 + 0.32);
  col = mix(col, mix(vec3(1.0), specLow, 0.86), lowBand * 0.64);
  vec3 lightDir1 = normalize(vec3(-0.32, 0.62, 0.72));
  col += vec3(1.82, 1.88, 1.98) * smoothstep(0.94, 0.985, dot(rd, lightDir1));
  vec3 lightDir2 = normalize(vec3(0.55, 0.72, 0.42));
  col += vec3(1.22, 1.28, 1.38) * smoothstep(0.96, 0.992, dot(rd, lightDir2));
  return col;
}
vec3 shadeWaterSurface(vec3 p, vec3 N, vec3 rd, float t, vec3 dc, vec3 dr) {
  float r = length(p.xz);
  float slope = length(N.xz);
  vec3 col = vec3(0.978, 0.985, 0.996);
  vec3 R = reflect(rd, N);
  float fresnel = 0.05 + 0.48 * pow(1.0 - max(dot(N, -rd), 0.0), 3.8);
  vec3 envR = studioEnv(R, t);
  col = mix(col, mix(vec3(0.96, 0.975, 1.0), envR, 0.48), fresnel * 0.62);
  if (t > T_IMPACT) {
    float dt = t - T_IMPACT;
    float dispStrength = smoothstep(0.006, 0.13, slope);
    float meniscusGlow = exp(-r * r * 0.65) * smoothstep(0.0, 0.5, dt) * 0.32;
    float radialFade = exp(-r * 0.20);
    float phase = r * 0.70 - dt * 0.85 + dot(N.xz, vec2(1.45, 2.3)) * 1.2;
    vec3 rainbow = prismSpectrum(phase);
    float intensity = clamp((dispStrength * 0.80 + meniscusGlow) * radialFade, 0.0, 0.78);
    col = mix(col, mix(col, rainbow, 0.84), intensity);
    vec3 L = normalize(vec3(-0.32, 0.78, 0.54));
    vec3 H = normalize(L - rd);
    col += vec3(1.0) * pow(max(dot(N, H), 0.0), 86.0) * 0.70 * radialFade;
  }
  float dToDrop = length(p.xz - dc.xz);
  float meltShadowFade = uMeltTime >= 0.0 ? (1.0 - smoothstep(0.05, 0.55, t - uMeltTime)) : 1.0;
  float heightFactor = exp(-max(0.0, dc.y - 0.38) * 1.4) * meltShadowFade;
  col *= 1.0 - 0.24 * exp(-pow(dToDrop / (dr.x * 1.26), 2.0)) * heightFactor;
  float causticCore = exp(-pow(dToDrop / (dr.x * 0.48), 2.0)) * heightFactor;
  vec3 causticTint = mix(vec3(1.0, 0.99, 0.96), prismSpectrum(dToDrop * 2.4 - t * 0.2), 0.42);
  col += causticTint * causticCore * 0.58;
  col = mix(col, vec3(0.996, 0.998, 1.0), smoothstep(3.5, 10.8, length(p.xz)));
  return col;
}
vec3 shadeDroplet(vec3 p, vec3 N, vec3 rd, float t, vec3 dc, vec3 dr) {
  float NdotV = max(dot(N, -rd), 0.0);
  float fresnel = 0.05 + 0.95 * pow(1.0 - NdotV, 3.6);
  vec3 refrR = refract(rd, N, 1.0 / 1.315);
  vec3 refrG = refract(rd, N, 1.0 / 1.333);
  vec3 refrB = refract(rd, N, 1.0 / 1.355);
  vec3 backN = normalize(p - dc + refrG * dr.x * 1.6);
  vec3 exitR = normalize(mix(refrR, -backN, 0.45));
  vec3 exitG = normalize(mix(refrG, -backN, 0.45));
  vec3 exitB = normalize(mix(refrB, -backN, 0.45));
  vec3 refrCol = vec3(studioEnv(exitR, t).r, studioEnv(exitG, t).g, studioEnv(exitB, t).b);
  refrCol *= mix(0.36, 0.98, smoothstep(0.0, 0.54, NdotV));
  vec3 localP = (p - dc) / dr;
  float bottomCaustic = exp(-pow(localP.x * 3.2, 2.0)) * smoothstep(0.16, -0.92, localP.y);
  refrCol += mix(vec3(1.0, 1.0, 0.98), prismSpectrum(localP.x * 1.85 + 0.17), 0.40) * bottomCaustic * 1.10;
  vec3 reflCol = studioEnv(reflect(rd, N), t);
  vec3 L1 = normalize(vec3(-0.24, 0.68, 0.70));
  vec3 H1 = normalize(L1 - rd);
  float spec1 = pow(max(dot(N, H1), 0.0), 135.0);
  float bokeh1 = smoothstep(0.86, 0.93, dot(N, H1));
  float rim = pow(1.0 - NdotV, 2.65);
  vec3 rimRainbow = mix(prismSpectrum(atan(localP.y, localP.x) / (2.0 * PI) + 0.25), vec3(0.40, 0.70, 1.0), 0.42);
  vec3 col = mix(refrCol, reflCol, fresnel * 0.73);
  col += rimRainbow * rim * 0.60;
  col *= vec3(0.95, 0.985, 1.025);
  col += vec3(0.92, 0.97, 1.0) * bokeh1 * 0.86;
  col += vec3(1.0) * spec1 * 1.16;
  return col;
}
void main() {
  vec2 uv = (gl_FragCoord.xy - 0.5 * uRes.xy) / uRes.y;
  float t = uTime;
  float camEase = smoothstep(2.05, 3.75, t);
  camEase = camEase * camEase * (3.0 - 2.0 * camEase);
  vec3 ro = mix(vec3(0.0, 0.62, 3.05), vec3(0.0, 0.86, 3.85), camEase);
  vec3 ta = mix(vec3(0.0, 0.34, 0.0), vec3(0.0, 0.96, 0.0), camEase);
  vec3 cw = normalize(ta - ro);
  vec3 cu = normalize(cross(cw, vec3(0.0, 1.0, 0.0)));
  vec3 cv = cross(cu, cw);
  vec3 rd = normalize(uv.x * cu + uv.y * cv + 1.85 * cw);
  vec3 col = vec3(1.0);
  if (t > T_IMPACT) {
    float dt = t - T_IMPACT;
    float haloIn = smoothstep(0.0, 0.85, dt) * mix(0.42, 0.22, camEase);
    float arcY = uv.y + 0.02 + camEase * 0.24 + uv.x * uv.x * 0.18;
    float band = exp(-pow(arcY * 3.3, 2.0)) * exp(-uv.x * uv.x * 0.72);
    vec3 bgSpec = prismSpectrum(arcY * 2.5 + uv.x * 0.25 - dt * 0.10);
    col = mix(col, mix(vec3(1.0), bgSpec, 0.72), band * haloIn);
  }
  vec3 dc, dr; float k;
  getDropletState(t, dc, dr, k);
  float dist = 0.0, hitMat = -1.0;
  vec3 p = ro;
  for (int i = 0; i < 56; i++) {
    p = ro + rd * dist;
    vec2 res = mapScene(p, t);
    if (res.x < 0.0016) { hitMat = res.y; break; }
    dist += res.x * 0.88;
    if (dist > 14.0) break;
  }
  if (hitMat >= 0.0) {
    vec3 N = calcNormal(p, t);
    col = mix(shadeWaterSurface(p, N, rd, t, dc, dr), shadeDroplet(p, N, rd, t, dc, dr), hitMat);
  }
  if (uMeltTime >= 0.0) {
    float mdt = max(0.0, t - uMeltTime);
    vec2 dropUv = vec2(0.0, -0.26);
    float waveR = smoothstep(0.14, 1.02, mdt) * 1.95;
    float wash = smoothstep(waveR + 0.28, waveR - 0.18, length(uv - dropUv));
    float globalWhite = smoothstep(0.58, 1.02, mdt);
    col = mix(col, vec3(1.0), max(wash * smoothstep(0.12, 0.38, mdt), globalWhite));
  }
  float purple = max(0.0, min(col.r, col.b) - col.g);
  col.r -= purple * 0.42; col.g += purple * 0.10; col.b += purple * 0.06;
  gl_FragColor = vec4(pow(clamp(col, 0.0, 1.0), vec3(0.96)), 1.0);
}
`;

  let gl = null, uRes, uTime, uMeltTime, uClicks;
  let rafId = 0, startTime = 0, meltStart = -1.0, melting = false, active = true;
  let timers = [], clicks = [], fallback2d = null;

  function initWebGL() {
    gl = canvas.getContext('webgl', { antialias: true, alpha: false, powerPreference: 'high-performance' });
    if (!gl) return false;
    const mk = (type, src) => {
      const sh = gl.createShader(type);
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) { gl.deleteShader(sh); return null; }
      return sh;
    };
    const vs = mk(gl.VERTEX_SHADER, VERT_SRC);
    const fs = mk(gl.FRAGMENT_SHADER, FRAG_SRC);
    if (!vs || !fs) { gl = null; return false; }
    const prog = gl.createProgram();
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) { gl = null; return false; }
    gl.useProgram(prog);
    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]), gl.STATIC_DRAW);
    const aPos = gl.getAttribLocation(prog, 'aPos');
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 0, 0);
    uRes = gl.getUniformLocation(prog, 'uRes');
    uTime = gl.getUniformLocation(prog, 'uTime');
    uMeltTime = gl.getUniformLocation(prog, 'uMeltTime');
    uClicks = gl.getUniformLocation(prog, 'uClicks');
    return true;
  }

  function renderFallback2D(elapsed) {
    if (!fallback2d) fallback2d = canvas.getContext('2d');
    const ctx = fallback2d;
    if (!ctx) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    const w = overlay.clientWidth || window.innerWidth;
    const h = overlay.clientHeight || window.innerHeight;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, w, h);
    const cx = w * 0.5, cy = h * 0.72;
    if (elapsed > 0.98) {
      const dt = elapsed - 0.98;
      for (let i = 0; i < 4; i++) {
        const rr = (dt * 180 + i * 55) % (w * 0.65);
        const alpha = Math.max(0, 0.22 * (1 - rr / (w * 0.65)));
        ctx.strokeStyle = i % 2 ? `rgba(66,133,244,${alpha})` : `rgba(155,114,203,${alpha})`;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.ellipse(cx, cy, rr, rr * 0.24, 0, 0, Math.PI * 2);
        ctx.stroke();
      }
    }
    const u = Math.min(1, Math.max(0, (elapsed - 0.2) / 0.78));
    const dropY = elapsed < 0.98 ? -40 + (cy + 40) * u * u : cy - 18 - Math.sin((elapsed - 0.98) * 2.2) * 6;
    const g = ctx.createRadialGradient(cx - 8, dropY - 10, 3, cx, dropY, 28);
    g.addColorStop(0, '#ffffff');
    g.addColorStop(0.45, '#cbe4ff');
    g.addColorStop(0.8, '#6aa6ff');
    g.addColorStop(1, 'rgba(66,133,244,0)');
    ctx.fillStyle = g;
    ctx.beginPath();
    ctx.arc(cx, dropY, 28, 0, Math.PI * 2);
    ctx.fill();
  }

  function clearTimers() {
    timers.forEach(id => clearTimeout(id));
    timers = [];
  }

  function finishIntro() {
    active = false;
    if (rafId) { cancelAnimationFrame(rafId); rafId = 0; }
    clearTimers();
    overlay.classList.add('intro-gone');
    onEnter?.();
  }

  function triggerMelt() {
    if (melting || !active) return;
    melting = true;
    meltStart = performance.now() / 1000 - startTime;
    editorial?.classList.add('is-melting');
    skipBtn?.classList.add('is-melting');
    timers.push(setTimeout(() => {
      overlay.classList.add('intro-fading');
      timers.push(setTimeout(finishIntro, 360));
    }, gl ? 960 : 280));
  }

  function frame() {
    rafId = 0;
    if (!active) return;
    const elapsed = performance.now() / 1000 - startTime;
    if (gl) {
      const w = overlay.clientWidth || window.innerWidth;
      const h = overlay.clientHeight || window.innerHeight;
      const dpr = Math.min(window.devicePixelRatio || 1, 1.35);
      const cw = Math.round(w * dpr), ch = Math.round(h * dpr);
      if (canvas.width !== cw || canvas.height !== ch) {
        canvas.width = cw; canvas.height = ch; gl.viewport(0, 0, cw, ch);
      }
      gl.uniform2f(uRes, cw, ch);
      gl.uniform1f(uTime, elapsed);
      gl.uniform1f(uMeltTime, meltStart);
      const clickData = new Float32Array(16);
      for (let i = 0; i < 4; i++) {
        const c = clicks[i];
        if (c) {
          clickData[i * 4] = c.x; clickData[i * 4 + 1] = c.z;
          clickData[i * 4 + 2] = c.t; clickData[i * 4 + 3] = 1.0;
        }
      }
      gl.uniform4fv(uClicks, clickData);
      gl.drawArrays(gl.TRIANGLES, 0, 6);
    } else {
      renderFallback2D(elapsed);
    }
    rafId = requestAnimationFrame(frame);
  }

  function startIntro(isReplay = false) {
    clearTimers();
    if (!gl && !fallback2d) initWebGL();
    active = true;
    melting = false;
    meltStart = -1.0;
    clicks = [];
    startTime = performance.now() / 1000;
    overlay.classList.remove('intro-gone', 'intro-fading');
    editorial?.classList.remove('is-melting');
    skipBtn?.classList.remove('is-melting');
    masks.forEach(m => m.classList.remove('is-in'));
    metaEl?.classList.remove('is-in');
    enterBtn?.classList.remove('is-in');

    const schedule = [
      [2150, () => masks[0]?.classList.add('is-in')],
      [2420, () => { masks[1]?.classList.add('is-in'); masks[2]?.classList.add('is-in'); }],
      [2780, () => masks[3]?.classList.add('is-in')],
      [3080, () => { metaEl?.classList.add('is-in'); enterBtn?.classList.add('is-in'); }],
    ];
    for (const [ms, fn] of schedule) timers.push(setTimeout(fn, ms));
    if (!rafId) rafId = requestAnimationFrame(frame);
  }

  overlay.addEventListener('click', (e) => {
    if (!active || melting) return;
    const elapsed = performance.now() / 1000 - startTime;
    if (elapsed >= 2.8) {
      triggerMelt();
      return;
    }
    const rect = canvas.getBoundingClientRect();
    const nx = ((e.clientX - rect.left) / rect.width - 0.5) * 2.0;
    const ny = ((e.clientY - rect.top) / rect.height - 0.5) * 2.0;
    clicks.unshift({ x: nx * 2.4, z: (ny - 0.25) * 2.4, t: elapsed });
    if (clicks.length > 4) clicks.pop();
  });

  enterBtn?.addEventListener('click', (e) => { e.stopPropagation(); triggerMelt(); });
  skipBtn?.addEventListener('click', (e) => { e.stopPropagation(); triggerMelt(); });
  window.addEventListener('keydown', (e) => {
    if (!active) return;
    if (e.key === 'Escape' || e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      triggerMelt();
    }
  });

  startIntro(false);
  return { replay: () => startIntro(true) };
}
