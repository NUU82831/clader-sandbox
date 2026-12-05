import React, { useEffect, useRef, useState } from "react";
import type { BlackholePhase, TelemetryEvent } from "../types/telemetry";

interface OrbitNode {
  eventId: number;
  label: string;
  severity: string;
  angleOffset: number;
}

interface BlackholeCanvasProps {
  phase: BlackholePhase;
  ecoMode: boolean;
  ultra8k: boolean;
  pulseIntensity: number;
  orbitNodes: OrbitNode[];
  hoverBadge?: string | null;
  onSelectOrbitNode: (eventId: number) => void;
  onFpsSample?: (fps: number) => void;
}

const VERT_SRC = `#version 300 es
precision highp float;
const vec2 POS[3] = vec2[](vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
out vec2 v_uv;
void main() {
  vec2 p = POS[gl_VertexID];
  v_uv = p * 0.5 + 0.5;
  gl_Position = vec4(p, 0.0, 1.0);
}
`;

// Pass 1: Physically-inspired 3D Schwarzschild Geodesic Ray-Marched Gargantua Black Hole
// Renders true upper & lower gravitational lensing arches, razor-thin Einstein photon ring,
// thick turbulent ember/incandescent equatorial accretion disk passing in front of the
// event horizon, relativistic Doppler beaming, and gravitationally lensed deep-space stars.
const BH_FRAG_SRC = `#version 300 es
precision highp float;

in vec2 v_uv;
out vec4 outColor;

uniform vec2 u_res;
uniform float u_time;
uniform vec2 u_mouse;
uniform float u_hover;
uniform float u_spin;
uniform float u_pulse;
uniform vec3 u_hotCol;
uniform vec3 u_midCol;
uniform vec3 u_dustCol;
uniform int u_steps;

const float PI = 3.14159265359;

// High-precision 3D hash & gradient-style value noise for crisp fibrous plasma at 8K
float hash31(vec3 p) {
  p = fract(p * vec3(0.1031, 0.1030, 0.0973));
  p += dot(p, p.yxz + 33.33);
  return fract((p.x + p.y) * p.z);
}

float noise3(vec3 p) {
  vec3 i = floor(p);
  vec3 f = fract(p);
  vec3 u = f * f * (3.0 - 2.0 * f);
  return mix(
    mix(
      mix(hash31(i + vec3(0,0,0)), hash31(i + vec3(1,0,0)), u.x),
      mix(hash31(i + vec3(0,1,0)), hash31(i + vec3(1,1,0)), u.x),
      u.y
    ),
    mix(
      mix(hash31(i + vec3(0,0,1)), hash31(i + vec3(1,0,1)), u.x),
      mix(hash31(i + vec3(0,1,1)), hash31(i + vec3(1,1,1)), u.x),
      u.y
    ),
    u.z
  );
}

float fbm4(vec3 p) {
  float v = 0.0;
  float a = 0.52;
  mat3 rot = mat3(
    0.80,  0.60, 0.00,
   -0.60,  0.80, 0.00,
    0.00,  0.00, 1.00
  );
  for (int i = 0; i < 4; i++) {
    v += a * noise3(p);
    p = rot * p * 2.07 + vec3(17.1, 31.7, 11.3);
    a *= 0.49;
  }
  return v;
}

float ridgedFbm(vec3 p) {
  float v = 0.0;
  float a = 0.56;
  for (int i = 0; i < 3; i++) {
    float n = 1.0 - abs(noise3(p) * 2.0 - 1.0);
    v += a * n * n;
    p = p * 2.15 + vec3(7.3, 13.9, 5.1);
    a *= 0.48;
  }
  return v;
}

// Crisp photographic starfield + faint deep-space cosmic dust
vec3 sampleStarfield(vec3 dir) {
  vec3 d = normalize(dir);
  vec3 col = vec3(0.007, 0.008, 0.011);

  float neb = fbm4(d * 4.2 + vec3(1.2, -0.7, 2.4));
  col += vec3(0.028, 0.029, 0.036) * smoothstep(0.48, 0.88, neb) * 0.65;

  // Sharp pinpoint stars
  vec3 p = d * 185.0;
  vec3 cell = floor(p);
  vec3 f = fract(p) - 0.5;
  float rnd = hash31(cell);
  if (rnd > 0.985) {
    vec3 jitter = vec3(
      hash31(cell + 1.3),
      hash31(cell + 2.7),
      hash31(cell + 5.1)
    ) - 0.5;
    float dist = length(f - jitter * 0.60);
    float intensity = exp(-dist * dist * 85.0);
    float mag = smoothstep(0.985, 1.0, rnd);
    vec3 tint = mix(vec3(0.76, 0.85, 1.0), vec3(1.0, 0.88, 0.72), fract(rnd * 91.3));
    col += tint * intensity * (0.45 + 1.85 * mag);
  }
  return col;
}

// High-contrast domain-warped turbulent volumetric accretion disk (Interstellar Gargantua style)
void sampleDisk(
  vec3 p,
  vec3 rayDir,
  float r,
  float time,
  out vec3 emission,
  out float opticalDepth
) {
  emission = vec3(0.0);
  opticalDepth = 0.0;

  if (r < 1.52 || r > 11.2) return;

  // Thin crisp inner ring expanding into dramatic billowing turbulent clouds outward
  float halfThick = mix(0.048, 0.52, smoothstep(1.65, 9.2, r));
  float yNorm = abs(p.y) / halfThick;
  if (yNorm > 1.35) return;

  float vertProfile = exp(-yNorm * yNorm * 3.1);

  // Differential Keplerian shear
  float ang = atan(p.z, p.x);
  float omega = (0.46 + u_spin * 0.55) / pow(max(r, 1.3), 1.22);
  float swirlAng = ang - time * omega;
  float logR = log(max(r, 1.0));

  // Cylindrical spiral space with domain warping for realistic fibrous plasma & stormy dust clouds
  vec3 baseCoord = vec3(
    cos(swirlAng + logR * 4.2) * (r * 0.58),
    p.y * 4.2,
    sin(swirlAng + logR * 4.2) * (r * 0.58)
  );
  float warp = fbm4(baseCoord * 0.85 + vec3(0.0, time * 0.05, 0.0));
  vec3 warpedCoord = baseCoord + vec3(warp * 1.15, (warp - 0.5) * 0.35, -warp * 1.15);

  float fibers = fbm4(vec3(r * 3.4 + warp * 1.6, swirlAng * 3.0 + logR * 6.5, p.y * 5.0));
  float wisps = ridgedFbm(warpedCoord * 1.55);
  float stormClouds = fbm4(warpedCoord * 0.92 - vec3(time * 0.07, 0.0, 0.0));

  float radialIn = smoothstep(1.54, 2.02, r);
  float radialOut = 1.0 - smoothstep(4.6, 10.6, r);
  float density = radialIn * radialOut * vertProfile;
  density *= (0.22 + 1.05 * fibers) * (0.42 + 0.88 * wisps);

  // Blinding incandescent inner fire -> warm amber-gold mid -> dark burnt-umber smoky outer clouds
  float heat = exp(-(r - 1.60) * 0.66);
  heat = clamp(heat * 1.15 + wisps * 0.28 * radialOut - stormClouds * 0.26, 0.0, 1.0);

  // Relativistic Doppler beaming (left approaching side hotter white-gold)
  vec3 tangent = normalize(vec3(-p.z, 0.0, p.x));
  float doppler = dot(tangent, -rayDir);
  float beam = pow(clamp(1.0 + 0.36 * doppler, 0.55, 1.58), 2.0);

  vec3 plasmaCol = mix(u_dustCol, u_midCol, smoothstep(0.10, 0.54, heat));
  plasmaCol = mix(plasmaCol, u_hotCol, smoothstep(0.46, 0.90, heat));
  plasmaCol *= mix(vec3(1.10, 0.82, 0.68), vec3(1.02, 1.05, 1.14), smoothstep(-0.6, 0.6, doppler));

  // Billowing dark mahogany/charcoal dust clouds right across the foreground equatorial midplane
  // silhouetted dramatically against the blazing white-gold core behind it!
  float frontCloudMask = smoothstep(2.35, 5.4, r) * exp(-yNorm * yNorm * 3.6) *
                         smoothstep(0.32, 0.72, stormClouds);

  float bright = (0.28 + 3.45 * pow(heat, 1.42)) * beam * (1.0 + u_pulse * 0.45);
  float lit = 1.0 - frontCloudMask * 0.86;
  emission = plasmaCol * density * bright * lit;
  // Lit ember rim along dark billowing dust edges
  emission += u_dustCol * frontCloudMask * vertProfile * (0.22 + 0.68 * wisps * wisps) * radialOut;

  opticalDepth = density * (0.48 + frontCloudMask * 3.6);
}

void main() {
  vec2 aspect = vec2(u_res.x / max(u_res.y, 1.0), 1.0);
  vec2 ndc = (gl_FragCoord.xy / u_res) * 2.0 - 1.0;
  vec2 pScreen = ndc * aspect;

  // Subtle ~8 deg clockwise tilt matching the Gargantua reference
  float roll = -0.142 + (u_mouse.x - 0.5) * 0.04;
  float cr = cos(roll), sr = sin(roll);
  pScreen = mat2(cr, -sr, sr, cr) * pScreen;

  // Positioned cleanly just above the equatorial plane so the pitch-black shadow sphere
  // stays a bold crisp circle framed by upper/lower lensed arches and the smoky front belt
  float camDist = 14.2 - u_hover * 1.15;
  float camElev = 0.068 + (u_mouse.y - 0.5) * 0.09;
  float camYaw = (u_mouse.x - 0.5) * 0.14;

  vec3 ro = vec3(
    sin(camYaw) * camDist * cos(camElev),
    sin(camElev) * camDist,
    cos(camYaw) * camDist * cos(camElev)
  );
  vec3 fwd = normalize(-ro);
  vec3 right = normalize(cross(fwd, vec3(0.0, 1.0, 0.0)));
  vec3 up = cross(right, fwd);

  float fov = 0.44;
  vec3 rd = normalize(fwd + (pScreen.x * right + pScreen.y * up) * fov);

  vec3 hVec = cross(ro, rd);
  float h2 = dot(hVec, hVec);

  vec3 pos = ro;
  vec3 dir = rd;
  vec3 accumLight = vec3(0.0);
  float transmittance = 1.0;
  bool absorbed = false;
  bool photonRingApplied = false;
  float prevDot = dot(pos, dir);

  // 3D Geodesic Raymarch with in-flight photon ring occlusion (foreground dust naturally occludes it!)
  for (int i = 0; i < 128; i++) {
    if (i >= u_steps) break;
    float r = length(pos);

    if (r < 1.02) {
      absorbed = true;
      break;
    }
    if (r > 28.0 && dot(pos, dir) > 0.0) {
      break;
    }

    float distPlane = abs(pos.y);
    float dt = clamp(0.052 * r, 0.038, 0.42);
    if (r < 11.2 && distPlane < 1.10) {
      dt = min(dt, max(0.036, distPlane * 0.34 + 0.024));
    }
    if (r < 2.4) {
      dt = min(dt, 0.042);
    }

    float r2 = r * r;
    float r5 = r2 * r2 * r;
    vec3 accel = -1.5 * h2 * pos / max(r5, 0.001);

    vec3 midDir = normalize(dir + accel * (0.5 * dt));
    vec3 nextPos = pos + midDir * dt;
    dir = normalize(dir + accel * dt);

    // Emit the razor-thin incandescent Einstein photon ring RIGHT at ray periapsis (r ~ 1.50)!
    // Because it uses current transmittance at the black hole plane, the foreground dusty
    // equatorial belt naturally passes IN FRONT OF the lower edge of the photon ring!
    float curDot = dot(nextPos, dir);
    if (!photonRingApplied && prevDot < 0.0 && curDot >= 0.0) {
      photonRingApplied = true;
      float periR = length(nextPos);
      float hairline = exp(-abs(periR - 1.535) * 95.0);
      float softRing = exp(-abs(periR - 1.545) * 26.0);
      accumLight += transmittance * u_hotCol * (hairline * 2.4 + softRing * 0.42) * (1.0 + u_pulse * 0.45);
    }
    prevDot = curDot;

    vec3 samplePos = 0.5 * (pos + nextPos);
    float sr = length(samplePos);
    if (sr > 1.50 && sr < 11.2 && abs(samplePos.y) < 0.78) {
      vec3 em;
      float od;
      sampleDisk(samplePos, dir, sr, u_time, em, od);
      if (od > 0.0001 || dot(em, em) > 0.00001) {
        float stepTrans = exp(-od * dt * 1.55);
        accumLight += transmittance * em * dt * 2.15;
        transmittance *= stepTrans;
        if (transmittance < 0.015) break;
      }
    }

    pos = nextPos;
  }

  if (!absorbed && transmittance > 0.01) {
    accumLight += transmittance * sampleStarfield(dir);
  } else {
    accumLight += transmittance * vec3(0.005, 0.005, 0.007);
  }

  outColor = vec4(accumLight, 1.0);
}
`;

// Pass 2: Optical Halation / Bloom + ACES Filmic Tone Mapping + 8K Micro-Grain Anti-Banding
const POST_FRAG_SRC = `#version 300 es
precision highp float;

in vec2 v_uv;
out vec4 outColor;

uniform sampler2D u_tex;
uniform vec2 u_res;
uniform float u_time;

vec3 acesFilm(vec3 x) {
  const float a = 2.51;
  const float b = 0.03;
  const float c = 2.43;
  const float d = 0.59;
  const float e = 0.14;
  return clamp((x * (a * x + b)) / (x * (c * x + d) + e), 0.0, 1.0);
}

void main() {
  vec2 px = 1.0 / u_res;
  vec3 center = texture(u_tex, v_uv).rgb;

  // Dual-radius optical halation bloom (gives incandescent plasma real photographic lens glow!)
  vec3 bloom = vec3(0.0);
  const vec2 OFF[8] = vec2[](
    vec2( 1.0,  0.0), vec2(-1.0,  0.0), vec2( 0.0,  1.0), vec2( 0.0, -1.0),
    vec2( 0.7,  0.7), vec2(-0.7,  0.7), vec2( 0.7, -0.7), vec2(-0.7, -0.7)
  );
  for (int i = 0; i < 8; i++) {
    vec3 s1 = texture(u_tex, v_uv + OFF[i] * px * 2.5).rgb;
    vec3 s2 = texture(u_tex, v_uv + OFF[i] * px * 7.5).rgb;
    vec3 s3 = texture(u_tex, v_uv + OFF[i] * px * 16.0).rgb;
    bloom += max(s1 - 0.65, 0.0) * 0.075;
    bloom += max(s2 - 0.55, 0.0) * 0.055;
    bloom += max(s3 - 0.50, 0.0) * 0.035;
  }

  vec3 hdr = center + bloom * 0.85;

  // Subtle photographic exposure + ACES filmic curve (preserves crisp darks & creamy highlights)
  vec3 col = acesFilm(hdr * 0.96);

  // Subtle lens vignette
  vec2 v = v_uv * 2.0 - 1.0;
  col *= mix(1.0, 0.76, smoothstep(0.45, 1.45, length(v)));

  // Gamma 2.2
  col = pow(col, vec3(1.0 / 2.2));

  // Ultra-subtle film dithering to eliminate 8-bit gradient banding on dark space
  float grain = (fract(sin(dot(gl_FragCoord.xy + fract(u_time) * 37.0, vec2(12.9898, 78.233))) * 43758.5453) - 0.5) / 255.0;
  col += grain * 1.4;

  outColor = vec4(col, 1.0);
}
`;

function phasePalette(phase: BlackholePhase): {
  hot: [number, number, number];
  mid: [number, number, number];
  dust: [number, number, number];
  spin: number;
} {
  switch (phase) {
    case "hover":
      // Hotter white-gold gravitational flare
      return {
        hot: [1.0, 0.98, 0.94],
        mid: [1.0, 0.72, 0.44],
        dust: [0.58, 0.24, 0.11],
        spin: 1.35,
      };
    case "analyzing":
      // High-energy active plasma surge
      return {
        hot: [1.0, 0.96, 0.90],
        mid: [1.0, 0.66, 0.36],
        dust: [0.64, 0.22, 0.10],
        spin: 2.1,
      };
    case "clean":
      // Calm starlight silver-ice equilibrium
      return {
        hot: [0.95, 0.99, 1.0],
        mid: [0.62, 0.84, 0.92],
        dust: [0.16, 0.30, 0.36],
        spin: 0.65,
      };
    case "suspicious":
      // Deep amber-ochre storm
      return {
        hot: [1.0, 0.93, 0.78],
        mid: [0.98, 0.56, 0.16],
        dust: [0.52, 0.18, 0.04],
        spin: 1.5,
      };
    case "malicious":
      // High-energy crimson-ember containment storm
      return {
        hot: [1.0, 0.86, 0.80],
        mid: [0.96, 0.24, 0.14],
        dust: [0.46, 0.06, 0.04],
        spin: 2.35,
      };
    default:
      // Exact Gargantua / Interstellar reference palette: blinding cream-white core,
      // warm golden-copper inner disk, burnt-umber dark rust dust lanes!
      return {
        hot: [1.0, 0.97, 0.92],
        mid: [0.92, 0.60, 0.36],
        dust: [0.44, 0.17, 0.08],
        spin: 0.85,
      };
  }
}

export const BlackholeCanvas: React.FC<BlackholeCanvasProps> = ({
  phase,
  ecoMode,
  ultra8k,
  pulseIntensity,
  orbitNodes,
  hoverBadge,
  onSelectOrbitNode,
  onFpsSample,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const stateRef = useRef({
    phase,
    pulse: pulseIntensity,
    mouseX: 0.5,
    mouseY: 0.5,
    paused: false,
  });
  const [orbitTick, setOrbitTick] = useState(0);
  const [reducedMotion] = useState(
    () =>
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );

  useEffect(() => {
    stateRef.current.phase = phase;
    stateRef.current.pulse = pulseIntensity;
  }, [phase, pulseIntensity]);

  // Adaptive GPU discipline: drop to 0 fps when window is hidden/minimized/unfocused
  useEffect(() => {
    const updatePause = () => {
      stateRef.current.paused = document.hidden || !document.hasFocus();
      if (stateRef.current.paused && onFpsSample) onFpsSample(0);
    };
    document.addEventListener("visibilitychange", updatePause);
    window.addEventListener("blur", updatePause);
    window.addEventListener("focus", updatePause);
    return () => {
      document.removeEventListener("visibilitychange", updatePause);
      window.removeEventListener("blur", updatePause);
      window.removeEventListener("focus", updatePause);
    };
  }, [onFpsSample]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const useFallback2D = ecoMode || reducedMotion;
    let rafId = 0;
    let frames = 0;
    let lastFpsCheck = performance.now();
    const startTime = performance.now();

    if (useFallback2D) {
      const ctx = canvas.getContext("2d");
      if (!ctx) return;

      const resize2D = () => {
        const w = Math.max(1, Math.floor(canvas.clientWidth));
        const h = Math.max(1, Math.floor(canvas.clientHeight));
        if (canvas.width !== w || canvas.height !== h) {
          canvas.width = w;
          canvas.height = h;
        }
      };
      resize2D();
      const ro = new ResizeObserver(resize2D);
      ro.observe(canvas);

      let lastDraw = 0;
      const draw2D = (now: number) => {
        rafId = requestAnimationFrame(draw2D);
        if (stateRef.current.paused) return;
        if (now - lastDraw < 50) return;
        lastDraw = now;

        const w = canvas.width;
        const h = canvas.height;
        const cx = w * 0.5;
        const cy = h * 0.5;
        const R = Math.min(w, h) * 0.17;
        const pal = phasePalette(stateRef.current.phase);
        const midStr = `rgba(${Math.round(pal.mid[0] * 255)}, ${Math.round(pal.mid[1] * 255)}, ${Math.round(pal.mid[2] * 255)}, 0.72)`;
        const hotStr = `rgba(${Math.round(pal.hot[0] * 255)}, ${Math.round(pal.hot[1] * 255)}, ${Math.round(pal.hot[2] * 255)}, 0.95)`;

        ctx.fillStyle = "#040406";
        ctx.fillRect(0, 0, w, h);

        // Lensed outer warm halo
        const halo = ctx.createRadialGradient(cx, cy, R * 0.95, cx, cy, R * 2.5);
        halo.addColorStop(0, "rgba(4,4,6,1)");
        halo.addColorStop(0.18, hotStr);
        halo.addColorStop(0.45, midStr);
        halo.addColorStop(1, "rgba(4,4,6,0)");
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(cx, cy, R * 2.5, 0, Math.PI * 2);
        ctx.fill();

        // Dark event horizon sphere
        ctx.fillStyle = "#040406";
        ctx.beginPath();
        ctx.arc(cx, cy, R, 0, Math.PI * 2);
        ctx.fill();

        // Crisp hairline photon ring
        ctx.strokeStyle = hotStr;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(cx, cy, R * 1.01, 0, Math.PI * 2);
        ctx.stroke();

        // Tilted equatorial accretion belt cutting across front
        ctx.save();
        ctx.translate(cx, cy + R * 0.08);
        ctx.rotate(-0.14);
        const belt = ctx.createLinearGradient(-R * 3.8, 0, R * 3.8, 0);
        belt.addColorStop(0, "rgba(4,4,6,0)");
        belt.addColorStop(0.25, midStr);
        belt.addColorStop(0.5, hotStr);
        belt.addColorStop(0.75, midStr);
        belt.addColorStop(1, "rgba(4,4,6,0)");
        ctx.fillStyle = belt;
        ctx.beginPath();
        ctx.ellipse(0, 0, R * 3.8, R * 0.24, 0, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();

        frames++;
        if (now - lastFpsCheck >= 1000) {
          onFpsSample?.(frames);
          setOrbitTick((t) => t + 1);
          frames = 0;
          lastFpsCheck = now;
        }
      };
      rafId = requestAnimationFrame(draw2D);
      return () => {
        cancelAnimationFrame(rafId);
        ro.disconnect();
      };
    }

    // Full 2-pass HDR WebGL2 3D Geodesic Gargantua Pipeline
    const gl = canvas.getContext("webgl2", {
      alpha: false,
      antialias: false,
      depth: false,
      stencil: false,
      powerPreference: ultra8k ? "high-performance" : "default",
    });
    if (!gl) return;

    const extFloat = gl.getExtension("EXT_color_buffer_float");

    const compile = (type: number, src: string) => {
      const sh = gl.createShader(type)!;
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      return sh;
    };
    const makeProg = (frag: string) => {
      const vs = compile(gl.VERTEX_SHADER, VERT_SRC);
      const fs = compile(gl.FRAGMENT_SHADER, frag);
      const p = gl.createProgram()!;
      gl.attachShader(p, vs);
      gl.attachShader(p, fs);
      gl.linkProgram(p);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      return p;
    };

    const bhProg = makeProg(BH_FRAG_SRC);
    const postProg = makeProg(POST_FRAG_SRC);

    const bhU = {
      res: gl.getUniformLocation(bhProg, "u_res"),
      time: gl.getUniformLocation(bhProg, "u_time"),
      mouse: gl.getUniformLocation(bhProg, "u_mouse"),
      hover: gl.getUniformLocation(bhProg, "u_hover"),
      spin: gl.getUniformLocation(bhProg, "u_spin"),
      pulse: gl.getUniformLocation(bhProg, "u_pulse"),
      hotCol: gl.getUniformLocation(bhProg, "u_hotCol"),
      midCol: gl.getUniformLocation(bhProg, "u_midCol"),
      dustCol: gl.getUniformLocation(bhProg, "u_dustCol"),
      steps: gl.getUniformLocation(bhProg, "u_steps"),
    };
    const postU = {
      tex: gl.getUniformLocation(postProg, "u_tex"),
      res: gl.getUniformLocation(postProg, "u_res"),
      time: gl.getUniformLocation(postProg, "u_time"),
    };

    // Offscreen HDR FBO for Pass 1 -> Pass 2 bloom + ACES filmic tone map
    let fbo: WebGLFramebuffer | null = gl.createFramebuffer();
    let hdrTex: WebGLTexture | null = gl.createTexture();
    let renderW = 1;
    let renderH = 1;

    const allocTarget = () => {
      // Ultra/8K mode renders at full native DPR (and up to 1.75x supersampling for razor 8K crispness)
      const dpr = Math.min(window.devicePixelRatio || 1, 2.5);
      const scale = ultra8k ? Math.min(dpr * 1.15, 2.25) : Math.min(dpr, 1.25);
      const outW = Math.max(1, Math.floor(canvas.clientWidth * dpr));
      const outH = Math.max(1, Math.floor(canvas.clientHeight * dpr));
      canvas.width = outW;
      canvas.height = outH;

      // Cap internal raymarch resolution safely to 3840x2160 on 4K/8K displays while keeping full crispness
      renderW = Math.min(Math.max(1, Math.floor(canvas.clientWidth * scale)), 3840);
      renderH = Math.min(Math.max(1, Math.floor(canvas.clientHeight * scale)), 2160);

      gl.bindTexture(gl.TEXTURE_2D, hdrTex);
      if (extFloat) {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA16F, renderW, renderH, 0, gl.RGBA, gl.HALF_FLOAT, null);
      } else {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, renderW, renderH, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
      }
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);

      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, hdrTex, 0);
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    };
    allocTarget();
    const ro = new ResizeObserver(allocTarget);
    ro.observe(canvas);

    let curHot = [1.0, 0.97, 0.92];
    let curMid = [0.92, 0.60, 0.36];
    let curDust = [0.44, 0.17, 0.08];
    let curSpin = 0.85;
    let curHover = 0;
    let smoothMouseX = 0.5;
    let smoothMouseY = 0.5;

    const render = (now: number) => {
      rafId = requestAnimationFrame(render);
      if (stateRef.current.paused) return;

      const pal = phasePalette(stateRef.current.phase);
      const targetHover =
        stateRef.current.phase === "hover"
          ? 1.0
          : stateRef.current.phase === "analyzing"
          ? 0.55
          : 0.0;

      for (let i = 0; i < 3; i++) {
        curHot[i] += (pal.hot[i] - curHot[i]) * 0.06;
        curMid[i] += (pal.mid[i] - curMid[i]) * 0.06;
        curDust[i] += (pal.dust[i] - curDust[i]) * 0.06;
      }
      curSpin += (pal.spin - curSpin) * 0.05;
      curHover += (targetHover - curHover) * 0.07;
      smoothMouseX += (stateRef.current.mouseX - smoothMouseX) * 0.06;
      smoothMouseY += (stateRef.current.mouseY - smoothMouseY) * 0.06;

      const t = (now - startTime) * 0.001;

      // Pass 1: 3D Geodesic Raymarch into HDR texture
      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      gl.viewport(0, 0, renderW, renderH);
      gl.useProgram(bhProg);
      gl.uniform2f(bhU.res, renderW, renderH);
      gl.uniform1f(bhU.time, t);
      gl.uniform2f(bhU.mouse, smoothMouseX, smoothMouseY);
      gl.uniform1f(bhU.hover, curHover);
      gl.uniform1f(bhU.spin, curSpin);
      gl.uniform1f(bhU.pulse, stateRef.current.pulse);
      gl.uniform3f(bhU.hotCol, curHot[0], curHot[1], curHot[2]);
      gl.uniform3f(bhU.midCol, curMid[0], curMid[1], curMid[2]);
      gl.uniform3f(bhU.dustCol, curDust[0], curDust[1], curDust[2]);
      gl.uniform1i(bhU.steps, ultra8k ? 88 : 64);
      gl.drawArrays(gl.TRIANGLES, 0, 3);

      // Pass 2: Optical Halation Bloom + ACES Filmic Tone Map to full display canvas
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.useProgram(postProg);
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, hdrTex);
      gl.uniform1i(postU.tex, 0);
      gl.uniform2f(postU.res, canvas.width, canvas.height);
      gl.uniform1f(postU.time, t);
      gl.drawArrays(gl.TRIANGLES, 0, 3);

      frames++;
      if (now - lastFpsCheck >= 1000) {
        onFpsSample?.(frames);
        setOrbitTick((tk) => tk + 1);
        frames = 0;
        lastFpsCheck = now;
      }
    };

    rafId = requestAnimationFrame(render);
    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
      if (fbo) gl.deleteFramebuffer(fbo);
      if (hdrTex) gl.deleteTexture(hdrTex);
      gl.deleteProgram(bhProg);
      gl.deleteProgram(postProg);
    };
  }, [ecoMode, ultra8k, reducedMotion, onFpsSample]);

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    stateRef.current.mouseX = (e.clientX - rect.left) / Math.max(1, rect.width);
    stateRef.current.mouseY = (e.clientY - rect.top) / Math.max(1, rect.height);
  };

  return (
    <div
      className="relative w-full h-full select-none overflow-hidden bg-[#040406]"
      onMouseMove={handleMouseMove}
    >
      <canvas ref={canvasRef} className="block w-full h-full" />

      {/* Minimal crosshair target lock when dragging a file/folder over the horizon */}
      {hoverBadge && (
        <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
          <div className="px-4 py-1.5 hud-panel text-[#F4F6FA] text-[11px] font-mono uppercase tracking-[0.16em] border-white/30">
            {hoverBadge}
          </div>
        </div>
      )}

      {/* Subtle architectural telemetry pins orbiting outer ring */}
      {orbitNodes.length > 0 && (
        <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
          <div className="relative w-[420px] h-[340px]">
            {orbitNodes.slice(0, 6).map((node, idx) => {
              const angle =
                node.angleOffset +
                orbitTick * 0.05 +
                (idx * Math.PI * 2) / Math.min(6, orbitNodes.length);
              const x = 210 + Math.cos(angle) * 200;
              const y = 170 + Math.sin(angle) * 145;
              const dotColor =
                node.severity === "CRITICAL"
                  ? "bg-[#FF3B30]"
                  : node.severity === "HIGH"
                  ? "bg-[#F59E0B]"
                  : "bg-[#E2E8F0]";

              return (
                <button
                  key={`${node.eventId}-${idx}`}
                  onClick={() => onSelectOrbitNode(node.eventId)}
                  style={{ left: `${x}px`, top: `${y}px`, transform: "translate(-50%, -50%)" }}
                  className="pointer-events-auto absolute px-2.5 py-1 hud-panel hover:border-white/40 text-[10px] font-mono uppercase tracking-[0.12em] text-[#E6E8EC] whitespace-nowrap transition-all duration-700 cursor-pointer flex items-center gap-2"
                  title="Jump to event in telemetry feed"
                >
                  <span className={`w-1.5 h-1.5 rounded-full ${dotColor}`} />
                  {node.label}
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};

export function extractOrbitNodes(events: TelemetryEvent[]): OrbitNode[] {
  const seen = new Set<string>();
  const nodes: OrbitNode[] = [];
  for (const ev of events) {
    if (ev.severity !== "CRITICAL" && ev.severity !== "HIGH") continue;
    const label =
      ev.category === "CANARY"
        ? "CANARY TRAP"
        : ev.category === "ROOTKIT"
        ? "ROOTKIT BLOCKED"
        : ev.category === "INJECTION"
        ? "HOLLOWING"
        : ev.category === "POWERSHELL"
        ? "OBFUSCATED PS1"
        : ev.category === "NETWORK"
        ? "C2 SINKHOLED"
        : ev.category === "MEMORY"
        ? "RWX UNPACK"
        : ev.category === "REGISTRY"
        ? "RUN PERSIST"
        : ev.category;
    if (!seen.has(label)) {
      seen.add(label);
      nodes.push({
        eventId: ev.id,
        label,
        severity: ev.severity,
        angleOffset: nodes.length * 0.45,
      });
    }
    if (nodes.length >= 6) break;
  }
  return nodes;
}
