// Dawn Current fragment shader and palette from the animated backgrounds demo.
const fragmentSource = `
precision mediump float;
uniform vec2 uRes;
uniform float uTime;
uniform float uSpeed;
uniform vec3 uC0;
uniform vec3 uC1;
uniform vec3 uC2;
uniform vec3 uBg;

float hash(vec2 p) {
  return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453);
}
float noise(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  vec2 u = f * f * (3.0 - 2.0 * f);
  return mix(
    mix(hash(i), hash(i + vec2(1.0, 0.0)), u.x),
    mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), u.x),
    u.y
  );
}
float fbm(vec2 p) {
  float v = 0.0;
  float a = 0.5;
  for (int i = 0; i < 4; i++) {
    v += a * noise(p);
    p *= 2.03;
    a *= 0.5;
  }
  return v;
}

vec3 palette(float t) {
  vec3 c = mix(uC0, uC1, smoothstep(0.0, 0.55, t));
  return mix(c, uC2, smoothstep(0.5, 1.0, t));
}

// One glow layer: exponential falloff from an fbm-displaced centerline.
float current(vec2 p, float seed, float s) {
  float wave = (fbm(vec2(p.x * 0.9 + seed, s * 0.1 + seed * 2.0)) - 0.5) * 0.45
    + 0.08 * sin(p.x * 2.2 + seed * 3.0 + s * 0.2);
  float m = abs(p.y - wave);
  float spread = 0.08 + 0.06 * fbm(vec2(p.x * 0.7 + seed * 5.0, s * 0.08));
  // Tighter than a pure exponential: the glow stays soft but the frame
  // above and below the current goes properly dark.
  return exp(-pow(m / spread, 1.6)) * 0.85;
}

void main() {
  vec2 uv = gl_FragCoord.xy / uRes - 0.5;
  uv.x *= uRes.x / uRes.y;
  float s = uTime * uSpeed;

  vec3 col = vec3(0.0);

  // Two layers on separate clocks, hues sliding along the current.
  float i1 = current(uv, 1.7, s);
  float t1 = 0.5 + 0.5 * sin(uv.x * 1.4 + s * 0.16);
  col += palette(t1) * i1;

  float i2 = current(uv, 6.3, s + 3.0);
  float t2 = 0.5 + 0.5 * sin(uv.x * 1.1 - s * 0.11 + 2.0);
  col += palette(t2) * i2 * 0.6;

  col = 1.0 - exp(-col * 1.6);

  float gr = hash(gl_FragCoord.xy + floor(uTime * 5.0) * vec2(13.7, 7.3));
  col *= 0.93 + 0.14 * gr;
  col += (gr - 0.5) * 0.025;

  gl_FragColor = vec4(uBg + col, 1.0);
}
`;

const canvas = document.querySelector(".dawn-current");
const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
const maxRenderPixels = 12_000_000;

function startDawnCurrent() {
  const gl = canvas.getContext("webgl", { antialias: false, alpha: false, powerPreference: "low-power" });
  if (!gl) return;

  function compile(type, source) {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      throw new Error(gl.getShaderInfoLog(shader));
    }
    return shader;
  }

  const vertex = compile(gl.VERTEX_SHADER,
    "attribute vec2 aPos; void main() { gl_Position = vec4(aPos, 0.0, 1.0); }");
  const fragment = compile(gl.FRAGMENT_SHADER, fragmentSource);
  const program = gl.createProgram();
  gl.attachShader(program, vertex);
  gl.attachShader(program, fragment);
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return;
  gl.useProgram(program);
  gl.deleteShader(vertex);
  gl.deleteShader(fragment);

  const buffer = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const position = gl.getAttribLocation(program, "aPos");
  gl.enableVertexAttribArray(position);
  gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);

  const uniforms = {
    uC0: 0x5b8af2,
    uC1: 0xa86df2,
    uC2: 0xf25b9e,
    uBg: 0x0f1013,
  };
  for (const [name, rgb] of Object.entries(uniforms)) {
    gl.uniform3f(gl.getUniformLocation(program, name), (rgb >> 16) / 255, ((rgb >> 8) & 255) / 255,
      (rgb & 255) / 255);
  }
  gl.uniform1f(gl.getUniformLocation(program, "uSpeed"), 1);
  const resolution = gl.getUniformLocation(program, "uRes");
  const time = gl.getUniformLocation(program, "uTime");
  let frame = 0;
  let started = performance.now();
  let lastTime = 0;

  function draw(t) {
    gl.uniform1f(time, t);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
  }

  function animate(now) {
    if (now - lastTime >= 1000 / 30) {
      lastTime = now;
      draw((now - started) / 1000);
    }
    frame = requestAnimationFrame(animate);
  }

  function resize() {
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    if (!width || !height) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const scale = Math.min(dpr, Math.sqrt(maxRenderPixels / (width * height)));
    canvas.width = Math.max(1, Math.floor(width * scale));
    canvas.height = Math.max(1, Math.floor(height * scale));
    gl.viewport(0, 0, gl.drawingBufferWidth, gl.drawingBufferHeight);
    gl.uniform2f(resolution, gl.drawingBufferWidth, gl.drawingBufferHeight);
    draw(reducedMotion.matches ? 2.5 : (performance.now() - started) / 1000);
  }

  function syncMotion() {
    cancelAnimationFrame(frame);
    if (gl.isContextLost() || document.hidden) return;
    if (reducedMotion.matches) {
      draw(2.5);
    } else {
      started = performance.now();
      frame = requestAnimationFrame(animate);
    }
  }

  canvas.addEventListener("webglcontextlost", () => {
    cancelAnimationFrame(frame);
    canvas.classList.remove("ready");
    window.removeEventListener("resize", resize);
    document.removeEventListener("visibilitychange", syncMotion);
    reducedMotion.removeEventListener("change", syncMotion);
  }, { once: true });

  resize();
  canvas.classList.add("ready");
  window.addEventListener("resize", resize);
  document.addEventListener("visibilitychange", syncMotion);
  reducedMotion.addEventListener("change", syncMotion);
  syncMotion();
}

try {
  startDawnCurrent();
} catch (failure) {
  // The CSS background keeps login usable if the graphics driver fails.
  canvas.classList.remove("ready");
}
