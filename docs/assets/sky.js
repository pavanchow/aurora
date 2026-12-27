// Draw once per layout change. The points are decorative, independent of the simulator.
(() => {
  const canvas = document.querySelector('#sky');
  const c = canvas.getContext('2d');
  if (!c) return;
  function draw() {
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    const density = Math.min(2, window.devicePixelRatio);
    canvas.width = w * density;
    canvas.height = h * density;
    c.scale(density, density);
    let state = 317;
    const random = () => (state = state * 16807 % 2147483647) / 2147483647;
    for (let i = 0; i < w * h / 1400; i++) {
      const x = random() * w, y = random() * h, size = 0.6 + random() * 1.6;
      c.fillStyle = i % 2 ? '#67fff0' : '#99bdff';
      c.globalAlpha = random() * 0.66;
      c.fillRect(x, y, size, size);
    }
    const ink = c.createLinearGradient(0, 0, w, 0);
    ink.addColorStop(0, '#017684');
    ink.addColorStop(.45, '#10e9bf');
    ink.addColorStop(.7, '#259afe');
    ink.addColorStop(1, '#8771ff');
    c.fillStyle = ink;
    for (let j = 0; j < 64; j++) {
      const v = j / 63;
      for (let i = 0; i < w / 4; i++) {
        const u = i * 4 / w;
        const x = u * w;
        const y = h * (.68 + .34 * v + .134 * Math.sin(7.6*u - 2.5*v + 3)
          + .084 * Math.sin(14*u + 3*v) - .26 * u - .18 * Math.sin(5*u + v - .3) * (u - .45));
        const r = .68 + .49 * v;
        c.globalAlpha = (.55 + .4 * Math.cos(v * 5)) * (.6 + .4 * random());
        c.beginPath();
        c.arc(x, y, r, 0, Math.PI * 2);
        c.fill();
      }
    }
  }
  new ResizeObserver(draw).observe(canvas);
})();
