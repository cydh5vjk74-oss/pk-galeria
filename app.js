'use strict';
(() => {
  const $ = (s) => document.querySelector(s);
  const RECUERDO = 'pkg.clave';
  const LOTE = 5;            // miniaturas a la vez
  const LOTE_VIDEO = 3;      // trozos de vídeo a la vez
  let clave = null;          // CryptoKey AES-GCM
  let indice = null;
  let cabecera = null;       // { iter, sal, cuerpo }
  const urls = new Map();    // nombre cifrado -> objectURL (miniaturas y carteles)
  const vistas = new Map();  // nombre cifrado -> objectURL (fotos grandes, últimas usadas)
  const videos = new Map();  // nombre+calidad -> { blob, url }

  // ------------------------------------------------------------ utilidades
  const b64 = {
    de: (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)),
    a: (u) => btoa(String.fromCharCode(...u)),
  };
  const tam = (b) => (b >= 1048576 ? (b / 1048576).toFixed(b >= 10485760 ? 0 : 1).replace('.', ',') + ' MB'
    : Math.max(1, Math.round(b / 1024)) + ' KB');
  const minutos = (s) => Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
  const el = (etq, clase, texto) => {
    const e = document.createElement(etq);
    if (clase) e.className = clase;
    if (texto != null) e.textContent = texto;
    return e;
  };
  let tAviso = 0;
  function aviso(texto, fijo) {
    const a = $('#aviso');
    clearTimeout(tAviso);
    if (!texto) { a.hidden = true; return; }
    a.textContent = texto; a.hidden = false;
    if (!fijo) tAviso = setTimeout(() => { a.hidden = true; }, 3500);
  }

  async function bajar(nombre, senal) {
    const r = await fetch('d/' + nombre, { signal: senal });
    if (!r.ok) throw new Error('No se pudo bajar (' + r.status + ')');
    return r.arrayBuffer();
  }
  async function descifrar(buf, k) {
    const u = new Uint8Array(buf);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.subarray(0, 12) }, k || clave, u.subarray(12));
  }
  async function claro(nombre, senal) { return descifrar(await bajar(nombre, senal)); }
  async function urlDe(nombre, tipo) {
    if (urls.has(nombre)) return urls.get(nombre);
    const u = URL.createObjectURL(new Blob([await claro(nombre)], { type: tipo || 'image/jpeg' }));
    urls.set(nombre, u);
    return u;
  }
  async function urlVista(nombre) {
    if (vistas.has(nombre)) { const u = vistas.get(nombre); vistas.delete(nombre); vistas.set(nombre, u); return u; }
    const u = URL.createObjectURL(new Blob([await claro(nombre)], { type: 'image/jpeg' }));
    vistas.set(nombre, u);
    if (vistas.size > 10) { const [viejo, uv] = vistas.entries().next().value; URL.revokeObjectURL(uv); vistas.delete(viejo); }
    return u;
  }
  function guardar(blobOUrl, nombre) {
    const url = typeof blobOUrl === 'string' ? blobOUrl : URL.createObjectURL(blobOUrl);
    const a = el('a');
    a.href = url; a.download = nombre; a.rel = 'noopener';
    document.body.appendChild(a); a.click(); a.remove();
    if (typeof blobOUrl !== 'string') setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  // ------------------------------------------------------------ acceso
  async function leerCabecera() {
    const r = await fetch('indice.bin?t=' + Date.now(), { cache: 'no-store' });
    if (!r.ok) throw new Error('red');
    const u = new Uint8Array(await r.arrayBuffer());
    if (String.fromCharCode(...u.subarray(0, 4)) !== 'PKG1') throw new Error('formato');
    return { iter: new DataView(u.buffer).getUint32(4), sal: u.slice(8, 24), cuerpo: u.slice(24) };
  }
  async function derivar(usuario, contrasena) {
    const secreto = new TextEncoder().encode((usuario.trim().toLowerCase() + ':' + contrasena).normalize('NFC'));
    const base = await crypto.subtle.importKey('raw', secreto, 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: cabecera.sal, iterations: cabecera.iter },
      base, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
  }
  async function abrir(k) {
    const datos = await descifrar(cabecera.cuerpo, k);   // falla si la clave no es la buena
    indice = JSON.parse(new TextDecoder().decode(datos));
    clave = k;
  }
  async function entrar(ev) {
    ev.preventDefault();
    const err = $('#error'), boton = $('#entrar');
    err.textContent = '';
    if (!window.crypto || !crypto.subtle) { err.textContent = 'Este navegador no puede abrir la galería. Prueba con Chrome o Safari al día.'; return; }
    boton.disabled = true; boton.textContent = 'Comprobando…';
    try {
      if (!cabecera) cabecera = await leerCabecera();
      const k = await derivar($('#usuario').value, $('#clave').value);
      try { await abrir(k); } catch (e) { throw new Error('mal'); }
      if ($('#recordar').checked) {
        try { localStorage.setItem(RECUERDO, b64.a(new Uint8Array(await crypto.subtle.exportKey('raw', k)))); } catch (e) { /* sin almacenamiento */ }
      }
      $('#clave').value = '';
      pintar();
    } catch (e) {
      err.textContent = e.message === 'mal' ? 'Usuario o contraseña incorrectos.' : 'No se ha podido conectar. Revisa la conexión y vuelve a probar.';
    } finally {
      boton.disabled = false; boton.textContent = 'Entrar';
    }
  }
  async function entrarRecordado() {
    let guardada = null;
    try { guardada = localStorage.getItem(RECUERDO); } catch (e) { /* nada */ }
    if (!guardada || !window.crypto || !crypto.subtle) return;
    try {
      cabecera = await leerCabecera();
      const k = await crypto.subtle.importKey('raw', b64.de(guardada), { name: 'AES-GCM' }, true, ['decrypt']);
      await abrir(k);
      pintar();
    } catch (e) {
      if (cabecera) { try { localStorage.removeItem(RECUERDO); } catch (e2) { /* nada */ } }
    }
  }
  function salir() {
    try { localStorage.removeItem(RECUERDO); } catch (e) { /* nada */ }
    location.replace(location.pathname);
  }

  // ------------------------------------------------------------ galería
  const cola = [];
  let activos = 0;
  function encolar(img) { cola.push(img); bombear(); }
  function bombear() {
    while (activos < LOTE && cola.length) {
      const img = cola.shift();
      activos++;
      urlDe(img.dataset.f).then((u) => { img.src = u; img.classList.add('lista'); })
        .catch(() => { img.classList.add('fallo'); })
        .finally(() => { activos--; bombear(); });
    }
  }
  const mirador = 'IntersectionObserver' in window ? new IntersectionObserver((entradas) => {
    for (const e of entradas) if (e.isIntersecting) { mirador.unobserve(e.target); encolar(e.target); }
  }, { rootMargin: '500px 0px' }) : null;
  function perezosa(nombre, w, h) {
    const img = el('img');
    img.alt = ''; img.decoding = 'async'; img.dataset.f = nombre;
    if (w && h) { img.width = w; img.height = h; }
    if (mirador) mirador.observe(img); else encolar(img);
    return img;
  }

  function pintar() {
    document.title = indice.titulo;
    $('#titulo').textContent = indice.titulo;
    $('#generado').textContent = 'Actualizado el ' + indice.generado;
    const nav = $('#nav'), cont = $('#secciones');
    nav.textContent = ''; cont.textContent = '';
    for (const sec of indice.secciones) {
      const chip = el('a', 'chip', sec.titulo);
      chip.href = '#s-' + sec.id;
      chip.addEventListener('click', (ev) => {
        ev.preventDefault();
        document.getElementById('s-' + sec.id).scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
      nav.appendChild(chip);

      const s = el('section', 'seccion'); s.id = 's-' + sec.id;
      const cab = el('div', 'sec-cab');
      const h = el('h2', null, sec.titulo);
      const n = sec.elementos.length;
      h.appendChild(el('small', null, sec.tipo === 'fotos' ? n + (n === 1 ? ' foto' : ' fotos') : n + (n === 1 ? ' vídeo' : ' vídeos')));
      cab.appendChild(h);
      s.appendChild(cab);
      if (sec.tipo === 'fotos') {
        const total = sec.elementos.reduce((a, e) => a + e.v.b, 0);
        const zip = el('button', 'boton fino', 'Descargar todas (ZIP · ' + tam(total) + ')');
        zip.type = 'button';
        zip.addEventListener('click', () => bajarZip(sec, zip));
        cab.appendChild(zip);
        const rej = el('div', 'rejilla');
        sec.elementos.forEach((e, i) => {
          const b = el('button', 'mini'); b.type = 'button';
          b.setAttribute('aria-label', 'Abrir foto ' + e.t);
          b.appendChild(perezosa(e.m.f, e.m.w, e.m.h));
          b.addEventListener('click', () => abrirVisor(sec, i));
          rej.appendChild(b);
        });
        s.appendChild(rej);
      } else {
        const lista = el('div', 'videos');
        for (const v of sec.elementos) lista.appendChild(tarjetaVideo(v));
        s.appendChild(lista);
      }
      cont.appendChild(s);
    }
    $('#acceso').hidden = true;
    $('#galeria').hidden = false;
    window.scrollTo(0, 0);
  }

  // ------------------------------------------------------------ visor de fotos
  const visor = { sec: null, i: 0, abierto: false };
  function abrirVisor(sec, i) {
    visor.sec = sec; visor.abierto = true;
    $('#visor').hidden = false;
    document.documentElement.classList.add('fijo');
    history.pushState({ capa: 'visor' }, '');
    mostrar(i);
  }
  function mostrar(i) {
    const lista = visor.sec.elementos, n = lista.length;
    visor.i = i = (i + n) % n;
    const e = lista[i], img = $('#v-img'), carga = $('#v-carga');
    $('#v-cuenta').textContent = (i + 1) + ' / ' + n;
    $('#v-titulo').textContent = e.t;
    img.style.transform = ''; img.style.transition = '';
    img.alt = e.t;
    if (vistas.has(e.v.f)) { img.src = vistas.get(e.v.f); carga.hidden = true; }
    else {
      if (urls.has(e.m.f)) img.src = urls.get(e.m.f); else img.removeAttribute('src');
      carga.hidden = false;
      urlVista(e.v.f).then((u) => { if (visor.abierto && visor.sec.elementos[visor.i] === e) { img.src = u; carga.hidden = true; } })
        .catch(() => { if (visor.sec.elementos[visor.i] === e) { carga.hidden = true; aviso('No se pudo cargar la foto.'); } });
    }
    const sig = lista[(i + 1) % n];
    if (n > 1 && !vistas.has(sig.v.f)) setTimeout(() => { if (visor.abierto && visor.i === i) urlVista(sig.v.f).catch(() => {}); }, 400);
  }
  function cerrarVisor() {
    visor.abierto = false;
    $('#visor').hidden = true;
    $('#v-img').removeAttribute('src');
    document.documentElement.classList.remove('fijo');
  }
  async function bajarFoto() {
    const e = visor.sec.elementos[visor.i], boton = $('#v-bajar');
    boton.disabled = true;
    try { guardar(await urlVista(e.v.f), e.n); } catch (err) { aviso('No se pudo descargar.'); }
    boton.disabled = false;
  }
  function gestos() {
    const lienzo = $('#v-lienzo'), img = $('#v-img');
    let x0 = 0, y0 = 0, dx = 0, dy = 0, activo = false;
    const ampliado = () => window.visualViewport && visualViewport.scale > 1.05;
    lienzo.addEventListener('touchstart', (ev) => {
      if (ev.touches.length !== 1 || ampliado()) { activo = false; return; }
      activo = true; dx = dy = 0;
      x0 = ev.touches[0].clientX; y0 = ev.touches[0].clientY;
      img.style.transition = 'none';
    }, { passive: true });
    lienzo.addEventListener('touchmove', (ev) => {
      if (!activo) return;
      if (ev.touches.length !== 1) { activo = false; img.style.transform = ''; return; }
      dx = ev.touches[0].clientX - x0; dy = ev.touches[0].clientY - y0;
      if (Math.abs(dx) > Math.abs(dy)) img.style.transform = 'translateX(' + dx + 'px)';
      else if (dy > 0) img.style.transform = 'translateY(' + dy + 'px) scale(' + Math.max(0.8, 1 - dy / 1200) + ')';
    }, { passive: true });
    lienzo.addEventListener('touchend', () => {
      if (!activo) return;
      activo = false;
      img.style.transition = '';
      if (Math.abs(dx) > 55 && Math.abs(dx) > Math.abs(dy) * 1.2) mostrar(visor.i + (dx < 0 ? 1 : -1));
      else if (dy > 110 && dy > Math.abs(dx) * 1.5) history.back();
      else img.style.transform = '';
    });
    lienzo.addEventListener('click', (ev) => { if (ev.target === lienzo) history.back(); });
  }

  // ------------------------------------------------------------ ZIP (sin comprimir)
  const TABLA = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
    return t;
  })();
  function crc32(u) { let c = 0xFFFFFFFF; for (let i = 0; i < u.length; i++) c = TABLA[(c ^ u[i]) & 0xFF] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
  function hacerZip(ficheros) {
    const partes = [], central = [], cod = new TextEncoder();
    const d = new Date();
    const hora = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
    const fecha = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
    let pos = 0;
    for (const f of ficheros) {
      const nombre = cod.encode(f.nombre), crc = crc32(f.datos), n = f.datos.length;
      const loc = new DataView(new ArrayBuffer(30));
      loc.setUint32(0, 0x04034b50, true); loc.setUint16(4, 20, true); loc.setUint16(6, 0x0800, true);
      loc.setUint16(8, 0, true); loc.setUint16(10, hora, true); loc.setUint16(12, fecha, true);
      loc.setUint32(14, crc, true); loc.setUint32(18, n, true); loc.setUint32(22, n, true);
      loc.setUint16(26, nombre.length, true); loc.setUint16(28, 0, true);
      partes.push(loc.buffer, nombre, f.datos);
      const cen = new DataView(new ArrayBuffer(46));
      cen.setUint32(0, 0x02014b50, true); cen.setUint16(4, 20, true); cen.setUint16(6, 20, true); cen.setUint16(8, 0x0800, true);
      cen.setUint16(10, 0, true); cen.setUint16(12, hora, true); cen.setUint16(14, fecha, true);
      cen.setUint32(16, crc, true); cen.setUint32(20, n, true); cen.setUint32(24, n, true);
      cen.setUint16(28, nombre.length, true); cen.setUint32(42, pos, true);
      central.push(cen.buffer, nombre);
      pos += 30 + nombre.length + n;
    }
    const tamCentral = central.reduce((a, p) => a + p.byteLength, 0);
    const fin = new DataView(new ArrayBuffer(22));
    fin.setUint32(0, 0x06054b50, true); fin.setUint16(8, ficheros.length, true); fin.setUint16(10, ficheros.length, true);
    fin.setUint32(12, tamCentral, true); fin.setUint32(16, pos, true);
    return new Blob([...partes, ...central, fin.buffer], { type: 'application/zip' });
  }
  async function bajarZip(sec, boton) {
    const texto = boton.textContent;
    boton.disabled = true;
    try {
      const ficheros = [], n = sec.elementos.length;
      let hechos = 0, sig = 0;
      const obrero = async () => {
        while (sig < n) {
          const k = sig++, e = sec.elementos[k];
          ficheros[k] = { nombre: e.n, datos: new Uint8Array(await claro(e.v.f)) };
          boton.textContent = 'Preparando… ' + (++hechos) + ' / ' + n;
        }
      };
      await Promise.all([obrero(), obrero(), obrero()]);
      guardar(hacerZip(ficheros), (indice.titulo + '-' + sec.id).toLowerCase() + '.zip');
    } catch (e) {
      aviso('No se pudo preparar el ZIP. Vuelve a probar.');
    }
    boton.disabled = false; boton.textContent = texto;
  }

  // ------------------------------------------------------------ vídeo
  function tarjetaVideo(v) {
    const t = el('article', 'video');
    const marco = el('button', 'cartel'); marco.type = 'button';
    marco.setAttribute('aria-label', 'Ver ' + v.t);
    marco.appendChild(perezosa(v.cartel));
    marco.appendChild(el('span', 'play'));
    marco.appendChild(el('span', 'dur', minutos(v.dur)));
    const estrecha = Math.min(screen.width, screen.height) < 700;
    const porDefecto = estrecha ? v.calidades[0] : v.calidades[v.calidades.length - 1];
    marco.addEventListener('click', () => abrirCine(v, porDefecto));
    t.appendChild(marco);
    t.appendChild(el('h3', null, v.t));
    if (v.d) t.appendChild(el('p', 'v-desc', v.d));
    const botones = el('div', 'v-botones');
    for (const c of v.calidades) {
      const b = el('button', 'boton ' + (c === porDefecto ? 'rojo' : 'fino'), 'Ver · ' + c.et + ' · ' + tam(c.b));
      b.type = 'button';
      b.addEventListener('click', () => abrirCine(v, c));
      botones.appendChild(b);
    }
    t.appendChild(botones);
    return t;
  }
  const cine = { control: null, v: null, c: null };
  async function abrirCine(v, c) {
    const video = $('#c-video'), carga = $('#c-carga'), bBajar = $('#c-bajar');
    cine.v = v; cine.c = c;
    $('#c-titulo').textContent = v.t + ' · ' + c.et;
    $('#cine').hidden = false;
    document.documentElement.classList.add('fijo');
    history.pushState({ capa: 'cine' }, '');
    video.hidden = true; bBajar.hidden = true; carga.hidden = false;
    const id = v.n + '|' + c.alto;
    try {
      if (!videos.has(id)) {
        const control = cine.control = new AbortController();
        const n = c.trozos.length, partes = new Array(n);
        let hechos = 0, sig = 0;
        const pinta = () => {
          const p = Math.round(hechos * 100 / n);
          $('#c-texto').textContent = 'Cargando… ' + p + ' %';
          $('#c-barra').style.width = p + '%';
        };
        pinta();
        const obrero = async () => {
          while (sig < n) {
            const k = sig++;
            partes[k] = await claro(c.trozos[k], control.signal);
            hechos++; pinta();
          }
        };
        await Promise.all(Array.from({ length: Math.min(LOTE_VIDEO, n) }, obrero));
        if (control.signal.aborted) return;
        for (const [otro, g] of videos) { URL.revokeObjectURL(g.url); videos.delete(otro); }  // solo uno en memoria
        const blob = new Blob(partes, { type: 'video/mp4' });
        videos.set(id, { blob, url: URL.createObjectURL(blob) });
      }
      if (cine.v !== v || cine.c !== c || $('#cine').hidden) return;
      carga.hidden = true; video.hidden = false; bBajar.hidden = false;
      video.src = videos.get(id).url;
      video.play().catch(() => {});
    } catch (e) {
      if (e.name === 'AbortError') return;
      $('#c-texto').textContent = 'No se pudo cargar el vídeo. Cierra y vuelve a probar.';
    }
  }
  function cerrarCine() {
    if (cine.control) cine.control.abort();
    const video = $('#c-video');
    video.pause(); video.removeAttribute('src'); video.load();
    $('#cine').hidden = true;
    cine.v = cine.c = null;
    document.documentElement.classList.remove('fijo');
  }
  function bajarVideo() {
    const g = videos.get(cine.v.n + '|' + cine.c.alto);
    if (g) guardar(g.url, cine.v.n + '-' + cine.c.alto + 'p.mp4');
  }

  // ------------------------------------------------------------ arranque
  $('#form').addEventListener('submit', entrar);
  $('#ver').addEventListener('click', () => {
    const c = $('#clave'), ver = c.type === 'password';
    c.type = ver ? 'text' : 'password';
    $('#ver').textContent = ver ? 'Ocultar' : 'Ver';
    $('#ver').setAttribute('aria-pressed', String(ver));
  });
  $('#salir').addEventListener('click', salir);
  $('#v-cerrar').addEventListener('click', () => history.back());
  $('#v-ant').addEventListener('click', () => mostrar(visor.i - 1));
  $('#v-sig').addEventListener('click', () => mostrar(visor.i + 1));
  $('#v-bajar').addEventListener('click', bajarFoto);
  $('#c-cerrar').addEventListener('click', () => history.back());
  $('#c-bajar').addEventListener('click', bajarVideo);
  gestos();
  window.addEventListener('popstate', () => {
    if (visor.abierto) cerrarVisor();
    if (!$('#cine').hidden) cerrarCine();
  });
  document.addEventListener('keydown', (ev) => {
    if (visor.abierto) {
      if (ev.key === 'ArrowRight') mostrar(visor.i + 1);
      else if (ev.key === 'ArrowLeft') mostrar(visor.i - 1);
      else if (ev.key === 'Escape') history.back();
    } else if (!$('#cine').hidden && ev.key === 'Escape') history.back();
  });
  entrarRecordado();
})();
