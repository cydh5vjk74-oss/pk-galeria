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

      const s = el('section', 'seccion' + (sec.destacada ? ' destacada' : '')); s.id = 's-' + sec.id;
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
        const botones = el('div', 'sec-botones');
        botones.appendChild(zip);
        sec._boton = el('button', 'boton fino', 'Seleccionar');
        sec._boton.type = 'button';
        sec._boton.addEventListener('click', () => botonSeccion(sec));
        botones.appendChild(sec._boton);
        cab.appendChild(botones);
        const rej = el('div', 'rejilla');
        sec._minis = [];
        sec.elementos.forEach((e, i) => {
          const b = el('button', 'mini'); b.type = 'button';
          b.setAttribute('aria-label', 'Foto ' + e.t);
          b.appendChild(perezosa(e.m.f, e.m.w, e.m.h));
          b.appendChild(el('span', 'casilla'));
          b.addEventListener('click', () => {
            if (b._larga) { b._larga = false; return; }
            if (eligiendo) { alternar(sec, i); pintaSel(); } else abrirVisor(sec, i);
          });
          pulsacionLarga(b, sec, i);
          sec._minis.push(b);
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
    pintarPortada();
    const dest = $('#destacados');
    dest.textContent = '';
    for (const sec of indice.secciones) if (sec.tipo === 'videos') for (const v of sec.elementos) if (v.arriba) dest.appendChild(tarjetaVideo(v));
    dest.hidden = !dest.children.length;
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

  // ------------------------------------------------------------ ZIP (sin comprimir, por piezas)
  const TABLA = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
    return t;
  })();
  function crcMas(c, u) { for (let i = 0; i < u.length; i++) c = TABLA[(c ^ u[i]) & 0xFF] ^ (c >>> 8); return c; }
  class Zip {
    constructor() {
      this.partes = []; this.central = []; this.pos = 0; this.n = 0;
      const d = new Date();
      this.hora = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
      this.fecha = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
    }
    mete(nombre, piezas) {   // piezas: lista de ArrayBuffer; se pasan a Blob y se sueltan de la memoria
      const nb = new TextEncoder().encode(nombre);
      let crc = 0xFFFFFFFF, n = 0;
      for (const p of piezas) { const u = new Uint8Array(p); crc = crcMas(crc, u); n += u.length; }
      crc = (crc ^ 0xFFFFFFFF) >>> 0;
      const loc = new DataView(new ArrayBuffer(30));
      loc.setUint32(0, 0x04034b50, true); loc.setUint16(4, 20, true); loc.setUint16(6, 0x0800, true);
      loc.setUint16(10, this.hora, true); loc.setUint16(12, this.fecha, true);
      loc.setUint32(14, crc, true); loc.setUint32(18, n, true); loc.setUint32(22, n, true);
      loc.setUint16(26, nb.length, true);
      const cen = new DataView(new ArrayBuffer(46));
      cen.setUint32(0, 0x02014b50, true); cen.setUint16(4, 20, true); cen.setUint16(6, 20, true); cen.setUint16(8, 0x0800, true);
      cen.setUint16(12, this.hora, true); cen.setUint16(14, this.fecha, true);
      cen.setUint32(16, crc, true); cen.setUint32(20, n, true); cen.setUint32(24, n, true);
      cen.setUint16(28, nb.length, true); cen.setUint32(42, this.pos, true);
      this.partes.push(new Blob([loc.buffer, nb, ...piezas]));
      this.central.push(cen.buffer, nb);
      this.pos += 30 + nb.length + n; this.n++;
    }
    cierra() {
      const tamCentral = this.central.reduce((a, p) => a + p.byteLength, 0);
      const fin = new DataView(new ArrayBuffer(22));
      fin.setUint32(0, 0x06054b50, true); fin.setUint16(8, this.n, true); fin.setUint16(10, this.n, true);
      fin.setUint32(12, tamCentral, true); fin.setUint32(16, this.pos, true);
      return new Blob([...this.partes, ...this.central, fin.buffer], { type: 'application/zip' });
    }
  }
  const limpio = (t) => t.replace(/[\\/:*?"<>|]+/g, '-').trim();
  const entradaFoto = (sec, e, conCarpeta) => ({
    nombre: (conCarpeta ? limpio(sec.titulo) + '/' : '') + e.n, b: e.v.b,
    piezas: async () => [await claro(e.v.f)],
  });
  const entradaVideo = (sec, v) => {
    const c = v.calidades[v.calidades.length - 1];
    return {
      nombre: limpio(sec.titulo) + '/' + v.n + '-' + c.alto + 'p.mp4', b: c.b, grande: true,
      piezas: async () => {
        const p = new Array(c.trozos.length);
        let sig = 0;
        const obrero = async () => { while (sig < p.length) { const k = sig++; p[k] = await claro(c.trozos[k]); } };
        await Promise.all([obrero(), obrero(), obrero()]);
        return p;
      },
    };
  };
  // Baja y descifra en orden (con dos fotos por adelantado) y va cerrando cada fichero en el ZIP.
  async function empaquetar(entradas, nombreZip, progreso) {
    const zip = new Zip(), n = entradas.length, total = entradas.reduce((a, e) => a + e.b, 0) || 1;
    const cola = new Map();
    const pide = (i) => { if (i < n && !cola.has(i)) { const p = entradas[i].piezas(); p.catch(() => {}); cola.set(i, p); } };
    let hecho = 0;
    for (let i = 0; i < n; i++) {
      pide(i);
      if (!entradas[i].grande) for (let k = 1; k <= 2; k++) if (i + k < n && !entradas[i + k].grande) pide(i + k);
      const piezas = await cola.get(i);
      cola.delete(i);
      zip.mete(entradas[i].nombre, piezas);
      hecho += entradas[i].b;
      progreso(Math.min(99, Math.round(hecho * 100 / total)));
    }
    guardar(zip.cierra(), nombreZip);
  }
  async function conBoton(boton, tarea) {
    const texto = boton.textContent;
    boton.disabled = true;
    let bien = true;
    try { await tarea((p) => { boton.textContent = 'Preparando… ' + p + ' %'; }); }
    catch (e) { bien = false; aviso('No se pudo preparar la descarga. Vuelve a probar.'); }
    boton.disabled = false; boton.textContent = texto;
    return bien;
  }
  const bajarZip = (sec, boton) => conBoton(boton, (prog) =>
    empaquetar(sec.elementos.map((e) => entradaFoto(sec, e, false)), (indice.titulo + '-' + sec.id).toLowerCase() + '.zip', prog));

  // ------------------------------------------------------------ descargar todo
  // En el móvil un ZIP enorme no cabe: se parte en trozos y cada uno se baja con su botón.
  const LIMITE_ZIP = (matchMedia('(pointer: coarse)').matches && Math.min(screen.width, screen.height) < 900) ? 250e6 : 1500e6;
  function trocear(entradas) {
    const partes = []; let act = [], suma = 0;
    for (const e of entradas) {
      if (act.length && suma + e.b > LIMITE_ZIP) { partes.push(act); act = []; suma = 0; }
      act.push(e); suma += e.b;
    }
    if (act.length) partes.push(act);
    return partes;
  }
  const peso = (l) => l.reduce((a, e) => a + e.b, 0);
  function pintarHoja() {
    const fotos = [], vids = [];
    let nSec = 0;
    for (const s of indice.secciones) {
      if (s.destacada) continue;
      if (s.tipo === 'fotos') { nSec++; for (const e of s.elementos) fotos.push(entradaFoto(s, e, true)); }
      else for (const v of s.elementos) vids.push(entradaVideo(s, v));
    }
    $('#h-res').textContent = fotos.length + ' fotos de ' + nSec + (nSec === 1 ? ' sección' : ' secciones') + ' · ' + tam(peso(fotos));
    $('#h-vid-l').hidden = !vids.length;
    $('#h-vid-t').textContent = 'Incluir ' + (vids.length === 1 ? 'el vídeo' : 'los ' + vids.length + ' vídeos') + ' en HD (+' + tam(peso(vids)) + ')';
    const con = vids.length && $('#h-vid').checked;
    const partes = trocear(con ? fotos.concat(vids) : fotos);
    const N = partes.length;
    $('#h-nota').textContent = N > 1
      ? 'Es mucho para un solo ZIP en este dispositivo: va en ' + N + ' partes. Pulsa una, espera a que baje y sigue con la siguiente.'
      : (con ? 'Son ' + tam(peso(partes[0])) + ': mejor con wifi.' : '');
    const cont = $('#h-partes');
    cont.textContent = '';
    partes.forEach((lista, i) => {
      const b = el('button', 'boton rojo', (N > 1 ? 'Parte ' + (i + 1) + ' de ' + N : 'Descargar') + ' (ZIP · ' + tam(peso(lista)) + ')');
      b.type = 'button';
      b.addEventListener('click', async () => {
        const otros = [...cont.querySelectorAll('button')].filter((x) => x !== b);
        otros.forEach((x) => { x.disabled = true; });
        $('#h-vid').disabled = true;
        const nombre = indice.titulo.toLowerCase() + '-todo' + (N > 1 ? '-parte' + (i + 1) + 'de' + N : '') + '.zip';
        const bien = await conBoton(b, (prog) => empaquetar(lista, nombre, prog));
        if (bien) { b.textContent = 'Hecho · ' + b.textContent; b.classList.replace('rojo', 'fino'); }
        otros.forEach((x) => { x.disabled = false; });
        $('#h-vid').disabled = false;
      });
      cont.appendChild(b);
    });
  }
  function abrirHoja() {
    $('#h-vid').checked = false;
    pintarHoja();
    $('#hoja').hidden = false;
    document.documentElement.classList.add('fijo');
    history.pushState({ capa: 'hoja' }, '');
  }
  function cerrarHoja() {
    $('#hoja').hidden = true;
    document.documentElement.classList.remove('fijo');
  }

  // ------------------------------------------------------------ selección múltiple
  const sel = new Map();     // «sección|i» -> { sec, i }
  let eligiendo = false;
  function pintaSel() {
    const n = sel.size;
    $('#s-cuenta').textContent = n === 1 ? '1 seleccionada' : n + ' seleccionadas';
    $('#s-bajar').disabled = !n;
    $('#s-bajar').textContent = n === 1 ? 'Descargar foto' : 'Descargar seleccionadas (ZIP)';
    $('#b-elegir').textContent = eligiendo ? 'Cancelar selección' : 'Seleccionar';
    for (const s of indice.secciones) {
      if (!s._boton) continue;
      const todas = s.elementos.every((_, i) => sel.has(s.id + '|' + i));
      s._boton.textContent = !eligiendo ? 'Seleccionar' : (todas ? 'Quitar todas' : 'Seleccionar todas');
    }
  }
  function modoElegir(si) {
    eligiendo = si;
    document.documentElement.classList.toggle('eligiendo', si);
    if (!si) {
      sel.clear();
      document.querySelectorAll('.mini.elegida').forEach((b) => { b.classList.remove('elegida'); b.removeAttribute('aria-pressed'); });
    }
    $('#barra-sel').hidden = !si;
    pintaSel();
  }
  function alternar(sec, i, pon) {
    const k = sec.id + '|' + i, b = sec._minis[i];
    if (pon === undefined) pon = !sel.has(k);
    if (pon) sel.set(k, { sec, i }); else sel.delete(k);
    b.classList.toggle('elegida', pon);
    b.setAttribute('aria-pressed', String(pon));
  }
  function botonSeccion(sec) {
    if (!eligiendo) { modoElegir(true); return; }
    const todas = sec.elementos.every((_, i) => sel.has(sec.id + '|' + i));
    sec.elementos.forEach((_, i) => alternar(sec, i, !todas));
    pintaSel();
  }
  function pulsacionLarga(b, sec, i) {
    let t = 0, x = 0, y = 0;
    const fuera = () => { clearTimeout(t); t = 0; };
    b.addEventListener('touchstart', (ev) => {
      b._larga = false;
      if (ev.touches.length !== 1) return;
      x = ev.touches[0].clientX; y = ev.touches[0].clientY;
      t = setTimeout(() => {
        t = 0; b._larga = true;
        if (!eligiendo) modoElegir(true);
        alternar(sec, i, true); pintaSel();
        if (navigator.vibrate) navigator.vibrate(15);
      }, 480);
    }, { passive: true });
    b.addEventListener('touchmove', (ev) => {
      if (t && (Math.abs(ev.touches[0].clientX - x) > 10 || Math.abs(ev.touches[0].clientY - y) > 10)) fuera();
    }, { passive: true });
    b.addEventListener('touchend', fuera);
    b.addEventListener('touchcancel', fuera);
    b.addEventListener('contextmenu', (ev) => ev.preventDefault());
  }
  async function bajarSeleccion() {
    const lista = [...sel.values()].sort((p, q) =>
      indice.secciones.indexOf(p.sec) - indice.secciones.indexOf(q.sec) || p.i - q.i);
    if (!lista.length) return;
    const boton = $('#s-bajar');
    let bien;
    if (lista.length === 1) {
      const e = lista[0].sec.elementos[lista[0].i];
      bien = await conBoton(boton, async () => { guardar(new Blob([await claro(e.v.f)], { type: 'image/jpeg' }), e.n); });
    } else {
      const carpetas = new Set(lista.map((x) => x.sec)).size > 1;
      const entradas = lista.map((x) => entradaFoto(x.sec, x.sec.elementos[x.i], carpetas));
      bien = await conBoton(boton, (prog) =>
        empaquetar(entradas, indice.titulo.toLowerCase() + '-seleccion-' + lista.length + '-fotos.zip', prog));
    }
    if (bien) modoElegir(false);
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
    $('#p-video').pause();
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
    if (!$('#portada').hidden && $('#p-video').src) $('#p-video').play().catch(() => {});
    document.documentElement.classList.remove('fijo');
  }
  function bajarVideo() {
    const g = videos.get(cine.v.n + '|' + cine.c.alto);
    if (g) guardar(g.url, cine.v.n + '-' + cine.c.alto + 'p.mp4');
  }

  // ------------------------------------------------------------ vídeo de portada
  // Se reproduce solo y en silencio; botón de sonido y de pantalla completa.
  async function trozosABlob(c, senal) {
    const partes = new Array(c.trozos.length);
    let sig = 0;
    const obrero = async () => { while (sig < partes.length) { const k = sig++; partes[k] = await claro(c.trozos[k], senal); } };
    await Promise.all([obrero(), obrero(), obrero()]);
    return new Blob(partes, { type: 'video/mp4' });
  }
  function ponSonido(si) {
    const v = $('#p-video');
    v.muted = !si;
    if (si) { v.currentTime = 0; v.play().catch(() => {}); }
    $('#p-sonido').textContent = si ? 'Quitar sonido' : 'Activar sonido';
    $('#p-sonido').setAttribute('aria-pressed', String(si));
  }
  async function pintarPortada() {
    const po = indice.portada, caja = $('#portada'), v = $('#p-video');
    if (!po || !po.calidades.length) { caja.hidden = true; return; }
    caja.hidden = false;
    urlDe(po.cartel).then((u) => { $('#p-cartel').src = u; v.poster = u; }).catch(() => {});
    const estrecha = Math.min(screen.width, screen.height) < 700;
    const c = estrecha ? po.calidades[0] : po.calidades[po.calidades.length - 1];
    try {
      const blob = await trozosABlob(c);
      v.muted = true; v.loop = true;
      v.src = URL.createObjectURL(blob);
      v.addEventListener('playing', () => { caja.classList.add('lista'); }, { once: true });
      await v.play().catch(() => { caja.classList.add('lista'); v.controls = true; });
      $('#p-botones').hidden = false;
      if ('IntersectionObserver' in window) {
        new IntersectionObserver((en) => {
          if (document.fullscreenElement === v) return;
          if (en[0].isIntersecting) { if (v.paused && $('#cine').hidden) v.play().catch(() => {}); } else v.pause();
        }, { threshold: 0.15 }).observe(caja);
      }
    } catch (e) { /* se queda el cartel */ }
  }
  function portadaCompleta() {
    const v = $('#p-video');
    ponSonido(true);
    if (v.requestFullscreen) v.requestFullscreen().catch(() => {});
    else if (v.webkitEnterFullscreen) v.webkitEnterFullscreen();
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
  $('#b-todo').addEventListener('click', abrirHoja);
  $('#p-sonido').addEventListener('click', () => ponSonido($('#p-video').muted));
  $('#p-completa').addEventListener('click', portadaCompleta);
  for (const ev of ['fullscreenchange', 'webkitfullscreenchange']) {
    document.addEventListener(ev, () => { $('#p-video').controls = !!(document.fullscreenElement || document.webkitFullscreenElement); });
  }
  $('#p-video').addEventListener('webkitendfullscreen', () => { $('#p-video').play().catch(() => {}); });
  $('#b-elegir').addEventListener('click', () => modoElegir(!eligiendo));
  $('#h-vid').addEventListener('change', pintarHoja);
  $('#h-cerrar').addEventListener('click', () => history.back());
  $('#hoja').addEventListener('click', (ev) => { if (ev.target === $('#hoja')) history.back(); });
  $('#s-bajar').addEventListener('click', bajarSeleccion);
  $('#s-cancelar').addEventListener('click', () => modoElegir(false));
  window.addEventListener('popstate', () => {
    if (visor.abierto) cerrarVisor();
    if (!$('#cine').hidden) cerrarCine();
    if (!$('#hoja').hidden) cerrarHoja();
  });
  document.addEventListener('keydown', (ev) => {
    if (visor.abierto) {
      if (ev.key === 'ArrowRight') mostrar(visor.i + 1);
      else if (ev.key === 'ArrowLeft') mostrar(visor.i - 1);
      else if (ev.key === 'Escape') history.back();
    } else if ((!$('#cine').hidden || !$('#hoja').hidden) && ev.key === 'Escape') history.back();
    else if (eligiendo && ev.key === 'Escape') modoElegir(false);
  });
  entrarRecordado();
})();
