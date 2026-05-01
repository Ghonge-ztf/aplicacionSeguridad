// --- Config ---
        const ALLOWED_EXT = ['pdf', 'png', 'jpg', 'jpeg', 'docx', 'txt'];
        const ALLOWED_MIME = { pdf: 'application/pdf', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', txt: 'text/plain' };
        const MAGIC = { pdf: [0x25, 0x50, 0x44, 0x46], png: [0x89, 0x50, 0x4E, 0x47], jpg: [0xFF, 0xD8, 0xFF], jpeg: [0xFF, 0xD8, 0xFF], docx: [0x50, 0x4B, 0x03, 0x04], txt: null };
        const SCRIPT_RE = [/<script/i, /javascript:/i, /vbscript:/i, /on\w+\s*=/i, /eval\s*\(/i, /exec\s*\(/i, /system\s*\(/i, /shell_exec/i, /passthru/i, /base64_decode/i, /<\?php/i, /<%/i, /import\s+os/i, /subprocess/i];
        const MAX_SIZE = 5 * 1024 * 1024;

        // --- DOM refs ---
        const dropZone = document.getElementById('dropZone');
        const fileInput = document.getElementById('fileInput');
        const uploadBtn = document.getElementById('uploadBtn');
        const resultEl = document.getElementById('result');
        const fileInfoEl = document.getElementById('fileInfo');
        const logEl = document.getElementById('log');

        // --- Drag & drop events ---
        dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('over'); });
        dropZone.addEventListener('dragleave', () => dropZone.classList.remove('over'));
        dropZone.addEventListener('drop', e => { e.preventDefault(); dropZone.classList.remove('over'); if (e.dataTransfer.files[0]) start(e.dataTransfer.files[0]); });
        fileInput.addEventListener('change', () => { if (fileInput.files[0]) start(fileInput.files[0]); });

        // --- Helpers ---
        function setCheck(id, state) { document.getElementById(id).className = 'check ' + state; }
        function resetChecks() { ['ext', 'mime', 'size', 'magic', 'name', 'double', 'null', 'script'].forEach(k => setCheck('chk-' + k, '')); }
        function log(msg, type = 'info') {
            const el = document.createElement('div');
            el.className = type;
            el.textContent = '[' + new Date().toLocaleTimeString('es', { hour12: false }) + '] ' + msg;
            logEl.appendChild(el);
            logEl.scrollTop = logEl.scrollHeight;
        }
        function readBytes(file, n) {
            return new Promise(res => { const r = new FileReader(); r.onload = e => res(new Uint8Array(e.target.result)); r.readAsArrayBuffer(file.slice(0, n)); });
        }
        function readText(file) {
            return new Promise(res => { const r = new FileReader(); r.onload = e => res(e.target.result); r.readAsText(file); });
        }
        function escape(str) { return str.replace(/&/g, '&').replace(/</g, '<').replace(/>/g, '>'); }

        // --- Main ---
        function start(file) {
            resetChecks();
            logEl.innerHTML = '';
            logEl.classList.add('show');
            resultEl.className = 'result';
            uploadBtn.disabled = true;

            fileInfoEl.classList.add('show');
            fileInfoEl.innerHTML = `<strong>Nombre:</strong> ${escape(file.name)}  |  <strong>MIME:</strong> ${file.type || 'desconocido'}  |  <strong>Tamano:</strong> ${(file.size / 1024).toFixed(1)} KB`;

            validate(file);
        }

        async function validate(file) {
            log('Iniciando validacion...', 'info');
            const errors = [];
            const name = file.name;
            const parts = name.split('.');
            const ext = parts[parts.length - 1].toLowerCase();

            // 1. Extension
            const extOk = ALLOWED_EXT.includes(ext);
            setCheck('chk-ext', extOk ? 'pass' : 'fail');
            log(extOk ? `Extension ".${ext}" permitida` : `Extension ".${ext}" no permitida`, extOk ? 'ok' : 'err');
            if (!extOk) errors.push(`Extension ".${ext}" no esta permitida.`);

            // 2. Double extension
            const dblOk = !/\.(php|exe|sh|bat|cmd|js|py|rb|pl|asp|aspx|jsp)\./i.test(name);
            setCheck('chk-double', dblOk ? 'pass' : 'fail');
            log(dblOk ? 'Sin doble extension peligrosa' : 'Doble extension peligrosa detectada', dblOk ? 'ok' : 'err');
            if (!dblOk) errors.push('El nombre contiene una doble extension peligrosa.');

            // 3. Null bytes
            const nullOk = !name.includes('\0') && !name.includes('%00');
            setCheck('chk-null', nullOk ? 'pass' : 'fail');
            log(nullOk ? 'Sin null bytes en el nombre' : 'Null byte detectado en el nombre', nullOk ? 'ok' : 'err');
            if (!nullOk) errors.push('El nombre contiene null bytes (posible ataque de truncamiento).');

            // 4. Safe filename (no path traversal)
            const nameOk = /^[a-zA-Z0-9_\-. ]+$/.test(name);
            setCheck('chk-name', nameOk ? 'pass' : 'fail');
            log(nameOk ? 'Nombre de archivo seguro' : 'Nombre contiene caracteres peligrosos', nameOk ? 'ok' : 'err');
            if (!nameOk) errors.push('El nombre contiene caracteres especiales o secuencias de path traversal.');

            // 5. MIME type
            const expectedMime = ALLOWED_MIME[ext];
            const mimeOk = !expectedMime || file.type === expectedMime || file.type === '';
            setCheck('chk-mime', mimeOk ? 'pass' : 'fail');
            log(mimeOk ? `MIME "${file.type || 'no declarado'}" aceptable` : `MIME "${file.type}" no coincide con ".${ext}"`, mimeOk ? 'ok' : 'err');
            if (!mimeOk) errors.push(`El tipo MIME "${file.type}" no corresponde a la extension ".${ext}".`);

            // 6. File size
            const sizeOk = file.size <= MAX_SIZE;
            setCheck('chk-size', sizeOk ? 'pass' : 'fail');
            log(sizeOk ? `Tamano ${(file.size / 1024).toFixed(1)} KB dentro del limite` : `Tamano ${(file.size / 1024 / 1024).toFixed(2)} MB excede el limite`, sizeOk ? 'ok' : 'err');
            if (!sizeOk) errors.push('El archivo supera el tamano maximo de 5 MB.');

            // 7. Magic bytes  /  8. Script content (txt only)
            const magic = MAGIC[ext];
            if (magic === null) {
                // TXT: skip magic, check content instead
                setCheck('chk-magic', 'pass');
                log('Verificacion de firma omitida para texto plano', 'ok');
                setCheck('chk-script', 'pending');
                log('Analizando contenido del archivo...', 'warn');
                const text = await readText(file);
                const scriptFound = SCRIPT_RE.some(re => re.test(text));
                setCheck('chk-script', scriptFound ? 'fail' : 'pass');
                log(scriptFound ? 'Patron de script malicioso detectado' : 'Sin patrones de script en el contenido', scriptFound ? 'err' : 'ok');
                if (scriptFound) errors.push('El contenido contiene patrones de codigo malicioso.');
            } else {
                // Binary: check magic bytes
                setCheck('chk-script', 'pass');
                log('Verificacion de script N/A para este tipo', 'ok');
                const bytes = await readBytes(file, 8);
                const magicOk = magic.every((b, i) => bytes[i] === b);
                setCheck('chk-magic', magicOk ? 'pass' : 'fail');
                log(magicOk ? `Firma valida para ${ext.toUpperCase()}` : 'Firma invalida — posible archivo disfrazado', magicOk ? 'ok' : 'err');
                if (!magicOk) errors.push('La firma interna no coincide con la extension (posible archivo disfrazado).');
            }

            // --- Result ---
            if (errors.length === 0) {
                resultEl.className = 'result ok';
                resultEl.innerHTML = '<strong>Archivo aprobado.</strong> Todas las verificaciones pasaron correctamente.';
                uploadBtn.disabled = false;
                log('VALIDACION EXITOSA', 'ok');
            } else {
                resultEl.className = 'result err';
                resultEl.innerHTML = `<strong>Archivo rechazado.</strong> ${errors.length} problema(s) encontrado(s):<ul>${errors.map(e => `<li>${e}</li>`).join('')}</ul>`;
                log(`VALIDACION FALLIDA: ${errors.length} error(es)`, 'err');
            }
        }

        uploadBtn.addEventListener('click', () => {
            resultEl.className = 'result info';
            resultEl.innerHTML = '<strong>Enviando...</strong> En produccion, el archivo se enviaria al servidor con validacion adicional del lado del servidor.';
            uploadBtn.disabled = true;
            log('Archivo enviado al servidor (simulado)', 'info');
        });