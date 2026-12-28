/* Limristem Web — Cryptographically Secure Password Generator & Visibility Toggle Plugin */
(function (window, document) {
    'use strict';

    var STORAGE_KEY = 'lw_pwgen_prefs_v1';
    var DEFAULT_SYMBOLS_SAFE = '!@#$%^&*-_=+.,?';
    var DEFAULT_SYMBOLS_EXTENDED = '!@#$%^&*()-_=+[]{}.,?~';
    var AMBIGUOUS_CHARS = 'O0oIl1|';

    var SETS = {
        upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
        lower: 'abcdefghijklmnopqrstuvwxyz',
        digits: '0123456789'
    };

    var I18N = {
        it: {
            title: 'Generatore di password',
            subtitle: 'Casuale crittografico (CSPRNG) locale nel browser',
            btnGenerateTooltip: 'Genera password sicura',
            btnShowTooltip: 'Mostra password',
            btnHideTooltip: 'Nascondi password',
            length: 'Lunghezza',
            characters: 'caratteri',
            upper: 'Maiuscole',
            lower: 'Minuscole',
            digits: 'Numeri',
            symbols: 'Simboli',
            customSymbols: 'Simboli personalizzati',
            symbolsSafeBtn: 'Sicuri (DB/Shell)',
            symbolsExtBtn: 'Estesi',
            excludeAmbiguous: 'Escludi caratteri ambigui (0, O, o, 1, l, I, |)',
            requireEach: 'Garantisci almeno un carattere per gruppo selezionato',
            autoCopyOnApply: 'Copia automaticamente negli appunti quando applicata',
            tabBasic: 'Opzioni base',
            tabAdvanced: 'Opzioni avanzate',
            regenerate: 'Rigenera',
            copy: 'Copia',
            copied: 'Copiata!',
            cancel: 'Annulla',
            apply: 'Usa password',
            strengthLabel: 'Sicurezza',
            entropyUnit: 'bit',
            weak: 'Debole',
            fair: 'Discreta',
            good: 'Buona',
            strong: 'Forte',
            veryStrong: 'Molto forte',
            warnNoSet: 'Seleziona almeno un gruppo di caratteri valido.',
            warnNoLetterOrDigit: 'Attenzione: il pannello richiede almeno una lettera e un numero per le password di sistema, pannello e MySQL.',
            warnTooShort: 'Attenzione: questo campo richiede almeno {min} caratteri.',
            toastCopied: 'Password copiata interamente negli appunti.',
            toastCopyError: 'Impossibile copiare automaticamente: seleziona il testo e premi Ctrl+C.',
            toastApplied: 'Password inserita nel campo.',
            toastAppliedConfirm: 'Password inserita anche nel campo di conferma.',
            closeAria: 'Chiudi generatore di password'
        },
        en: {
            title: 'Password Generator',
            subtitle: 'Cryptographically secure (CSPRNG) generated locally',
            btnGenerateTooltip: 'Generate strong password',
            btnShowTooltip: 'Show password',
            btnHideTooltip: 'Hide password',
            length: 'Length',
            characters: 'chars',
            upper: 'Uppercase',
            lower: 'Lowercase',
            digits: 'Numbers',
            symbols: 'Symbols',
            customSymbols: 'Custom symbols',
            symbolsSafeBtn: 'Safe (DB/Shell)',
            symbolsExtBtn: 'Extended',
            excludeAmbiguous: 'Exclude ambiguous characters (0, O, o, 1, l, I, |)',
            requireEach: 'Include at least one character from each selected set',
            autoCopyOnApply: 'Automatically copy to clipboard when applying',
            tabBasic: 'Basic Options',
            tabAdvanced: 'Advanced Options',
            regenerate: 'Regenerate',
            copy: 'Copy',
            copied: 'Copied!',
            cancel: 'Cancel',
            apply: 'Use Password',
            strengthLabel: 'Strength',
            entropyUnit: 'bits',
            weak: 'Weak',
            fair: 'Fair',
            good: 'Good',
            strong: 'Strong',
            veryStrong: 'Very Strong',
            warnNoSet: 'Select at least one valid character set.',
            warnNoLetterOrDigit: 'Note: this panel requires at least one letter and one number for system, panel, and MySQL passwords.',
            warnTooShort: 'Note: this field requires at least {min} characters.',
            toastCopied: 'Full password copied to clipboard.',
            toastCopyError: 'Unable to copy automatically: select the password and press Ctrl+C.',
            toastApplied: 'Password inserted into field.',
            toastAppliedConfirm: 'Password inserted into both password and confirmation fields.',
            closeAria: 'Close password generator'
        },
        fr: {
            title: 'Générateur de mot de passe',
            subtitle: 'Aléatoire cryptographique (CSPRNG) local dans le navigateur',
            btnGenerateTooltip: 'Générer un mot de passe sécurisé',
            btnShowTooltip: 'Afficher le mot de passe',
            btnHideTooltip: 'Masquer le mot de passe',
            length: 'Longueur',
            characters: 'car.',
            upper: 'Majuscules',
            lower: 'Minuscules',
            digits: 'Chiffres',
            symbols: 'Symboles',
            customSymbols: 'Symboles personnalisés',
            symbolsSafeBtn: 'Sûrs (DB/Shell)',
            symbolsExtBtn: 'Étendus',
            excludeAmbiguous: 'Exclure les caractères ambigus (0, O, o, 1, l, I, |)',
            requireEach: 'Inclure au moins un caractère de chaque groupe sélectionné',
            autoCopyOnApply: 'Copier automatiquement dans le presse-papiers lors de l’application',
            tabBasic: 'Options de base',
            tabAdvanced: 'Options avancées',
            regenerate: 'Régénérer',
            copy: 'Copier',
            copied: 'Copié !',
            cancel: 'Annuler',
            apply: 'Utiliser',
            strengthLabel: 'Sécurité',
            entropyUnit: 'bits',
            weak: 'Faible',
            fair: 'Moyenne',
            good: 'Bonne',
            strong: 'Forte',
            veryStrong: 'Très forte',
            warnNoSet: 'Sélectionnez au moins un groupe de caractères valide.',
            warnNoLetterOrDigit: 'Remarque : le panneau exige au moins une lettre et un chiffre pour les mots de passe système, panneau et MySQL.',
            warnTooShort: 'Remarque : ce champ exige au moins {min} caractères.',
            toastCopied: 'Mot de passe complet copié dans le presse-papiers.',
            toastCopyError: 'Copie automatique impossible : sélectionnez le texte et appuyez sur Ctrl+C.',
            toastApplied: 'Mot de passe inséré dans le champ.',
            toastAppliedConfirm: 'Mot de passe inséré dans les deux champs de mot de passe.',
            closeAria: 'Fermer le générateur de mot de passe'
        },
        es: {
            title: 'Generador de contraseñas',
            subtitle: 'Aleatorio criptográfico (CSPRNG) local en el navegador',
            btnGenerateTooltip: 'Generar contraseña segura',
            btnShowTooltip: 'Mostrar contraseña',
            btnHideTooltip: 'Ocultar contraseña',
            length: 'Longitud',
            characters: 'car.',
            upper: 'Mayúsculas',
            lower: 'Minúsculas',
            digits: 'Números',
            symbols: 'Símbolos',
            customSymbols: 'Símbolos personalizados',
            symbolsSafeBtn: 'Seguros (DB/Shell)',
            symbolsExtBtn: 'Extendidos',
            excludeAmbiguous: 'Excluir caracteres ambiguos (0, O, o, 1, l, I, |)',
            requireEach: 'Incluir al menos un carácter de cada grupo seleccionado',
            autoCopyOnApply: 'Copiar automáticamente al portapapeles al aplicar',
            tabBasic: 'Opciones básicas',
            tabAdvanced: 'Opciones avanzadas',
            regenerate: 'Regenerar',
            copy: 'Copiar',
            copied: '¡Copiada!',
            cancel: 'Cancelar',
            apply: 'Usar contraseña',
            strengthLabel: 'Seguridad',
            entropyUnit: 'bits',
            weak: 'Débil',
            fair: 'Regular',
            good: 'Buena',
            strong: 'Fuerte',
            veryStrong: 'Muy fuerte',
            warnNoSet: 'Selecciona al menos un grupo de caracteres válido.',
            warnNoLetterOrDigit: 'Nota: el panel requiere al menos una letra y un número para las contraseñas del sistema, panel y MySQL.',
            warnTooShort: 'Nota: este campo requiere al menos {min} caracteres.',
            toastCopied: 'Contraseña completa copiada al portapapeles.',
            toastCopyError: 'No se pudo copiar automáticamente: selecciona el texto y pulsa Ctrl+C.',
            toastApplied: 'Contraseña insertada en el campo.',
            toastAppliedConfirm: 'Contraseña insertada también en el campo de confirmación.',
            closeAria: 'Cerrar generador de contraseñas'
        },
        de: {
            title: 'Passwort-Generator',
            subtitle: 'Kryptografisch sicher (CSPRNG) lokal im Browser',
            btnGenerateTooltip: 'Sicheres Passwort generieren',
            btnShowTooltip: 'Passwort anzeigen',
            btnHideTooltip: 'Passwort verbergen',
            length: 'Länge',
            characters: 'Zeichen',
            upper: 'Großbuchstaben',
            lower: 'Kleinbuchstaben',
            digits: 'Zahlen',
            symbols: 'Sonderzeichen',
            customSymbols: 'Eigene Sonderzeichen',
            symbolsSafeBtn: 'Sicher (DB/Shell)',
            symbolsExtBtn: 'Erweitert',
            excludeAmbiguous: 'Verwechselbare Zeichen ausschließen (0, O, o, 1, l, I, |)',
            requireEach: 'Mindestens ein Zeichen aus jeder gewählten Gruppe einfügen',
            autoCopyOnApply: 'Beim Übernehmen automatisch in die Zwischenablage kopieren',
            tabBasic: 'Basisoptionen',
            tabAdvanced: 'Erweitert',
            regenerate: 'Neu generieren',
            copy: 'Kopieren',
            copied: 'Kopiert!',
            cancel: 'Abbrechen',
            apply: 'Passwort übernehmen',
            strengthLabel: 'Sicherheit',
            entropyUnit: 'Bit',
            weak: 'Schwach',
            fair: 'Mittel',
            good: 'Gut',
            strong: 'Stark',
            veryStrong: 'Sehr stark',
            warnNoSet: 'Wähle mindestens eine gültige Zeichengruppe aus.',
            warnNoLetterOrDigit: 'Hinweis: Das Panel erfordert mindestens einen Buchstaben und eine Ziffer für System-, Panel- und MySQL-Passwörter.',
            warnTooShort: 'Hinweis: Dieses Feld erfordert mindestens {min} Zeichen.',
            toastCopied: 'Vollständiges Passwort in die Zwischenablage kopiert.',
            toastCopyError: 'Automatisches Kopieren fehlgeschlagen: Text markieren und Strg+C drücken.',
            toastApplied: 'Passwort in das Feld eingefügt.',
            toastAppliedConfirm: 'Passwort in beide Passwortfelder eingefügt.',
            closeAria: 'Passwort-Generator schließen'
        }
    };

    function detectLang() {
        var htmlLang = (document.documentElement.getAttribute('lang') || '').toLowerCase();
        var bodyLang = (document.body && document.body.getAttribute('data-lang') || '').toLowerCase();
        var navLang = ((navigator.language || '') + '').toLowerCase();
        var candidates = [htmlLang, bodyLang, htmlLang ? '' : navLang];
        for (var i = 0; i < candidates.length; i++) {
            var code = candidates[i].slice(0, 2);
            if (code && I18N[code]) return code;
        }
        return 'en';
    }

    function t(key, vars) {
        var lang = detectLang();
        var dict = I18N[lang] || I18N.en;
        var str = dict[key] || I18N.en[key] || key;
        if (vars) {
            Object.keys(vars).forEach(function (k) {
                str = str.replace('{' + k + '}', String(vars[k]));
            });
        }
        return str;
    }

    function defaultPrefs() {
        return {
            length: 16,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            customSymbols: DEFAULT_SYMBOLS_SAFE,
            excludeAmbiguous: false,
            requireEach: true,
            autoCopyOnApply: false
        };
    }

    function loadPrefs() {
        var base = defaultPrefs();
        try {
            var raw = localStorage.getItem(STORAGE_KEY);
            if (!raw) return base;
            var parsed = JSON.parse(raw);
            if (!parsed || typeof parsed !== 'object') return base;
            base.length = clampLength(parseInt(parsed.length, 10) || 16);
            ['upper', 'lower', 'digits', 'symbols', 'excludeAmbiguous', 'requireEach', 'autoCopyOnApply'].forEach(function (k) {
                if (typeof parsed[k] === 'boolean') base[k] = parsed[k];
            });
            if (typeof parsed.customSymbols === 'string') {
                var cleaned = sanitizeSymbols(parsed.customSymbols);
                if (cleaned.length > 0) base.customSymbols = cleaned;
            }
        } catch (_) {}
        return base;
    }

    function savePrefs(prefs) {
        try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
        } catch (_) {}
    }

    function clampLength(len, minLen, maxLen) {
        var lo = Math.max(4, minLen || 8);
        var hi = Math.min(128, maxLen || 128);
        if (lo > hi) lo = hi;
        if (!isFinite(len)) len = 16;
        return Math.max(lo, Math.min(hi, Math.round(len)));
    }

    function sanitizeSymbols(raw) {
        var seen = Object.create(null);
        var out = '';
        var str = String(raw || '');
        for (var i = 0; i < str.length; i++) {
            var ch = str.charAt(i);
            var code = ch.charCodeAt(0);
            // Printable ASCII non-whitespace, excluding letters and digits
            if (code <= 32 || code >= 127) continue;
            if (/[A-Za-z0-9]/.test(ch)) continue;
            if (seen[ch]) continue;
            seen[ch] = true;
            out += ch;
        }
        return out;
    }

    function stripChars(source, remove) {
        var out = '';
        for (var i = 0; i < source.length; i++) {
            if (remove.indexOf(source.charAt(i)) === -1) {
                out += source.charAt(i);
            }
        }
        return out;
    }

    function secureRandomInt(max) {
        if (max <= 1) return 0;
        var cryptoObj = window.crypto || window.msCrypto;
        if (!cryptoObj || !cryptoObj.getRandomValues) {
            throw new Error('Secure random generator (Web Crypto API) is unavailable.');
        }
        var range = 0x100000000;
        var limit = Math.floor(range / max) * max;
        var buf = new Uint32Array(1);
        var val;
        do {
            cryptoObj.getRandomValues(buf);
            val = buf[0];
        } while (val >= limit);
        return val % max;
    }

    function secureShuffle(arr) {
        for (var i = arr.length - 1; i > 0; i--) {
            var j = secureRandomInt(i + 1);
            var tmp = arr[i];
            arr[i] = arr[j];
            arr[j] = tmp;
        }
        return arr;
    }

    function buildCharsets(opts) {
        var active = [];
        var excl = opts.excludeAmbiguous ? AMBIGUOUS_CHARS : '';

        if (opts.upper) {
            var up = excl ? stripChars(SETS.upper, excl) : SETS.upper;
            if (up.length) active.push({ key: 'upper', chars: up });
        }
        if (opts.lower) {
            var lo = excl ? stripChars(SETS.lower, excl) : SETS.lower;
            if (lo.length) active.push({ key: 'lower', chars: lo });
        }
        if (opts.digits) {
            var dg = excl ? stripChars(SETS.digits, excl) : SETS.digits;
            if (dg.length) active.push({ key: 'digits', chars: dg });
        }
        if (opts.symbols) {
            var sym = sanitizeSymbols(opts.customSymbols !== undefined ? opts.customSymbols : DEFAULT_SYMBOLS_SAFE);
            if (excl) sym = stripChars(sym, excl);
            if (sym.length) active.push({ key: 'symbols', chars: sym });
        }
        return active;
    }

    function generatePassword(options) {
        var opts = Object.assign(defaultPrefs(), options || {});
        var len = clampLength(parseInt(opts.length, 10) || 16, 4, 128);
        var active = buildCharsets(opts);
        if (!active.length) return '';

        var combined = '';
        var seen = Object.create(null);
        active.forEach(function (set) {
            for (var i = 0; i < set.chars.length; i++) {
                var c = set.chars.charAt(i);
                if (!seen[c]) {
                    seen[c] = true;
                    combined += c;
                }
            }
        });

        var chars = [];
        if (opts.requireEach) {
            active.forEach(function (set) {
                if (chars.length < len) {
                    chars.push(set.chars.charAt(secureRandomInt(set.chars.length)));
                }
            });
        }

        while (chars.length < len) {
            chars.push(combined.charAt(secureRandomInt(combined.length)));
        }

        secureShuffle(chars);
        return chars.join('');
    }

    function estimateEntropy(pw, options) {
        if (!pw) return 0;
        var active = buildCharsets(Object.assign(defaultPrefs(), options || {}));
        var poolSize = 0;
        var seen = Object.create(null);
        active.forEach(function (set) {
            for (var i = 0; i < set.chars.length; i++) {
                var c = set.chars.charAt(i);
                if (!seen[c]) {
                    seen[c] = true;
                    poolSize++;
                }
            }
        });
        // Fallback based on characters actually present if called standalone
        if (poolSize < 2) {
            poolSize = 0;
            if (/[a-z]/.test(pw)) poolSize += 26;
            if (/[A-Z]/.test(pw)) poolSize += 26;
            if (/[0-9]/.test(pw)) poolSize += 10;
            if (/[^A-Za-z0-9]/.test(pw)) poolSize += 20;
        }
        if (poolSize < 2) return 0;
        return Math.round(pw.length * (Math.log(poolSize) / Math.log(2)));
    }

    function copyText(text) {
        var value = String(text || '');
        if (!value) return Promise.resolve(false);

        function fallbackCopy() {
            return new Promise(function (resolve) {
                try {
                    var ta = document.createElement('textarea');
                    ta.value = value;
                    ta.setAttribute('readonly', '');
                    ta.style.position = 'fixed';
                    ta.style.top = '-9999px';
                    ta.style.left = '-9999px';
                    ta.style.opacity = '0';
                    document.body.appendChild(ta);
                    ta.focus();
                    ta.select();
                    ta.setSelectionRange(0, value.length);
                    var ok = false;
                    try {
                        ok = document.execCommand('copy');
                    } catch (_) {
                        ok = false;
                    }
                    document.body.removeChild(ta);
                    resolve(ok);
                } catch (_) {
                    resolve(false);
                }
            });
        }

        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function' && window.isSecureContext) {
            return navigator.clipboard.writeText(value).then(
                function () { return true; },
                function () { return fallbackCopy(); }
            );
        }
        return fallbackCopy();
    }

    function notify(msg, type) {
        if (window.LimristemAjax && typeof window.LimristemAjax.showToast === 'function') {
            window.LimristemAjax.showToast(msg, type || 'info');
        }
    }

    function el(tag, attrs, children) {
        var node = document.createElement(tag);
        if (attrs) {
            Object.keys(attrs).forEach(function (k) {
                if (k === 'className') node.className = attrs[k];
                else if (k === 'textContent') node.textContent = attrs[k];
                else if (attrs[k] !== null && attrs[k] !== undefined) node.setAttribute(k, String(attrs[k]));
            });
        }
        if (children) {
            children.forEach(function (child) {
                if (child) node.appendChild(child);
            });
        }
        return node;
    }

    /* ---------------- Modal Controller ---------------- */
    var state = {
        built: false,
        open: false,
        targetInput: null,
        triggerBtn: null,
        pausedModals: [],
        prefs: loadPrefs(),
        minRequired: 8,
        maxAllowed: 128,
        copiedTimers: [],
        dom: {}
    };

    function createToggleCard(id, labelKey, sampleText, checked, onChange) {
        var input = el('input', {
            type: 'checkbox',
            id: id,
            className: 'form-check-input'
        });
        input.checked = !!checked;

        var label = el('label', {
            className: 'lw-pw-toggle-card' + (checked ? ' is-checked' : ''),
            'for': id
        }, [
            el('span', { className: 'lw-pw-toggle-text' }, [
                el('span', { className: 'lw-pw-toggle-name', textContent: t(labelKey) }),
                el('span', { className: 'lw-pw-toggle-sample', textContent: sampleText })
            ]),
            input
        ]);

        input.addEventListener('change', function () {
            label.classList.toggle('is-checked', input.checked);
            onChange(input.checked);
        });

        return { wrapper: label, input: input };
    }

    function buildModal() {
        if (state.built) return;
        state.built = true;

        var backdrop = el('div', {
            id: 'lwPasswordGenBackdrop',
            className: 'lw-pw-backdrop',
            role: 'dialog',
            'aria-modal': 'true',
            'aria-labelledby': 'lwPwModalTitle',
            tabindex: '-1'
        });

        // Header
        var closeBtn = el('button', {
            type: 'button',
            className: 'lw-pw-close',
            'aria-label': t('closeAria')
        }, [el('i', { className: 'fas fa-times' })]);

        var header = el('div', { className: 'lw-pw-header' }, [
            el('div', { className: 'lw-pw-title-wrap' }, [
                el('div', { className: 'lw-pw-icon-badge' }, [el('i', { className: 'fas fa-key' })]),
                el('div', null, [
                    el('h5', { id: 'lwPwModalTitle', className: 'lw-pw-title', textContent: t('title') }),
                    el('p', { className: 'lw-pw-subtitle', textContent: t('subtitle') })
                ])
            ]),
            closeBtn
        ]);

        // Output card
        var outputEl = el('textarea', {
            id: 'lwPwOutput',
            className: 'lw-pw-output',
            rows: '2',
            readonly: 'readonly',
            spellcheck: 'false',
            autocomplete: 'off',
            autocorrect: 'off',
            autocapitalize: 'off',
            'aria-label': t('title')
        });

        var lenMeta = el('span', { id: 'lwPwMetaLen', textContent: '16 ' + t('characters') });
        var entropyMeta = el('span', { id: 'lwPwMetaEntropy', textContent: '0 ' + t('entropyUnit') });

        var regenBtn = el('button', {
            type: 'button',
            className: 'lw-pw-action-btn',
            id: 'lwPwRegenBtn'
        }, [
            el('i', { className: 'fas fa-rotate' }),
            el('span', { textContent: t('regenerate') })
        ]);

        var inlineCopyBtn = el('button', {
            type: 'button',
            className: 'lw-pw-action-btn lw-pw-action-copy',
            id: 'lwPwInlineCopyBtn'
        }, [
            el('i', { className: 'fas fa-copy' }),
            el('span', { textContent: t('copy') })
        ]);

        var outputCard = el('div', { className: 'lw-pw-output-card' }, [
            outputEl,
            el('div', { className: 'lw-pw-output-actions' }, [
                el('div', { className: 'lw-pw-meta' }, [
                    lenMeta,
                    el('span', { textContent: '•' }),
                    entropyMeta
                ]),
                el('div', { className: 'lw-pw-output-btns' }, [regenBtn, inlineCopyBtn])
            ])
        ]);

        // Strength meter
        var strengthText = el('span', { className: 'lw-pw-strength-label', textContent: '' });
        var strengthFill = el('div', { className: 'lw-pw-strength-fill' });
        var strengthWrap = el('div', { className: 'lw-pw-strength' }, [
            el('div', { className: 'lw-pw-strength-head' }, [
                el('span', { className: 'text-muted fw-semibold', textContent: t('strengthLabel') }),
                strengthText
            ]),
            el('div', { className: 'lw-pw-strength-track' }, [strengthFill])
        ]);

        // Length control
        var lenNum = el('input', {
            type: 'number',
            id: 'lwPwLengthNum',
            className: 'form-control form-control-sm lw-pw-length-num',
            min: '8',
            max: '128',
            value: String(state.prefs.length)
        });
        var lenRange = el('input', {
            type: 'range',
            id: 'lwPwLengthRange',
            className: 'lw-pw-range',
            min: '8',
            max: '128',
            value: String(state.prefs.length)
        });
        var presetButtons = [];
        var presetsWrap = el('div', { className: 'lw-pw-presets' });
        [12, 16, 24, 32, 48, 64].forEach(function (val) {
            var pb = el('button', {
                type: 'button',
                className: 'lw-pw-preset',
                'data-length': String(val),
                textContent: String(val)
            });
            pb.addEventListener('click', function () {
                setLength(val);
            });
            presetButtons.push(pb);
            presetsWrap.appendChild(pb);
        });

        var lenSection = el('div', { className: 'lw-pw-section' }, [
            el('div', { className: 'lw-pw-length-row' }, [
                el('label', { 'for': 'lwPwLengthNum', className: 'form-label mb-0 fw-bold small', textContent: t('length') }),
                lenNum
            ]),
            lenRange,
            presetsWrap
        ]);

        // Character set cards
        var tUpper = createToggleCard('lwPwUpper', 'upper', 'A-Z', state.prefs.upper, function (v) { onToggleSet('upper', v, tUpper.input); });
        var tLower = createToggleCard('lwPwLower', 'lower', 'a-z', state.prefs.lower, function (v) { onToggleSet('lower', v, tLower.input); });
        var tDigits = createToggleCard('lwPwDigits', 'digits', '0-9', state.prefs.digits, function (v) { onToggleSet('digits', v, tDigits.input); });
        var tSymbols = createToggleCard('lwPwSymbols', 'symbols', state.prefs.customSymbols, state.prefs.symbols, function (v) { onToggleSet('symbols', v, tSymbols.input); });

        var grid = el('div', { className: 'lw-pw-grid' }, [
            tUpper.wrapper,
            tLower.wrapper,
            tDigits.wrapper,
            tSymbols.wrapper
        ]);

        // Custom symbols row
        var symInput = el('input', {
            type: 'text',
            id: 'lwPwSymbolsInput',
            className: 'form-control form-control-sm lw-pw-symbols-input',
            value: state.prefs.customSymbols,
            maxlength: '40',
            spellcheck: 'false'
        });
        var symSafeBtn = el('button', {
            type: 'button',
            className: 'btn btn-outline-secondary btn-sm',
            textContent: t('symbolsSafeBtn')
        });
        var symExtBtn = el('button', {
            type: 'button',
            className: 'btn btn-outline-secondary btn-sm',
            textContent: t('symbolsExtBtn')
        });
        var symRow = el('div', { className: 'lw-pw-symbols-row' }, [
            el('label', { 'for': 'lwPwSymbolsInput', className: 'form-label small fw-bold mb-1', textContent: t('customSymbols') }),
            el('div', { className: 'input-group input-group-sm' }, [symInput, symSafeBtn, symExtBtn])
        ]);

        // Extra switches
        var chkAmbig = el('input', { type: 'checkbox', className: 'form-check-input', id: 'lwPwAmbig' });
        chkAmbig.checked = !!state.prefs.excludeAmbiguous;
        var chkEach = el('input', { type: 'checkbox', className: 'form-check-input', id: 'lwPwEach' });
        chkEach.checked = !!state.prefs.requireEach;
        var chkAutoCopy = el('input', { type: 'checkbox', className: 'form-check-input', id: 'lwPwAutoCopy' });
        chkAutoCopy.checked = !!state.prefs.autoCopyOnApply;

        var extraOpts = el('div', { className: 'lw-pw-extra-opts' }, [
            el('div', { className: 'form-check form-switch' }, [
                chkAmbig,
                el('label', { className: 'form-check-label small', 'for': 'lwPwAmbig', textContent: t('excludeAmbiguous') })
            ]),
            el('div', { className: 'form-check form-switch' }, [
                chkEach,
                el('label', { className: 'form-check-label small', 'for': 'lwPwEach', textContent: t('requireEach') })
            ]),
            el('div', { className: 'form-check form-switch' }, [
                chkAutoCopy,
                el('label', { className: 'form-check-label small', 'for': 'lwPwAutoCopy', textContent: t('autoCopyOnApply') })
            ])
        ]);

        // Tabs: Basic vs Advanced (keeps modal compact!)
        var tabBasicBtn = el('button', {
            type: 'button',
            className: 'lw-pw-tab-btn is-active',
            role: 'tab',
            'aria-selected': 'true'
        }, [el('i', { className: 'fas fa-sliders-h' }), el('span', { textContent: t('tabBasic') })]);

        var tabAdvBtn = el('button', {
            type: 'button',
            className: 'lw-pw-tab-btn',
            role: 'tab',
            'aria-selected': 'false'
        }, [el('i', { className: 'fas fa-cog' }), el('span', { textContent: t('tabAdvanced') })]);

        var tabsBar = el('div', { className: 'lw-pw-tabs', role: 'tablist' }, [tabBasicBtn, tabAdvBtn]);

        var basicPane = el('div', { className: 'lw-pw-tab-pane is-active', role: 'tabpanel' }, [grid]);
        var advPane = el('div', { className: 'lw-pw-tab-pane', role: 'tabpanel' }, [symRow, extraOpts]);

        function switchTab(which) {
            var isBasic = which === 'basic';
            tabBasicBtn.classList.toggle('is-active', isBasic);
            tabBasicBtn.setAttribute('aria-selected', isBasic ? 'true' : 'false');
            basicPane.classList.toggle('is-active', isBasic);
            tabAdvBtn.classList.toggle('is-active', !isBasic);
            tabAdvBtn.setAttribute('aria-selected', !isBasic ? 'true' : 'false');
            advPane.classList.toggle('is-active', !isBasic);
        }
        tabBasicBtn.addEventListener('click', function () { switchTab('basic'); });
        tabAdvBtn.addEventListener('click', function () { switchTab('advanced'); });

        var warnBox = el('div', { className: 'lw-pw-warning', id: 'lwPwWarning', role: 'alert' });

        var body = el('div', { className: 'lw-pw-body' }, [
            outputCard,
            strengthWrap,
            lenSection,
            tabsBar,
            basicPane,
            advPane,
            warnBox
        ]);

        // Footer
        var cancelBtn = el('button', {
            type: 'button',
            className: 'btn btn-light btn-sm border',
            textContent: t('cancel')
        });
        var footerCopyBtn = el('button', {
            type: 'button',
            className: 'btn btn-outline-primary btn-sm lw-pw-footer-copy',
            id: 'lwPwFooterCopyBtn'
        }, [
            el('i', { className: 'fas fa-copy me-1' }),
            el('span', { textContent: t('copy') })
        ]);
        var applyBtn = el('button', {
            type: 'button',
            className: 'btn btn-primary btn-sm fw-bold px-3',
            id: 'lwPwApplyBtn'
        }, [
            el('i', { className: 'fas fa-check me-1' }),
            el('span', { textContent: t('apply') })
        ]);

        var footer = el('div', { className: 'lw-pw-footer' }, [
            cancelBtn,
            el('div', { className: 'lw-pw-footer-right' }, [footerCopyBtn, applyBtn])
        ]);

        var dialog = el('div', { className: 'lw-pw-dialog' }, [header, body, footer]);
        backdrop.appendChild(dialog);
        document.body.appendChild(backdrop);

        state.dom = {
            backdrop: backdrop,
            dialog: dialog,
            output: outputEl,
            lenMeta: lenMeta,
            entropyMeta: entropyMeta,
            regenBtn: regenBtn,
            inlineCopyBtn: inlineCopyBtn,
            footerCopyBtn: footerCopyBtn,
            strengthText: strengthText,
            strengthFill: strengthFill,
            lenNum: lenNum,
            lenRange: lenRange,
            presetButtons: presetButtons,
            tUpper: tUpper,
            tLower: tLower,
            tDigits: tDigits,
            tSymbols: tSymbols,
            symRow: symRow,
            symInput: symInput,
            chkAmbig: chkAmbig,
            chkEach: chkEach,
            chkAutoCopy: chkAutoCopy,
            warnBox: warnBox,
            applyBtn: applyBtn
        };

        // Wire events
        closeBtn.addEventListener('click', closeModal);
        cancelBtn.addEventListener('click', closeModal);
        backdrop.addEventListener('mousedown', function (e) {
            if (e.target === backdrop) closeModal();
        });

        regenBtn.addEventListener('click', regenerate);
        inlineCopyBtn.addEventListener('click', handleCopyClick);
        footerCopyBtn.addEventListener('click', handleCopyClick);
        applyBtn.addEventListener('click', applyPassword);

        outputEl.addEventListener('click', function () {
            outputEl.select();
            outputEl.setSelectionRange(0, outputEl.value.length);
        });

        lenRange.addEventListener('input', function () {
            setLength(parseInt(lenRange.value, 10));
        });
        lenNum.addEventListener('change', function () {
            setLength(parseInt(lenNum.value, 10));
        });
        lenNum.addEventListener('input', function () {
            var v = parseInt(lenNum.value, 10);
            if (isFinite(v) && v >= 4 && v <= 128) {
                state.prefs.length = clampLength(v, 8, state.maxAllowed);
                lenRange.value = String(state.prefs.length);
                syncPresetActive();
                savePrefs(state.prefs);
                regenerate();
            }
        });

        symInput.addEventListener('input', function () {
            var cleaned = sanitizeSymbols(symInput.value);
            state.prefs.customSymbols = cleaned;
            var sample = tSymbols.wrapper.querySelector('.lw-pw-toggle-sample');
            if (sample) sample.textContent = cleaned || '—';
            savePrefs(state.prefs);
            if (buildCharsets(state.prefs).length === 0) {
                showWarning(t('warnNoSet'));
                return;
            }
            regenerate();
        });
        symSafeBtn.addEventListener('click', function () {
            symInput.value = DEFAULT_SYMBOLS_SAFE;
            state.prefs.customSymbols = DEFAULT_SYMBOLS_SAFE;
            state.prefs.symbols = true;
            tSymbols.input.checked = true;
            tSymbols.wrapper.classList.add('is-checked');
            var sample = tSymbols.wrapper.querySelector('.lw-pw-toggle-sample');
            if (sample) sample.textContent = DEFAULT_SYMBOLS_SAFE;
            savePrefs(state.prefs);
            regenerate();
        });
        symExtBtn.addEventListener('click', function () {
            symInput.value = DEFAULT_SYMBOLS_EXTENDED;
            state.prefs.customSymbols = DEFAULT_SYMBOLS_EXTENDED;
            state.prefs.symbols = true;
            tSymbols.input.checked = true;
            tSymbols.wrapper.classList.add('is-checked');
            var sample = tSymbols.wrapper.querySelector('.lw-pw-toggle-sample');
            if (sample) sample.textContent = DEFAULT_SYMBOLS_EXTENDED;
            savePrefs(state.prefs);
            regenerate();
        });

        chkAmbig.addEventListener('change', function () {
            state.prefs.excludeAmbiguous = chkAmbig.checked;
            savePrefs(state.prefs);
            regenerate();
        });
        chkEach.addEventListener('change', function () {
            state.prefs.requireEach = chkEach.checked;
            savePrefs(state.prefs);
            regenerate();
        });
        chkAutoCopy.addEventListener('change', function () {
            state.prefs.autoCopyOnApply = chkAutoCopy.checked;
            savePrefs(state.prefs);
        });

        document.addEventListener('keydown', function (e) {
            if (!state.open) return;
            if (e.key === 'Escape') {
                e.preventDefault();
                e.stopPropagation();
                closeModal();
            } else if (e.key === 'Tab') {
                trapFocus(e);
            }
        }, true);
    }

    function trapFocus(e) {
        var focusable = state.dom.dialog.querySelectorAll(
            'button:not([disabled]), input:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        );
        if (!focusable.length) return;
        var first = focusable[0];
        var last = focusable[focusable.length - 1];
        if (e.shiftKey) {
            if (document.activeElement === first || !state.dom.dialog.contains(document.activeElement)) {
                e.preventDefault();
                last.focus();
            }
        } else {
            if (document.activeElement === last || !state.dom.dialog.contains(document.activeElement)) {
                e.preventDefault();
                first.focus();
            }
        }
    }

    function onToggleSet(key, value, checkboxEl) {
        state.prefs[key] = !!value;
        if (buildCharsets(state.prefs).length === 0) {
            // Prevent zero active sets
            state.prefs[key] = true;
            checkboxEl.checked = true;
            checkboxEl.closest('.lw-pw-toggle-card').classList.add('is-checked');
            showWarning(t('warnNoSet'));
            return;
        }
        state.dom.symRow.style.display = state.prefs.symbols ? '' : 'none';
        savePrefs(state.prefs);
        regenerate();
    }

    function setLength(val) {
        var clamped = clampLength(val, 8, state.maxAllowed);
        state.prefs.length = clamped;
        state.dom.lenNum.value = String(clamped);
        state.dom.lenRange.value = String(clamped);
        syncPresetActive();
        savePrefs(state.prefs);
        regenerate();
    }

    function syncPresetActive() {
        state.dom.presetButtons.forEach(function (pb) {
            var pVal = parseInt(pb.getAttribute('data-length'), 10);
            pb.classList.toggle('is-active', pVal === state.prefs.length);
            pb.disabled = pVal > state.maxAllowed;
        });
    }

    function showWarning(msg) {
        var wb = state.dom.warnBox;
        if (!msg) {
            wb.textContent = '';
            wb.classList.remove('is-visible');
            return;
        }
        wb.textContent = msg;
        wb.classList.add('is-visible');
    }

    function updateStrength(pw) {
        var bits = estimateEntropy(pw, state.prefs);
        state.dom.lenMeta.textContent = pw.length + ' ' + t('characters');
        state.dom.entropyMeta.textContent = bits + ' ' + t('entropyUnit');

        var label, color, pct;
        if (bits < 40) {
            label = t('weak');
            color = '#ef4444';
            pct = Math.max(12, Math.round((bits / 128) * 100));
        } else if (bits < 60) {
            label = t('fair');
            color = '#f59e0b';
            pct = Math.round((bits / 128) * 100);
        } else if (bits < 80) {
            label = t('good');
            color = '#3b82f6';
            pct = Math.round((bits / 128) * 100);
        } else if (bits < 105) {
            label = t('strong');
            color = '#10b981';
            pct = Math.min(92, Math.round((bits / 128) * 100));
        } else {
            label = t('veryStrong');
            color = '#059669';
            pct = 100;
        }

        state.dom.strengthText.textContent = label + ' (' + bits + ' ' + t('entropyUnit') + ')';
        state.dom.strengthText.style.color = color;
        state.dom.strengthFill.style.width = pct + '%';
        state.dom.strengthFill.style.backgroundColor = color;
    }

    function updateValidationNotice(pw) {
        var warnings = [];
        if (pw.length < state.minRequired) {
            warnings.push(t('warnTooShort', { min: state.minRequired }));
        }
        var hasLetter = /[A-Za-z]/.test(pw);
        var hasDigit = /[0-9]/.test(pw);
        var enforceAlnum = !state.targetInput || state.targetInput.getAttribute('data-pw-alnum') !== 'false';
        if (enforceAlnum && (!hasLetter || !hasDigit)) {
            warnings.push(t('warnNoLetterOrDigit'));
        }
        showWarning(warnings.join(' '));
    }

    function regenerate() {
        if (!state.built) return;
        var pw = generatePassword(state.prefs);
        state.dom.output.value = pw;
        // Auto-fit textarea height up to CSS max-height
        state.dom.output.style.height = 'auto';
        state.dom.output.style.height = Math.min(125, Math.max(46, state.dom.output.scrollHeight)) + 'px';
        updateStrength(pw);
        updateValidationNotice(pw);
    }

    function setCopiedVisual(btn, isCopied) {
        var icon = btn.querySelector('i');
        var span = btn.querySelector('span');
        btn.classList.toggle('is-copied', isCopied);
        if (icon) {
            icon.className = isCopied
                ? (btn.id === 'lwPwFooterCopyBtn' ? 'fas fa-check me-1' : 'fas fa-check')
                : (btn.id === 'lwPwFooterCopyBtn' ? 'fas fa-copy me-1' : 'fas fa-copy');
        }
        if (span) {
            span.textContent = isCopied ? t('copied') : t('copy');
        }
    }

    function handleCopyClick() {
        var pw = state.dom.output.value;
        if (!pw) return;
        copyText(pw).then(function (ok) {
            if (ok) {
                state.copiedTimers.forEach(clearTimeout);
                state.copiedTimers = [];
                setCopiedVisual(state.dom.inlineCopyBtn, true);
                setCopiedVisual(state.dom.footerCopyBtn, true);
                notify(t('toastCopied'), 'success');
                state.copiedTimers.push(setTimeout(function () {
                    setCopiedVisual(state.dom.inlineCopyBtn, false);
                    setCopiedVisual(state.dom.footerCopyBtn, false);
                }, 2200));
            } else {
                state.dom.output.focus();
                state.dom.output.select();
                state.dom.output.setSelectionRange(0, pw.length);
                notify(t('toastCopyError'), 'warning');
            }
        });
    }

    function findConfirmInput(target) {
        if (!target) return null;
        var customSel = target.getAttribute('data-pw-confirm');
        if (customSel) {
            var scope = target.form || document;
            return scope.querySelector(customSel) || document.querySelector(customSel);
        }
        if (target.form && target.name === 'new_password') {
            return target.form.querySelector('input[name="confirm_password"]');
        }
        return null;
    }

    function applyPassword() {
        var pw = state.dom.output.value;
        if (!pw || !state.targetInput) {
            closeModal();
            return;
        }

        var target = state.targetInput;
        target.value = pw;
        target.dispatchEvent(new Event('input', { bubbles: true }));
        target.dispatchEvent(new Event('change', { bubbles: true }));

        // Reveal target field so user can verify generated value immediately
        setFieldVisibility(target, true);

        var confirmInput = findConfirmInput(target);
        if (confirmInput) {
            confirmInput.value = pw;
            confirmInput.dispatchEvent(new Event('input', { bubbles: true }));
            confirmInput.dispatchEvent(new Event('change', { bubbles: true }));
            setFieldVisibility(confirmInput, true);
        }

        var shouldCopy = !!state.prefs.autoCopyOnApply;
        var doneMsg = confirmInput ? t('toastAppliedConfirm') : t('toastApplied');
        if (shouldCopy) {
            copyText(pw).then(function (ok) {
                notify(ok ? (doneMsg + ' ' + t('toastCopied')) : doneMsg, 'success');
            });
        } else {
            notify(doneMsg, 'success');
        }

        closeModal();
    }

    function pauseBootstrapModalFocusTraps() {
        state.pausedModals = [];
        if (typeof window.bootstrap === 'undefined' || !window.bootstrap.Modal) return;
        document.querySelectorAll('.modal.show').forEach(function (modalEl) {
            var inst = window.bootstrap.Modal.getInstance(modalEl);
            if (inst && inst._focustrap && typeof inst._focustrap.deactivate === 'function') {
                try {
                    inst._focustrap.deactivate();
                    state.pausedModals.push(inst);
                } catch (_) {}
            }
        });
    }

    function resumeBootstrapModalFocusTraps() {
        state.pausedModals.forEach(function (inst) {
            if (inst && inst._focustrap && typeof inst._focustrap.activate === 'function') {
                try {
                    inst._focustrap.activate();
                } catch (_) {}
            }
        });
        state.pausedModals = [];
    }

    function openModal(targetInput, triggerBtn) {
        buildModal();
        state.targetInput = targetInput || null;
        state.triggerBtn = triggerBtn || null;

        // Read target constraints (minlength, maxlength, data-pw-min)
        var attrMin = parseInt(targetInput && (targetInput.getAttribute('data-pw-min') || targetInput.getAttribute('minlength')), 10);
        var attrMax = parseInt(targetInput && targetInput.getAttribute('maxlength'), 10);
        state.minRequired = (isFinite(attrMin) && attrMin > 0) ? attrMin : 10;
        state.maxAllowed = (isFinite(attrMax) && attrMax >= 8) ? Math.min(128, attrMax) : 128;

        if (state.prefs.length < state.minRequired) {
            state.prefs.length = clampLength(state.minRequired, 8, state.maxAllowed);
        } else if (state.prefs.length > state.maxAllowed) {
            state.prefs.length = clampLength(state.maxAllowed, 8, state.maxAllowed);
        }

        // Sync UI controls from prefs
        state.dom.lenNum.max = String(state.maxAllowed);
        state.dom.lenRange.max = String(state.maxAllowed);
        state.dom.lenNum.value = String(state.prefs.length);
        state.dom.lenRange.value = String(state.prefs.length);
        state.dom.symRow.style.display = state.prefs.symbols ? '' : 'none';
        state.dom.symInput.value = state.prefs.customSymbols;
        state.dom.applyBtn.style.display = state.targetInput ? '' : 'none';
        syncPresetActive();
        setCopiedVisual(state.dom.inlineCopyBtn, false);
        setCopiedVisual(state.dom.footerCopyBtn, false);

        pauseBootstrapModalFocusTraps();
        regenerate();

        state.open = true;
        state.dom.backdrop.classList.add('is-open');
        setTimeout(function () {
            if (state.open && state.dom.inlineCopyBtn) {
                state.dom.inlineCopyBtn.focus();
            }
        }, 30);
    }

    function closeModal() {
        if (!state.open) return;
        state.open = false;
        state.dom.backdrop.classList.remove('is-open');
        resumeBootstrapModalFocusTraps();
        var restoreEl = state.triggerBtn || state.targetInput;
        if (restoreEl && typeof restoreEl.focus === 'function') {
            setTimeout(function () {
                try { restoreEl.focus(); } catch (_) {}
            }, 20);
        }
        state.targetInput = null;
        state.triggerBtn = null;
    }

    /* ---------------- Input Enhancement ---------------- */
    function setFieldVisibility(input, visible) {
        if (!input) return;
        input.type = visible ? 'text' : 'password';
        var btn = input._lwEyeBtn;
        if (btn) {
            btn.classList.toggle('is-visible', visible);
            btn.setAttribute('aria-pressed', visible ? 'true' : 'false');
            var tip = visible ? t('btnHideTooltip') : t('btnShowTooltip');
            btn.setAttribute('title', tip);
            btn.setAttribute('aria-label', tip);
            var icon = btn.querySelector('i');
            if (icon) {
                icon.className = visible ? 'fas fa-eye-slash' : 'fas fa-eye';
            }
        }
    }

    function shouldAddGenerator(input) {
        if (input.getAttribute('data-pw-gen') === 'false') return false;
        if (input.getAttribute('data-pw-gen') === 'true') return true;
        if (input.closest('#loginForm')) return false;
        var name = (input.getAttribute('name') || '').toLowerCase();
        var ac = (input.getAttribute('autocomplete') || '').toLowerCase();
        if (name === 'current_password' || ac === 'current-password') return false;
        if (name === 'confirm_password') return false;
        if (name === 'root_password') return false;
        return true;
    }

    function enhanceInput(input) {
        if (!input || input.dataset.lwPwInit === '1') return;
        if (input.id === 'lwPwOutput' || input.closest('#lwPasswordGenBackdrop')) return;
        if (input.getAttribute('data-lw-pw') === 'false') return;
        if (input.type !== 'password') return;

        input.dataset.lwPwInit = '1';
        input.classList.add('lw-pw-enhanced');

        var isSm = input.classList.contains('form-control-sm');
        var addGen = shouldAddGenerator(input);
        var parentGroup = input.parentElement && input.parentElement.classList.contains('input-group')
            ? input.parentElement
            : null;

        if (!addGen) {
            input.classList.add('lw-pw-no-gen');
        }

        if (parentGroup) {
            var gEyeBtn = el('button', {
                type: 'button',
                className: 'btn btn-outline-secondary lw-pw-btn lw-pw-btn-eye',
                title: t('btnShowTooltip'),
                'aria-label': t('btnShowTooltip'),
                'aria-pressed': 'false',
                tabindex: '-1'
            }, [el('i', { className: 'fas fa-eye' })]);
            input._lwEyeBtn = gEyeBtn;
            gEyeBtn.addEventListener('click', function () {
                setFieldVisibility(input, input.type === 'password');
            });

            var ref = input.nextSibling;
            parentGroup.insertBefore(gEyeBtn, ref);
            if (addGen) {
                var gGenBtn = el('button', {
                    type: 'button',
                    className: 'btn btn-outline-secondary lw-pw-btn lw-pw-btn-gen',
                    title: t('btnGenerateTooltip'),
                    'aria-label': t('btnGenerateTooltip')
                }, [el('i', { className: 'fas fa-key' })]);
                gGenBtn.addEventListener('click', function () {
                    openModal(input, gGenBtn);
                });
                parentGroup.insertBefore(gGenBtn, gEyeBtn.nextSibling);
            }
        } else {
            // Native-matching overlay wrapper: input keeps exact same width, height, border & radius as sibling inputs
            var fieldWrap = el('div', {
                className: 'lw-pw-field' + (isSm ? ' is-sm' : '')
            });
            var overlay = el('div', { className: 'lw-pw-actions-overlay' });

            var eyeBtn = el('button', {
                type: 'button',
                className: 'lw-pw-icon-btn lw-pw-btn-eye',
                title: t('btnShowTooltip'),
                'aria-label': t('btnShowTooltip'),
                'aria-pressed': 'false',
                tabindex: '-1'
            }, [el('i', { className: 'fas fa-eye' })]);
            input._lwEyeBtn = eyeBtn;
            eyeBtn.addEventListener('click', function () {
                setFieldVisibility(input, input.type === 'password');
            });
            overlay.appendChild(eyeBtn);

            if (addGen) {
                var genBtn = el('button', {
                    type: 'button',
                    className: 'lw-pw-icon-btn lw-pw-btn-gen',
                    title: t('btnGenerateTooltip'),
                    'aria-label': t('btnGenerateTooltip')
                }, [el('i', { className: 'fas fa-key' })]);
                genBtn.addEventListener('click', function () {
                    openModal(input, genBtn);
                });
                overlay.appendChild(genBtn);
            }

            var parent = input.parentNode;
            if (!parent) return;
            parent.insertBefore(fieldWrap, input);
            fieldWrap.appendChild(input);
            fieldWrap.appendChild(overlay);
        }
    }

    function enhanceAll(root) {
        var scope = root || document;
        if (!scope.querySelectorAll) return;
        scope.querySelectorAll('input[type="password"]').forEach(enhanceInput);
    }

    function init() {
        enhanceAll(document);

        // Observe dynamically added DOM nodes (modals, AJAX forms, etc.)
        if (typeof MutationObserver !== 'undefined' && document.body) {
            var observer = new MutationObserver(function (mutations) {
                for (var i = 0; i < mutations.length; i++) {
                    var added = mutations[i].addedNodes;
                    for (var j = 0; j < added.length; j++) {
                        var node = added[j];
                        if (!node || node.nodeType !== 1) continue;
                        if (node.id === 'lwPasswordGenBackdrop') continue;
                        if (node.tagName === 'INPUT' && node.type === 'password') {
                            enhanceInput(node);
                        } else if (node.querySelectorAll) {
                            enhanceAll(node);
                        }
                    }
                }
            });
            observer.observe(document.body, { childList: true, subtree: true });
        }
    }

    window.LimristemPasswordGenerator = {
        open: openModal,
        close: closeModal,
        generate: generatePassword,
        estimateEntropy: estimateEntropy,
        copyText: copyText,
        enhanceAll: enhanceAll
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})(window, document);
