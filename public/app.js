// @ts-check
(function () {
            'use strict';

            // ══════════════════════════════════════════════════
            // FIREBASE CONFIG — înlocuiește cu datele tale!
            // Pasul 1: Mergi la https://console.firebase.google.com
            // Pasul 2: Creează proiect → Web App → copiază config
            // Pasul 3: Activează Authentication > Google Sign-In
            // Pasul 4: Activează Firestore Database
            // ══════════════════════════════════════════════════
            var FIREBASE_CONFIG = {
                apiKey:            'INLOCUIESTE_API_KEY',
                // authDomain/projectId derivate din .firebaserc (proiect "cvsmartats"); trebuie să coincidă cu
                // frame-src din firebase.json (CSP) — confirmă în Firebase Console > Project settings.
                authDomain:        'cvsmartats.firebaseapp.com',
                projectId:         'cvsmartats',
                storageBucket:     'INLOCUIESTE.appspot.com',
                messagingSenderId: 'INLOCUIESTE_SENDER_ID',
                appId:             'INLOCUIESTE_APP_ID'
            };

            // ══════════════════════════════════════════════════
            // STRIPE LINKS — înlocuiește cu link-urile tale!
            // Pasul 1: Mergi la https://dashboard.stripe.com
            // Pasul 2: Creează Product: "CV Builder PRO" — 5 EUR/lună (Recurring)
            // Pasul 3: Creează Payment Link pentru acel produs
            // Pasul 4: La "After payment" setează redirect:
            //    https://cvsmartats.web.app/?session_id={CHECKOUT_SESSION_ID}
            // Pasul 5: Înlocuiește URL-urile de mai jos:
            // SEC-004: Payment Links au fost înlocuite cu sesiuni Checkout create pe server
            // (/api/create-checkout-session), legate de UID-ul autentificat; prețurile vin din config server.
            var CHECKOUT_SESSION_URL = '/api/create-checkout-session';
            // Stripe Billing Portal — pentru ca utilizatorii să-și gestioneze/anuleze abonamentul
            // Activează în Stripe Dashboard > Customer Portal
            var STRIPE_BILLING_PORTAL = 'https://billing.stripe.com/p/login/7sY4gCc6e7kmgaDd3t3oA00';
            // Pasul 6: Înlocuiește URL-ul Cloud Function-ului tău (vezi rezultatul comenzii firebase deploy)
            var CLOUD_FUNCTION_URL = '/api/generate-pdf';
            // SEC-001: Firebase App Check (reCAPTCHA v3) — cheia publică de site din Firebase Console > App Check.
            // Backend-ul impune App Check implicit (APP_CHECK_ENFORCE); fără cheie, cererile către /api/* primesc 401.
            var APP_CHECK_SITE_KEY = 'INLOCUIESTE_APP_CHECK_SITE_KEY';
            // ══════════════════════════════════════════════════

            // ══════════════════════════════════════════════════
            // FIREBASE INIT
            // ══════════════════════════════════════════════════
            var fbApp, fbAuth, fbDb;
            var firebaseReady = false;
            var appCheckReady = false;
            function initFirebaseSdk() {
                if (firebaseReady) return true;
                try {
                    if (typeof firebase !== 'undefined' && FIREBASE_CONFIG.apiKey !== 'INLOCUIESTE_API_KEY') {
                        fbApp  = firebase.initializeApp(FIREBASE_CONFIG);
                        fbAuth = firebase.auth();
                        fbDb   = firebase.firestore();
                        firebaseReady = true;
                        // Persistenta autentificare pe browser (inclusiv inchidere tab)
                        fbAuth.setPersistence(firebase.auth.Auth.Persistence.LOCAL);
                        if (APP_CHECK_SITE_KEY && APP_CHECK_SITE_KEY.indexOf('INLOCUIESTE') !== 0 && firebase.appCheck) {
                            firebase.appCheck().activate(new firebase.appCheck.ReCaptchaV3Provider(APP_CHECK_SITE_KEY), true);
                            appCheckReady = true;
                        }
                    }
                } catch(e) { console.warn('Firebase init error:', e); }
                return firebaseReady;
            }
            initFirebaseSdk();

            /**
             * Server PDF export refused for auth reasons (401/403: not signed in, anonymous export disabled,
             * App Check failure, revoked token). Returns the user-facing message; the caller falls back to print.
             * @param {number} status
             * @param {boolean} signedIn
             * @param {string} lang
             * @returns {string | null} null when the status is not an auth refusal
             */
            function pdfAuthFallbackMessage(status, signedIn, lang) {
                if (status !== 401 && status !== 403) return null;
                if (!signedIn) {
                    return lang === 'ro'
                        ? 'Exportul PDF de pe server necesită autentificare. Se deschide exportul nativ al browserului (Salvează ca PDF)...'
                        : 'Server PDF export requires sign-in. Opening the browser print dialog (Save as PDF)...';
                }
                return lang === 'ro'
                    ? 'Sesiunea nu a putut fi verificată pentru exportul de pe server. Se deschide exportul nativ al browserului...'
                    : 'Your session could not be verified for server export. Opening the browser print dialog...';
            }

            /**
             * SEC-001: Headers for same-origin /api/* calls — App Check token (if configured) + Firebase ID token.
             * @param {any} user
             * @param {boolean} forceRefresh
             * @returns {Promise<Record<string, string>>}
             */
            async function buildApiHeaders(user, forceRefresh) {
                var headers = { 'Content-Type': 'application/json' };
                if (appCheckReady) {
                    try {
                        var ac = await firebase.appCheck().getToken(false);
                        if (ac && ac.token) headers['X-Firebase-AppCheck'] = ac.token;
                    } catch (e) { console.warn('App Check token error:', e); }
                }
                if (firebaseReady && user) {
                    var idToken = await user.getIdToken(forceRefresh);
                    if (idToken) headers.Authorization = 'Bearer ' + idToken;
                }
                return headers;
            }
            // ══════════════════════════════════════════════════

            // ══════════════════════════════════════════════════
            // INTERNATIONALIZATION (i18n)
            // ══════════════════════════════════════════════════
            var I18N = {
                ro: {
                    tabEditor: 'Editor', tabPreview: 'Vizualizare CV',
                    appSubtitle: 'ATS Optimized | Securizat & Rapid',
                    btnSaveJSON: 'Salvare JSON', btnImport: 'Importă',
                    btnCopyText: '📋 Copiază Text', btnReset: 'Resetare', btnExportPDF: '🖨️ Exportă PDF',
                    btnAddLink: '+ Adaugă Link', btnAddExp: '+ Adaugă Experiență', btnAddProj: '+ Adaugă Proiect',
                    btnAddEdu: '+ Adaugă Educație', btnAddCert: '+ Adaugă Certificare',
                    btnAddLang: '+ Adaugă Limbă', btnAddSkill: 'Adaugă',
                    btnParseExp: '+ Experiență', btnParseProj: '+ Proiect', btnRmPhoto: 'Șterge fotografia',
                    profileLabel: 'Profil CV activ',
                    secSmart: 'Import Rapid (Smart Paste)', secJD: 'Compatibilitate Anunț Job (JD)',
                    secPersonal: 'Date Personale', secAspect: 'Aspect CV', secOrder: 'Ordine & Vizibilitate',
                    secLinks: 'Link-uri Profesionale', secExp: 'Experiență Profesională', secProj: 'Proiecte',
                    secEdu: 'Educație', secCert: 'Certificări', secLang: 'Limbi Străine', secSkills: 'Competențe',
                    lblSmartText: 'Text brut (Experiențe / Proiecte)', lblJD: 'Lipește descrierea jobului căutat (JD)',
                    lblPhoto: 'Fotografie (Max 2MB)', lblName: 'Nume Complet', lblTitle: 'Titlu Profesional',
                    lblEmail: 'Email', lblPhone: 'Telefon', lblLocation: 'Locație', lblLinkedIn: 'LinkedIn URL',
                    lblGitHub: 'GitHub URL', lblPortfolio: 'Website / Portfolio',
                    lblSummary: 'Profil Profesional', lblAccentColor: 'Culoare Accent',
                    lblColorDesc: 'Culoarea de bază din șablon', lblFont: 'Font CV',
                    lblPad: 'Margini CV', lblSize: 'Dimensiune Text', lblLH: 'Spațiere Linii', lblGap: 'Spațiere Secțiuni',
                    cvSummary: 'Profil Profesional', cvExp: 'Experiență Profesională', cvProj: 'Proiecte',
                    cvEdu: 'Educație', cvCert: 'Certificări', cvLang: 'Limbi Străine',
                    cvSkills: 'Competențe Tehnice & Soft Skills',
                    atsTitle: 'Compatibilitate Sistem ATS', atsEmptyStart: 'Completează datele din stânga pentru a analiza profilul',
                    atsKwTitle: '🔑 Densitate Cuvinte Cheie Detectate (Top 10)',
                    jdTitle: 'Analiză Comparativă cu Fișa Postului', jdScore: 'Rată potrivire:',
                    jdMissing: 'Cuvinte cheie absente din CV-ul tău:',
                    toastSaved: 'Salvat în browser',
                    watermark: 'Creat cu CV Builder Pro | cvsmartats.web.app',
                    modalResetTitle: 'Resetare date', modalResetCancel: 'Anulează', modalResetConfirm: 'Da, șterge tot',
                    modalProTitle: 'Deblochează Export PRO', modalProCancel: 'Export gratuit (cu watermark)', modalProBuy: 'Cumpără PRO 5€/lună',
                    modalOneTimeBuy: 'Cumpără (3 EUR)',
                    skipToPreview: 'Sari la previzualizarea CV-ului',
                    gdprPrivacyBtn: 'Confidențialitate GDPR',
                    privacyModalTitle: '🛡️ Confidențialitate & Drepturi GDPR',
                    privacyBody1: 'Datele introduse în CV sunt stocate local în browserul tău (localStorage) și trimise temporar către server strict în momentul în care apeși Export PDF (fără arhivare permanentă a PDF-ului).',
                    privacyBody2: 'La autentificarea opțională cu Google, prelucrăm Nume, Email și UID în Firebase exclusiv pentru gestionarea contului și facturării Stripe. Poți exporta oricând JSON sau șterge toate datele locale imediat.',
                    gdprEraseLocalBtn: 'Șterge datele locale',
                    toastLocalErased: 'Toate datele locale au fost șterse din browser.',
                    deleteAccountBtn: 'Șterge contul definitiv',
                    deleteAccountConfirm: 'Ștergi definitiv contul, creditele rămase și datele din cloud? Abonamentul activ va fi anulat. Acțiunea este ireversibilă.',
                    toastAccountDeleted: 'Contul și datele din cloud au fost șterse.',
                    toastAccountDeleteFailed: 'Ștergerea contului a eșuat. Încearcă din nou.',
                    toastLoginRequired: 'Autentifică-te pentru a accesa PRO pe orice dispozitiv! 🔐',
                    toastLoggedIn: 'Autentificat cu succes! ✅',
                    toastLoggedOut: 'Delogat cu succes.',
                    toastSubActive: 'Abonament PRO activ ✅',
                    toastSubCancelled: 'Abonamentul va expira la finalul perioadei curente.',
                    toastSubExpired: 'Abonamentul PRO a expirat. Reînnoiește pentru acces.',
                    toastLoginError: 'Eroare la autentificare. Încearcă din nou.',
                    toastProActivated: 'Abonament PRO activat! Bun venit! 🎉',
                    subInfoActive: '✅ Abonamentul tău PRO este activ și se reînnoiește automat.',
                    subInfoNone: 'Nu ai un abonament PRO activ.',
                    loginModalTitle: '🔐 Autentificare',
                    loginModalBody: 'Creează un cont gratuit sau autentifică-te pentru a accesa abonamentul PRO pe orice dispozitiv.',
                    loginGoogleBtn: 'Continuă cu Google',
                    loginDivider: 'Datele tale sunt private și securizate',
                    loginCancelBtn: 'Continuă fără cont',
                    manageSubTitle: '⚙️ Abonamentul tău PRO',
                    manageSubClose: 'Închide',
                    cancelSubBtn: 'Anulează abonamentul',
                    openBillingPortal: 'Gestionează plăți în Stripe →',
                    authNotLogged: 'Neautentificat',
                    btnLogin: 'Login',
                    btnLogout: 'Delogare',
                    btnManageSub: 'Abonament',
                    subTrialing: 'Perioadă de probă activă.',
                    toastFirebaseNotSet: 'Firebase nu este configurat încă.',
                    toastPortalNotSet: 'Stripe Customer Portal nu este configurat încă.',
                    planOnetimeLabel: 'Plată Unică', planOnetimeDesc: '1 Export fără watermark',
                    planExportLabel: '/ export', planExportDesc: 'Un singur CV, fără abonament',
                    planBadge: 'CEL MAI POPULAR', planMonthlyLabel: '/ lună', planMonthlyDesc: 'Exporturi nelimitate',
                    proFeat1: 'PDF fără watermark', proFeat2: 'Export JSON nelimitat',
                    proFeat3: 'Copiere text CV (ATS raw paste)', proFeat4: 'Suport prioritar',
                    orderHint: 'Reordonează cu butoanele ↑↓. Apasă pe ochiul 👁 pentru a ascunde secțiunea în document.',
                    smartHint: 'Detectează automat perioade, roluri, companii și skill-uri relevante.',
                    phSmartPaste: 'Ex: Software Engineer la Google (2022 - Prezent)\n- Am dezvoltat aplicații React\n- Am optimizat query-urile SQL în PostgreSQL',
                    phJD: 'Lipește aici cerințele și responsabilitățile postului pentru a verifica automat potrivirea cu CV-ul...',
                    phName: 'Ion Popescu', phTitle: 'Software Engineer', phEmail: 'ion@example.com',
                    phPhone: '+40 700 000 000', phLocation: 'București, România',
                    phLinkedIn: 'linkedin.com/in/username', phGitHub: 'github.com/username',
                    phPortfolio: 'https://portofoliu.ro', phSummary: 'Scurt rezumat al carierei tale...',
                    phSkill: 'Ex: React, Node.js, Python',
                    atsHigh: 'CV bine optimizat pentru parserul ATS ✅',
                    atsMed: 'Stadiu bun, dar necesită îmbunătățiri ⚡',
                    atsLow: 'Modificări majore recomandate ⚠️',
                    atsEmpty: 'Informații insuficiente pentru o evaluare corectă 🔍',
                    chkEmail: 'Email valid', chkPhone: 'Telefon', chkLocation: 'Locație',
                    chkName: 'Nume complet (≥2 cuvinte)', chkTitle: 'Titlu profesional',
                    chkSummary: 'Profil (≥30 caractere)', chkExp: 'Experiență înregistrată',
                    chkBullets: 'Bullets în descrieri', chkQty: 'Rezultate cuantificabile',
                    chkEdu: 'Studii completate', chkSkills: 'Competențe relevante (≥3)',
                    chkLang: 'Limbi străine cunoscute', chkCert: 'Certificări obținute',
                    chkLinkedIn: 'LinkedIn configurat', chkNoPhoto: 'Fără fotografie (ATS-friendly)',
                    chkFont: 'Font compatibil ATS', chkProj: 'Proiecte adăugate',
                    pitPhoto: 'Fotografiile atașate pot bloca parsoarele ATS rigide. Se recomandă eliminarea ei.',
                    pitEmail: 'Adresa de email lipsește sau are un format eronat.',
                    pitPhone: 'Numărul de telefon lipsește sau este incomplet.',
                    pitSummary: 'Profilul profesional este absent sau prea scurt. Adaugă un rezumat relevant.',
                    pitLinkedIn: 'Link-ul de LinkedIn lipsește. Majoritatea recrutorilor analizează profilul online.',
                    pitExpShort: ' experiență/e au o descriere mult prea sumară.',
                    pitSkills: 'Numărul de competențe listate este mic. Adaugă minimum 5-10 abilități.',
                    pitMissing: 'Secțiuni obligatorii absente: ',
                    cpSummary: 'PROFIL PROFESIONAL', cpExp: 'EXPERIENȚĂ PROFESIONALĂ', cpSkills: 'COMPETENȚE:',
                    secnSummary: 'Profil Profesional', secnExperience: 'Experiență', secnProjects: 'Proiecte',
                    secnEducation: 'Educație', secnCertifications: 'Certificări', secnLanguages: 'Limbi Străine', secnSkills: 'Competențe',
                    emptyNothing: 'Nimic adăugat încă', emptyNoLinks: 'Niciun link',
                    skillExists: 'Skill-ul "%s" există deja.', skillHint: 'Scrie o abilitate și apasă Enter.',
                    toastImportOk: 'Datele au fost importate cu succes!',
                    toastImportErr: 'Fișierul JSON importat este corupt sau invalid.',
                    toastCopied: 'CV copiat în clipboard ca text simplu! ✅',
                    toastPaid: 'Plata a fost înregistrată! Verificăm și sincronizăm statutul contului...',
                    toastStripeNotSet: 'Plata nu a putut fi inițiată. Încearcă din nou mai târziu.',
                    toastProfilCreat: ' a fost creat!', toastProfilRedenumit: 'Profil redenumit cu succes!',
                    toastProfilSters: 'Profilul selectat a fost șters.',
                    toastProfilUnic: 'Nu poți șterge unicul profil activ!',
                    toastProfilComutat: 'Profil comutat pe: ',
                    toastEdit: 'Editare secțiune: ', toastStorage: 'Spațiu insuficient în LocalStorage! Încearcă o imagine de rezoluție mai mică.',
                    toastJSONOk: 'Backup JSON descărcat cu succes! ✅',
                    toastSmartEmpty: 'Introduceți un text brut mai întâi.', toastPhotoSize: 'Fotografia depășește 2MB.',
                    toastSmartExpOk: 'Experiența a fost adăugată cu succes!', toastSmartProjOk: 'Proiectul a fost adăugat cu succes!',
                    toastNoProfileDel: 'Nu poți șterge unicul profil!', toastNewProfile: 'Numele noului profil:',
                    toastNewProfileName: 'Profil Nou', toastRenameProfile: 'Redenumește profilul:',
                    toastConfirmDel: 'Sigur dorești să ștergi profilul "%s"?',
                    modalResetBodyHTML: 'Toate datele CV-ului vor fi șterse definitiv.<br><strong>Acțiunea nu poate fi anulată.</strong><br>Recomandăm exportul unui backup JSON înainte.',
                    modalProBodyHTML: 'Versiunea <strong>gratuită</strong> exportă cu watermark discret. Cu <strong>PRO</strong> obții PDF-ul curat, fără nicio siglă sau watermark.',
                    smartParseDefaultCo: 'Companie Nespecificată', smartParseFree: 'Freelance', smartParseDefaultRole: 'Rol Nespecificat',
                    smartParseDefaultProj: 'Proiect', smartParsePresent: 'Prezent',
                    pageBreakLabel: 'Pagina %n | Limită A4',
                    moveUp: 'Mută sus', moveDown: 'Mută jos', delItem: 'Șterge', delSkill: 'Șterge ',
                    showSec: 'Arată', hideSec: 'Ascunde',
                    expYear: ' An', expYears: ' Ani',
                    langHtml: 'ro',
                    gdprText: 'Folosim stocarea locală și cookie-uri strict necesare pentru a-ți salva progresul și a permite autentificarea. Datele tale sunt private și nu le vindem terților.',
                    gdprAcceptBtn: 'Am înțeles și sunt de acord',
                    loginGdprLabel: 'Prin autentificare, ești de acord cu Termenii de Utilizare și cu prelucrarea datelor cu caracter personal (Nume, Email, poză profil) strict pentru cont și facturare.',
                    atsDisclaimer: 'ℹ️ Analiza ATS este orientativă. Sistemele companiei pot varia în funcție de parserul utilizat (Taleo, Workday, etc). Scopul acestui scor este să îți valideze prezența cuvintelor cheie și formatarea corectă.'
                },
                en: {
                    tabEditor: 'Editor', tabPreview: 'CV Preview',
                    appSubtitle: 'ATS Optimized | Secure & Fast',
                    btnSaveJSON: 'Save JSON', btnImport: 'Import',
                    btnCopyText: '📋 Copy Text', btnReset: 'Reset', btnExportPDF: '🖨️ Export PDF',
                    btnAddLink: '+ Add Link', btnAddExp: '+ Add Experience', btnAddProj: '+ Add Project',
                    btnAddEdu: '+ Add Education', btnAddCert: '+ Add Certification',
                    btnAddLang: '+ Add Language', btnAddSkill: 'Add',
                    btnParseExp: '+ Experience', btnParseProj: '+ Project', btnRmPhoto: 'Remove photo',
                    profileLabel: 'Active CV Profile',
                    secSmart: 'Quick Import (Smart Paste)', secJD: 'Job Description Compatibility',
                    secPersonal: 'Personal Details', secAspect: 'CV Appearance', secOrder: 'Order & Visibility',
                    secLinks: 'Professional Links', secExp: 'Work Experience', secProj: 'Projects',
                    secEdu: 'Education', secCert: 'Certifications', secLang: 'Languages', secSkills: 'Skills',
                    lblSmartText: 'Raw text (Experiences / Projects)', lblJD: 'Paste job description (JD)',
                    lblPhoto: 'Photo (Max 2MB)', lblName: 'Full Name', lblTitle: 'Professional Title',
                    lblEmail: 'Email', lblPhone: 'Phone', lblLocation: 'Location', lblLinkedIn: 'LinkedIn URL',
                    lblGitHub: 'GitHub URL', lblPortfolio: 'Website / Portfolio',
                    lblSummary: 'Professional Summary', lblAccentColor: 'Accent Color',
                    lblColorDesc: 'Main color of the template', lblFont: 'CV Font',
                    lblPad: 'CV Margins', lblSize: 'Text Size', lblLH: 'Line Spacing', lblGap: 'Section Spacing',
                    cvSummary: 'Professional Summary', cvExp: 'Work Experience', cvProj: 'Projects',
                    cvEdu: 'Education', cvCert: 'Certifications', cvLang: 'Languages',
                    cvSkills: 'Technical Skills & Soft Skills',
                    atsTitle: 'ATS System Compatibility', atsEmptyStart: 'Fill in the data on the left to analyze your profile',
                    atsKwTitle: '🔑 Detected Keyword Density (Top 10)',
                    jdTitle: 'Comparative Analysis with Job Description', jdScore: 'Match rate:',
                    jdMissing: 'Keywords missing from your CV:',
                    toastSaved: 'Saved in browser',
                    watermark: 'Created with CV Builder Pro | cvsmartats.web.app',
                    modalResetTitle: 'Reset Data', modalResetCancel: 'Cancel', modalResetConfirm: 'Yes, delete all',
                    modalProTitle: 'Unlock PRO Export', modalProCancel: 'Free export (with watermark)', modalProBuy: 'Get PRO €5/mo',
                    modalOneTimeBuy: 'Buy (3 EUR)',
                    skipToPreview: 'Skip to CV preview',
                    gdprPrivacyBtn: 'GDPR Privacy',
                    privacyModalTitle: '🛡️ Privacy & GDPR Rights',
                    privacyBody1: 'Your CV data is stored locally in your browser (localStorage) and sent temporarily to our PDF server only when you click Export PDF (no permanent PDF storage).',
                    privacyBody2: 'If you optionally sign in with Google, we process Name, Email and UID in Firebase strictly for account and Stripe billing management. You can export JSON or erase all local data anytime.',
                    gdprEraseLocalBtn: 'Erase local data',
                    toastLocalErased: 'All local CV data has been erased from this browser.',
                    deleteAccountBtn: 'Delete account permanently',
                    deleteAccountConfirm: 'Permanently delete your account, remaining credits and cloud data? Any active subscription will be cancelled. This cannot be undone.',
                    toastAccountDeleted: 'Your account and cloud data have been deleted.',
                    toastAccountDeleteFailed: 'Account deletion failed. Please try again.',
                    toastLoginRequired: 'Sign in to access PRO on any device! 🔐',
                    toastLoggedIn: 'Signed in successfully! ✅',
                    toastLoggedOut: 'Signed out.',
                    toastSubActive: 'PRO subscription active ✅',
                    toastSubCancelled: 'Subscription will expire at end of current period.',
                    toastSubExpired: 'PRO subscription expired. Renew to restore access.',
                    toastLoginError: 'Sign-in error. Please try again.',
                    toastProActivated: 'PRO subscription activated! Welcome! 🎉',
                    subInfoActive: '✅ Your PRO subscription is active and renews automatically.',
                    subInfoNone: 'You have no active PRO subscription.',
                    loginModalTitle: '🔐 Sign In',
                    loginModalBody: 'Create a free account or sign in to access your PRO subscription on any device.',
                    loginGoogleBtn: 'Continue with Google',
                    loginDivider: 'Your data is private and secure',
                    loginCancelBtn: 'Continue without account',
                    manageSubTitle: '⚙️ Your PRO Subscription',
                    manageSubClose: 'Close',
                    cancelSubBtn: 'Cancel subscription',
                    openBillingPortal: 'Manage payments in Stripe →',
                    authNotLogged: 'Not signed in',
                    btnLogin: 'Login',
                    btnLogout: 'Sign out',
                    btnManageSub: 'Subscription',
                    subTrialing: 'Active trial period.',
                    toastFirebaseNotSet: 'Firebase is not configured yet.',
                    toastPortalNotSet: 'Stripe Customer Portal is not configured yet.',
                    planOnetimeLabel: 'One-Time Payment', planOnetimeDesc: '1 Watermark-free export',
                    planExportLabel: '/ export', planExportDesc: 'Single CV, no subscription',
                    planBadge: 'MOST POPULAR', planMonthlyLabel: '/ month', planMonthlyDesc: 'Unlimited exports',
                    proFeat1: 'PDF without watermark', proFeat2: 'Unlimited JSON export',
                    proFeat3: 'Copy CV text (ATS raw paste)', proFeat4: 'Priority support',
                    orderHint: 'Reorder with ↑↓ buttons. Click the eye 👁 to hide a section in the document.',
                    smartHint: 'Automatically detects dates, roles, companies and relevant skills.',
                    phSmartPaste: 'Ex: Software Engineer at Google (2022 - Present)\n- Built React features\n- Optimized PostgreSQL queries',
                    phJD: 'Paste job requirements and responsibilities here to auto-check match with your CV...',
                    phName: 'John Smith', phTitle: 'Software Engineer', phEmail: 'john@example.com',
                    phPhone: '+44 700 000 000', phLocation: 'London, UK',
                    phLinkedIn: 'linkedin.com/in/username', phGitHub: 'github.com/username',
                    phPortfolio: 'https://portfolio.com', phSummary: 'Brief career summary...',
                    phSkill: 'Ex: React, Node.js, Python',
                    atsHigh: 'CV well optimized for ATS parsers ✅',
                    atsMed: 'Good progress, but improvements needed ⚡',
                    atsLow: 'Major changes recommended ⚠️',
                    atsEmpty: 'Insufficient data for a proper evaluation 🔍',
                    chkEmail: 'Valid email', chkPhone: 'Phone number', chkLocation: 'Location',
                    chkName: 'Full name (≥2 words)', chkTitle: 'Professional title',
                    chkSummary: 'Summary (≥30 chars)', chkExp: 'Work experience added',
                    chkBullets: 'Bullet points in descriptions', chkQty: 'Quantified results (%, numbers)',
                    chkEdu: 'Education completed', chkSkills: 'Relevant skills (≥3)',
                    chkLang: 'Foreign languages', chkCert: 'Certifications',
                    chkLinkedIn: 'LinkedIn configured', chkNoPhoto: 'No photo (ATS-friendly)',
                    chkFont: 'ATS-compatible font', chkProj: 'Projects added',
                    pitPhoto: 'Attached photos may block strict ATS parsers. Consider removing it.',
                    pitEmail: 'Email address is missing or has an incorrect format.',
                    pitPhone: 'Phone number is missing or incomplete.',
                    pitSummary: 'Professional summary is missing or too short. Add a relevant summary.',
                    pitLinkedIn: 'LinkedIn link is missing. Most recruiters check your online profile.',
                    pitExpShort: ' experience(s) have a description that is too brief.',
                    pitSkills: 'Too few skills listed. Add at least 5-10 relevant skills.',
                    pitMissing: 'Required sections missing: ',
                    cpSummary: 'PROFESSIONAL SUMMARY', cpExp: 'WORK EXPERIENCE', cpSkills: 'SKILLS:',
                    secnSummary: 'Summary', secnExperience: 'Experience', secnProjects: 'Projects',
                    secnEducation: 'Education', secnCertifications: 'Certifications', secnLanguages: 'Languages', secnSkills: 'Skills',
                    emptyNothing: 'Nothing added yet', emptyNoLinks: 'No links',
                    skillExists: 'Skill "%s" already exists.', skillHint: 'Type a skill and press Enter.',
                    toastImportOk: 'Data imported successfully!',
                    toastImportErr: 'The JSON file is corrupted or invalid.',
                    toastCopied: 'CV copied to clipboard as plain text! ✅',
                    toastPaid: 'Payment recorded! Verifying and syncing your account status...',
                    toastStripeNotSet: 'Payment could not be started. Please try again later.',
                    toastProfilCreat: ' has been created!', toastProfilRedenumit: 'Profile renamed successfully!',
                    toastProfilSters: 'Selected profile deleted.',
                    toastProfilUnic: 'You cannot delete the only active profile!',
                    toastProfilComutat: 'Switched to profile: ',
                    toastEdit: 'Editing section: ', toastStorage: 'LocalStorage full! Try a smaller image.',
                    toastJSONOk: 'JSON backup downloaded successfully! ✅',
                    toastSmartEmpty: 'Please enter some raw text first.', toastPhotoSize: 'Photo exceeds 2MB.',
                    toastSmartExpOk: 'Experience added successfully!', toastSmartProjOk: 'Project added successfully!',
                    toastNoProfileDel: 'Cannot delete the only profile!', toastNewProfile: 'New profile name:',
                    toastNewProfileName: 'New Profile', toastRenameProfile: 'Rename profile:',
                    toastConfirmDel: 'Are you sure you want to delete profile "%s"?',
                    modalResetBodyHTML: 'All CV data will be permanently deleted.<br><strong>This action cannot be undone.</strong><br>We recommend exporting a JSON backup first.',
                    modalProBodyHTML: 'The <strong>free</strong> version exports with a subtle watermark. With <strong>PRO</strong> you get a clean PDF, with no watermark.',
                    smartParseDefaultCo: 'Unknown Company', smartParseFree: 'Freelance', smartParseDefaultRole: 'Unspecified Role',
                    smartParseDefaultProj: 'Project', smartParsePresent: 'Present',
                    pageBreakLabel: 'Page %n | A4 Limit',
                    moveUp: 'Move up', moveDown: 'Move down', delItem: 'Delete', delSkill: 'Remove ',
                    showSec: 'Show', hideSec: 'Hide',
                    expYear: ' Year', expYears: ' Years',
                    langHtml: 'en',
                    gdprText: 'We use local storage and secure cookies to save your progress and enable authentication. Your data is private and never sold to third parties.',
                    gdprAcceptBtn: 'I understand and agree',
                    loginGdprLabel: 'By signing in, you agree to the Terms of Service and data processing (Name, Email, Profile Picture) strictly for account management and billing.',
                    atsDisclaimer: 'ℹ️ ATS Analysis is indicative. Company systems may vary depending on the parser used. The goal of this score is to validate keywords and basic formatting.'
                }
            };

            var currentLang = localStorage.getItem('cvpro_lang') || 'ro';

            function t(key) {
                return (I18N[currentLang] && I18N[currentLang][key] !== undefined) ? I18N[currentLang][key] : (I18N.ro[key] || key);
            }

            function applyLang(lang) {
                currentLang = lang;
                localStorage.setItem('cvpro_lang', lang);
                document.documentElement.lang = t('langHtml');

                // Update all data-i18n text elements
                document.querySelectorAll('[data-i18n]').forEach(function(el) {
                    var key = el.getAttribute('data-i18n');
                    var val = t(key);
                    if (val !== undefined) el.textContent = val;
                });

                // Update all placeholder elements
                document.querySelectorAll('[data-i18n-ph]').forEach(function(el) {
                    var key = el.getAttribute('data-i18n-ph');
                    var val = t(key);
                    if (val !== undefined) el.placeholder = val;
                });

                // Update all title elements
                document.querySelectorAll('[data-i18n-title]').forEach(function(el) {
                    var key = el.getAttribute('data-i18n-title');
                    var val = t(key);
                    if (val !== undefined) el.title = val;
                });

                // Language toggle button
                var btn = document.getElementById('langToggle');
                if (btn) btn.textContent = lang === 'ro' ? '🇬🇧 EN' : '🇷🇴 RO';

                // Reset modal body (has HTML)
                var rmb = document.getElementById('resetModalBody');
                if (rmb) setSafeContent(rmb, t('modalResetBodyHTML'));

                // PRO modal body (has HTML)
                var pmb = document.getElementById('proModalBody');
                if (pmb) setSafeContent(pmb, t('modalProBodyHTML'));

                // Watermark
                var wm = document.getElementById('cvWatermark');
                if (wm && !App.isPro) wm.textContent = t('watermark');

                // summCtr - update only if empty/default
                var sc = document.getElementById('summCtr');
                if (sc && App.s) App.updSummCtr();
            }

            var LSK='cvpro_v4', LSAC='cvpro_v4_ac', LSTB='cvpro_v4_tab', LSPROF='cvpro_v4_prof';

            var PATHS={
                up:'M10 3a1 1 0 01.707.293l5 5a1 1 0 01-1.414 1.414L11 6.414V17a1 1 0 11-2 0V6.414L5.707 9.707a1 1 0 01-1.414-1.414l5-5A1 1 0 0110 3z',
                down:'M10 17a1 1 0 01-.707-.293l-5-5a1 1 0 011.414-1.414L9 13.586V3a1 1 0 112 0v10.586l3.293-3.293a1 1 0 111.414 1.414l-5 5A1 1 0 0110 17z',
                del:'M4.293 4.293a1 1 0 011.414 0L10 8.586l4.293-4.293a1 1 0 111.414 1.414L11.414 10l4.293 4.293a1 1 0 01-1.414 1.414L10 11.414l-4.293 4.293a1 1 0 01-1.414-1.414L8.586 10 4.293 5.707a1 1 0 010-1.414z',
                email:'M2.003 5.884L10 9.882l7.997-3.998A2 2 0 0016 4H4a2 2 0 00-1.997 1.884z M18 8.118l-8 4-8-4V14a2 2 0 002 2h12a2 2 0 002-2V8.118z',
                phone:'M2 3a1 1 0 011-1h2.153a1 1 0 01.986.836l.74 4.435a1 1 0 01-.54 1.06l-1.548.773a11.037 11.037 0 006.105 6.105l.774-1.548a1 1 0 011.059-.54l4.435.74a1 1 0 01.836.986V17a1 1 0 01-1 1h-2C7.82 18 2 12.18 2 5V3z',
                location:'M5.05 4.05a7 7 0 119.9 9.9L10 18.9l-4.95-4.95a7 7 0 010-9.9zM10 11a2 2 0 100-4 2 2 0 000 4z',
                link:'M12.586 4.586a2 2 0 112.828 2.828l-3 3a2 2 0 01-2.828 0 1 1 0 00-1.414 1.414 4 4 0 005.656 0l3-3a4 4 0 00-5.656-5.656l-1.5 1.5a1 1 0 101.414 1.414l1.5-1.5zm-5 5a2 2 0 012.828 0 1 1 0 101.414-1.414 4 4 0 00-5.656 0l-3 3a4 4 0 105.656 5.656l1.5-1.5a1 1 0 10-1.414-1.414l-1.5 1.5a2 2 0 11-2.828-2.828l3-3z'
            };

            var T={};
            function deb(k,fn,ms){clearTimeout(T[k]);T[k]=setTimeout(fn,ms||300);}
            var svgC={};
            function ico(name){if(!svgC[name]){var s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('viewBox','0 0 20 20');s.setAttribute('aria-hidden','true');var p=document.createElementNS('http://www.w3.org/2000/svg','path');p.setAttribute('fill-rule','evenodd');p.setAttribute('clip-rule','evenodd');p.setAttribute('d',PATHS[name]||'');s.appendChild(p);svgC[name]=s;}return svgC[name].cloneNode(true);}

            function def(){return{color:'#3b82f6',photo:'',name:'',title:'',email:'',phone:'',location:'',linkedin:'',github:'',portfolio:'',summary:'',links:[],experiences:[],projects:[],educations:[],certifications:[],languages:[],skills:[],font:"'Inter', sans-serif",padding:20,size:14,lh:1.6,gap:24,order:['summary','experience','projects','education','certifications','languages','skills'],hidden:[],jd:''};}

            function norm(d){
                var b = def();
                if (!d || typeof d !== 'object' || Array.isArray(d)) return b;
                var allowedFonts = ["'Inter', sans-serif", "'Roboto', sans-serif", "'Lora', serif", 'Georgia, serif'];
                var s = def();
                ['name','title','email','phone','location','linkedin','github','portfolio','summary','jd'].forEach(function(k){
                    if (typeof d[k] === 'string') s[k] = d[k].slice(0, 8000);
                });
                if (typeof d.color === 'string' && /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/.test(d.color.trim())) s.color = d.color.trim();
                if (typeof d.font === 'string' && allowedFonts.includes(d.font.trim())) s.font = d.font.trim();
                var clamp = function(v, min, max, fb){ var n = Number(v); return Number.isFinite(n) && n >= min && n <= max ? n : fb; };
                s.padding = clamp(d.padding, 5, 40, b.padding);
                s.size = clamp(d.size, 11, 18, b.size);
                s.lh = clamp(d.lh, 1.2, 2.2, b.lh);
                s.gap = clamp(d.gap, 10, 40, b.gap);
                if (typeof d.photo === 'string' && /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(d.photo.trim()) && d.photo.length <= 2621440) {
                    s.photo = d.photo.trim();
                }
                ['links','experiences','projects','educations','certifications','languages','skills','order','hidden'].forEach(function(k){
                    s[k] = Array.isArray(d[k]) ? d[k] : b[k];
                });
                s.order = s.order.filter(function(k){ return typeof k === 'string' && b.order.includes(k); });
                b.order.forEach(function(k){ if (!s.order.includes(k)) s.order.push(k); });
                s.hidden = s.hidden.filter(function(k){ return typeof k === 'string' && b.order.includes(k); });
                var mapPlainList = function(arr, fields, defaults){
                    return arr.slice(0, 40).filter(function(x){ return x && typeof x === 'object' && !Array.isArray(x); }).map(function(x){
                        var out = Object.assign({}, defaults || {});
                        fields.forEach(function(f){ if (typeof x[f] === 'string') out[f] = x[f].slice(0, 4000); else if (out[f] === undefined) out[f] = ''; });
                        return out;
                    });
                };
                s.links = mapPlainList(s.links, ['label','url'], {label:'', url:''});
                s.experiences = mapPlainList(s.experiences, ['company','role','period','desc'], {company:'', role:'', period:'', desc:''});
                s.projects = mapPlainList(s.projects, ['name','tech','url','period','desc'], {name:'', tech:'', url:'', period:'', desc:''});
                s.educations = mapPlainList(s.educations, ['institution','degree','period'], {institution:'', degree:'', period:''});
                s.certifications = mapPlainList(s.certifications, ['name','issuer','period'], {name:'', issuer:'', period:''});
                s.languages = mapPlainList(s.languages, ['name','level'], {name:'', level:''});
                s.skills = s.skills.slice(0, 60).filter(function(sk){ return typeof sk === 'string' && sk.trim(); }).map(function(sk){ return sk.trim().slice(0, 80); });
                return s;
            }

            var $=function(id){return document.getElementById(id);};
            function el(t,c,tx){var e=document.createElement(t);if(c)e.className=c;if(tx)e.textContent=tx;return e;}
            function setSafeContent(elem, str) {
                if (!elem) return;
                elem.replaceChildren();
                if (!str) return;
                if (typeof str !== 'string' || !str.includes('<')) {
                    elem.textContent = str;
                    return;
                }
                if (typeof DOMPurify === 'undefined') {
                    elem.textContent = str.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
                    return;
                }
                var cleanFragment = DOMPurify.sanitize(str, {
                    ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'u', 'br', 'p', 'ul', 'li', 'span', 'code'],
                    ALLOWED_ATTR: ['class'],
                    RETURN_DOM_FRAGMENT: true
                });
                elem.appendChild(cleanFragment);
            }
            function esc(s){
                if (!s) return '';
                if (typeof DOMPurify === 'undefined') return String(s);
                return DOMPurify.sanitize(s + '', { ALLOWED_TAGS: [], ALLOWED_ATTR: [] });
            }
            function safeUrl(u){
                if (!u || typeof u !== 'string') return '';
                var t = u.replace(/[\u0000-\u001f\u007f]+/g, '').trim();
                if (!t || t.startsWith('//')) return '#';
                var hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(t);
                var candidate = hasScheme ? t : 'https://' + t;
                try {
                    var parsed = new URL(candidate);
                    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '#';
                    if (parsed.username || parsed.password) return '#';
                    return parsed.href;
                } catch (_) {
                    return '#';
                }
            }
            function validEmail(e){return/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e||'');}
            function resize(e){e.style.setProperty('--ta-height','auto');e.style.setProperty('--ta-height',e.scrollHeight+'px');}
            function parseDesc(txt){
                if(!txt)return'';
                var sanitized = typeof DOMPurify !== 'undefined'
                    ? DOMPurify.sanitize(txt, { ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'u', 'br'], ALLOWED_ATTR: [] })
                    : txt.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
                var lines=sanitized.split('\n');var html='',inL=false;
                lines.forEach(function(l){var t=l.trim();if(!t){if(inL){html+='</ul>';inL=false;}return;}var m=t.match(/^[-*]\s+(.*)/);if(m){if(!inL){html+='<ul>';inL=true;}html+='<li>'+m[1]+'</li>';}else{if(inL){html+='</ul>';inL=false;}html+='<p class="cv-desc-p">'+t+'</p>';}});
                if(inL)html+='</ul>';return html;
            }

            var App={
                s:def(),_st:null,isPro:false,selectedPlan:'monthly',
                profiles:{activeId:'default',list:{default:{name:'Profil Implicit',state:null}}},
                currentUser: null,
                subStatus: null, // 'active' | 'cancelled' | null
                _unsubAuth: null,

                init:function(){
                    var gf=$('gfonts');if(gf)gf.media='all';
                    this.loadProfiles();
                    this.bindAccordions();
                    this.bindTabs();
                    this.bindModals();
                    this.bindToolbar();
                    this.bindSidebar();
                    this.bindKeys();
                    this.setupClickToEdit();
                    this.initFirebaseAuth();
                    
                    // GDPR Banner Logic
                    if (!localStorage.getItem('cvpro_gdpr')) {
                        var banner = $('gdprBanner');
                        if (banner) banner.classList.remove('hidden');
                    }
                    var gdprBtn = $('gdprAccept');
                    if (gdprBtn) {
                        gdprBtn.addEventListener('click', function() {
                            localStorage.setItem('cvpro_gdpr', '1');
                            $('gdprBanner').classList.add('hidden');
                        });
                    }

                    // Language
                    applyLang(currentLang);
                    var self=this;
                    document.getElementById('langToggle').addEventListener('click',function(){
                        self.setLang(currentLang==='ro'?'en':'ro');
                    });
                    this.renderUI();
                    this.renderCV();
                },

                setLang:function(lang){
                    applyLang(lang);
                    this.fullRender();
                },

                // ─── FIREBASE AUTH ───────────────────────────────────
                _firebaseAuthBound: false,
                initFirebaseAuth: function() {
                    var self = this;
                    try { localStorage.removeItem('cvpro_pro'); } catch (_) {}
                    if (!firebaseReady) {
                        self.isPro = false;
                        self.hasSubscription = false;
                        self.subStatus = null;
                        self.exportCredits = 0;
                        self.updateProUI();
                        self.updateAuthUI();
                        self.checkStripeReturn();
                        return;
                    }
                    if (self._firebaseAuthBound) return;
                    self._firebaseAuthBound = true;
                    // Listen for auth state changes (fires immediately with current user)
                    fbAuth.onAuthStateChanged(function(user) {
                        self.currentUser = user;
                        if (user) {
                            self.checkProStatusCloud(function() {
                                self.updateAuthUI();
                                self.updateProUI();
                                self.checkStripeReturn();
                            });
                        } else {
                            self.isPro = false;
                            self.hasSubscription = false;
                            self.subStatus = null;
                            self.exportCredits = 0;
                            self.updateAuthUI();
                            self.updateProUI();
                            self.checkStripeReturn();
                        }
                    });
                },

                checkProStatusCloud: function(cb) {
                    const self = this;
                    if (!firebaseReady || !self.currentUser) {
                        self.isPro = false;
                        self.hasSubscription = false;
                        self.subStatus = null;
                        self.exportCredits = 0;
                        if (cb) cb();
                        return;
                    }

                    fbDb.collection('users').doc(self.currentUser.uid).get()
                        .then((doc) => {
                            if (doc.exists) {
                                const data = doc.data() || {};
                                const credits = typeof data.exportCredits === 'number' && data.exportCredits > 0 ? data.exportCredits : 0;
                                const hasSub = data.isPro === true;
                                self.hasSubscription = hasSub;
                                self.exportCredits = credits;
                                self.isPro = hasSub || credits > 0;
                                self.subStatus = data.status || (hasSub ? 'active' : null);
                            } else {
                                self.isPro = false;
                                self.hasSubscription = false;
                                self.subStatus = null;
                                self.exportCredits = 0;
                            }
                            if (cb) cb();
                        })
                        .catch((err) => {
                            console.warn('Firestore read error:', err);
                            self.isPro = false;
                            self.hasSubscription = false;
                            self.subStatus = null;
                            self.exportCredits = 0;
                            if (cb) cb();
                        });
                },

                updateAuthUI: function() {
                    var user = this.currentUser;
                    var loggedOut = $('authLoggedOut'), loggedIn = $('authLoggedIn');
                    var loginBtn = $('loginOpenBtn'), logoutBtn = $('logoutBtn'), manageBtn = $('manageSubBtn');
                    var avatar = $('authAvatar'), emailSpan = $('authEmailSpan'), proChip = $('authProChip');

                    var delBtn = $('deleteAccountBtn');
                    if (delBtn) {
                        if (user) delBtn.classList.remove('hidden');
                        else delBtn.classList.add('hidden');
                    }
                    if (user) {
                        if (loggedOut) loggedOut.classList.add('hidden');
                        if (loggedIn) loggedIn.classList.remove('hidden');
                        if (loginBtn) loginBtn.classList.add('hidden');
                        if (logoutBtn) logoutBtn.classList.remove('hidden');
                        if (manageBtn) {
                            if (this.isPro) manageBtn.classList.remove('hidden');
                            else manageBtn.classList.add('hidden');
                        }
                        if (avatar) {
                            avatar.replaceChildren();
                            var safeAvatarUrl = user.photoURL && /^https:\/\//i.test(user.photoURL) ? safeUrl(user.photoURL) : '';
                            if (safeAvatarUrl && safeAvatarUrl !== '#') {
                                var img = document.createElement('img');
                                img.src = safeAvatarUrl;
                                img.alt = 'User Avatar';
                                img.className = 'user-avatar-img';
                                img.referrerPolicy = 'no-referrer';
                                avatar.appendChild(img);
                            } else {
                                avatar.textContent = (user.displayName || user.email || '?').charAt(0).toUpperCase();
                            }
                        }
                        if (emailSpan) emailSpan.textContent = user.displayName || user.email || '';
                        if (proChip) {
                            if (this.isPro) proChip.classList.remove('hidden');
                            else proChip.classList.add('hidden');
                        }
                    } else {
                        if (loggedOut) loggedOut.classList.remove('hidden');
                        if (loggedIn) loggedIn.classList.add('hidden');
                        if (loginBtn) loginBtn.classList.remove('hidden');
                        if (logoutBtn) logoutBtn.classList.add('hidden');
                        if (manageBtn) manageBtn.classList.add('hidden');
                    }
                },

                loginWithGoogle: function() {
                    if (!firebaseReady) {
                        this.toast(t('toastFirebaseNotSet'), 'error');
                        return;
                    }
                    var gdprCheck = $('loginGdprCheck');
                    if (gdprCheck && !gdprCheck.checked) {
                        this.toast(currentLang === 'ro' ? 'Te rugăm să accepți Termenii și Prelucrarea Datelor pentru a continua.' : 'Please accept the Terms & Data Processing to continue.', 'warning');
                        return;
                    }
                    
                    var self = this;
                    var provider = new firebase.auth.GoogleAuthProvider();
                    fbAuth.signInWithPopup(provider)
                        .then(function(result) {
                            $('loginModal').classList.remove('open');
                            self.toast(t('toastLoggedIn'), 'success');
                        })
                        .catch(function(err) {
                            console.error('Login error:', err);
                            self.toast(t('toastLoginError'), 'error');
                        });
                },

                logout: function() {
                    if (!firebaseReady) return;
                    var self = this;
                    fbAuth.signOut().then(function() {
                        self.isPro = false;
                        self.hasSubscription = false;
                        self.subStatus = null;
                        self.exportCredits = 0;
                        try { localStorage.removeItem('cvpro_pro'); } catch (_) {}
                        self.updateProUI();
                        self.updateAuthUI();
                        self.toast(t('toastLoggedOut'), 'info');
                    });
                },

                // SEC-006: ștergere cont pe server (Admin SDK) după reautentificare recentă
                deleteAccount: async function() {
                    var self = this;
                    if (!firebaseReady || !self.currentUser) return;
                    if (!window.confirm(t('deleteAccountConfirm'))) return;
                    var btn = $('deleteAccountBtn');
                    if (btn) btn.disabled = true;
                    try {
                        await self.currentUser.reauthenticateWithPopup(new firebase.auth.GoogleAuthProvider());
                        var headers = await buildApiHeaders(self.currentUser, true);
                        var resp = await fetch('/api/delete-account', {
                            method: 'POST',
                            signal: AbortSignal.timeout(30000),
                            headers: headers,
                            body: '{}'
                        });
                        if (!resp.ok) {
                            var detail = '';
                            try { var p = await resp.json(); detail = p.detail || ''; } catch (_) {}
                            self.toast(detail || t('toastAccountDeleteFailed'), 'error');
                            return;
                        }
                        try { await fbAuth.signOut(); } catch (_) {}
                        [LSK, LSAC, LSPROF, 'cvpro_pro', 'cvpro_gdpr'].forEach(function(k) { localStorage.removeItem(k); });
                        sessionStorage.clear();
                        self.toast(t('toastAccountDeleted'), 'success');
                        setTimeout(function() { location.reload(); }, 900);
                    } catch (e) {
                        console.error('Delete account error:', e);
                        self.toast(t('toastAccountDeleteFailed'), 'error');
                    } finally {
                        if (btn) btn.disabled = false;
                    }
                },

                openManageSub: function() {
                    var modal = $('manageSubModal');
                    var info = $('manageSubInfo');
                    var cancelBtn = $('cancelSubBtn');
                    var activeStatuses = ['active', 'trialing'];
                    var isActive = this.isPro && activeStatuses.indexOf(this.subStatus) > -1;

                    if (info) {
                        info.replaceChildren();
                        var p1 = el('p', isActive ? 'sub-info--active' : 'sub-info--none', isActive ? t('subInfoActive') : t('subInfoNone'));
                        info.appendChild(p1);
                        if (isActive && this.subStatus === 'trialing') {
                            var p2 = el('p', 'sub-info--trialing', t('subTrialing'));
                            info.appendChild(p2);
                        }
                    }
                    if (cancelBtn) cancelBtn.classList.add('hidden'); // Gestionat prin Stripe portal
                    if (modal) modal.classList.add('open');
                },

                checkProStatus:function(){
                    // [CVB-SEC-003] Starea PRO este validata exclusiv prin Firebase Auth + Firestore
                    if (!firebaseReady || !this.currentUser) {
                        this.isPro = false;
                        this.updateProUI();
                    }
                },

                checkUserLimits:function(_uid){
                    var self = this;
                    this.checkProStatusCloud(function() {
                        self.updateProUI();
                        self.updateAuthUI();
                    });
                },

                updateProUI:function(){
                    var badge=$('proStatusBadge'),wm=$('cvWatermark');
                    if(this.isPro){
                        if(badge) badge.classList.remove('hidden');
                        if(wm) wm.classList.add('hidden');
                    } else {
                        if(badge) badge.classList.add('hidden');
                        if(wm) wm.classList.remove('hidden');
                    }
                    // Actualizează și chip-ul din auth bar
                    var chip = $('authProChip');
                    if (chip) {
                        if (this.isPro) chip.classList.remove('hidden');
                        else chip.classList.add('hidden');
                    }
                    var manageBtn = $('manageSubBtn');
                    if (manageBtn) {
                        if (this.isPro && this.currentUser) manageBtn.classList.remove('hidden');
                        else manageBtn.classList.add('hidden');
                    }
                },

                checkStripeReturn:function(){
                    var params=new URLSearchParams(window.location.search);
                    if(params.has('session_id')){
                        // [CVB-SEC-003] Nu setam niciodata isPro = true direct din query string pe client!
                        // Curatam URL-ul si sincronizam starea validata de server din Firestore.
                        var self = this;
                        window.history.replaceState({},'',window.location.pathname);
                        self.toast(t('toastPaid'),'info');
                        if (firebaseReady && self.currentUser) {
                            setTimeout(function() {
                                self.checkProStatusCloud(function() {
                                    self.updateProUI();
                                    self.updateAuthUI();
                                    if (self.isPro) {
                                        self.toast(t('toastProActivated'), 'success');
                                    } else {
                                        setTimeout(function() {
                                            self.checkProStatusCloud(function() {
                                                self.updateProUI();
                                                self.updateAuthUI();
                                                if (self.isPro) self.toast(t('toastProActivated'), 'success');
                                            });
                                        }, 3000);
                                    }
                                });
                            }, 1500);
                        }
                    }
                },

                toast:function(msg,type){
                    var box=$('toastBox'),icons={success:'✅',error:'❌',warning:'⚠️',info:'ℹ️'};
                    type=type||'info';
                    var toast=el('div','toast '+type);
                    var iconSpan = el('span', 'toast__i', icons[type]||icons.info);
                    var msgSpan = el('span', 'toast__m', msg);
                    toast.append(iconSpan, msgSpan);
                    box.appendChild(toast);
                    var dismiss=function(){toast.classList.add('out');setTimeout(function(){if(toast.parentNode)toast.remove();},280);};
                    setTimeout(dismiss,3800);toast.addEventListener('click',dismiss,{once:true});
                },

                flashSave:function(){var i=$('saveInd');if(!i)return;i.classList.add('on');clearTimeout(this._st);this._st=setTimeout(function(){i.classList.remove('on');},2000);},

                bindAccordions:function(){
                    var saved={};
                    try { saved=JSON.parse(localStorage.getItem(LSAC)||'{}'); } catch(_) { saved={}; }
                    document.querySelectorAll('.sec[data-id]').forEach(function(sec){
                        var id=sec.dataset.id;
                        if(saved[id]!==undefined)sec.classList.toggle('open',!!saved[id]);
                        var hd=sec.querySelector('.sec__hd');
                        if(hd) {
                            hd.setAttribute('aria-expanded', sec.classList.contains('open') ? 'true' : 'false');
                            hd.addEventListener('click',function(){
                                sec.classList.toggle('open');
                                var isOpen=sec.classList.contains('open');
                                hd.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
                                var st={};
                                try { st=JSON.parse(localStorage.getItem(LSAC)||'{}'); } catch(_) { st={}; }
                                st[id]=isOpen;
                                localStorage.setItem(LSAC,JSON.stringify(st));
                            });
                        }
                    });
                },

                bindTabs:function(){
                    var self=this;
                    var saved=sessionStorage.getItem(LSTB)||'editor';
                    this.setTab(saved,false);
                    document.querySelectorAll('.tab-btn').forEach(function(b){b.addEventListener('click',function(){self.setTab(b.dataset.tab);});});
                },

                setTab:function(tab,save){
                    document.documentElement.className='tab-'+tab;
                    document.querySelectorAll('.tab-btn').forEach(function(b){var a=b.dataset.tab===tab;b.classList.toggle('active',a);b.setAttribute('aria-pressed',a);});
                    if(save!==false)sessionStorage.setItem(LSTB,tab);
                },

                bindModals:function(){
                    var self=this;
                    var lastFocusedEl = null;
                    function openModal(modal) {
                        if (!modal) return;
                        lastFocusedEl = document.activeElement;
                        modal.classList.add('open');
                        var firstBtn = modal.querySelector('button, input, [tabindex]');
                        if (firstBtn) firstBtn.focus();
                    }
                    function closeModal(modal) {
                        if (!modal) return;
                        modal.classList.remove('open');
                        if (lastFocusedEl && typeof lastFocusedEl.focus === 'function') {
                            lastFocusedEl.focus();
                            lastFocusedEl = null;
                        }
                    }

                    // ── Reset Modal ────────────────────────────────────
                    var rm=$('resetModal');
                    $('clearBtn').addEventListener('click',function(){openModal(rm);});
                    $('resetCancel').addEventListener('click',function(){closeModal(rm);});
                    $('resetConfirm').addEventListener('click',function(){
                        [LSK,LSAC,LSPROF,'cvpro_pro','cvpro_gdpr'].forEach(function(k){localStorage.removeItem(k);});
                        sessionStorage.clear();
                        location.reload();
                    });
                    rm.addEventListener('click',function(e){if(e.target===rm)closeModal(rm);});

                    // ── PRO Modal ──────────────────────────────────────
                    var pm=$('proModal');
                    var planOneTime=$('planOneTime'), planMonthly=$('planMonthly');
                    self.selectedPlan = 'monthly';
                    
                    if(planOneTime && planMonthly) {
                        planOneTime.addEventListener('click', function(){
                            self.selectedPlan = 'onetime';
                            planOneTime.classList.add('pro-plan--selected');
                            planOneTime.setAttribute('aria-checked', 'true');
                            planMonthly.classList.remove('pro-plan--selected');
                            planMonthly.setAttribute('aria-checked', 'false');
                            $('proPayBtn').textContent = t('modalOneTimeBuy');
                        });
                        planMonthly.addEventListener('click', function(){
                            self.selectedPlan = 'monthly';
                            planMonthly.classList.add('pro-plan--selected');
                            planMonthly.setAttribute('aria-checked', 'true');
                            planOneTime.classList.remove('pro-plan--selected');
                            planOneTime.setAttribute('aria-checked', 'false');
                            $('proPayBtn').textContent = t('modalProBuy');
                        });
                    }

                    $('proCancel').addEventListener('click',function(){
                        closeModal(pm);
                        self.generateSecurePDF();
                    });
                    $('proPayBtn').addEventListener('click',function(){
                        // Fail-closed: fără Firebase configurat și cont autentificat, plata nu poate fi legată de UID
                        if (!firebaseReady) {
                            self.toast(t('toastFirebaseNotSet'), 'error');
                            return;
                        }
                        if (!self.currentUser) {
                            closeModal(pm);
                            openModal($('loginModal'));
                            return;
                        }
                        // SEC-004: sesiunea Checkout este creată pe server; clientul trimite doar planul ales.
                        var payBtn = $('proPayBtn');
                        payBtn.disabled = true;
                        (async function() {
                            try {
                                var headers = await buildApiHeaders(self.currentUser, false);
                                var resp = await fetch(CHECKOUT_SESSION_URL, {
                                    method: 'POST',
                                    signal: AbortSignal.timeout(20000),
                                    headers: headers,
                                    body: JSON.stringify({ plan: self.selectedPlan === 'onetime' ? 'onetime' : 'monthly' })
                                });
                                var payload = null;
                                try { payload = await resp.json(); } catch (_) {}
                                if (!resp.ok || !payload || typeof payload.url !== 'string' || payload.url.indexOf('https://checkout.stripe.com/') !== 0) {
                                    self.toast((payload && (payload.detail || payload.error)) || t('toastStripeNotSet'), 'error');
                                    return;
                                }
                                window.location.href = payload.url;
                            } catch (e) {
                                console.error('Checkout error:', e);
                                self.toast(t('toastStripeNotSet'), 'error');
                            } finally {
                                payBtn.disabled = false;
                            }
                        })();
                    });
                    pm.addEventListener('click',function(e){if(e.target===pm)closeModal(pm);});

                    // ── Login Modal ────────────────────────────────────
                    var lm = $('loginModal');
                    $('loginOpenBtn').addEventListener('click', function() { openModal(lm); });
                    $('loginCancel').addEventListener('click', function() { closeModal(lm); });
                    $('loginGoogleBtn').addEventListener('click', function() { self.loginWithGoogle(); });
                    lm.addEventListener('click', function(e) { if (e.target === lm) closeModal(lm); });

                    // ── Manage Subscription Modal ──────────────────────
                    var msm = $('manageSubModal');
                    $('manageSubBtn').addEventListener('click', function() { self.openManageSub(); });
                    $('manageSubClose').addEventListener('click', function() { closeModal(msm); });
                    $('openBillingPortal').addEventListener('click', function() {
                        if (!STRIPE_BILLING_PORTAL || STRIPE_BILLING_PORTAL.startsWith('LIPESTE')) {
                            self.toast(t('toastPortalNotSet'), 'warning');
                            return;
                        }
                        window.open(STRIPE_BILLING_PORTAL, '_blank', 'noopener,noreferrer');
                    });
                    msm.addEventListener('click', function(e) { if (e.target === msm) closeModal(msm); });

                    // ── Privacy & GDPR Modal ───────────────────────────
                    var prv = $('privacyModal');
                    if (prv) {
                        var openPrv = function() { openModal(prv); };
                        if ($('gdprPrivacyOpen')) $('gdprPrivacyOpen').addEventListener('click', openPrv);
                        if ($('privacyFooterBtn')) $('privacyFooterBtn').addEventListener('click', openPrv);
                        if ($('privacyClose')) $('privacyClose').addEventListener('click', function() { closeModal(prv); });
                        if ($('gdprEraseLocalBtn')) {
                            $('gdprEraseLocalBtn').addEventListener('click', function() {
                                [LSK, LSAC, LSPROF, 'cvpro_pro', 'cvpro_gdpr'].forEach(function(k) { localStorage.removeItem(k); });
                                sessionStorage.clear();
                                self.toast(t('toastLocalErased'), 'info');
                                setTimeout(function() { location.reload(); }, 450);
                            });
                        }
                        if ($('deleteAccountBtn')) {
                            $('deleteAccountBtn').addEventListener('click', function() { self.deleteAccount(); });
                        }
                        prv.addEventListener('click', function(e) { if (e.target === prv) closeModal(prv); });
                    }

                    // ── Logout ─────────────────────────────────────────
                    $('logoutBtn').addEventListener('click', function() { self.logout(); });

                    // ── Escape key ─────────────────────────────────────
                    document.addEventListener('keydown',function(e){
                        if(e.key==='Escape'){
                            if (rm.classList.contains('open')) closeModal(rm);
                            if (pm.classList.contains('open')) closeModal(pm);
                            if (lm.classList.contains('open')) closeModal(lm);
                            if (msm.classList.contains('open')) closeModal(msm);
                            if (prv && prv.classList.contains('open')) closeModal(prv);
                        }
                    });
                },

                bindToolbar:function(){
                    var self=this;
                    $('printBtn').addEventListener('click',function(){
                        if(self.isPro){
                            self.generateSecurePDF();
                        } else {
                            // Dacă Firebase e activ și userul nu e logat, sugerează login
                            if (firebaseReady && !self.currentUser) {
                                self.toast(t('toastLoginRequired'), 'info');
                                setTimeout(function() { $('loginModal').classList.add('open'); }, 600);
                            } else {
                                $('proModal').classList.add('open');
                            }
                        }
                    });
                    $('exportBtn').addEventListener('click',function(){self.exportJSON();});
                    $('importInput').addEventListener('change',function(e){self.importJSON(e);});
                    $('copyBtn').addEventListener('click',function(){
                        // Copy text e feature PRO
                        if (!self.isPro) { $('proModal').classList.add('open'); return; }
                        self.copyText();
                    });
                    $('atsHd').addEventListener('click',function(){
                        var panel = $('atsPanel');
                        panel.classList.toggle('expanded');
                        $('atsHd').setAttribute('aria-expanded', panel.classList.contains('expanded') ? 'true' : 'false');
                    });
                },

                bindKeys:function(){
                    var self=this;
                    document.addEventListener('keydown',function(e){
                        if((e.ctrlKey||e.metaKey)&&e.key==='s'){e.preventDefault();self.exportJSON();}
                        if((e.ctrlKey||e.metaKey)&&e.key==='p'){e.preventDefault();$('printBtn').click();}
                    });
                },

                generateSecurePDF: async function() {
                    const self = this;
                    if (!CLOUD_FUNCTION_URL || CLOUD_FUNCTION_URL.startsWith('LIPESTE')) {
                        self.toast('Server de randare neconfigurat. Se deschide dialogul de export nativ...', 'info');
                        window.print();
                        return;
                    }

                    const btn = $('printBtn');
                    const originalText = btn.textContent;
                    btn.textContent = currentLang === 'ro' ? 'Se generează PDF... ⏳' : 'Generating PDF... ⏳';
                    btn.disabled = true;
                    btn.classList.add('btn--loading');
                    
                    var loadingOverlay = $('loadingOverlay');
                    if (loadingOverlay) loadingOverlay.classList.remove('hidden');

                    self.toast(currentLang === 'ro' ? 'Se generează PDF-ul pe server...' : 'Generating PDF on server...', 'info');

                    try {
                        const doRequest = async (forceRefreshToken) => {
                            const headers = await buildApiHeaders(self.currentUser, forceRefreshToken);
                            return fetch(CLOUD_FUNCTION_URL, {
                                method: 'POST',
                                signal: AbortSignal.timeout(45000),
                                headers,
                                body: JSON.stringify({ cvData: self.s })
                            });
                        };

                        let response = await doRequest(false);
                        if (response.status === 401 && self.currentUser) {
                            response = await doRequest(true);
                        }

                        if (!response.ok) {
                            let problemDetail = '';
                            try {
                                const errPayload = await response.json();
                                problemDetail = errPayload.detail || errPayload.error || '';
                            } catch (_) {}
                            const authFallback = pdfAuthFallbackMessage(response.status, !!self.currentUser, currentLang);
                            if (authFallback) {
                                self.toast(authFallback, 'info');
                                setTimeout(function() { window.print(); }, 600);
                                return;
                            }
                            if (response.status >= 400 && response.status < 500) {
                                self.toast(problemDetail || ('Eroare cerere export (' + response.status + ').'), 'error');
                                return;
                            }
                            throw new Error(problemDetail || ('Eroare server: ' + response.status));
                        }

                        const blob = await response.blob();
                        const url = window.URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = (self.s.name || 'CV').replace(/[^a-zA-Z0-9_-]+/g, '_') + '.pdf';
                        document.body.appendChild(a);
                        a.click();
                        a.remove();
                        window.URL.revokeObjectURL(url);
                        
                        self.toast(currentLang === 'ro' ? 'PDF descărcat cu succes!' : 'PDF downloaded successfully!', 'success');
                        if (firebaseReady && self.currentUser) {
                            self.checkProStatusCloud(function() {
                                self.updateProUI();
                                self.updateAuthUI();
                            });
                        }

                    } catch (err) {
                        console.error('Eroare generare PDF:', err);
                        self.toast(currentLang === 'ro' ? 'Serverul de export este indisponibil momentan. Se deschide dialogul nativ de salvare...' : 'Export server temporarily unavailable. Opening browser print dialog...', 'info');
                        setTimeout(function() {
                            window.print();
                        }, 600);
                    } finally {
                        btn.textContent = originalText;
                        btn.disabled = false;
                        btn.classList.remove('btn--loading');
                        
                        if (loadingOverlay) loadingOverlay.classList.add('hidden');
                    }
                },

                bindSidebar:function(){
                    var self=this;
                    $('in-photo').addEventListener('change',function(e){self.handlePhoto(e);});
                    $('rmPhoto').addEventListener('click',function(){self.s.photo='';$('in-photo').value='';self.fullRender();});
                    ['name','title','email','phone','location','linkedin','github','portfolio'].forEach(function(k){
                        var el2=$('in-'+k);if(!el2)return;
                        el2.addEventListener('input',function(e){
                            self.s[k]=e.target.value;
                            deb(k,function(){self.save();self.renderCV();});
                        });
                    });
                    $('in-summary').addEventListener('input',function(e){
                        self.s.summary=e.target.value;
                        resize(e.target);self.updSummCtr();
                        deb('summary',function(){self.save();self.renderCV();});
                    });
                    $('in-jd').addEventListener('input',function(e){
                        self.s.jd=e.target.value;
                        deb('jd',function(){self.save();self.renderCV();},400);
                    });
                    $('in-color').addEventListener('input',function(e){self.s.color=e.target.value;self.save();self.renderCV();});
                    $('in-font').addEventListener('change',function(e){self.s.font=e.target.value;self.save();self.renderCV();});
                    [['in-pad','padding','vPad','mm'],['in-sz','size','vSz','px'],['in-lh','lh','vLh',''],['in-gap','gap','vGap','px']].forEach(function(arr){
                        var id=arr[0],key=arr[1],vid=arr[2],sfx=arr[3];
                        var el2=$(id);if(!el2)return;
                        el2.addEventListener('input',function(e){
                            var v=parseFloat(e.target.value);
                            self.s[key]=v;$(vid).textContent=v+sfx;
                            deb(key,function(){self.save();self.renderCV();},120);
                        });
                    });
                    $('parseExp').addEventListener('click',function(){self.smartParse('exp');});
                    $('parseProj').addEventListener('click',function(){self.smartParse('proj');});

                    function addDynItem(id,arr,obj){
                        $(id).addEventListener('click',function(){
                            arr.push(JSON.parse(JSON.stringify(obj)));
                            self.fullRender();
                        });
                    }
                    addDynItem('addLink',self.s.links,{label:'',url:''});
                    addDynItem('addExp',self.s.experiences,{company:'',role:'',period:'',desc:''});
                    addDynItem('addProj',self.s.projects,{name:'',tech:'',url:'',period:'',desc:''});
                    addDynItem('addEdu',self.s.educations,{institution:'',degree:'',period:''});
                    addDynItem('addCert',self.s.certifications,{name:'',issuer:'',period:''});
                    addDynItem('addLang',self.s.languages,{name:'',level:''});

                    $('addSkill').addEventListener('click',function(){self.addSkill();});
                    $('in-skill').addEventListener('keypress',function(e){if(e.key==='Enter'){e.preventDefault();self.addSkill();}});

                    $('profileSelect').addEventListener('change',function(e){self.switchProfile(e.target.value);});
                    $('newProfileBtn').addEventListener('click',function(){self.createProfile();});
                    $('renameProfileBtn').addEventListener('click',function(){self.renameProfile();});
                    $('deleteProfileBtn').addEventListener('click',function(){self.deleteProfile();});
                },

                addSkill:function(){
                    var inp=$('in-skill'),v=inp.value.trim();if(!v)return;
                    var s=this.s;
                    if(s.skills.some(function(x){return x.toLowerCase()===v.toLowerCase();})){
                        this.toast(t('skillExists').replace('%s',v),'warning');
                        return;
                    }
                    s.skills.push(v);
                    inp.value='';
                    this.fullRender();
                },

                updSummCtr:function(){
                    var len=this.s.summary.length,c=$('summCtr');if(!c)return;
                    var cls='ok',msg='';
                    if(currentLang==='ro'){
                        if(len<30){cls='bad';msg=len+' - minim 30 caractere';}
                        else if(len<300){cls='warn';msg=len+' - adaugă detalii (ideal: 300-600)';}
                        else if(len<=600){cls='good';msg=len+' lungime ideală';}
                        else{cls='warn';msg=len+' - prea lung (ideal: sub 600)';}
                    } else {
                        if(len<30){cls='bad';msg=len+' - min 30 characters';}
                        else if(len<300){cls='warn';msg=len+' - add more details (ideal: 300-600)';}
                        else if(len<=600){cls='good';msg=len+' ideal length';}
                        else{cls='warn';msg=len+' - too long (ideal: under 600)';}
                    }
                    c.textContent=msg;c.className='char-ctr '+cls;
                },

                handlePhoto:function(e){
                    var self=this,f=e.target.files[0];if(!f)return;
                    if(f.size>2*1024*1024){this.toast(t('toastPhotoSize'),'error');return;}
                    // Validare binară Magic Bytes înainte de parsarea imaginii (JPG/PNG/WEBP)
                    var hdrReader=new FileReader();
                    hdrReader.onload=function(hdrEv){
                        var arr=new Uint8Array(hdrEv.target.result);
                        var isJpg=arr.length>=3&&arr[0]===0xFF&&arr[1]===0xD8&&arr[2]===0xFF;
                        var isPng=arr.length>=8&&arr[0]===0x89&&arr[1]===0x50&&arr[2]===0x4E&&arr[3]===0x47;
                        var isWebp=arr.length>=12&&arr[0]===0x52&&arr[1]===0x49&&arr[2]===0x46&&arr[3]===0x46&&arr[8]===0x57&&arr[9]===0x45&&arr[10]===0x42&&arr[11]===0x50;
                        if(!isJpg&&!isPng&&!isWebp){
                            self.toast(currentLang==='ro'?'Format imagine nesuportat (Semnătură binară invalidă).':'Unsupported image format (Invalid magic bytes).','error');
                            e.target.value='';
                            return;
                        }
                        var r=new FileReader();
                        r.onload=function(ev){
                            var img=new Image();
                            img.onload=function(){
                                var c=document.createElement('canvas'),MAX=200,w=img.width,h=img.height;
                                if(w>h){if(w>MAX){h=h*MAX/w;w=MAX;}}else{if(h>MAX){w=w*MAX/h;h=MAX;}}
                                c.width=w;c.height=h;
                                c.getContext('2d').drawImage(img,0,0,w,h);
                                self.s.photo=c.toDataURL('image/jpeg',.75);
                                self.fullRender();
                            };
                            img.src=ev.target.result;
                        };
                        r.readAsDataURL(f);
                    };
                    hdrReader.readAsArrayBuffer(f.slice(0,16));
                },

                smartParse:function(type){
                    var self=this,raw=$('in-smart').value.trim();
                    if(!raw){this.toast(t('toastSmartEmpty'),'warning');return;}
                    var lines=raw.split('\n').map(function(l){return l.trim();}).filter(Boolean);
                    var DRX=[
                        /(?:(?:din|from|între)\s+)?((?:(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|ian|mai|iun|iul|sept)[.\s\/]*\d{2,4}|\d{2}[.\/]\d{2,4}|\b\d{4}\b)[\s\S]*?(?:-|to|pana|până)\s*(?:[^\s]*(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[.\s\/]*\d{2,4}|\d{2}[.\/]\d{2,4}|\b\d{4}\b|prezent|present|current|acum))/i,
                        /((?:\d{2}[.\/])?\b\d{4}\b\s*(?:-|to|pana)\s*(?:\d{2}[.\/])?(?:\b\d{4}\b|prezent|present|current|acum))/i,
                        /((?:(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|ian|mai|iun|iul|sept)[.\s\/]*\d{2,4})|\b\d{4}\b)/i
                    ];
                    var period='',hIdx=0,rawM='';
                    for(var ri=0;ri<DRX.length;ri++){
                        for(var li=0;li<Math.min(3,lines.length);li++){
                            var m=lines[li].match(DRX[ri]);
                            if(m){rawM=m[0];period=(m[1]||m[0]).trim();hIdx=li;break;}
                        }
                        if(period)break;
                    }
                    var hdr=lines[hIdx]||lines[0],clean=hdr;
                    if(rawM)clean=clean.replace(rawM,'');
                    clean=clean.replace(/[()[\]|]/g,' ').replace(/^[,;.\-\s]+/,'').replace(/[,;.\-\s]+$/,'').trim();
                    var ROLES=['engineer','developer','programmer','manager','lead','specialist','consultant','analyst','architect','intern','administrator','expert','director','coordonator','operator','asistent','agent','reprezentant','officer','designer','tester','inginer','contabil','sofer','driver'];
                    var scoreRole=function(t2){if(!t2)return 0;var s=0;ROLES.forEach(function(r){if(new RegExp('\\b'+r+'\\b','i').test(t2))s+=10;});if(t2.length<30)s+=2;return s;};
                    var splitters=[/\s+la\s+/i,/\s+at\s+/i,/\s+in\s+/i,/\s*-\s*/,/\s*\|\s*/,/\s*,\s*/];
                    var p1=clean,p2='',split=false;
                    for(var si=0;si<splitters.length;si++){
                        var ps=clean.split(splitters[si]);
                        if(ps.length>=2){p1=ps[0].trim();p2=ps.slice(1).join(' ').trim();split=true;break;}
                    }
                    if(split&&scoreRole(p2)>scoreRole(p1)){var tmp=p1;p1=p2;p2=tmp;}
                    if(period){period=period.replace(/\b(pana in|pana la|to|and)\b/gi,'-');period=period.replace(/\s*-\s*/g,' - ');}
                    var descLines=lines.slice(hIdx+1).map(function(l){var c=l.replace(/^[-*\u2022\s\d.)\]]+\s*/,'').trim();return c?'- '+c:'';}).filter(Boolean).join('\n');
                    var SKS=['React','Angular','Vue','Next.js','TypeScript','JavaScript','HTML','CSS','Tailwind','Node.js','Express','Python','Django','Flask','Java','Spring Boot','C++','C#','.NET','PHP','Laravel','Go','Rust','SQL','PostgreSQL','MySQL','MongoDB','Redis','AWS','Azure','GCP','Docker','Kubernetes','CI/CD','Git','GitHub','Linux','Agile','Scrum','REST API','GraphQL','DevOps','Excel','Figma','Office','SAP'];
                    SKS.forEach(function(sk){
                        var e=sk.replace(/[-\/\\^$*+?.()|[\]{}]/g,'\\$&');
                        if(new RegExp('\\b'+e+'\\b','i').test(raw)&&!self.s.skills.some(function(s){return s.toLowerCase()===sk.toLowerCase();})){self.s.skills.push(sk);}
                    });
                    if(type==='exp'){
                        self.s.experiences.push({company:p2||(split?t('smartParseDefaultCo'):t('smartParseFree')),role:p1||t('smartParseDefaultRole'),period:period||t('smartParsePresent'),desc:descLines});
                    } else {
                        self.s.projects.push({name:p1||t('smartParseDefaultProj'),tech:p2||'',url:'',period:period||'',desc:descLines});
                    }
                    $('in-smart').value='';
                    self.fullRender();
                    self.toast(type==='exp'?t('toastSmartExpOk'):t('toastSmartProjOk'),'success');
                },

                calcExp:function(){
                    var now=new Date().getFullYear(),tot=0;
                    (this.s.experiences||[]).forEach(function(e){
                        var ys=(e.period||'').match(/\b\d{4}\b/g);
                        if(ys&&ys.length>=1){var s2=parseInt(ys[0]),end=ys.length>=2?parseInt(ys[1]):/prezent|present|current|acum/i.test(e.period)?now:s2;if(end>=s2)tot+=Math.max(1,end-s2);}
                    });
                    return tot;
                },

                move:function(arr,i,d){var i2=i+d;if(i2<0||i2>=arr.length)return;var tmp=arr[i];arr[i]=arr[i2];arr[i2]=tmp;this.fullRender();},
                del:function(arr,i){arr.splice(i,1);this.fullRender();},
                fullRender:function(){this.save();this.renderUI();this.renderCV();},

                renderUI:function(){
                    var self=this,s=this.s;
                    function sv(id,v){var e=$(id);if(e)e.value=v||'';}
                    ['name','title','email','phone','location','linkedin','github','portfolio','summary'].forEach(function(k){sv('in-'+k,s[k]);});
                    sv('in-jd',s.jd||'');sv('in-color',s.color||'#3b82f6');sv('in-font',s.font);
                    sv('in-pad',s.padding);$('vPad').textContent=s.padding+'mm';
                    sv('in-sz',s.size);$('vSz').textContent=s.size+'px';
                    sv('in-lh',s.lh);$('vLh').textContent=s.lh;
                    sv('in-gap',s.gap);$('vGap').textContent=s.gap+'px';
                    var sumTa=$('in-summary');if(sumTa)resize(sumTa);
                    this.updSummCtr();
                    $('rmPhoto').classList.toggle('hidden',!s.photo);

                    function cBtn2(n,cls2,lbl){var b=el('button','ctrl-btn'+(cls2?' ctrl-btn--'+cls2:''));b.setAttribute('aria-label',lbl);b.appendChild(ico(n));return b;}
                    function ctrls(arr,i){
                        var d=el('div','item-ctrls'),u=cBtn2('up','',t('moveUp')),dn=cBtn2('down','',t('moveDown')),rm=cBtn2('del','del',t('delItem'));
                        u.onclick=function(e){e.stopPropagation();self.move(arr,i,-1);};
                        dn.onclick=function(e){e.stopPropagation();self.move(arr,i,1);};
                        rm.onclick=function(e){e.stopPropagation();self.del(arr,i);};
                        d.append(u,dn,rm);return d;
                    }
                    function bind(inp,obj,key,isTA){
                        inp.value=obj[key]||'';if(isTA)resize(inp);
                        inp.setAttribute('autocomplete','off');
                        inp.oninput=function(e){obj[key]=e.target.value;if(isTA)resize(e.target);deb('f'+key+Math.random(),function(){self.save();self.renderCV();},300);};
                    }
                    function buildSection(contId,items,fields){
                        var cont=$(contId);cont.replaceChildren();
                        if(!items.length){
                            var hint=el('div','empty-hint');
                            hint.append(el('b','','-'),document.createTextNode(t('emptyNothing')));
                            cont.appendChild(hint);
                            return;
                        }
                        items.forEach(function(item,i){
                            var card=el('div','item-card');card.appendChild(ctrls(items,i));
                            var fs=el('div','item-card__fields');
                            fields.forEach(function(fd){
                                var fieldId = contId + '_' + i + '_' + fd.k;
                                var f=el('div','field'),lb=el('label','field__lbl',fd.l);
                                lb.htmlFor = fieldId;
                                if(fd.ta){var inp=el('textarea','field__ta');inp.id=fieldId;inp.rows=3;if(fd.ph)inp.placeholder=fd.ph;bind(inp,item,fd.k,true);f.append(lb,inp);}
                                else{var inp=el('input','field__inp');inp.id=fieldId;inp.type=fd.k==='url'?'url':'text';if(fd.ph)inp.placeholder=fd.ph;bind(inp,item,fd.k);f.append(lb,inp);}
                                fs.appendChild(f);
                            });
                            card.appendChild(fs);cont.appendChild(card);
                        });
                    }

                    var lc=$('linksCont');lc.replaceChildren();
                    if(!s.links.length){
                        var hint=el('div','empty-hint');
                        hint.append(el('b','','-'),document.createTextNode(t('emptyNoLinks')));
                        lc.appendChild(hint);
                    }
                    else s.links.forEach(function(l,i){
                        var card=el('div','item-card');card.appendChild(ctrls(s.links,i));
                        var fs=el('div','item-card__fields');
                        [{k:'label',l:currentLang==='ro'?'Etichetă':'Label',ph:'GitHub'},{k:'url',l:'URL',ph:'https://...'}].forEach(function(fd){
                            var fieldId = 'linksCont_' + i + '_' + fd.k;
                            var f=el('div','field'),lb=el('label','field__lbl',fd.l),inp=el('input','field__inp');
                            lb.htmlFor = fieldId; inp.id = fieldId;
                            inp.type=fd.k==='url'?'url':'text';inp.placeholder=fd.ph||'';bind(inp,l,fd.k);f.append(lb,inp);fs.appendChild(f);
                        });
                        card.appendChild(fs);lc.appendChild(card);
                    });

                    var isEN=currentLang==='en';
                    buildSection('expCont',s.experiences,[
                        {k:'company',l:isEN?'Company':'Companie',ph:'Google'},
                        {k:'role',l:isEN?'Role':'Rol',ph:'Software Engineer'},
                        {k:'period',l:isEN?'Period':'Perioadă',ph:isEN?'2022 - Present':'2022 - Prezent'},
                        {k:'desc',l:isEN?'Description (- for bullets)':'Descriere (- pentru bullets)',ta:true,ph:isEN?'- Developed...\n- Optimized...':'- Am dezvoltat...\n- Am optimizat...'}
                    ]);
                    buildSection('projCont',s.projects,[
                        {k:'name',l:isEN?'Project':'Proiect',ph:'CV Builder'},
                        {k:'tech',l:isEN?'Technologies':'Tehnologii',ph:'React, Node.js'},
                        {k:'url',l:isEN?'Project URL (optional)':'URL Proiect (opțional)',ph:'https://github.com/...'},
                        {k:'period',l:isEN?'Period':'Perioadă',ph:'2024'},
                        {k:'desc',l:isEN?'Description':'Descriere',ta:true}
                    ]);
                    buildSection('eduCont',s.educations,[
                        {k:'institution',l:isEN?'Institution':'Instituție',ph:isEN?'MIT':'Universitatea Politehnica'},
                        {k:'degree',l:isEN?'Degree / Specialization':'Diplomă / Specializare',ph:isEN?'B.Sc. Computer Science':'Ing. Calculatoare'},
                        {k:'period',l:isEN?'Period':'Perioadă',ph:'2018 - 2022'}
                    ]);
                    buildSection('certCont',s.certifications,[
                        {k:'name',l:isEN?'Certification':'Certificare',ph:'AWS Solutions Architect'},
                        {k:'issuer',l:isEN?'Issuer':'Emitent',ph:'Amazon'},
                        {k:'period',l:isEN?'Year':'An',ph:'2023'}
                    ]);
                    buildSection('langCont',s.languages,[
                        {k:'name',l:isEN?'Language':'Limbă',ph:isEN?'English':'Engleză'},
                        {k:'level',l:isEN?'Level (A1-C2 / Native)':'Nivel (A1-C2 / Nativ)',ph:'C1 Advanced'}
                    ]);

                    var sw=$('skillsWrap');sw.replaceChildren();
                    if(!s.skills.length){sw.appendChild(el('p','field__hint',t('skillHint')));}
                    else s.skills.forEach(function(sk,i){
                        var tag=el('div','stag');tag.appendChild(document.createTextNode(sk));
                        var rm2=el('button','stag__rm','✕');rm2.setAttribute('aria-label',t('delSkill')+sk);
                        rm2.onclick=function(){s.skills.splice(i,1);self.fullRender();};
                        tag.appendChild(rm2);sw.appendChild(tag);
                    });

                    var oc=$('orderCont');oc.replaceChildren();
                    var SECN={
                        summary:t('secnSummary'),experience:t('secnExperience'),projects:t('secnProjects'),
                        education:t('secnEducation'),certifications:t('secnCertifications'),languages:t('secnLanguages'),skills:t('secnSkills')
                    };
                    s.order.forEach(function(key,i){
                        var hidden=s.hidden.includes(key),row=el('div','order-row'+(hidden?' hidden-sec':''));
                        var lbl2=el('span','order-row__lbl',SECN[key]||key),cd=el('div','item-ctrls item-ctrls--static');
                        var u2=el('button','ctrl-btn');u2.setAttribute('aria-label',t('moveUp'));u2.appendChild(ico('up'));
                        u2.onclick=function(e){e.stopPropagation();self.move(s.order,i,-1);};
                        var dn2=el('button','ctrl-btn');dn2.setAttribute('aria-label',t('moveDown'));dn2.appendChild(ico('down'));
                        dn2.onclick=function(e){e.stopPropagation();self.move(s.order,i,1);};
                        cd.append(u2,dn2);
                        var eye=el('button','order-row__eye',hidden?'🚫':'👁');eye.type='button';eye.setAttribute('aria-pressed',hidden?'true':'false');eye.setAttribute('aria-label',hidden?t('showSec'):t('hideSec'));
                        eye.onclick=function(){
                            if(hidden)self.s.hidden=s.hidden.filter(function(h){return h!==key;});
                            else self.s.hidden=s.hidden.concat([key]);
                            self.fullRender();
                        };
                        row.append(lbl2,cd,eye);oc.appendChild(row);
                    });
                    this.renderProfileSelector();
                },

                renderCV:function(){
                    var self=this,s=this.s,root=document.documentElement;
                    root.style.setProperty('--cv-accent',s.color||'#3b82f6');
                    root.style.setProperty('--cv-font',s.font||"'Inter', sans-serif");
                    root.style.setProperty('--cv-pad',(s.padding||20)+'mm');
                    root.style.setProperty('--cv-size',(s.size||14)+'px');
                    root.style.setProperty('--cv-lh',s.lh||1.6);
                    root.style.setProperty('--cv-gap',(s.gap||24)+'px');

                    $('cv-name').textContent=s.name||'';$('cv-role').textContent=s.title||'';
                    var yrs=this.calcExp(),eb=$('cv-expb');
                    if(yrs>0){eb.textContent=yrs+(yrs===1?t('expYear'):t('expYears'))+' Exp.';eb.classList.remove('hidden');}
                    else eb.classList.add('hidden');

                    var ph=$('cv-photo');
                    var safePhoto = (typeof s.photo === 'string' && /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(s.photo.trim())) ? s.photo.trim() : '';
                    if(safePhoto){ph.src=safePhoto;ph.classList.remove('hidden');}
                    else{ph.classList.add('hidden');ph.removeAttribute('src');}

                    var cont=$('cv-cont');cont.replaceChildren();
                    function ci(tx,icon,href){
                        var d=el('div','cv-ci');d.appendChild(ico(icon));
                        if(href && href !== '#'){var a=el('a','',tx);a.href=href;if(href.startsWith('http')){a.target='_blank';a.rel='noopener noreferrer';}d.appendChild(a);}
                        else d.appendChild(document.createTextNode(tx));
                        return d;
                    }
                    if(s.email)cont.appendChild(ci(s.email,'email','mailto:'+String(s.email).replace(/[\r\n\0]+/g,'')));
                    if(s.phone)cont.appendChild(ci(s.phone,'phone','tel:'+String(s.phone).replace(/[\r\n\0]+/g,'')));
                    if(s.location)cont.appendChild(ci(s.location,'location'));
                    if(s.linkedin)cont.appendChild(ci('LinkedIn','link',safeUrl(s.linkedin)));
                    if(s.github)cont.appendChild(ci('GitHub','link',safeUrl(s.github)));
                    if(s.portfolio)cont.appendChild(ci(currentLang==='ro'?'Portofoliu':'Portfolio','link',safeUrl(s.portfolio)));
                    s.links.forEach(function(l){if(l.label&&l.url)cont.appendChild(ci(l.label,'link',safeUrl(l.url)));});

                    function showSec(id,content){var sec=$(id);if(!sec)return;if(content)sec.classList.remove('hidden');else sec.classList.add('hidden');}
                    if(s.summary){showSec('sec-summary',true);setSafeContent($('cv-summ'),parseDesc(s.summary));}
                    else showSec('sec-summary',false);

                    function buildList(secId,listId,items,renderFn){
                        var list=$(listId);list.replaceChildren();
                        if(items&&items.length){showSec(secId,true);items.forEach(function(item){list.appendChild(renderFn(item));});}
                        else showSec(secId,false);
                    }
                    buildList('sec-exp','cv-exp',s.experiences,function(e){
                        var d=el('div','cv-item'),h=el('div','cv-item__hdr');h.append(el('div','cv-item__title',e.role),el('div','cv-item__date',e.period));
                        d.appendChild(h);d.appendChild(el('div','cv-item__sub',e.company));
                        if(e.desc){var txt=el('div','cv-text');setSafeContent(txt,parseDesc(e.desc));d.appendChild(txt);}
                        return d;
                    });
                    buildList('sec-proj','cv-proj',s.projects,function(p){
                        var d=el('div','cv-item'),h=el('div','cv-item__hdr'),tEl=el('div','cv-item__title');
                        if(p.url){var a=el('a','',p.name);a.href=safeUrl(p.url);a.target='_blank';a.rel='noopener noreferrer';tEl.appendChild(a);}
                        else tEl.textContent=p.name;
                        h.append(tEl,el('div','cv-item__date',p.period));d.appendChild(h);d.appendChild(el('div','cv-item__sub',p.tech));
                        if(p.desc){var txt=el('div','cv-text');setSafeContent(txt,parseDesc(p.desc));d.appendChild(txt);}
                        return d;
                    });
                    buildList('sec-edu','cv-edu',s.educations,function(e){
                        var d=el('div','cv-item'),h=el('div','cv-item__hdr');h.append(el('div','cv-item__title',e.degree),el('div','cv-item__date',e.period));
                        d.appendChild(h);d.appendChild(el('div','cv-item__sub',e.institution));return d;
                    });
                    buildList('sec-cert','cv-cert',s.certifications,function(c){
                        var d=el('div','cv-item'),h=el('div','cv-item__hdr');h.append(el('div','cv-item__title',c.name),el('div','cv-item__date',c.period));
                        d.appendChild(h);d.appendChild(el('div','cv-item__sub',c.issuer));return d;
                    });

                    var langList=$('cv-lang');langList.replaceChildren();
                    if(s.languages&&s.languages.length){showSec('sec-lang',true);s.languages.forEach(function(l){if(l.name)langList.appendChild(el('div','cv-pill',l.level?l.name+' — '+l.level:l.name));});}
                    else showSec('sec-lang',false);

                    var skillList=$('cv-skills');skillList.replaceChildren();
                    if(s.skills&&s.skills.length){showSec('sec-skills',true);s.skills.forEach(function(sk){skillList.appendChild(el('div','cv-pill',sk));});}
                    else showSec('sec-skills',false);

                    var SM={summary:'sec-summary',experience:'sec-exp',projects:'sec-proj',education:'sec-edu',certifications:'sec-cert',languages:'sec-lang',skills:'sec-skills'};
                    var cvDoc=$('cvDoc');
                    s.order.forEach(function(key){
                        var secEl=document.getElementById(SM[key]);if(!secEl)return;
                        if(s.hidden.includes(key))secEl.classList.add('hidden');
                        cvDoc.appendChild(secEl);
                    });
                    var wm=$('cvWatermark');if(wm)cvDoc.appendChild(wm);

                    deb('ats',function(){self.runATS();self.updatePageBreaks();},500);
                    this.updateProUI();
                    // Re-apply i18n for CV section titles after re-render
                    document.querySelectorAll('#cvDoc [data-i18n]').forEach(function(el2){
                        var key=el2.getAttribute('data-i18n');
                        var val=t(key);
                        if(val!==undefined)el2.textContent=val;
                    });
                },

                setupClickToEdit:function(){
                    var self=this;
                    var preview=$('cvDoc');if(!preview)return;
                    preview.addEventListener('click',function(e){
                        var current=e.target;
                        while(current&&current!==preview){
                            if(current.id&&current.id.startsWith('sec-')){
                                var sectionKey=current.id.replace('sec-','');
                                var mappedId=sectionKey;
                                if(sectionKey==='summary')mappedId='personal';
                                var secEl=document.querySelector('.sec[data-id="'+mappedId+'"]');
                                if(secEl){
                                    if(!secEl.classList.contains('open')){
                                        secEl.classList.add('open');
                                        var secHd=secEl.querySelector('.sec__hd');
                                        if(secHd)secHd.setAttribute('aria-expanded','true');
                                        var st={};
                                        try{st=JSON.parse(localStorage.getItem(LSAC)||'{}');}catch(_){st={};}
                                        st[mappedId]=true;
                                        localStorage.setItem(LSAC,JSON.stringify(st));
                                    }
                                    secEl.scrollIntoView({behavior:'smooth',block:'start'});
                                    var firstInp=secEl.querySelector('input, textarea');
                                    if(firstInp)firstInp.focus();
                                    var lbl=secEl.querySelector('.sec__label');
                                    self.toast(t('toastEdit')+(lbl?lbl.textContent:''),'info');
                                }
                                break;
                            }
                            current=current.parentElement;
                        }
                    });
                },

                updatePageBreaks:function(){
                    var doc=$('cvDoc');if(!doc)return;
                    doc.querySelectorAll('.page-break-indicator').forEach(function(el2){el2.remove();});
                    var docHeight=doc.scrollHeight;
                    var temp=el('div','a4-temp-measure');
                    document.body.appendChild(temp);
                    var a4PxHeight=temp.clientHeight;
                    document.body.removeChild(temp);
                    if(docHeight>a4PxHeight){
                        var numPages=Math.ceil(docHeight/a4PxHeight);
                        for(var i=1;i<numPages;i++){
                            var topPos=i*a4PxHeight;
                            var indicator=el('div','page-break-indicator');
                            indicator.style.setProperty('--page-break-top',topPos+'px');
                            var lbl=el('span','page-break-label',t('pageBreakLabel').replace('%n',i));
                            indicator.appendChild(lbl);
                            doc.appendChild(indicator);
                        }
                    }
                },

                runATS:function(){
                    var self=this,s=this.s,score=0,checks=[];
                    function chk(lbl,pts,pass,isPenalty){
                        checks.push({lbl:lbl,pts:pts,pass:pass,isPenalty:isPenalty});
                        if(isPenalty){if(pass)score-=pts;}else{if(pass)score+=pts;}
                    }
                    chk(t('chkLocation')||'Locatie',5,!!s.location);
                    chk(t('chkName')||'Nume Complet',8,!!(s.name&&s.name.trim().split(/\s+/).length>=2));
                    chk(t('chkTitle')||'Titlu Job',7,!!s.title);
                    chk(t('chkSummary')||'Sumar Profesional',10,s.summary.length>=30);
                    chk(t('chkExp')||'Experienta',10,!!(s.experiences&&s.experiences.length));
                    
                    var expDesc=(s.experiences||[]).map(function(e){return (e.role+' '+e.company+' '+e.desc).toLowerCase();}).join(' ');
                    chk('Verbe de Actiune',5,/\b(coordonat|dezvoltat|implementat|condus|optimizat|realizat|managed|led|created|achieved|improved)\b/i.test(expDesc));
                    chk(t('chkBullets')||'Formatare Bullets',5,/(^|\n)[-*]/m.test(expDesc));
                    chk(t('chkQty')||'Cuantificare Rezultate',10,/\d+[%x]\s|\d+\s*(k|mii|mil|lei|usd|euro)/i.test(expDesc));
                    chk('Date Cronologice (An)',5,/\b(19\d{2}|20\d{2})\b/.test(expDesc));
                    
                    chk(t('chkEdu')||'Educatie',6,!!(s.educations&&s.educations.length));
                    chk(t('chkSkills')||'Aptitudini Tehnice',8,(s.skills&&s.skills.length||0)>=3);
                    
                    var skillsInContext = (s.skills||[]).filter(function(sk){ return expDesc.includes(sk.toLowerCase()); }).length;
                    chk('Aptitudini In Context',5, s.skills && s.skills.length > 0 && skillsInContext > 0);
                    
                    chk(t('chkLang')||'Limbi Straine',4,!!(s.languages&&s.languages.length));
                    chk(t('chkCert')||'Certificari',3,!!(s.certifications&&s.certifications.length));
                    chk(t('chkLinkedIn')||'Link LinkedIn',4,!!s.linkedin||s.links.some(function(l){return l.url&&l.url.toLowerCase().includes('linkedin');}));
                    chk(t('chkNoPhoto')||'Fara Fotografie',3,!s.photo);
                    var fl=(s.font||'').toLowerCase();chk(t('chkFont')||'Font Standard',2,fl.includes('inter')||fl.includes('roboto')||fl.includes('arial'));
                    
                    var allText = (s.summary + ' ' + expDesc).toLowerCase();
                    chk('Cuvinte de Umplutura (Fluff)', 5, /\b(punctual|muncitor|atent la detalii|jucator de echipa|hardworking|perfectionist|synergy)\b/i.test(allText), true);
                    chk('Wall of Text (Sumar prea lung)', 5, (s.summary&&s.summary.length>600&&!s.summary.includes('\n')), true);

                    var pct=Math.min(100,Math.round(score)),cls=pct>=70?'high':pct>=40?'medium':'low';
                    var badge=$('atsBadge');badge.textContent=pct;badge.className='ats-badge '+cls;
                    var atsBar=$('atsBar');
                    atsBar.style.setProperty('--ats-progress', pct + '%');
                    atsBar.classList.remove('ats-bar--ok', 'ats-bar--warn', 'ats-bar--err');
                    atsBar.classList.add(pct>=70?'ats-bar--ok':pct>=40?'ats-bar--warn':'ats-bar--err');
                    $('atsLbl').textContent=pct>=80?t('atsHigh'):pct>=60?t('atsMed'):pct>=40?t('atsLow'):t('atsEmpty');

                    var atsGrid=$('atsGrid');
                    atsGrid.replaceChildren();
                    checks.forEach(function(c){
                        var chkEl=el('div','ats-chk');
                        var lblEl=el('span','ats-chk__lbl',c.lbl);
                        lblEl.title=c.lbl;
                        var valEl=el('span','ats-chk__val '+(c.pass?'pass':'fail'),c.pass?('+ '+c.pts):'✗ 0');
                        chkEl.append(lblEl,valEl);
                        atsGrid.appendChild(chkEl);
                    });

                    this.renderKws();this.renderPits();this.renderJDMatch();
                },

                renderKws:function(){
                    var s=this.s,all=[s.summary,s.title].concat((s.experiences||[]).reduce(function(a,e){return a.concat([e.role,e.company,e.desc]);},[])).concat((s.projects||[]).reduce(function(a,p){return a.concat([p.name,p.tech,p.desc]);},[])).concat(s.skills||[]).join(' ').toLowerCase();
                    var KWS=['management','leadership','team','agile','scrum','analiza','dezvoltare','implementare','optimizare','coordonare','comunicare','colaborare','inovare','digital','performanta','client','vanzari','calitate','securitate','testare','automatizare','javascript','python','java','react','angular','vue','node','sql','aws','docker','kubernetes','git','api','cloud','devops'];
                    var cnt={};KWS.forEach(function(k){var m=all.match(new RegExp('\\b'+k.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'\\b','g'));if(m)cnt[k]=m.length;});
                    var top=Object.entries(cnt).sort(function(a,b){return b[1]-a[1];}).slice(0,10);
                    var sec=$('atsKws');if(!top.length){sec.classList.add('hidden');return;}sec.classList.remove('hidden');
                    var mx=top[0][1];
                    var kwList=$('atsKwList');
                    kwList.replaceChildren();
                    top.forEach(function(arr){
                        var row=el('div','kw-row');
                        var name=el('span','kw-row__name',arr[0]);
                        var bar=el('div','kw-row__bar');
                        var fill=el('div','kw-row__fill kw-row__fill--dynamic');
                        fill.style.setProperty('--kw-fill-width',Math.round(arr[1]/mx*100)+'%');
                        bar.appendChild(fill);
                        var cnt=el('span','kw-row__cnt',arr[1]+'');
                        row.append(name,bar,cnt);
                        kwList.appendChild(row);
                    });
                },

                renderPits:function(){
                    var s=this.s,p=[];
                    if(s.photo)p.push(t('pitPhoto'));
                    if(!validEmail(s.email||''))p.push(t('pitEmail'));
                    if(!s.phone||(s.phone.replace(/\D/g,'').length<7))p.push(t('pitPhone'));
                    if(s.summary.length<30)p.push(t('pitSummary'));
                    if(!s.linkedin&&!s.links.some(function(l){return l.url&&l.url.includes('linkedin');}))p.push(t('pitLinkedIn'));
                    var shortExp=(s.experiences||[]).filter(function(e){return!e.desc||e.desc.length<20;});
                    if(shortExp.length)p.push(shortExp.length+t('pitExpShort'));
                    if((s.skills||[]).length<5)p.push(t('pitSkills'));
                    var missing=[];if(!(s.experiences&&s.experiences.length))missing.push(t('secnExperience'));if(!(s.educations&&s.educations.length))missing.push(t('secnEducation'));
                    if(missing.length)p.push(t('pitMissing')+missing.join(', ')+'.');
                    var atsPits=$('atsPits');
                    atsPits.replaceChildren();
                    p.forEach(function(txt){
                        var pit=el('div','pitfall');
                        var icon=el('span','pitfall__i','⚠️');
                        pit.append(icon,document.createTextNode(txt));
                        atsPits.appendChild(pit);
                    });
                },

                renderJDMatch:function(){
                    var jd=(this.s.jd||'').trim(),panel=$('jdMatchPanel');
                    if(!jd){panel.classList.add('hidden');return;}panel.classList.remove('hidden');
                    var cvText=[this.s.summary,this.s.title].concat((this.s.experiences||[]).reduce(function(a,e){return a.concat([e.role,e.company,e.desc]);},[])).concat(this.s.skills||[]).join(' ').toLowerCase();
                    var jdWords=jd.toLowerCase().match(/\b\w{4,}\b/g)||[];
                    var stopWords=['este','sunt','care','pentru','prin','unde','dupa','inainte','avem','avut','poate','putem','trebuie','face','with','that','have','this','from','will','your','they','them','been','were','their','what','when','more','also','than','into','some','each','most','these','those'];
                    var jdKws=jdWords.filter(function(w){return!stopWords.includes(w);}).filter(function(v,i,a){return a.indexOf(v)===i;});
                    var matched=jdKws.filter(function(w){return new RegExp('\\b'+w.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'\\b').test(cvText);});
                    var missing=jdKws.filter(function(w){return!matched.includes(w);}).slice(0,12);
                    var pct=jdKws.length?Math.round(matched.length/Math.min(jdKws.length,30)*100):0;
                    $('jdScoreText').textContent=Math.min(100,pct)+'%';
                    var missingList = $('jdMissingList');
                    missingList.replaceChildren();
                    missing.forEach(function(w){
                        var span = document.createElement('span');
                        span.className = 'kw-missing-badge';
                        span.textContent = w;
                        missingList.appendChild(span);
                    });
                },

                copyText:function(){
                    var s=this.s,L=[];
                    if(s.name)L.push(s.name.toUpperCase(),'');if(s.title)L.push(s.title,'');
                    var c=[];if(s.email)c.push(s.email);if(s.phone)c.push(s.phone);if(s.location)c.push(s.location);if(s.linkedin)c.push(s.linkedin);if(s.github)c.push(s.github);if(s.portfolio)c.push(s.portfolio);s.links.forEach(function(l){if(l.label&&l.url)c.push(l.label+': '+l.url);});
                    if(c.length){L.push(c.join(' | '),'');}
                    if(s.summary){L.push(t('cpSummary'),'--',s.summary,'');}
                    if(s.experiences&&s.experiences.length){
                        L.push(t('cpExp'),'--');s.experiences.forEach(function(e){
                            L.push(e.role+' — '+e.company+' ('+e.period+')');
                            if(e.desc)e.desc.split('\n').forEach(function(ln){L.push(ln.trim());});L.push('');
                        });
                    }
                    if(s.skills&&s.skills.length)L.push(t('cpSkills')+' '+s.skills.join(' / '),'');
                    var txt=L.join('\n');
                    if(navigator.clipboard){
                        navigator.clipboard.writeText(txt).then(function(){App.toast(t('toastCopied'),'success');}).catch(function(){var ta=document.createElement('textarea');ta.value=txt;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();App.toast(t('toastCopied'),'success');});
                    } else {
                        var ta=document.createElement('textarea');ta.value=txt;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();this.toast(t('toastCopied'),'success');
                    }
                },

                save:function(){
                    try{
                        this.profiles.list[this.profiles.activeId].state=JSON.parse(JSON.stringify(this.s));
                        localStorage.setItem(LSPROF,JSON.stringify(this.profiles));
                        this.flashSave();
                    }
                    catch(e){if(e.name==='QuotaExceededError')this.toast(t('toastStorage'),'error');}
                },

                loadProfiles:function(){
                    var raw=localStorage.getItem(LSPROF);
                    if(raw){try{this.profiles=JSON.parse(raw);}catch(e){}}
                    var active=this.profiles.list[this.profiles.activeId];
                    if(active&&active.state){this.s=norm(active.state);}
                },

                switchProfile:function(id){
                    if(!this.profiles.list[id])return;
                    this.profiles.activeId=id;
                    this.s=norm(this.profiles.list[id].state||{});
                    this.save();this.fullRender();
                    this.toast(t('toastProfilComutat')+this.profiles.list[id].name,'info');
                },

                createProfile:function(){
                    var name=prompt(t('toastNewProfile'),t('toastNewProfileName'));if(!name)return;
                    var id='prof_'+Date.now();
                    this.profiles.list[id]={name:name,state:JSON.parse(JSON.stringify(this.s))};
                    this.profiles.activeId=id;
                    this.save();this.fullRender();
                    this.toast('"'+name+'"'+t('toastProfilCreat'),'success');
                },

                renameProfile:function(){
                    var curr=this.profiles.list[this.profiles.activeId],newName=prompt(t('toastRenameProfile'),curr.name);
                    if(!newName)return;
                    curr.name=newName;this.save();this.renderProfileSelector();
                    this.toast(t('toastProfilRedenumit'),'success');
                },

                deleteProfile:function(){
                    var keys=Object.keys(this.profiles.list);
                    if(keys.length<=1){this.toast(t('toastProfilUnic'),'warning');return;}
                    var curr=this.profiles.list[this.profiles.activeId];
                    if(!confirm(t('toastConfirmDel').replace('%s',curr.name)))return;
                    var toDelete=this.profiles.activeId,nextId=keys.find(function(k){return k!==toDelete;});
                    delete this.profiles.list[toDelete];
                    this.profiles.activeId=nextId;
                    this.s=norm(this.profiles.list[nextId].state||{});
                    this.save();this.fullRender();
                    this.toast(t('toastProfilSters'),'info');
                },

                renderProfileSelector:function(){
                    var sel=$('profileSelect');if(!sel)return;
                    sel.replaceChildren();
                    var self=this;
                    Object.keys(this.profiles.list).forEach(function(id){
                        var opt=document.createElement('option');
                        opt.value=id;opt.textContent=self.profiles.list[id].name;
                        opt.selected=id===self.profiles.activeId;
                        sel.appendChild(opt);
                    });
                },

                exportJSON:function(){
                    var dt=new Date().toISOString().slice(0,10);
                    var name=(this.s.name||'CV').replace(/\s+/g,'_');
                    var a=document.createElement('a');
                    a.href='data:text/json;charset=utf-8,'+encodeURIComponent(JSON.stringify(this.s,null,2));
                    a.download=name+'_'+dt+'.json';
                    document.body.appendChild(a);a.click();a.remove();
                    this.toast(t('toastJSONOk'),'success');
                },

                importJSON:function(e){
                    var self=this,f=e.target.files[0];if(!f)return;
                    if(f.size>2*1024*1024){this.toast(t('toastImportErr'),'error');e.target.value='';return;}
                    var r=new FileReader();
                    r.onload=function(ev){
                        try{
                            self.s=norm(JSON.parse(ev.target.result));
                            self.fullRender();
                            self.toast(t('toastImportOk'),'success');
                        }catch(err){self.toast(t('toastImportErr'),'error');}
                    };
                    r.readAsText(f);e.target.value='';
                }
            };

            window.App = App;
            App.init();
            if (!firebaseReady) {
                var onFirebaseScriptsReady = function () {
                    if (initFirebaseSdk()) {
                        App.initFirebaseAuth();
                    }
                };
                if (document.readyState === 'loading') {
                    document.addEventListener('DOMContentLoaded', onFirebaseScriptsReady, { once: true });
                } else {
                    window.addEventListener('load', onFirebaseScriptsReady, { once: true });
                }
            }
        })();