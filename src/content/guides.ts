import type { Locale } from '../app/routes';
export const guideIds = [
  'post-quantum-encryption',
  'ml-kem-768',
  'fips-203',
  'browser-encryption',
  'zero-knowledge',
  'aes-256-gcm',
  'post-quantum-and-traditional',
  'without-uploads',
  'without-accounts',
  'share-encrypted-files',
  'generate-keys',
  'protect-private-keys',
  'sign-files',
  'verify-signatures',
  'file-hashes',
  'verify-encrypted-files',
] as const;
export type GuideId = (typeof guideIds)[number];
type Entry = readonly [title: string, explanation: string, example: string];
export const guides: Record<Locale, Record<GuideId, Entry>> = {
  en: {
    'post-quantum-encryption': [
      'What is post-quantum encryption?',
      'Post-quantum public-key encryption uses standardized post-quantum key establishment to obtain a shared secret, then a symmetric cipher protects the file. PQVault combines ML-KEM-768, HKDF-SHA-384 and AES-256-GCM; password mode instead starts from Argon2id and is not public-key encryption. Standardized algorithms do not make a new file format or browser application independently audited.',
      'Choose ML-KEM mode with the recipient’s verified public key; keep the corresponding private key offline.',
    ],
    'ml-kem-768': [
      'How does ML-KEM-768 work?',
      'ML-KEM-768 is a key-encapsulation mechanism, not a bulk file cipher or signature scheme. Key generation produces public/private keys; encapsulation yields a ciphertext and shared secret; decapsulation recovers a secret with the private key. PQVault derives a fresh AES key from that secret. A successful decapsulation call alone does not authenticate a file or identify its sender.',
      'Exchange the public key and compare its full fingerprint independently before encrypting.',
    ],
    'fips-203': [
      'What is NIST FIPS 203?',
      'FIPS 203 specifies final ML-KEM algorithms, encodings and parameter sets. ML-KEM-768 is PQVault’s selected set; old Kyber encodings must not be silently treated as final ML-KEM. Published test vectors check functional implementation behavior. Passing them does not certify the application under FIPS 140-3 or audit its protocol, hosting and key handling.',
      'Import only a documented ML-KEM-768 encoding; reject unknown suites instead of guessing.',
    ],
    'browser-encryption': [
      'How does browser-based encryption work?',
      'The browser downloads application code, then reads selected file slices locally. Dedicated workers run the cryptographic library and Web Crypto; the host need only serve static assets. This avoids a file-processing backend, but requires trusting the delivered code, browser and device. An altered origin or TLS-terminating proxy can replace the application despite local processing.',
      'Inspect the Security page and use a verified local static build when evaluating offline behavior.',
    ],
    'zero-knowledge': [
      'Is local encryption zero knowledge?',
      'Local processing means PQVault does not intentionally upload files, keys or passwords. It is not a zero-knowledge proof system and cannot demonstrate that a compromised browser or delivery server learned nothing. Hosting still observes ordinary asset requests and access metadata. Privacy claims must distinguish application behavior from guarantees against a malicious delivery environment.',
      'Do not treat “no account” or a matching file hash as proof that a website cannot read secrets.',
    ],
    'aes-256-gcm': [
      'AES-256-GCM explained',
      'AES-256-GCM provides authenticated symmetric encryption with a 256-bit key, a 96-bit nonce and a 128-bit tag in PQVault. Metadata and record framing are bound as associated data. Nonces must be unique for each use of the same key. The experimental STREAM framing additionally checks record sequence, finality and exact end of input before output.',
      'A changed byte, missing final record or wrong password must never produce a completed plaintext download.',
    ],
    'post-quantum-and-traditional': [
      'Post-quantum and traditional encryption',
      'Post-quantum algorithms replace particular public-key functions; they do not replace every symmetric cipher, hash or password KDF. ML-KEM establishes a secret while ML-DSA signs content; AES-GCM encrypts files and Argon2id handles passwords. Compare complete protocols, encoding compatibility and review evidence, not just an algorithm label or a “quantum-safe” badge.',
      'Never reuse an ML-KEM key as a signing key or label password-only encryption as post-quantum public-key encryption.',
    ],
    'without-uploads': [
      'Encrypt files without uploading them',
      'A file picker grants local read access; it does not itself upload the file. PQVault reads bounded slices in a worker and creates output only after the operation completes. Application code and its dependencies must be self-hosted, with no telemetry or user-data endpoints. Browser network tests and a restrictive CSP help check the shipped artifact, not future hostile versions.',
      'Use synthetic data when inspecting network activity; do not put real passwords in screenshots or bug reports.',
    ],
    'without-accounts': [
      'Encrypt files without an account',
      'No account is needed because cryptographic keys and operations live on the device. That also means there is no password reset, escrow or server-side key recovery. The private key export and its password are recovery material under your control. The current experimental application deliberately does not persist them in browser storage.',
      'Export protected private keys, clear the worker, reimport them and test recovery using non-sensitive files.',
    ],
    'share-encrypted-files': [
      'Share encrypted files safely',
      'Obtain the recipient’s ML-KEM public key and verify its full fingerprint over an independent trusted channel. Encrypt locally and send only the encrypted container through your chosen transport. Keep private keys private. Encryption does not prove sender identity, hide file length or revoke copies already received; signatures are a separate operation.',
      'Confirm a public-key fingerprint by a trusted call before sending a synthetic encrypted sample.',
    ],
    'generate-keys': [
      'Generate post-quantum keys',
      'Generate independent ML-KEM-768 and ML-DSA-65 pairs for encryption and signatures. PQVault retains private handles in a dedicated worker and displays public fingerprints. Its proprietary private container stores a protected seed with explicit encoding 2, not a falsely labelled expanded key or a standard PEM file. Generation dates are unknown unless actually recorded.',
      'Generate both pairs, export public and protected private containers, then test each pair after clearing memory.',
    ],
    'protect-private-keys': [
      'Protect private keys',
      'Private exports use Argon2id, a fresh salt and an explicit bounded memory profile, followed by domain-separated HKDF and AES-GCM with authenticated headers. A strong unique password remains necessary. The public key and algorithm remain visible in the container. Lost passwords cannot be recovered, and browser clearing cannot guarantee erasure from swap or crash data.',
      'Keep protected backups on media you control and test recovery before relying on them.',
    ],
    'sign-files': [
      'Sign files with ML-DSA-65',
      'Signing binds exact content and authenticated metadata to a separate ML-DSA private key. PQVault’s attached container includes unencrypted content and uses the standardized HashML-DSA-65/SHA-512 interface, not a custom digest-then-pure-sign substitute. Current total container size is capped at 64 MiB because the provider does not expose the required incremental interface.',
      'Use a signing private key, download the .pqvsig container and share the public key separately.',
    ],
    'verify-signatures': [
      'Verify digital signatures',
      'Supply a trusted ML-DSA public key and the signed container. Verification checks the exact stored header/content transcript, fingerprint, context and signature before extracting content. A valid signature establishes correspondence with the supplied key, not the signer’s real-world identity. Unknown suites, trailing data and modified metadata are rejected rather than interpreted as another format.',
      'Compare the public fingerprint independently, then verify a signed sample before opening extracted content.',
    ],
    'file-hashes': [
      'Calculate and compare file hashes',
      'SHA-256, SHA-384 and SHA-512 produce fixed-size digests from exact file bytes. PQVault processes slices incrementally, with a 1 GiB application cap. Calculation alone does not authenticate a file. Comparison is meaningful only if the expected full hexadecimal digest came from a trusted source; the report distinguishes calculated, match and mismatch.',
      'For SHA-256, paste all 64 hexadecimal characters from a trusted manifest; do not compare only a prefix.',
    ],
    'verify-encrypted-files': [
      'Verify encrypted files',
      'Structural inspection checks public framing, limits, sequence and finality without credentials. It cannot authenticate encrypted metadata or tags. Authentication requires the correct password/private key and checks every record and exact EOF. Decryption authenticates an immutable first pass before releasing plaintext, then uses a second authenticated pass for transactional output.',
      'Choose authentication-only verification to produce a local JSON report without downloading plaintext.',
    ],
  },
  it: {
    'post-quantum-encryption': [
      'Che cos’è la cifratura post-quantistica?',
      'La cifratura post-quantistica a chiave pubblica stabilisce un segreto condiviso, poi un cifrario simmetrico protegge il file. PQVault combina ML-KEM-768, HKDF-SHA-384 e AES-256-GCM. La modalità password parte invece da Argon2id e non è cifratura a chiave pubblica. Standardizzare gli algoritmi non equivale ad approvare il nuovo formato o il browser.',
      'Scegli ML-KEM con la chiave pubblica verificata del destinatario; conserva separatamente la chiave privata.',
    ],
    'ml-kem-768': [
      'Come funziona ML-KEM-768?',
      'ML-KEM-768 incapsula chiavi: non cifra direttamente file e non firma. La generazione crea una coppia; l’incapsulamento produce un cifrato e un segreto; il decapsulamento usa la chiave privata. PQVault deriva una nuova chiave AES dal segreto. Il solo decapsulamento non autentica un file né identifica il mittente.',
      'Confronta l’impronta pubblica completa tramite un canale indipendente prima di cifrare.',
    ],
    'fips-203': [
      'Che cos’è NIST FIPS 203?',
      'FIPS 203 specifica gli algoritmi, le codifiche e i parametri finali di ML-KEM. PQVault sceglie ML-KEM-768, non vecchie codifiche Kyber. I vettori pubblicati verificano il comportamento funzionale: superarli non certifica l’applicazione secondo FIPS 140-3 e non costituisce un audit del protocollo o dell’hosting.',
      'Importa soltanto codifiche ML-KEM-768 documentate; rifiuta suite sconosciute.',
    ],
    'browser-encryption': [
      'Come funziona la cifratura nel browser?',
      'Il browser scarica il codice e legge localmente porzioni dei file selezionati. Worker dedicati eseguono librerie e Web Crypto, senza elaborazione dei file sul server. Occorre comunque fidarsi del codice ricevuto, del browser e del dispositivo: un’origine o proxy TLS compromesso può sostituire l’applicazione.',
      'Leggi la pagina Sicurezza e valuta una build locale verificata per l’uso offline.',
    ],
    'zero-knowledge': [
      'La cifratura locale è zero knowledge?',
      'L’elaborazione locale significa che PQVault non invia intenzionalmente file, chiavi o password. Non è un sistema di prove a conoscenza zero e non dimostra l’assenza di compromissioni del browser o del server di distribuzione. L’hosting osserva comunque richieste di risorse e metadati di accesso.',
      'Non confondere l’assenza di account con una prova che un sito non possa leggere segreti.',
    ],
    'aes-256-gcm': [
      'AES-256-GCM spiegato',
      'PQVault usa AES-256-GCM con chiavi di 256 bit, nonce di 96 bit e tag di 128 bit. I dati associati legano metadati e struttura. Ogni nonce deve essere unico per la stessa chiave. La struttura sperimentale STREAM controlla anche sequenza, record finale e fine esatta del file prima dell’output.',
      'Una modifica, un record finale mancante o una password errata non devono produrre un download in chiaro completato.',
    ],
    'post-quantum-and-traditional': [
      'Cifratura post-quantistica e tradizionale',
      'Gli algoritmi post-quantistici sostituiscono specifiche funzioni a chiave pubblica, non ogni cifrario, hash o KDF. ML-KEM stabilisce segreti, ML-DSA firma, AES-GCM cifra e Argon2id elabora password. Confronta protocolli completi, compatibilità e prove di revisione, non semplici etichette commerciali.',
      'Non usare chiavi ML-KEM per firmare e non chiamare la sola password cifratura post-quantistica a chiave pubblica.',
    ],
    'without-uploads': [
      'Cifrare senza caricare file',
      'Il selettore concede accesso locale: non carica automaticamente un file. PQVault legge porzioni limitate nel worker e rende disponibile l’output solo al completamento. Codice e dipendenze devono essere locali, senza telemetria. Test di rete e CSP verificano una determinata build, non future versioni ostili.',
      'Usa dati sintetici per esaminare la rete; non inserire password reali nelle segnalazioni.',
    ],
    'without-accounts': [
      'Cifrare senza account',
      'Non serve un account perché operazioni e chiavi restano sul dispositivo. Non esistono quindi reset della password, deposito fiduciario o recupero lato server. Esportazione privata e password sono materiale di recupero sotto il tuo controllo. L’applicazione sperimentale non li conserva nello spazio del browser.',
      'Esporta la chiave protetta, cancella il worker e prova a reimportarla con file non sensibili.',
    ],
    'share-encrypted-files': [
      'Condividere file cifrati',
      'Ottieni la chiave pubblica ML-KEM del destinatario e confrontane l’impronta completa su un canale indipendente fidato. Cifra localmente e invia soltanto il contenitore. La cifratura non dimostra l’identità del mittente, non nasconde la lunghezza e non revoca copie ricevute; la firma è separata.',
      'Conferma l’impronta con una chiamata fidata prima di condividere un esempio sintetico.',
    ],
    'generate-keys': [
      'Generare chiavi post-quantistiche',
      'Genera coppie indipendenti ML-KEM-768 e ML-DSA-65. Il worker conserva i riferimenti privati e mostra impronte pubbliche. Il contenitore proprietario usa seed privati protetti con codifica 2: non è una chiave espansa rinominata né un formato PEM standard. Le date non registrate restano sconosciute.',
      'Genera entrambe le coppie, esportale e prova ogni coppia dopo aver cancellato la memoria.',
    ],
    'protect-private-keys': [
      'Proteggere le chiavi private',
      'L’esportazione privata usa Argon2id con salt nuovo e profilo di memoria esplicito, poi HKDF separato per dominio e AES-GCM con intestazione autenticata. Serve comunque una password forte e unica. Chiave pubblica e algoritmo restano visibili. Password perse e tracce in swap non sono recuperabili o cancellabili con garanzia.',
      'Conserva backup protetti su supporti controllati e verifica il ripristino prima dell’uso.',
    ],
    'sign-files': [
      'Firmare con ML-DSA-65',
      'La firma lega contenuto esatto e metadati a una chiave privata ML-DSA separata. Il contenitore allegato non cifra il contenuto e usa l’interfaccia standard HashML-DSA-65/SHA-512, non una firma pura di un digest personalizzato. Il limite totale è 64 MiB per i limiti dell’interfaccia incrementale del provider.',
      'Firma con la chiave privata dedicata e condividi la chiave pubblica separatamente dal .pqvsig.',
    ],
    'verify-signatures': [
      'Verificare firme digitali',
      'Fornisci una chiave pubblica ML-DSA fidata e il contenitore. Prima dell’estrazione si verificano intestazione, contenuto, impronta, contesto e firma. Una firma valida riguarda la chiave fornita, non l’identità reale del firmatario. Suite sconosciute, dati aggiunti e metadati modificati vengono rifiutati.',
      'Confronta l’impronta indipendentemente e verifica un esempio prima di aprire il contenuto estratto.',
    ],
    'file-hashes': [
      'Calcolare e confrontare hash',
      'SHA-256, SHA-384 e SHA-512 producono digest di lunghezza fissa dai byte esatti. PQVault legge porzioni in modo incrementale fino a 1 GiB. Calcolare non autentica: il confronto è significativo solo se l’hash completo atteso proviene da una fonte fidata. Il rapporto distingue calcolo, corrispondenza e differenza.',
      'Per SHA-256 incolla tutte le 64 cifre esadecimali da una fonte fidata, non un prefisso.',
    ],
    'verify-encrypted-files': [
      'Verificare file cifrati',
      'L’ispezione controlla struttura pubblica, limiti, sequenza e record finale senza credenziali, ma non autentica metadati cifrati o tag. L’autenticazione richiede password o chiave privata e controlla ogni record e la fine esatta. La decifratura autentica una prima lettura immutabile prima di rilasciare dati e ripete la verifica durante l’output transazionale.',
      'Scegli la sola autenticazione per ottenere un rapporto JSON locale senza scaricare dati in chiaro.',
    ],
  },
  es: {
    'post-quantum-encryption': [
      '¿Qué es el cifrado poscuántico?',
      'El cifrado poscuántico de clave pública establece un secreto compartido; un cifrado simétrico protege después el archivo. PQVault combina ML-KEM-768, HKDF-SHA-384 y AES-256-GCM. El modo contraseña parte de Argon2id y no es cifrado de clave pública. Los algoritmos normalizados no auditan por sí mismos el formato ni la aplicación.',
      'Elige ML-KEM con la clave pública verificada del destinatario y guarda aparte la privada.',
    ],
    'ml-kem-768': [
      '¿Cómo funciona ML-KEM-768?',
      'ML-KEM-768 encapsula claves, no cifra archivos directamente ni firma. La generación crea un par; la encapsulación produce un texto cifrado y un secreto; la desencapsulación usa la clave privada. PQVault deriva una nueva clave AES del secreto. La desencapsulación sola no autentica el archivo ni identifica al remitente.',
      'Compara la huella pública completa por un canal independiente antes de cifrar.',
    ],
    'fips-203': [
      '¿Qué es NIST FIPS 203?',
      'FIPS 203 especifica los algoritmos, codificaciones y parámetros finales de ML-KEM. PQVault usa ML-KEM-768, no codificaciones Kyber antiguas. Los vectores publicados comprueban el comportamiento funcional; superarlos no certifica la aplicación según FIPS 140-3 ni audita el protocolo o el alojamiento.',
      'Importa solo codificaciones ML-KEM-768 documentadas y rechaza suites desconocidas.',
    ],
    'browser-encryption': [
      '¿Cómo funciona el cifrado en el navegador?',
      'El navegador descarga el código y lee localmente fragmentos de los archivos elegidos. Los workers ejecutan las bibliotecas y Web Crypto sin procesar archivos en el servidor. Sigue siendo necesario confiar en el código recibido, el navegador y el dispositivo: un origen o proxy TLS comprometido puede sustituir la aplicación.',
      'Lee Seguridad y evalúa una compilación local verificada para trabajar sin conexión.',
    ],
    'zero-knowledge': [
      '¿El cifrado local es conocimiento cero?',
      'El procesamiento local significa que PQVault no envía intencionadamente archivos, claves o contraseñas. No es un sistema de pruebas de conocimiento cero ni demuestra que un navegador o servidor comprometidos no hayan visto secretos. El alojamiento sigue observando peticiones de recursos y metadatos de acceso.',
      'No confundas la ausencia de cuentas con una prueba de que una web no puede leer secretos.',
    ],
    'aes-256-gcm': [
      'AES-256-GCM explicado',
      'PQVault usa AES-256-GCM con claves de 256 bits, nonces de 96 bits y etiquetas de 128 bits. Los datos asociados vinculan metadatos y estructura. Cada nonce debe ser único para una misma clave. El formato STREAM experimental comprueba además secuencia, registro final y fin exacto antes de entregar salida.',
      'Cambios, un registro final ausente o una contraseña incorrecta nunca deben producir una descarga completa en claro.',
    ],
    'post-quantum-and-traditional': [
      'Cifrado poscuántico y tradicional',
      'Los algoritmos poscuánticos sustituyen funciones concretas de clave pública, no todo cifrado, hash o KDF. ML-KEM establece secretos, ML-DSA firma, AES-GCM cifra y Argon2id procesa contraseñas. Compara protocolos completos, compatibilidad y pruebas de revisión, no solo etiquetas comerciales.',
      'No uses claves ML-KEM para firmar ni llames poscuántico de clave pública al cifrado solo con contraseña.',
    ],
    'without-uploads': [
      'Cifrar sin subir archivos',
      'El selector concede lectura local; no sube por sí mismo el archivo. PQVault lee fragmentos acotados en un worker y entrega salida al terminar. Código y dependencias deben alojarse localmente sin telemetría. Las pruebas de red y la CSP comprueban una compilación concreta, no futuras versiones hostiles.',
      'Usa datos sintéticos al inspeccionar la red; no incluyas contraseñas reales en informes de errores.',
    ],
    'without-accounts': [
      'Cifrar sin cuenta',
      'No hace falta cuenta porque las claves y operaciones permanecen en el dispositivo. Tampoco hay restablecimiento de contraseña, depósito de claves o recuperación en el servidor. La exportación privada y su contraseña son material de recuperación bajo tu control. La aplicación experimental no los conserva en el almacenamiento del navegador.',
      'Exporta la clave protegida, borra el worker y prueba la importación con archivos no sensibles.',
    ],
    'share-encrypted-files': [
      'Compartir archivos cifrados',
      'Obtén la clave pública ML-KEM del destinatario y compara su huella completa por un canal independiente de confianza. Cifra localmente y envía solo el contenedor. El cifrado no identifica al remitente, no oculta la longitud ni revoca copias recibidas; las firmas son una operación aparte.',
      'Confirma la huella en una llamada de confianza antes de compartir una muestra sintética.',
    ],
    'generate-keys': [
      'Generar claves poscuánticas',
      'Genera pares independientes ML-KEM-768 y ML-DSA-65. El worker conserva referencias privadas y muestra huellas públicas. El contenedor propietario usa semillas privadas protegidas con codificación 2: no son claves expandidas renombradas ni PEM estándar. Las fechas no registradas siguen siendo desconocidas.',
      'Genera ambos pares, expórtalos y prueba cada uno después de borrar la memoria.',
    ],
    'protect-private-keys': [
      'Proteger claves privadas',
      'La exportación privada usa Argon2id con sal nueva y perfil explícito de memoria, seguido de HKDF con separación de dominio y AES-GCM con cabecera autenticada. Sigue haciendo falta una contraseña fuerte y única. Clave pública y algoritmo quedan visibles. Limpiar el navegador no garantiza borrar rastros de intercambio o fallos.',
      'Conserva copias protegidas en medios controlados y comprueba su recuperación antes de usarlas.',
    ],
    'sign-files': [
      'Firmar con ML-DSA-65',
      'La firma vincula contenido exacto y metadatos a una clave privada ML-DSA independiente. El contenedor adjunto no cifra su contenido y usa la interfaz estándar HashML-DSA-65/SHA-512, no la firma pura de un resumen personalizado. El límite total es 64 MiB por la interfaz incremental del proveedor.',
      'Firma con la clave privada de firma y comparte su clave pública aparte del .pqvsig.',
    ],
    'verify-signatures': [
      'Verificar firmas digitales',
      'Proporciona una clave pública ML-DSA de confianza y el contenedor. Antes de extraer se comprueban cabecera, contenido, huella, contexto y firma. Una firma válida corresponde a la clave suministrada, no demuestra identidad real. Se rechazan suites desconocidas, datos añadidos y metadatos modificados.',
      'Compara la huella independientemente y verifica una muestra antes de abrir el contenido extraído.',
    ],
    'file-hashes': [
      'Calcular y comparar hashes',
      'SHA-256, SHA-384 y SHA-512 producen resúmenes de tamaño fijo de los bytes exactos. PQVault lee fragmentos incrementalmente hasta 1 GiB. Calcular no autentica: comparar solo tiene sentido si el hash completo esperado procede de una fuente de confianza. El informe distingue cálculo, coincidencia y diferencia.',
      'Para SHA-256 pega los 64 caracteres hexadecimales de una fuente fiable, no un prefijo.',
    ],
    'verify-encrypted-files': [
      'Verificar archivos cifrados',
      'La inspección comprueba estructura pública, límites, secuencia y final sin credenciales, pero no autentica metadatos cifrados ni etiquetas. La autenticación necesita contraseña o clave privada y verifica cada registro y el fin exacto. El descifrado autentica una primera lectura inmutable y repite la verificación durante la salida transaccional.',
      'Elige solo autenticación para obtener un informe JSON local sin descargar texto claro.',
    ],
  },
  cs: {
    'post-quantum-encryption': [
      'Co je postkvantové šifrování?',
      'Postkvantové šifrování veřejným klíčem nejprve ustaví sdílené tajemství, poté soubor chrání symetrická šifra. PQVault kombinuje ML-KEM-768, HKDF-SHA-384 a AES-256-GCM. Režim hesla začíná Argon2id a není šifrováním veřejným klíčem. Standardizace algoritmu neznamená audit formátu ani aplikace.',
      'Vyberte ML-KEM s ověřeným veřejným klíčem příjemce; soukromý klíč chraňte odděleně.',
    ],
    'ml-kem-768': [
      'Jak funguje ML-KEM-768?',
      'ML-KEM-768 zapouzdřuje klíče, nešifruje přímo soubory ani nepodepisuje. Generování vytváří pár, zapouzdření šifrový text a tajemství, rozbalení používá soukromý klíč. PQVault z tajemství odvodí nový klíč AES. Samotné rozbalení neověřuje autenticitu souboru ani totožnost odesílatele.',
      'Před šifrováním porovnejte celý veřejný otisk nezávislým kanálem.',
    ],
    'fips-203': [
      'Co je NIST FIPS 203?',
      'FIPS 203 určuje finální algoritmy, kódování a parametry ML-KEM. PQVault používá ML-KEM-768, nikoli stará kódování Kyber. Zveřejněné vektory kontrolují funkční chování; jejich splnění necertifikuje aplikaci podle FIPS 140-3 ani neaudituje protokol či hosting.',
      'Importujte pouze dokumentovaná kódování ML-KEM-768; neznámé sady odmítejte.',
    ],
    'browser-encryption': [
      'Jak funguje šifrování v prohlížeči?',
      'Prohlížeč stáhne kód a místně čte části vybraných souborů. Workery spouštějí knihovny a Web Crypto bez zpracování souborů na serveru. Je však třeba důvěřovat doručenému kódu, prohlížeči a zařízení: napadený původ nebo TLS proxy může aplikaci nahradit.',
      'Prostudujte Zabezpečení a pro offline ověření použijte ověřené místní sestavení.',
    ],
    'zero-knowledge': [
      'Je místní šifrování důkazem s nulovou znalostí?',
      'Místní zpracování znamená, že PQVault záměrně neodesílá soubory, klíče ani hesla. Není systémem důkazů s nulovou znalostí a nedokazuje bezpečnost napadeného prohlížeče či distribučního serveru. Hosting stále pozoruje požadavky na prostředky a přístupová metadata.',
      'Nezaměňujte absenci účtu za důkaz, že web nemůže číst tajná data.',
    ],
    'aes-256-gcm': [
      'Vysvětlení AES-256-GCM',
      'PQVault používá AES-256-GCM s 256bitovými klíči, 96bitovými nonce a 128bitovými tagy. Přidružená data vážou metadata i strukturu. Nonce musí být pro stejný klíč jedinečné. Experimentální formát STREAM před výstupem navíc kontroluje pořadí, poslední záznam a přesný konec.',
      'Změna, chybějící poslední záznam či nesprávné heslo nesmí vytvořit dokončené otevřené stažení.',
    ],
    'post-quantum-and-traditional': [
      'Postkvantové a tradiční šifrování',
      'Postkvantové algoritmy nahrazují určité funkce veřejných klíčů, nikoli každou šifru, hash či KDF. ML-KEM ustavuje tajemství, ML-DSA podepisuje, AES-GCM šifruje a Argon2id zpracovává hesla. Porovnávejte celé protokoly, kompatibilitu a důkazy přezkoumání, ne reklamní označení.',
      'Nepoužívejte ML-KEM k podpisům ani neoznačujte samotné heslo za postkvantové šifrování veřejným klíčem.',
    ],
    'without-uploads': [
      'Šifrování bez nahrávání souborů',
      'Výběr souboru poskytuje místní čtení, nikoli automatické nahrání. PQVault čte omezené části ve workeru a výstup zpřístupní po dokončení. Kód i závislosti musí být místní, bez telemetrie. Síťové testy a CSP ověřují konkrétní sestavení, ne budoucí škodlivé verze.',
      'Při kontrole sítě používejte syntetická data, nikoli skutečná hesla v hlášeních chyb.',
    ],
    'without-accounts': [
      'Šifrování bez účtu',
      'Účet není potřeba, protože klíče a operace zůstávají na zařízení. Neexistuje ani reset hesla, úschova klíčů či serverová obnova. Soukromý export a jeho heslo jsou obnovovací materiál pod vaší kontrolou. Experimentální aplikace je v úložišti prohlížeče neuchovává.',
      'Exportujte chráněný klíč, vymažte worker a vyzkoušejte import s necitlivými soubory.',
    ],
    'share-encrypted-files': [
      'Bezpečné sdílení šifrovaných souborů',
      'Získejte veřejný klíč ML-KEM příjemce a nezávislým důvěryhodným kanálem porovnejte celý otisk. Šifrujte místně a posílejte pouze kontejner. Šifrování nepotvrzuje odesílatele, neskrývá délku a neodvolává doručené kopie; podpisy jsou samostatné.',
      'Před odesláním syntetického vzorku potvrďte otisk důvěryhodným hovorem.',
    ],
    'generate-keys': [
      'Generování postkvantových klíčů',
      'Generujte nezávislé páry ML-KEM-768 a ML-DSA-65. Worker uchovává soukromé odkazy a zobrazuje veřejné otisky. Vlastní kontejner používá chráněná soukromá semena s kódováním 2, nikoli přejmenované rozšířené klíče nebo standardní PEM. Nezaznamenaná data vzniku zůstávají neznámá.',
      'Vygenerujte oba páry, exportujte je a po vymazání paměti oba otestujte.',
    ],
    'protect-private-keys': [
      'Ochrana soukromých klíčů',
      'Soukromý export používá Argon2id s novou solí a výslovným paměťovým profilem, následně doménově oddělené HKDF a AES-GCM s autentizovanou hlavičkou. Stále je potřeba silné jedinečné heslo. Veřejný klíč a algoritmus zůstávají viditelné. Čištění prohlížeče nezaručuje odstranění stop ve swapu či výpisech pádu.',
      'Uchovávejte chráněné zálohy na vlastních médiích a před použitím ověřte obnovu.',
    ],
    'sign-files': [
      'Podepisování pomocí ML-DSA-65',
      'Podpis váže přesný obsah a metadata k oddělenému soukromému klíči ML-DSA. Připojený kontejner obsah nešifruje a používá standardní rozhraní HashML-DSA-65/SHA-512, ne vlastní podpis předem vypočteného hashe. Celkový limit je 64 MiB kvůli inkrementálnímu rozhraní poskytovatele.',
      'Podepište soubor podpisovým soukromým klíčem a veřejný klíč sdílejte odděleně od .pqvsig.',
    ],
    'verify-signatures': [
      'Ověřování digitálních podpisů',
      'Dodejte důvěryhodný veřejný klíč ML-DSA a kontejner. Před extrakcí se ověří hlavička, obsah, otisk, kontext a podpis. Platný podpis odpovídá dodanému klíči, nikoli nutně skutečné totožnosti. Neznámé sady, přidaná data a změněná metadata se odmítají.',
      'Nezávisle porovnejte otisk a ověřte vzorek před otevřením získaného obsahu.',
    ],
    'file-hashes': [
      'Výpočet a porovnání hashů',
      'SHA-256, SHA-384 a SHA-512 vytvářejí otisky pevné délky z přesných bajtů. PQVault čte části inkrementálně do 1 GiB. Výpočet neověřuje autenticitu; porovnání má význam jen s úplným očekávaným hashem z důvěryhodného zdroje. Zpráva odlišuje výpočet, shodu a neshodu.',
      'Pro SHA-256 vložte všech 64 hexadecimálních znaků z důvěryhodného manifestu, nikoli jen začátek.',
    ],
    'verify-encrypted-files': [
      'Ověřování šifrovaných souborů',
      'Kontrola bez přihlašovacích údajů ověřuje veřejnou strukturu, limity, pořadí a konec, nikoli šifrovaná metadata či tagy. Autentizace potřebuje heslo nebo soukromý klíč a kontroluje každý záznam i přesný konec. Dešifrování nejprve autentizuje neměnný vstup a při transakčním výstupu kontrolu opakuje.',
      'Zvolte ověření autenticity pro místní JSON zprávu bez stahování otevřených dat.',
    ],
  },
  uk: {
    'post-quantum-encryption': [
      'Що таке постквантове шифрування?',
      'Постквантове шифрування відкритим ключем спочатку встановлює спільний секрет, а симетричний шифр захищає файл. PQVault поєднує ML-KEM-768, HKDF-SHA-384 та AES-256-GCM. Режим пароля використовує Argon2id і не є шифруванням відкритим ключем. Стандарт алгоритму не означає аудит формату чи застосунку.',
      'Виберіть ML-KEM із перевіреним відкритим ключем одержувача; зберігайте закритий ключ окремо.',
    ],
    'ml-kem-768': [
      'Як працює ML-KEM-768?',
      'ML-KEM-768 інкапсулює ключі, а не шифрує файли безпосередньо й не підписує. Генерація створює пару; інкапсуляція — шифротекст і секрет; декапсуляція використовує закритий ключ. PQVault виводить із секрету новий ключ AES. Сама декапсуляція не автентифікує файл і не встановлює відправника.',
      'Перед шифруванням порівняйте повний відбиток незалежним каналом.',
    ],
    'fips-203': [
      'Що таке NIST FIPS 203?',
      'FIPS 203 визначає остаточні алгоритми, кодування й параметри ML-KEM. PQVault використовує ML-KEM-768, не старі кодування Kyber. Опубліковані вектори перевіряють функціональність; їх проходження не сертифікує застосунок за FIPS 140-3 і не є аудитом протоколу чи хостингу.',
      'Імпортуйте лише документовані кодування ML-KEM-768; відхиляйте невідомі набори алгоритмів.',
    ],
    'browser-encryption': [
      'Як працює шифрування у браузері?',
      'Браузер завантажує код і локально читає частини вибраних файлів. Worker запускають бібліотеки та Web Crypto без серверного оброблення файлів. Однак потрібно довіряти отриманому коду, браузеру й пристрою: скомпрометоване джерело сайту або TLS-проксі може підмінити застосунок.',
      'Прочитайте розділ Безпека та оцініть перевірену локальну збірку для роботи офлайн.',
    ],
    'zero-knowledge': [
      'Чи є локальне шифрування нульовим розголошенням?',
      'Локальне оброблення означає, що PQVault навмисно не передає файли, ключі чи паролі. Це не система доказів із нульовим розголошенням і не доказ безпеки скомпрометованого браузера чи сервера доставки. Хостинг усе одно бачить запити ресурсів і метадані доступу.',
      'Не вважайте відсутність облікового запису доказом того, що сайт не може прочитати секрети.',
    ],
    'aes-256-gcm': [
      'Пояснення AES-256-GCM',
      'PQVault використовує AES-256-GCM із ключами 256 біт, nonce 96 біт і тегами 128 біт. Пов’язані дані зв’язують метадані та структуру. Nonce має бути унікальним для кожного використання того самого ключа. Експериментальний STREAM також перевіряє порядок, останній запис і точний кінець перед виводом.',
      'Зміна, відсутній останній запис або хибний пароль не повинні створювати завершений відкритий файл.',
    ],
    'post-quantum-and-traditional': [
      'Постквантове та традиційне шифрування',
      'Постквантові алгоритми замінюють окремі функції відкритого ключа, а не всі шифри, геші чи KDF. ML-KEM встановлює секрети, ML-DSA підписує, AES-GCM шифрує, Argon2id обробляє паролі. Порівнюйте повні протоколи, сумісність і докази перевірки, а не рекламні позначки.',
      'Не підписуйте ключами ML-KEM і не називайте лише пароль постквантовим шифруванням відкритим ключем.',
    ],
    'without-uploads': [
      'Шифрування без передавання файлів',
      'Вибір файлу надає локальний доступ, а не автоматичне передавання. PQVault читає обмежені частини у worker та видає результат після завершення. Код і залежності мають бути локальними, без телеметрії. Мережеві тести й CSP перевіряють конкретну збірку, не майбутні шкідливі версії.',
      'Перевіряйте мережу із синтетичними даними; не додавайте справжні паролі до звітів про помилки.',
    ],
    'without-accounts': [
      'Шифрування без облікового запису',
      'Обліковий запис не потрібен, бо ключі й операції залишаються на пристрої. Також немає скидання пароля, депонування ключів або серверного відновлення. Закритий експорт і його пароль — ваші матеріали відновлення. Експериментальний застосунок не зберігає їх у сховищі браузера.',
      'Експортуйте захищений ключ, очистьте worker та перевірте імпорт із нечутливими файлами.',
    ],
    'share-encrypted-files': [
      'Безпечний обмін зашифрованими файлами',
      'Отримайте відкритий ключ ML-KEM одержувача й порівняйте повний відбиток незалежним довіреним каналом. Шифруйте локально й надсилайте лише контейнер. Шифрування не визначає відправника, не приховує довжину й не відкликає отримані копії; підписи є окремою операцією.',
      'Підтвердьте відбиток довіреним дзвінком перед обміном синтетичним зразком.',
    ],
    'generate-keys': [
      'Генерація постквантових ключів',
      'Створюйте незалежні пари ML-KEM-768 і ML-DSA-65. Worker зберігає закриті посилання й показує відкриті відбитки. Власний контейнер використовує захищені початкові значення з кодуванням 2, а не перейменовані розгорнуті ключі чи стандартний PEM. Незаписані дати створення залишаються невідомими.',
      'Створіть обидві пари, експортуйте їх і перевірте кожну після очищення пам’яті.',
    ],
    'protect-private-keys': [
      'Захист закритих ключів',
      'Закритий експорт використовує Argon2id із новою сіллю та явним профілем пам’яті, потім HKDF із розділенням доменів і AES-GCM з автентифікованим заголовком. Потрібен сильний унікальний пароль. Відкритий ключ і алгоритм видно. Очищення браузера не гарантує видалення слідів у swap чи дампах.',
      'Зберігайте захищені резервні копії на контрольованих носіях і завчасно перевіряйте відновлення.',
    ],
    'sign-files': [
      'Підписування через ML-DSA-65',
      'Підпис пов’язує точний вміст і метадані з окремим закритим ключем ML-DSA. Приєднаний контейнер не шифрує вміст і використовує стандартний HashML-DSA-65/SHA-512, не власний підпис готового гешу. Загальний ліміт — 64 MiB через обмеження інкрементального інтерфейсу провайдера.',
      'Підпишіть ключем для підписів і передайте відкритий ключ окремо від .pqvsig.',
    ],
    'verify-signatures': [
      'Перевірка цифрових підписів',
      'Надайте довірений відкритий ключ ML-DSA та контейнер. До вилучення перевіряються заголовок, вміст, відбиток, контекст і підпис. Дійсний підпис відповідає наданому ключу, але не доводить особу людини. Невідомі набори, додані дані й змінені метадані відхиляються.',
      'Незалежно порівняйте відбиток і перевірте зразок до відкриття вилученого вмісту.',
    ],
    'file-hashes': [
      'Обчислення й порівняння гешів',
      'SHA-256, SHA-384 і SHA-512 створюють дайджести сталої довжини з точних байтів. PQVault читає частини інкрементально до 1 GiB. Обчислення не автентифікує: порівняння має сенс лише з повним очікуваним гешем із довіреного джерела. Звіт розрізняє обчислення, збіг і розбіжність.',
      'Для SHA-256 вставте всі 64 шістнадцяткові символи з довіреного маніфесту, не лише початок.',
    ],
    'verify-encrypted-files': [
      'Перевірка зашифрованих файлів',
      'Огляд без облікових даних перевіряє відкриту структуру, межі, порядок і кінець, але не автентифікує зашифровані метадані й теги. Автентифікація потребує пароля чи закритого ключа й перевіряє всі записи та точний кінець. Розшифрування спершу автентифікує незмінний ввід і повторює перевірку під час транзакційного виводу.',
      'Виберіть лише автентифікацію для локального JSON-звіту без завантаження відкритих даних.',
    ],
  },
  ru: {
    'post-quantum-encryption': [
      'Что такое постквантовое шифрование?',
      'Постквантовое шифрование с открытым ключом сначала устанавливает общий секрет, затем симметричный шифр защищает файл. PQVault сочетает ML-KEM-768, HKDF-SHA-384 и AES-256-GCM. Режим пароля использует Argon2id и не является шифрованием с открытым ключом. Стандарт алгоритма не означает аудит формата или приложения.',
      'Выберите ML-KEM с проверенным открытым ключом получателя; храните закрытый ключ отдельно.',
    ],
    'ml-kem-768': [
      'Как работает ML-KEM-768?',
      'ML-KEM-768 инкапсулирует ключи, а не шифрует файлы напрямую и не подписывает. Генерация создаёт пару, инкапсуляция — шифротекст и секрет, декапсуляция использует закрытый ключ. PQVault выводит из секрета новый ключ AES. Сама декапсуляция не аутентифицирует файл и не устанавливает отправителя.',
      'Перед шифрованием сравните полный отпечаток по независимому каналу.',
    ],
    'fips-203': [
      'Что такое NIST FIPS 203?',
      'FIPS 203 задаёт окончательные алгоритмы, кодировки и параметры ML-KEM. PQVault использует ML-KEM-768, а не старые кодировки Kyber. Опубликованные векторы проверяют функциональность; их прохождение не сертифицирует приложение по FIPS 140-3 и не является аудитом протокола или хостинга.',
      'Импортируйте только документированные кодировки ML-KEM-768 и отклоняйте неизвестные наборы.',
    ],
    'browser-encryption': [
      'Как работает шифрование в браузере?',
      'Браузер загружает код и локально читает части выбранных файлов. Worker выполняют библиотеки и Web Crypto без серверной обработки файлов. Но нужно доверять полученному коду, браузеру и устройству: скомпрометированный источник сайта или TLS-прокси может подменить приложение.',
      'Прочитайте раздел Безопасность и оцените проверенную локальную сборку для работы офлайн.',
    ],
    'zero-knowledge': [
      'Является ли локальное шифрование нулевым разглашением?',
      'Локальная обработка означает, что PQVault намеренно не передаёт файлы, ключи или пароли. Это не система доказательств с нулевым разглашением и не доказательство безопасности скомпрометированного браузера или сервера доставки. Хостинг всё равно видит запросы ресурсов и метаданные доступа.',
      'Не считайте отсутствие аккаунта доказательством того, что сайт не может прочитать секреты.',
    ],
    'aes-256-gcm': [
      'Объяснение AES-256-GCM',
      'PQVault использует AES-256-GCM с ключами 256 бит, nonce 96 бит и тегами 128 бит. Связанные данные связывают метаданные и структуру. Nonce должен быть уникальным при каждом использовании одного ключа. Экспериментальный STREAM дополнительно проверяет порядок, последний блок и точный конец до выдачи результата.',
      'Изменение, отсутствующий последний блок или неверный пароль не должны создавать завершённый открытый файл.',
    ],
    'post-quantum-and-traditional': [
      'Постквантовое и традиционное шифрование',
      'Постквантовые алгоритмы заменяют отдельные функции открытого ключа, а не все шифры, хеши или KDF. ML-KEM устанавливает секреты, ML-DSA подписывает, AES-GCM шифрует, Argon2id обрабатывает пароли. Сравнивайте полные протоколы, совместимость и доказательства проверки, а не рекламные обозначения.',
      'Не подписывайте ключами ML-KEM и не называйте только пароль постквантовым шифрованием с открытым ключом.',
    ],
    'without-uploads': [
      'Шифрование без передачи файлов',
      'Выбор файла даёт локальное чтение, а не автоматическую передачу. PQVault читает ограниченные части в worker и выдаёт результат после завершения. Код и зависимости должны быть локальными, без телеметрии. Сетевые тесты и CSP проверяют конкретную сборку, а не будущие вредоносные версии.',
      'Проверяйте сеть на синтетических данных; не добавляйте настоящие пароли в сообщения об ошибках.',
    ],
    'without-accounts': [
      'Шифрование без аккаунта',
      'Аккаунт не нужен, поскольку ключи и операции остаются на устройстве. Также нет сброса пароля, депонирования ключей или серверного восстановления. Закрытый экспорт и его пароль — ваши материалы восстановления. Экспериментальное приложение не хранит их в хранилищах браузера.',
      'Экспортируйте защищённый ключ, очистите worker и проверьте импорт с нечувствительными файлами.',
    ],
    'share-encrypted-files': [
      'Безопасный обмен зашифрованными файлами',
      'Получите открытый ключ ML-KEM адресата и сравните полный отпечаток по независимому доверенному каналу. Шифруйте локально и передавайте только контейнер. Шифрование не определяет отправителя, не скрывает длину и не отзывает полученные копии; подписи — отдельная операция.',
      'Подтвердите отпечаток доверенным звонком перед обменом синтетическим образцом.',
    ],
    'generate-keys': [
      'Генерация постквантовых ключей',
      'Создавайте независимые пары ML-KEM-768 и ML-DSA-65. Worker хранит закрытые ссылки и показывает открытые отпечатки. Собственный контейнер использует защищённые начальные значения с кодировкой 2, а не переименованные развёрнутые ключи или стандартный PEM. Незаписанные даты создания остаются неизвестными.',
      'Создайте обе пары, экспортируйте их и проверьте каждую после очистки памяти.',
    ],
    'protect-private-keys': [
      'Защита закрытых ключей',
      'Закрытый экспорт использует Argon2id с новой солью и явным профилем памяти, затем HKDF с разделением доменов и AES-GCM с аутентифицированным заголовком. Нужен сильный уникальный пароль. Открытый ключ и алгоритм видны. Очистка браузера не гарантирует удаление следов в swap или дампах.',
      'Храните защищённые резервные копии на подконтрольных носителях и заранее проверяйте восстановление.',
    ],
    'sign-files': [
      'Подписание с ML-DSA-65',
      'Подпись связывает точное содержимое и метаданные с отдельным закрытым ключом ML-DSA. Прикреплённый контейнер не шифрует содержимое и использует стандартный HashML-DSA-65/SHA-512, не собственную подпись готового хеша. Общий предел — 64 MiB из-за ограничений инкрементального интерфейса провайдера.',
      'Подпишите ключом подписи и передайте открытый ключ отдельно от .pqvsig.',
    ],
    'verify-signatures': [
      'Проверка цифровых подписей',
      'Предоставьте доверенный открытый ключ ML-DSA и контейнер. До извлечения проверяются заголовок, содержимое, отпечаток, контекст и подпись. Действительная подпись соответствует данному ключу, но не доказывает личность человека. Неизвестные наборы, добавленные данные и изменённые метаданные отклоняются.',
      'Независимо сравните отпечаток и проверьте образец до открытия извлечённого содержимого.',
    ],
    'file-hashes': [
      'Вычисление и сравнение хешей',
      'SHA-256, SHA-384 и SHA-512 создают дайджесты постоянной длины из точных байтов. PQVault читает части инкрементально до 1 GiB. Вычисление не аутентифицирует: сравнение осмысленно только с полным ожидаемым хешем из доверенного источника. Отчёт различает вычисление, совпадение и расхождение.',
      'Для SHA-256 вставьте все 64 шестнадцатеричных символа из доверенного манифеста, не только начало.',
    ],
    'verify-encrypted-files': [
      'Проверка зашифрованных файлов',
      'Проверка без учётных данных проверяет открытую структуру, пределы, порядок и конец, но не аутентифицирует зашифрованные метаданные и теги. Аутентификация требует пароль или закрытый ключ и проверяет все записи и точный конец. Расшифрование сначала аутентифицирует неизменный ввод и повторяет проверку при транзакционном выводе.',
      'Выберите только аутентификацию для локального JSON-отчёта без скачивания открытых данных.',
    ],
  },
};

export function guideReference(id: GuideId): { name: string; url: string } {
  if (id === 'sign-files' || id === 'verify-signatures')
    return {
      name: 'NIST FIPS 204',
      url: 'https://doi.org/10.6028/NIST.FIPS.204',
    };
  if (id === 'aes-256-gcm' || id === 'verify-encrypted-files')
    return {
      name: 'NIST SP 800-38D',
      url: 'https://doi.org/10.6028/NIST.SP.800-38D',
    };
  if (id === 'protect-private-keys')
    return { name: 'RFC 9106', url: 'https://www.rfc-editor.org/rfc/rfc9106' };
  if (id === 'file-hashes')
    return {
      name: 'NIST FIPS 180-4',
      url: 'https://doi.org/10.6028/NIST.FIPS.180-4',
    };
  if (
    [
      'browser-encryption',
      'without-uploads',
      'zero-knowledge',
      'without-accounts',
    ].includes(id)
  )
    return {
      name: 'W3C Web Cryptography API',
      url: 'https://www.w3.org/TR/WebCryptoAPI/',
    };
  return {
    name: 'NIST FIPS 203',
    url: 'https://doi.org/10.6028/NIST.FIPS.203',
  };
}
