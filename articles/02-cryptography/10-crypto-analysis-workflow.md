## ال Crypto Analysis Workflow: من ال Sample لل Verdict

تسع مقالات وانت بتبني ال building blocks واحد واحد. ال ciphers وال modes وال key exchange وال hybrid scheme وال key derivation والغلطات وال key hunting

المقال ده بيربطهم في workflow واحد. لما يجيلك ransomware sample وتحتاج تحدد: في فرصة لل decryption من غير دفع ولا لا؟

## Phase 1: ال Triage

قبل ما تفتح debugger او disassembler. الاول:

### تعرف ال Family

ال file extension بتاع الملفات المشفرة بيديك hint اولي. ".lockbit" واضحة. ".basta" واضحة. بس مش كل ال extensions unique

ال ransom note فيه معلومات اكتر: ال email addresses، ال Tor links، ال payment instructions. كل family ليها style معين

ID Ransomware (id-ransomware.malwarehunterteam.com) بتاخد sample من الملف المشفر او ال ransom note وبتقولك ال family

ليه مهم تعرف ال family الاول؟ عشان ممكن يكون في decryptor موجود اصلا. No More Ransom project (nomoreransom.org) عندهم decryptors لعشرات ال families. لو ال family واحدة منهم خلاص، مش محتاج تحلل

### تعرف ال Version

نفس ال family ممكن يكون ليها versions مختلفة. ال version القديم ممكن يكون breakable وال الجديد لا. TeslaCrypt V1 و V2 كانوا breakable، V3 و V4 لا (لحد ما ال developers نشروا ال master key بنفسهم)

ال version بيبان من ال magic bytes في ال file footer، او من ال ransom note format، او من ال binary نفسه

### تجمع ال Artifacts

قبل ما تبدأ ال analysis:
- ال ransomware binary (من ال disk او ال memory dump)
- ال ransom note (فيه ال victim identifier وممكن ال encrypted key)
- sample من الملفات المشفرة (اتنين تلاتة على الاقل)
- ال original version بتاع واحد من الملفات المشفرة (لو ممكن). ده مهم لل known-plaintext scenarios
- ال memory dump لو موجود
- ال network logs لو موجودة

## Phase 2: ال Static Crypto Identification

بتفتح ال binary في IDA او Ghidra وبتدور على ال crypto:

### ال Constants Search

اول حاجة: signsrch او FindCrypt plugin لل IDA. بيدور على ال crypto constants المعروفة:

```
AES S-Box:           63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76...
ChaCha20 constant:   "expand 32-byte k" (65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B)
SHA-256 init:        6A 09 E6 67 BB 67 AE 85 3C 6E F3 72 A5 4F F5 3A...
RSA public key:      30 82 (ASN.1 SEQUENCE header)
```

ال constants بتقولك ايه ال algorithms المستخدمة. لو لاقيت AES S-Box و RSA header عرفت: hybrid scheme مع AES + RSA

لو ملاقيتش اي constants معروفة: ال developer عمل custom implementation (غالبا ضعيف) او ال binary obfuscated (ال constants مش plaintext)

### ال API Imports

على Windows بتبص على ال imports table:

```
CryptoAPI (advapi32.dll):
  CryptAcquireContext, CryptGenKey, CryptEncrypt, CryptExportKey...

CNG (bcrypt.dll):
  BCryptOpenAlgorithmProvider, BCryptGenerateSymmetricKey, BCryptEncrypt...

Random:
  CryptGenRandom, BCryptGenRandom, RtlGenRandom...
```

لو ال binary بيستخدم CryptoAPI: ال key management بتكون في ال CryptoAPI structures (بتساعدك في ال memory analysis)

لو مفيش crypto imports: ال developer عمل ال crypto بنفسه. ده بشارة خير

### ال Strings

بعض ال ransomware بيسيب strings مفيدة:

```
"AES-256-CBC"          → ال mode
"RSA-2048"             → ال key size
"BEGIN RSA PUBLIC KEY" → embedded public key
file extensions list   → ال target files
registry paths         → فين بيخزن ال key
URLs                   → ال C2 communication
```

## Phase 3: ال Dynamic Crypto Analysis

بتشغل ال sample في sandbox وبتراقب ال crypto operations:

### ال Breakpoints

بتحط breakpoints على ال crypto APIs:

**CryptGenRandom / BCryptGenRandom**: بتشوف ال buffer وال size. ده ال random key material. بتسجل ال values

**CryptEncrypt / BCryptEncrypt**: بتشوف ال plaintext (قبل ال encryption) وال key handle وال output. بتعرف ال block size (CBC = 16, ChaCha20 = 64)

**CryptExportKey**: لما ال ransomware بيعمل export لل key عشان يشفره بال RSA. بتشوف ال key بالظبط

**CreateFile / ReadFile / WriteFile**: بتشوف ال file I/O. بتعرف ايه الملفات بتتشفر وبأي ترتيب. وبتشوف ال file footer structure

### ال Key Flow Tracing

بتتبع ال key من لحظة ما اتولد:

```
1. CryptGenRandom → buffer X (ده ال raw key material)
2. ال buffer X بيتمرر على function Y (ده ال KDF لو موجود)
3. ال output بتاع Y بيتمرر لل CryptImportKey (ده ال encryption key)
4. CryptEncrypt بيستخدم ال key handle
5. ال key buffer X بيتعمله VirtualFree / HeapFree
   → هل اتعمله zero قبل ال free؟ لو لا: ال key لسه في ال memory
```

### ال File Format Reverse Engineering

بتشفر ملف معروف (test file عملته بنفسك) وبتقارن:

```
Original:    [plaintext data..................]
Encrypted:   [encrypted data........][footer]

ال footer بتعمله hex dump:
00: XX XX XX XX ... (encrypted per-file key? IV? nonce?)
20: XX XX XX XX ... (original file size?)
30: XX XX XX XX ... (magic bytes? version?)
```

بتقارن ال footer size مع ال expected sizes:
- 32 bytes = AES-256 key
- 12-16 bytes = IV/nonce
- 4-8 bytes = metadata

بتعمل ده لاكتر من ملف وبتشوف: ايه ال bytes اللي بتتغير بين الملفات (ال per-file key وال IV) وايه اللي ثابت (ال victim key وال magic bytes)

## Phase 4: ال Vulnerability Assessment

بعد ما عرفت ال crypto scheme بتسأل الاسئلة دي بالترتيب:

### 1. ال Key Generation ضعيف؟

ايه ال random source؟
- CryptGenRandom / BCryptGenRandom → secure. مش هتكسره
- rand() / srand(time()) → breakable. هتولد كل ال possible keys
- GetTickCount / QueryPerformanceCounter → ممكن breakable لو عندك ال approximate time
- custom PRNG → بتحلله وغالبا breakable

### 2. ال Key لسه في ال Memory؟

ال key اتعمله zero بعد الاستخدام؟
- SecureZeroMemory + free → ال key ممكن يكون overwritten
- free() بس → ال key لسه في ال heap
- مفيش free → ال key بالتأكيد في ال memory

### 3. ال Key على ال Disk؟

فين ال ransomware بيخزن ال key material؟
- Registry (clear) → خلاص
- Registry (encrypted) → محتاج ال encryption key
- File on disk (clear) → خلاص
- File footer (encrypted per-file key) → محتاج ال victim private key
- Ransom note (encrypted victim key) → محتاج ال master private key

### 4. ال Key على ال Network؟

ال ransomware بعت ال key لل C2؟
- HTTP plaintext → لو عندك logs خلاص
- HTTP encrypted (key مشفر بال master public) → مش مفيد
- DNS exfiltration → لو عندك DNS logs ممكن تجمع ال key
- مفيش network communication → ECDH-based، مفيش key على ال network

### 5. ال Encryption Mode فيه Bug؟

- ECB → ال patterns بتبان بس مش هتفك الملف
- CBC من غير authentication → ال bit flipping ممكن بس محدود الفايدة
- CTR/ChaCha20 مع nonce reuse → لو عندك known plaintext تقدر تطلع ال keystream
- GCM/ChaCha20-Poly1305 → authenticated، مفيش manipulation

### 6. ال Scheme فيه Design Flaw؟

- Single key لكل الملفات → key واحد يفك كل حاجة
- ال shadow copies لسه موجودة → file recovery مباشر
- ال encryption partial (head only) → باقي الملف plaintext
- ال implementation custom → بتحلله ودايما فيه حاجة

## Phase 5: ال Verdict

بعد ال 4 phases بيكون عندك واحد من التلات scenarios:

### Decryptable

لاقيت ال key (في ال memory، على ال disk، في ال network logs) او قدرت تعيد توليده (weak RNG). بتبني decryptor وبتفك الملفات

ال decryptor بيكون بسيط: بتقرأ ال file footer عشان تعرف ال IV وال encrypted per-file key. بتفك ال per-file key بال key اللي لاقيته. بتفك الملف. بتشيل ال footer وترجع ال original extension

### Partially Decryptable

بعض الملفات ممكن ترجع:
- ال shadow copies فيها versions قديمة
- ال partial encryption سابت data plaintext
- بعض ال files كانت known-plaintext (system files بتتعمل download من Microsoft)
- ال key بتاع بعض الملفات لسه في ال memory (ال ransomware مكملش)

### Not Decryptable

ال crypto scheme مكتوب صح ومفيش keys recoverable. ال options:
- ال backups (لو موجودة ومش encrypted)
- ال law enforcement (لو ال family واحدة اللي ال FBI/Europol بيتابعوها)
- الصبر: بعض ال families بعد سنين ال developers بيسربوا ال master key (TeslaCrypt) او ال infrastructure بتتاخد (Hive)

## ال Checklist

```
□ Family identified
□ Version identified  
□ Existing decryptor checked (No More Ransom)
□ Binary obtained
□ Crypto constants identified (AES/ChaCha20/RSA/ECC)
□ Crypto APIs identified (CryptoAPI/CNG/custom)
□ Key generation method identified (CSPRNG/weak RNG)
□ Key hierarchy mapped (master → victim → per-file)
□ File footer format reversed
□ Memory dump analyzed for keys
□ Disk artifacts checked (registry, files, pagefile)
□ Network logs checked
□ Shadow copies checked
□ Verdict: decryptable / partial / not decryptable
```

## نهاية ال Module

عشر مقالات. بدأنا من ال AES S-Box وال substitution bytes ووصلنا لل full analysis workflow

ال crypto module ده هو ال foundation. ال modules اللي جاية بتبني عليه: ال execution chain (ازاي ال ransomware بيشتغل من اول ما يتفتح)، ال persistence وال lateral movement، وال detection وال response

بس كل واحد فيهم بيرجع لل crypto. ال encryption هو ال core بتاع ال ransomware. من غيره مجرد malware عادي
