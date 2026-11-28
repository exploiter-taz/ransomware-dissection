## Key Derivation: من password لمفتاح

المقال اللي فات شرح HKDF وازاي بتحول shared secret لمفتاح تشفير. بس في نوع تاني من ال KDFs مصمم لمشكلة مختلفة: تحويل password لمفتاح

ال password ضعيف. البشر بيختاروا passwords من 8-20 characters. ال entropy فيها قليل مقارنة بـ 256-bit random key. لو حد عمل SHA-256("password123") وطلع منها key، ال attacker يقدر يعمل SHA-256 لكل ال passwords المحتملة ويقارن (dictionary attack)

ال password-based KDFs (PBKDF) بتحل ده بانها تخلي ال derivation عملية بطيئة عمدا

## PBKDF2

اقدمهم واكترهم انتشار. ال فكرة بسيطة: بتعمل HMAC كذا الف مرة:

```
U1 = HMAC(password, salt || counter)
U2 = HMAC(password, U1)
U3 = HMAC(password, U2)
...
DK = U1 XOR U2 XOR U3 XOR ...
```

ال iteration count بيحدد قد ايه العملية بطيئة. 100,000 iteration مثلا معناه ان كل محاولة password بتاخد عشرات ال milliseconds بدل microseconds. ده مش فارق على ال user (بيستنى نص ثانية مرة واحدة) بس ال attacker اللي بيجرب مليون password بيستنى ايام

ال salt (عادة 16-32 bytes عشوائية) بيمنع ال precomputation: مش هينفع تبني rainbow table لان كل salt بيطلع نتيجة مختلفة حتى لنفس ال password

## scrypt

ال PBKDF2 مشكلته ان ال computation رخيص على GPUs و ASICs. ال GPU فيه الاف ال cores وكل واحد يقدر يعمل HMAC. ال ASIC (زي اللي بيتبني لل Bitcoin mining) بيعمل ملايين ال hashes في الثانية

scrypt بيحل ده بانه memory-hard: مش بس بياخد وقت CPU، كمان بياخد memory كتير. ال GPU عنده cores كتير بس ال memory per core محدودة. ال ASIC مكلف يتبنى بـ memory كبيرة

```
scrypt parameters:
  N = CPU/memory cost (عادة 2^14 او اكتر)
  r = block size (عادة 8)
  p = parallelization (عادة 1)
```

ال N بيحدد قد ايه ال memory محتاج. N = 2^14 مع r = 8 معناه ~16 MB لكل derivation

## Argon2

ال state of the art. فاز بال Password Hashing Competition في 2015. فيه 3 variants:

**Argon2d**: data-dependent memory access. اسرع بس vulnerable لل timing attacks (ال memory access pattern بيسرب information)

**Argon2i**: data-independent memory access. ابطأ بس safe من ال timing attacks

**Argon2id**: hybrid. بيبدأ Argon2i (عشان ال timing safety) وبيكمل Argon2d (عشان ال resistance لل GPU attacks)

```
Argon2 parameters:
  t = time cost (iterations)
  m = memory cost (KB)
  p = parallelism (threads)
```

## ليه ال Ransomware بيستخدم PBKDFs (وليه ده غالبا غلط)

بعض ال ransomware بيستخدم PBKDF2 او scrypt لل key derivation. ده مش بالضرورة الاختيار الصح

ال PBKDFs مصممة لما ال input ضعيف (password بشري). بس في ال ransomware ال input مش ضعيف: ال shared secret اللي طالع من ECDH او ال AES key اللي اتولد من cryptographic RNG كلهم عندهم full entropy. مش محتاج تبطئ ال derivation عشان مفيش dictionary attack على 256-bit random key

استخدام PBKDF2 مع 100,000 iterations على ال file key بيبطئ ال encryption من غير فايدة. لو عندك 50,000 ملف، ال key derivation لوحدها هتاخد دقائق. ده وقت ال ransomware مش قادر يضيعه

ال HKDF هو ال choice الصح لل ransomware (من منظور ال attacker): بتاخد high-entropy input وبتحوله لمفاتيح. مش محتاج ال intentional slowness

### الاستثناء

في حالة واحدة ال PBKDF بتفرق: لو ال ransomware بيقبل password من ال operator (ال attacker) بدل embedded key. بعض ال RaaS (Ransomware as a Service) platforms بتدي ال affiliate password بيدخله وقت ال deployment وال ransomware بيعمل derive لل key منه

هنا ال PBKDF مهم عشان ال password ممكن يكون ضعيف. بس ده design نادر

## في ال Incident Response

### لو لاقيت PBKDF2/scrypt/Argon2:

1. دور على ال parameters: ال iteration count وال salt وال memory cost. دول غالبا hardcoded في ال binary
2. دور على ال input: ايه اللي بيتمرر لل KDF. لو password، ال dictionary attack ممكن (بس بطيء حسب ال parameters). لو random key، ال KDF مش ال bottleneck
3. شوف ال salt: لو ثابت (مش random per file)، ده بيقلل ال security
4. ال output بتاع ال KDF هو ال encryption key. لو لاقيته في ال memory خلاص، مش محتاج تعرف ال input

### لو لاقيت HKDF:

1. دور على ال salt وال info string. الاتنين محتاجهم عشان تعمل derive لنفس ال key
2. ال info string غالبا ثابتة (hardcoded). ال salt ممكن يكون ثابت او per-victim
3. لو عندك ال shared secret + ال salt + ال info، تقدر تعمل derive لكل ال keys

### ال Key Schedule

بعض ال ransomware بيعمل derive لاكتر من key من نفس ال secret:

```
HKDF(secret, salt, "encryption") → AES key
HKDF(secret, salt, "authentication") → HMAC key
HKDF(secret, salt, "iv_generation") → IV seed
```

لو لاقيت ال secret، لازم تعرف كل ال info strings عشان تعمل derive لكل ال keys

## Ransomware Families وال KDFs بتاعتهم

```
WannaCry:        CryptGenRandom → مباشرة (مفيش KDF)
Ryuk:            CryptGenRandom → مباشرة
Conti:           ChaCha20 key من ECDH → custom derivation
BlackMatter:     Curve25519 + Salsa20 → custom
LockBit 3.0:     per-file random key → RSA-encrypted
ALPHV/BlackCat:  Curve25519 + ChaCha20 → custom KDF
Hive:            per-file key → XOR-based (ال bug اللي خلاهم يتكسروا)
```

ال Hive case مشهورة: استخدموا XOR-based key derivation ضعيفة وال researchers في KISA (Korea Internet & Security Agency) قدروا يعملوا key recovery من غير ال private key. ده بيوريك ان ال KDF choice ممكن يكسر ال ransomware بالكامل

## الربط

غطينا كل ال cryptographic building blocks: ال symmetric ciphers (AES, ChaCha20)، ال asymmetric schemes (RSA, ECC)، ال hybrid construction، وال key derivation

ال 3 مقالات اللي فاضلين في ال module ده بياخدوا ال theory دي وبيحولوها لشغل عملي: ازاي تحلل ال crypto في sample حقيقي، ازاي تدور على ال key material، وايه ال common mistakes اللي بتفتح ال باب لل decryption من غير دفع
